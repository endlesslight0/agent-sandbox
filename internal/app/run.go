package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/hostgit"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/scan"
	"k8c.io/agent-sandbox/internal/secrets"
	"k8c.io/agent-sandbox/internal/selfbin"
	"k8c.io/agent-sandbox/internal/volstore"
	"k8c.io/agent-sandbox/internal/worktree"
)

// hostGitDirs is hostgit.GitDirs, injectable in tests to assert Run resolves
// the project's git directories once and reuses that result.
var hostGitDirs = hostgit.GitDirs

// runState is the shared input and output of the host-specific run
// construction in buildRun (host_darwin.go / host_other.go).
type runState struct {
	ctx       context.Context
	o         RunOptions
	cfg       config.Config
	plan      mounts.Plan
	proj      project.Project
	im        images
	container string
	envFile   string
	dataDir   string
	uid       int
	hostAddrs []netip.Prefix
	binHash   string
	execIn    sandbox.ExecInput
	// networkCreated is set by buildRun (Apple) when this start created the
	// sandbox network, or may have (an ambiguous create error); a failed
	// start then removes it under the sandbox lock (withSandboxLock).
	networkCreated bool

	runArgv       []string
	execArgv      []string
	cfgHash       string
	guestOverlaid []string
	sessionEnv    []string
	stage         func() error
}

// networkCleanupTimeout bounds a failed start's network cleanup (container
// listing and network removal), which runs on a non-cancelled context so a
// cancelled start still cleans up; a variable for tests.
var networkCleanupTimeout = 15 * time.Second

// postScanInspectTimeout bounds the post-session engine inspect and
// postScanLockTimeout the wait for the project state lock: the wrapper ignores
// signals while the scan runs, so neither may block forever. On timeout the
// scan falls back to this run's mount plan, or reports findings without
// updating the baseline. Variables for tests.
var (
	postScanInspectTimeout = 15 * time.Second
	postScanLockTimeout    = 15 * time.Second
)

// mountDestinationsLister is the part of the engine the post-session scan
// needs, so the bound is testable without a full engine.
type mountDestinationsLister interface {
	MountDestinations(ctx context.Context, container string) ([]string, error)
}

// mountDestinationsBounded inspects the container's mount destinations,
// bounded so a wedged engine CLI cannot hang the post-session scan (which
// runs after the wrapper stopped letting signals kill it): on timeout the
// caller falls back to the plan's mounts.
func mountDestinationsBounded(ctx context.Context, pm mountDestinationsLister, container string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, postScanInspectTimeout)
	defer cancel()
	return pm.MountDestinations(ctx, container)
}

// sandboxLockPath is the per-sandbox lock Sandbox.ensure takes.
func (e *env) sandboxLockPath(container string) string {
	return filepath.Join(e.paths.RuntimeDir, container+".lock")
}

// withSandboxLock runs start (buildRun, which ensures the Apple sandbox
// network, and the container start) holding the sandbox lock, the one
// Sandbox.ensure takes; start must use Sandbox.EnsureHeld. If start fails,
// a network this start created (rs.networkCreated) is removed under the same
// hold, only when no container of the sandbox remains. Serializing both under
// one lock means a concurrent start of the same sandbox either runs entirely
// before this one (and its container then keeps the network) or after it
// (and ensures the network again), so a failed start never removes a
// network another start adopted and is about to use (spec 12.5).
func (e *env) withSandboxLock(ctx context.Context, rs *runState, start func() error) error {
	unlock, err := flock.LockContext(ctx, e.sandboxLockPath(rs.container))
	if err != nil {
		return err
	}
	defer unlock()
	if err := start(); err != nil {
		e.removeSandboxNetworkLocked(ctx, rs.proj, rs.o.Name, rs.container, rs.networkCreated)
		return err
	}
	return nil
}

// removeSandboxNetworkLocked removes a sandbox's Apple network after a failed
// start only when this invocation created it (or may have: an ambiguous
// create error) and no container of that project/sandbox remains. The caller
// holds the sandbox lock (withSandboxLock). A pre-existing network is never
// removed. A container listing failure keeps the network and logs why; the
// listing and removal run on a non-cancelled context bounded by
// networkCleanupTimeout, so a cancelled start still cleans up and a wedged
// runtime cannot hang it. For a failed start before any container exists
// (for example a Lower error) the container check finds none and the created
// network is removed.
func (e *env) removeSandboxNetworkLocked(ctx context.Context, proj project.Project, sandboxName, container string, created bool) {
	nw, ok := e.pm.(engine.Networker)
	if !created || !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), networkCleanupTimeout)
	defer cancel()
	cs, err := e.pm.ListContainers(ctx, labels.Lookup(proj.ID, sandboxName))
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: removing the sandbox network: listing containers: %v\n", err)
		return
	}
	if len(cs) > 0 {
		return
	}
	if rmErr := nw.NetworkRemove(ctx, container, labels.Network(proj, sandboxName)); rmErr != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: removing the sandbox network: %v\n", rmErr)
	}
}

// resolveRun resolves the run's environment. A project on a case-insensitive
// disk gets the clone offer (offerClone in production) first, before
// anything is keyed by the project (prune lock, trust, config): when it
// returns a directory, the run continues there and resolves again, so trust,
// volumes and state belong to the clone (spec 12.6).
func resolveRun(ctx context.Context, offer func(context.Context, *env) (string, error)) (*env, error) {
	e, err := resolve()
	if err != nil {
		return nil, err
	}
	dir, err := offer(ctx, e)
	if err != nil || dir == "" {
		return e, err
	}
	if err := os.Chdir(dir); err != nil {
		return nil, err
	}
	return resolve()
}

// RunOptions are the main command's arguments.
type RunOptions struct {
	Name    string
	Cmd     []string // after --; empty means config command or bash -l
	Strict  bool     // refuse to start while earlier scan findings exist
	GC      bool     // worktree mode: git gc on the host before starting
	Replace bool     // replace a running sandbox that does not match
	Git     string   // overrides the config's git mode for this run; "" means the config's
	// OnSession, if set, is called just before the session's exec, and
	// OnRetry when the idle-race retry resumes startup. The CLI uses them to
	// stop treating SIGINT/SIGTERM as fatal while the session runs and to
	// re-arm that for the retry, so the wrapper survives the session to run
	// the post-session scan (spec 4.2, 7).
	OnSession func()
	OnRetry   func()
}

// Run is the main entry: trust, ensure images, ensure running, exec. It
// returns the session's exit code.
func Run(ctx context.Context, o RunOptions) (int, error) {
	if err := project.ValidateName(o.Name); err != nil {
		return 1, err
	}
	// Before the image build: a cgo binary would only fail later, in _init.
	if err := selfbin.CheckStatic(); err != nil {
		return 1, err
	}
	e, err := resolveRun(ctx, func(ctx context.Context, e *env) (string, error) { return e.offerClone(ctx) })
	if err != nil {
		return 1, err
	}
	// Held from the trust check until the container runs: prune must not
	// remove the trust record, an image or a volume while they are in use
	// here. Released before the session, which may run for hours.
	releasePrune, err := e.holdPruneLock()
	if err != nil {
		return 1, err
	}
	defer releasePrune()
	state, err := e.checkTrust(ctx)
	if err != nil {
		return 1, err
	}
	// The project config is the host project root's (spec 3.1), as approved:
	// read from the trust snapshot, never the live file, which the agent of
	// a running sandbox may have changed since checkTrust (spec 3.4).
	cfg, err := e.loadConfig(state)
	if err != nil {
		return 1, err
	}
	if o.Git != "" {
		if err := config.CheckGitMode(o.Git); err != nil {
			return 1, err
		}
		cfg.Git = o.Git
	}
	gitDir, caseDirs, err := projectGitDirs(e.proj.Root)
	if err != nil {
		return 1, err
	}
	_, caseFold, err := e.caseGate(cfg, caseDirs)
	if err != nil {
		return 1, err
	}
	statePath := scan.StatePath(e.paths.DataDir, e.proj.ID)
	if o.Strict || cfg.Strict {
		if err := checkStrict(statePath); err != nil {
			return 1, err
		}
	}
	if err := e.prepare(ctx); err != nil {
		return 1, err
	}
	p, proj := e.paths, e.proj

	// The mounted tree: the project root, or the sandbox's worktree.
	tree := proj.Root
	var gitMount *mounts.GitMount
	var gitEnv []string
	if cfg.Git == "worktree" {
		wt, err := e.ensureWorktree(ctx, o, cfg)
		if err != nil {
			return 1, err
		}
		_, wtFold, err := e.caseGate(cfg, []string{wt.Path, wt.GitDir})
		if err != nil {
			return 1, err
		}
		caseFold = caseFold || wtFold
		tree, gitDir = wt.Path, wt.GitDir
		gitMount = &mounts.GitMount{GitDir: wt.GitDir, AdminDir: wt.AdminDir, ConfigWorktree: wt.ConfigWorktree}
		gitEnv = sandbox.GitSessionEnv(o.Name, cfg.GitUserName, cfg.GitUserEmail)
	}
	deny, err := e.denyList(cfg, tree)
	if err != nil {
		return 1, err
	}
	denyPresent, err := mounts.ResolveDeny(tree, deny, hostfs.Lstat)
	if err != nil {
		return 1, err
	}
	hasSecrets, secretEnv, secretNames, err := runSecrets(ctx, p, cfg)
	if err != nil {
		return 1, err
	}
	im, err := e.ensureImages(ctx, state, cfg.Base, image.BuildOptions{}, false)
	if err != nil {
		return 1, err
	}
	exe, err := executable()
	if err != nil {
		return 1, err
	}
	// On macOS, serialize selfbin staging/pruning with container creation so
	// another invocation cannot prune a staged directory this start is about
	// to reference in `container run` (spec 3.1, 12.3). Released before Exec.
	releaseBinStage, err := e.lockBinStage(ctx)
	if err != nil {
		return 1, err
	}
	binStageHeld := true
	defer func() {
		if binStageHeld {
			releaseBinStage()
		}
	}()
	binPath, binHash, err := selfbin.StageForHost(exe, p.DataDir, e.stageBinaryOptions(ctx)...)
	if err != nil {
		return 1, fmt.Errorf("staging the agent-sandbox binary: %w", err)
	}
	var hostVolumeDir func(projectID, suffix string) (string, error)
	if volumesRoot := e.volumesDir(p.DataDir); volumesRoot != "" {
		hostVolumeDir = func(projectID, suffix string) (string, error) {
			return volstore.VolumeDir(volumesRoot, projectID, suffix)
		}
	}
	plan, err := mounts.Build(mounts.Input{
		Root: tree, Deny: denyPresent, Worktree: gitMount, ID: proj.ID,
		Home: p.Home, Binary: binPath, Config: cfg, HostVolumeDir: hostVolumeDir,
	})
	if err != nil {
		return 1, err
	}
	// Protected files outside the mounted tree that are exposed as guest
	// read-only file binds: worktree admin files and a read-only file inside
	// an external read-write directory mount. On a case-insensitive volume
	// the file's dentry can be written through another casing, so these files
	// belong in the baseline and the post-session scan too (spec 12.6).
	externalFiles, externalPaths := externalProtectedFiles(tree, plan, gitMount)
	// With the opt-in on a case-insensitive volume, compare the protected
	// files against the baseline the user accepted, not against the start of
	// this session: a background or concurrent session must not become the
	// next baseline (spec 12.6). The first run after trust records the baseline.
	// Deleting the findings file after a run that reported a change is the
	// user's acceptance: the next startup snapshots the current state.
	baselinePath := ""
	var baseline *scan.Baseline
	if caseFold {
		baselinePath = scan.TreeBaselinePath(p.DataDir, proj.ID, proj.Root, tree)
		if baseline, err = e.initBaseline(ctx, statePath, baselinePath, tree, denyPresent, externalPaths); err != nil {
			return 1, err
		}
	}

	// The host's own addresses, blocked inside the sandbox (spec 4.4): pasta
	// connects from the host, so they would reach host services.
	hostAddrs, err := initd.InterfaceAddrs()
	if err != nil {
		return 1, fmt.Errorf("reading the host's interface addresses: %w", err)
	}
	container := project.ContainerName(proj.ID, o.Name)
	envFile := ""
	if hasSecrets && config.SecretsStoreKind(cfg.SecretsStore) == config.SecretsStoreFile {
		envFile = p.SecretsFile()
	}
	uid, gid := os.Getuid(), os.Getgid()
	execIn := sandbox.ExecInput{
		Container:   container,
		UID:         uid,
		GID:         gid,
		Workdir:     workdir(e.cwd, proj.Root, tree),
		TTY:         term.IsTerminal(int(os.Stdin.Fd())),
		Env:         sandbox.SessionEnv(cfg.Env, sessionEnv(cfg, plan, gitEnv)),
		SecretNames: secretNames,
		Cmd:         sessionCommand(o.Cmd, cfg.Command),
	}
	rs := &runState{
		ctx: ctx, o: o, cfg: cfg, plan: plan, proj: proj, im: im,
		container: container, envFile: envFile, dataDir: p.DataDir,
		uid: uid, hostAddrs: hostAddrs,
		sessionEnv: secretEnv, binHash: binHash, execIn: execIn,
	}
	// The sandbox lock is held from the Apple network ensure in buildRun
	// through the container start; a failed start removes a network it
	// created under the same hold (withSandboxLock).
	var sb *sandbox.Sandbox
	if err := e.withSandboxLock(ctx, rs, func() error {
		if err := e.buildRun(rs); err != nil {
			return err
		}

		// Go modules for allowlist mode, after the volumes exist and before
		// the sandbox starts (spec 4.5).
		if download := e.goDownload(ctx, cfg, tree, im.tag, plan, uid, gid, container); download != nil {
			before := rs.stage
			rs.stage = func() error {
				if before != nil {
					if err := before(); err != nil {
						return err
					}
				}
				return download()
			}
		}

		sb = e.newSandbox(rs)
		return sb.EnsureHeld(ctx)
	}); err != nil {
		return 1, err
	}
	releaseBinStage()
	binStageHeld = false
	releasePrune()
	return runSession(ctx, func(ctx context.Context) (int, error) {
		return sb.Exec(ctx, rs.execArgv)
	}, func(ctx context.Context) {
		e.postScan(ctx, rs.container, caseScan{
			in: scan.Input{
				Root:            tree,
				RootHadGit:      proj.HasGit,
				GitDir:          gitDir,
				Deny:            deny,
				External:        externalFiles,
				CaseInsensitive: caseFold,
			},
			guestOverlaid: rs.guestOverlaid,
			plan:          plan,
			statePath:     statePath,
			baselinePath:  baselinePath,
			baseline:      baseline,
			// Snapshot and compare happen under the state lock in postScan,
			// after the session, so a concurrent session's baseline marker or
			// files cannot be overwritten.
			snap: treeSnapshot{
				enabled: caseFold,
				tree:    tree,
				deny:    denyPresent,
				extra:   externalPaths,
			},
		})
	})
}

// checkStrict refuses a strict start while an earlier finding is still
// present (spec 7), printing the findings.
func checkStrict(statePath string) error {
	recorded, err := scan.Load(statePath)
	if err != nil {
		return err
	}
	if open := scan.StillPresent(recorded); len(open) > 0 {
		fmt.Fprint(os.Stderr, scan.Warning(open, statePath))
		return fmt.Errorf("refusing to start (strict): %d earlier finding(s) not resolved", len(open))
	}
	return nil
}

// runSecrets opens the selected secrets store (a file store is validated
// first) and returns whether it holds keys plus the session's secret
// environment and names (sessionSecrets; spec 3.2, 13.3).
func runSecrets(ctx context.Context, p paths.Paths, cfg config.Config) (bool, []string, []string, error) {
	store, err := secrets.Open(cfg.SecretsStore, p.SecretsFile(), secrets.ServiceFor(p), secrets.ExecRunner{}, cfg.KeychainPrompt)
	if err != nil {
		return false, nil, nil, err
	}
	if file, ok := store.(secrets.FileStore); ok {
		if err := file.Validate(); err != nil {
			return false, nil, nil, err
		}
	}
	keys, err := store.Keys(ctx)
	if err != nil {
		return false, nil, nil, err
	}
	env, names, err := sessionSecrets(runtime.GOOS, ctx, store, keys)
	return len(keys) > 0, env, names, err
}

// externalProtectedFiles lists the protected files outside the mounted tree
// that are exposed as guest read-only file binds: worktree admin files and a
// read-only file inside an external read-write directory mount. On a
// case-insensitive volume the file's dentry can be written through another
// casing, so these files belong in the baseline and the post-session scan
// too (spec 12.6). It returns the files and their host paths.
func externalProtectedFiles(tree string, plan mounts.Plan, gitMount *mounts.GitMount) ([]scan.ExternalFile, []string) {
	files := protectedFileBinds(tree, plan.Mounts)
	if gitMount != nil {
		for _, name := range []string{"commondir", "gitdir", "config.worktree"} {
			path := filepath.Join(gitMount.AdminDir, name)
			files = appendExternal(files, scan.ExternalFile{Path: path, Guest: path})
		}
	}
	paths := make([]string, len(files))
	for i, ex := range files {
		paths[i] = ex.Path
	}
	return files, paths
}

// sessionCommand is the session's command: the command line's, else the
// config's, else a login shell.
func sessionCommand(cmdline, configured []string) []string {
	switch {
	case len(cmdline) > 0:
		return cmdline
	case len(configured) > 0:
		return configured
	}
	return []string{"bash", "-l"}
}

// runSession runs the session and then the post-session scan (spec 7). A
// signal that arrived during startup still ends it with ctx.Err() before the
// session starts. The scan runs on a context without cancellation whatever
// the session returned, so detection is never skipped; the session's own exec
// is uncancellable too (Sandbox.Exec), so a signal during it cannot stop the
// wrapper.
func runSession(ctx context.Context, session func(context.Context) (int, error), postScan func(context.Context)) (int, error) {
	if err := ctx.Err(); err != nil {
		return 1, err
	}
	code, err := session(ctx)
	// The scan runs after any session attempt that ran the command (even a
	// failed one), but not when nothing ran: there is nothing to detect.
	if !errors.Is(err, sandbox.ErrSessionNotStarted) {
		postScan(context.WithoutCancel(ctx))
	}
	return code, err
}

// newSandbox is the sandbox Run starts and execs in, from the built run.
func (e *env) newSandbox(rs *runState) *sandbox.Sandbox {
	p := e.paths
	return &sandbox.Sandbox{
		Engine:       e.pm,
		Stdio:        engine.Stdio{In: os.Stdin, Out: os.Stdout, Err: os.Stderr},
		Log:          os.Stderr,
		Container:    rs.container,
		DataDir:      p.DataDir,
		Lookup:       labels.Lookup(rs.proj.ID, rs.o.Name),
		RunArgv:      rs.runArgv,
		LockDir:      p.RuntimeDir,
		PruneLock:    p.PruneLock(),
		Volumes:      rs.plan.Volumes,
		VolumeLabels: labels.Volume(rs.proj),
		VolumeImage:  rs.im.base,
		UID:          rs.uid,
		GID:          rs.execIn.GID,
		SeedDir:      p.HomeSeedDir(),
		TmpDir:       p.RuntimeDir,
		ImageID:      rs.im.imageID,
		BinaryHash:   rs.binHash,
		GitMode:      rs.cfg.Git,
		GitOverride:  rs.o.Git != "",
		ConfigHash:   rs.cfgHash,
		Replace:      rs.o.Replace,
		SessionEnv:   rs.sessionEnv,
		Stage:        rs.stage,
		OnSession:    rs.o.OnSession,
		OnRetry:      rs.o.OnRetry,
	}
}

// initBaseline loads the tree's protected-file baseline under the per-project
// state lock, records one on the first run or after the user deleted the
// findings file following a reported change, and adds protected files that
// appeared since the baseline was recorded while keeping old keys so their
// deletion is still reported.
func (e *env) initBaseline(ctx context.Context, statePath, baselinePath, tree string, deny, extra []string) (*scan.Baseline, error) {
	unlock, err := scan.LockStateContext(ctx, statePath)
	if err != nil {
		return nil, err
	}
	defer unlock()
	baseline, err := scan.LoadBaseline(baselinePath)
	if err != nil {
		return nil, fmt.Errorf("reading protected-file baseline: %w", err)
	}
	findingsExist := false
	if _, statErr := os.Stat(statePath); statErr == nil {
		findingsExist = true
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return nil, fmt.Errorf("checking scan findings: %w", statErr)
	}
	if baseline == nil || scan.AcceptAfterReview(baseline, findingsExist) {
		files, err := scan.Snapshot(tree, deny, extra...)
		if err != nil {
			return nil, fmt.Errorf("recording protected files: %w", err)
		}
		baseline = &scan.Baseline{Files: files}
		if err := scan.SaveBaseline(baselinePath, *baseline); err != nil {
			return nil, fmt.Errorf("saving protected-file baseline: %w", err)
		}
		return baseline, nil
	}
	current, err := scan.Snapshot(tree, deny, extra...)
	if err != nil {
		return nil, fmt.Errorf("recording protected files: %w", err)
	}
	if files, changed := scan.MergePresent(baseline.Files, current); changed {
		baseline = &scan.Baseline{Files: files, Findings: baseline.Findings}
		if err := scan.SaveBaseline(baselinePath, *baseline); err != nil {
			return nil, fmt.Errorf("saving protected-file baseline: %w", err)
		}
	}
	return baseline, nil
}

// protectedFileBinds returns the protected host files outside tree that the
// plan exposes as guest read-only file binds over a host bind of the same
// file (mounts.ProvidedInPlace), rather than as a staged copy.
func protectedFileBinds(tree string, ms []mounts.Mount) []scan.ExternalFile {
	var out []scan.ExternalFile
	seen := map[string]bool{}
	for i, m := range ms {
		if !m.RO || m.Volume || m.HostVolume || m.Dst == mounts.BinaryPath {
			continue
		}
		fi, err := os.Stat(m.Src)
		if err != nil || fi.IsDir() {
			continue
		}
		if !mounts.ProvidedInPlace(m, ms, i) {
			continue
		}
		if fspath.Within(m.Src, tree) && fspath.Within(m.Dst, tree) {
			continue // the tree deny-list baseline and scan cover it
		}
		key := m.Src + "\x00" + m.Dst
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, scan.ExternalFile{Path: m.Src, Guest: m.Dst})
	}
	slices.SortFunc(out, func(a, b scan.ExternalFile) int {
		return strings.Compare(a.Path+"\x00"+a.Guest, b.Path+"\x00"+b.Guest)
	})
	return out
}

func appendExternal(list []scan.ExternalFile, ex scan.ExternalFile) []scan.ExternalFile {
	for _, cur := range list {
		if cur.Path == ex.Path && cur.Guest == ex.Guest {
			return list
		}
	}
	return append(list, ex)
}

// verifyAppleMountSources revalidates every host mount source immediately
// before an Apple container start, after volumes have been prepared, so a
// path swapped to a symlink, removed, or changed between directory and file
// since lowering is refused using the type Lower recorded. The shared parent
// directory of a read-write file mount (SourceCheck.Share) is a directory
// bind source the VM sees whole: it is revalidated the same way and
// checkShare (config.CheckShare) runs on it again; a nil checkShare refuses
// it. Named runtime volumes have no host path and Lock entries are applied
// inside the guest by _init. The runtime opens directory bind sources again
// after this check; a concurrent writer able to replace a directory source
// in that narrow window (or with another plain directory at the same path,
// which path-based checks cannot tell apart) is a documented residual TOCTOU
// risk (spec 12.3); staged files are copied from one no-follow descriptor.
func verifyAppleMountSources(sources []applecontainer.SourceCheck, checkShare func(dir string) error) error {
	for _, s := range sources {
		if err := applecontainer.CheckSourceResolved(s.Path, filepath.EvalSymlinks); err != nil {
			return err
		}
		isDir, err := statPath(s.Path)
		if err != nil {
			return err
		}
		wantDir := s.Type == applecontainer.SourceDirectory
		if isDir != wantDir {
			want, got := "file", "file"
			if wantDir {
				want = "directory"
			}
			if isDir {
				got = "directory"
			}
			return fmt.Errorf("mount source %s changed type since lowering (%s -> %s); refusing to mount it", s.Path, want, got)
		}
		if s.Share {
			if checkShare == nil {
				return fmt.Errorf("shared folder %s of a read-write file mount cannot be revalidated without CheckShare; refusing to share it", s.Path)
			}
			if err := checkShare(s.Path); err != nil {
				return fmt.Errorf("sharing %s: %w", s.Path, err)
			}
		}
	}
	return nil
}

// liveBinaryHashes returns the binary labels of all existing containers.
// listOK is false when the container list could not be read; callers then
// skip pruning staged binaries rather than risking a live directory.
func liveBinaryHashes(ctx context.Context, pm engine.Engine) (hashes []string, listOK bool) {
	cs, err := pm.ListContainers(ctx, nil)
	if err != nil {
		return nil, false
	}
	for _, c := range cs {
		if h := c.Labels[labels.Binary]; h != "" {
			hashes = append(hashes, h)
		}
	}
	return hashes, true
}

// verifyAppleMountTargets validates every host directory bind whose guest
// destination lies inside another host-directory bind (the persistent home
// volume, cache volumes, or any configured host directory mount), walking the
// relative destination components in the covering mount's host directory
// with no-follow descriptors. A session controls any writable covering
// directory and could otherwise plant a symlink (for example
// ~/tools -> /opt/agent-sandbox or /host/data/tools -> /opt/agent-sandbox)
// that makes Apple's runtime resolve a nested bind target over a reserved
// guest path before _init runs. Missing components are allowed (the runtime
// creates them); existing components must be non-symlink directories. File
// mounts are skipped: they are staged or created no-follow by _init.
func verifyAppleMountTargets(plan mounts.Plan, sources []applecontainer.SourceCheck) error {
	byMount := make(map[int]applecontainer.SourceCheck, len(sources))
	for _, s := range sources {
		if s.Share {
			continue // a read-write file's shared folder, not the mount's own source
		}
		byMount[s.Mount] = s
	}
	for i, m := range plan.Mounts {
		if m.Volume || m.Dst == mounts.BinaryPath {
			continue
		}
		sc, ok := byMount[i]
		if !ok || sc.Path != m.Src {
			return fmt.Errorf("mount source %s has no validated source type; refusing to mount it", m.Src)
		}
		if sc.Type != applecontainer.SourceDirectory {
			continue // file mounts are staged or created no-follow by _init
		}
		best, tie := mounts.DeepestCover(plan.Mounts, m.Dst, i, false)
		if tie >= 0 {
			return fmt.Errorf("mount destination %s is covered by ambiguous mounts %s and %s; refusing to mount there", m.Dst, plan.Mounts[best].Dst, plan.Mounts[tie].Dst)
		}
		if best < 0 {
			continue
		}
		o := plan.Mounts[best]
		if o.Volume {
			return fmt.Errorf("mount destination %s is nested under named volume %s, whose contents cannot be validated; refusing to mount there", m.Dst, o.Dst)
		}
		osc, ok := byMount[best]
		if !ok || osc.Path != o.Src {
			return fmt.Errorf("covering mount source %s has no validated source type; refusing to mount it", o.Src)
		}
		if osc.Type != applecontainer.SourceDirectory {
			return fmt.Errorf("mount destination %s is nested under non-directory mount %s; refusing to mount there", m.Dst, o.Dst)
		}
		rel, err := filepath.Rel(o.Dst, m.Dst)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			continue
		}
		if err := hostfs.CheckMountTarget(o.Src, rel); err != nil {
			return fmt.Errorf("mount destination %s: %w", m.Dst, err)
		}
	}
	return nil
}

// statPath reports whether path is a directory, for the Apple lowering.
// It uses Lstat and refuses symlinks and special files: config validation
// stored each mount source as a resolved real path, so a symlink here means
// the path changed after validation.
func statPath(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%s is a symlink; refusing to mount it", path)
	}
	switch {
	case fi.IsDir():
		return true, nil
	case fi.Mode().IsRegular():
		return false, nil
	default:
		return false, fmt.Errorf("%s is neither a directory nor a regular file", path)
	}
}

// projectGitDirs looks up the project's git directories once and returns the
// git dir alongside the case-gate directories derived from the same lookup,
// so a concurrent .git change cannot make the case gate and mount/scan use
// different git dirs.
func projectGitDirs(root string) (string, []string, error) {
	gitDir, _, ok, err := hostGitDirs(root)
	if err != nil {
		return "", nil, err
	}
	return gitDir, projectCaseDirsFor(root, gitDir, ok), nil
}

// projectCaseDirs is the standalone form for callers that only need the case
// gate directories.
func projectCaseDirs(root string) ([]string, error) {
	gitDir, _, ok, err := hostGitDirs(root)
	if err != nil {
		return nil, err
	}
	return projectCaseDirsFor(root, gitDir, ok), nil
}

// projectCaseDirsFor returns the project root and its main .git directory
// (when present), so the case gate covers the main .git in both git modes
// (spec 12.6). A .git file's pointed-to git dir is included only when it
// exists as a directory: a dangling .git file target is skipped here instead
// of making the macOS pathconf case probe fail with ENOENT before prepare;
// git inside the sandbox will still report the repository as broken.
func projectCaseDirsFor(root, gitDir string, ok bool) []string {
	dirs := []string{root}
	if ok && gitDir != "" {
		if fi, err := os.Stat(gitDir); err == nil && fi.IsDir() {
			dirs = append(dirs, gitDir)
		}
	}
	return dirs
}

// checkCaseGate enforces the case-insensitivity gate over dirs and every
// read-write config mount, and reports whether any checked path is actually
// on a case-insensitive filesystem. caseFold is true whenever the opt-in is
// set too: on a case-sensitive volume the opt-in still enables the
// case-folded scan and protected-file baseline (spec 7, 12.6).
func checkCaseGate(cfg config.Config, dirs []string, detect func(string) (bool, error)) (detected, caseFold bool, err error) {
	detected, err = fspath.CheckCaseSensitive(caseDirs(cfg, dirs), cfg.AllowCaseInsensitiveFS, detect)
	if err != nil {
		return false, false, err
	}
	return detected, cfg.AllowCaseInsensitiveFS || detected, nil
}

func (e *env) caseGate(cfg config.Config, dirs []string) (detected, caseFold bool, err error) {
	return checkCaseGate(cfg, dirs, hostfs.CaseSensitive)
}

// caseDirs returns the paths whose case-insensitivity matters: the project,
// worktree and main .git, plus read-write mounts. Read-only directory mounts
// are enforced at the dentry; staged file copies are private read-only dirs;
// the remaining read-only file binds inside a tree or read-write mount are
// covered by the baseline and post-session scan (spec 12.6).
func caseDirs(cfg config.Config, dirs []string) []string {
	all := slices.Clone(dirs)
	for _, m := range cfg.Mounts {
		if !m.RO {
			all = append(all, m.Src)
		}
	}
	return all
}

// denyList is the built-in deny-list plus core.hooksPath targets and git
// config include files inside the project, and config readonly. A hooksPath directory that does not exist yet
// is created empty, so it can be overlaid: git on the host runs whatever the
// agent would put there.
func (e *env) denyList(cfg config.Config, tree string) ([]string, error) {
	gitCfg, err := hostgit.RepoConfig(tree, hostgit.Env{Home: e.paths.Home, ConfigHome: e.paths.ConfigHome})
	if err != nil {
		return nil, fmt.Errorf("reading git config: %w", err)
	}
	hooks := hostgit.HooksPathsInside(gitCfg, tree, e.paths.Home)
	for _, rel := range hooks {
		dir := filepath.Join(tree, rel)
		if fspath.Canonical(fspath.Real(dir)) != fspath.Canonical(dir) {
			return nil, fmt.Errorf("core.hooksPath %s is a symlink or lies under one; agent-sandbox cannot protect it read-only", dir)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("creating core.hooksPath %s: %w", dir, err)
		}
	}
	deny := mounts.DenyList(hooks, cfg.ReadOnly)
	includes, err := gitIncludes(hostgit.IncludesInside(gitCfg, tree), tree, deny)
	if err != nil {
		return nil, err
	}
	return mounts.DenyList(deny, includes), nil
}

// gitIncludes returns the git config include targets inside the project
// that no deny-list entry covers yet. A missing target is created empty, so
// it can be overlaid: host git reads whatever would appear there.
func gitIncludes(rels []string, tree string, deny []string) ([]string, error) {
	var out []string
	for _, rel := range rels {
		path := filepath.Join(tree, rel)
		if slices.ContainsFunc(deny, func(d string) bool { return fspath.Within(path, filepath.Join(tree, d)) }) {
			continue
		}
		if fspath.Canonical(fspath.Real(path)) != fspath.Canonical(path) {
			return nil, fmt.Errorf("git config include %s is a symlink or lies under one; agent-sandbox cannot protect it read-only", path)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, fmt.Errorf("creating git config include %s: %w", path, err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		switch {
		case err == nil:
			if err := f.Close(); err != nil {
				return nil, err
			}
		case !errors.Is(err, fs.ErrExist):
			return nil, fmt.Errorf("creating git config include %s: %w", path, err)
		}
		out = append(out, rel)
	}
	return out, nil
}

// treeSnapshot bundles the protected-file snapshot inputs so a caller cannot
// enable a snapshot while forgetting one of its path components.
type treeSnapshot struct {
	enabled bool
	tree    string
	deny    []string
	extra   []string
}

// caseScan bundles the per-tree scan state and baseline update that postScan
// needs after a session.
type caseScan struct {
	in            scan.Input
	extra         []scan.Finding
	guestOverlaid []string
	plan          mounts.Plan
	statePath     string
	baselinePath  string
	baseline      *scan.Baseline
	after         map[string]scan.FileState
	snap          treeSnapshot
}

// snapshotCompare snapshots the protected files after the session and
// compares them with the startup baseline (case-insensitive trees only). It
// returns the snapshot, nil when it failed (reported; no new baseline is
// accepted then), and the changed files as findings. Without a snapshot to
// take it keeps cs.after.
func (cs caseScan) snapshotCompare() (map[string]scan.FileState, []scan.Finding) {
	if !cs.snap.enabled {
		return cs.after, nil
	}
	after, err := scan.Snapshot(cs.snap.tree, cs.snap.deny, cs.snap.extra...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: recording protected files after the session: %v\n", err)
		return nil, nil
	}
	if cs.baseline == nil {
		return after, nil
	}
	return after, scan.Compare(cs.baseline.Files, after)
}

// postScan runs the post-session scan (spec 7) and records and prints its
// findings. Failures are warnings: the session has already run. The
// protected-file snapshot/compare and all findings/baseline updates happen
// under the per-project state lock, serialized with every other session.
func (e *env) postScan(ctx context.Context, container string, cs caseScan) {
	overlaid := map[string]bool{}
	dsts, err := mountDestinationsBounded(ctx, e.pm, container)
	if err != nil { // the sandbox is gone or the inspect timed out; fall back to this run's plan
		for _, m := range cs.plan.Mounts {
			dsts = append(dsts, m.Dst)
		}
	}
	for _, d := range dsts {
		overlaid[d] = true
	}
	for _, d := range cs.guestOverlaid {
		overlaid[d] = true
	}
	in := cs.in
	in.Overlaid = overlaid
	scanned := scan.Scan(in)
	// Serialize with other sessions of the project: a clean scan must never
	// load or replace a baseline another session just marked, or delete a
	// finding it wrote.
	unlock, lockErr := scan.LockStateWithin(cs.statePath, postScanLockTimeout)
	if lockErr == nil {
		defer unlock()
	}
	// Without the lock the findings are still detected and printed, but
	// nothing is recorded.
	var changed []scan.Finding
	cs.after, changed = cs.snapshotCompare()
	current := append(append(append([]scan.Finding{}, scanned...), cs.extra...), changed...)
	if lockErr != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: locking %s: %v\n", cs.statePath, lockErr)
		if len(current) > 0 {
			fmt.Fprint(os.Stderr, scan.Warning(current, cs.statePath))
		}
		return
	}
	recorded, err := scan.Load(cs.statePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: reading %s: %v\n", cs.statePath, err)
		if len(current) > 0 {
			fmt.Fprint(os.Stderr, scan.Warning(current, cs.statePath))
		}
		// Do not replace or remove a findings file we could not read.
		return
	}
	all := scan.Merge(recorded, current)
	if err := scan.Save(cs.statePath, all); err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: recording scan findings: %v\n", err)
	}
	if len(all) > 0 {
		fmt.Fprint(os.Stderr, scan.Warning(all, cs.statePath))
		// Remember that this run reported a finding of this tree, including
		// scan-only findings (a newly created deny-list path or nested .git).
		// If the user then deletes the findings file, the next startup
		// accepts the current protected files as the baseline; a clean
		// session does not need this marker because it replaces the baseline
		// below. Only findings of this session mark this tree's baseline:
		// findings recorded for other trees must not pin it.
		if len(current) > 0 && cs.baselinePath != "" {
			cur := cs.baseline
			if loaded, lerr := scan.LoadBaseline(cs.baselinePath); lerr != nil {
				fmt.Fprintf(os.Stderr, "agent-sandbox: reading protected-file baseline: %v\n", lerr)
			} else if loaded != nil {
				cur = loaded
			}
			if cur != nil && !cur.Findings {
				marked := *cur
				marked.Findings = true
				if err := scan.SaveBaseline(cs.baselinePath, marked); err != nil {
					fmt.Fprintf(os.Stderr, "agent-sandbox: saving protected-file baseline: %v\n", err)
				}
			}
		}
	}
	// A clean session of this tree accepts its current protected files as
	// the new baseline, even if another tree still has recorded findings.
	// Reload the persisted baseline under the lock first: if a concurrent
	// session marked a finding of this tree (Findings=true), keep that
	// marker rather than replacing it with a clean baseline.
	if len(current) == 0 && cs.baselinePath != "" && cs.after != nil {
		loaded, lerr := scan.LoadBaseline(cs.baselinePath)
		switch {
		case lerr != nil:
			fmt.Fprintf(os.Stderr, "agent-sandbox: reading protected-file baseline: %v\n", lerr)
		case loaded != nil && loaded.Findings:
			// Another session reported a finding for this tree; preserve
			// its acceptance marker until the user reviews the findings.
		default:
			if err := scan.SaveBaseline(cs.baselinePath, scan.Baseline{Files: cs.after}); err != nil {
				fmt.Fprintf(os.Stderr, "agent-sandbox: saving protected-file baseline: %v\n", err)
			}
		}
	}
}

// worktreeRunDir returns the directory a worktree should run from. Dirs has
// a second entry only when the data dir is case-insensitive and worktrees
// moved to the project's volume; a worktree left in the old place is refused
// regardless of allow_case_insensitive_fs (spec 5.3).
func worktreeRunDir(dirs []string, name string) (string, error) {
	dir := filepath.Dir(worktree.Find(dirs, name))
	if dir != dirs[0] {
		return "", fmt.Errorf("worktree %s is on a case-insensitive disk: it was created before agent-sandbox put worktrees on the project's volume. Commit its work, remove it with 'agent-sandbox worktree rm %s' (branch %s stays), and run again: the new worktree goes into %s", filepath.Join(dir, name), name, worktree.Branch(name), dirs[0])
	}
	return dir, nil
}

// ensureWorktree creates or resumes the sandbox's worktree (spec 5.3) under
// a lock, so parallel invocations do not race on git worktree add.
func (e *env) ensureWorktree(ctx context.Context, o RunOptions, cfg config.Config) (worktree.Worktree, error) {
	unlock, err := flock.Lock(filepath.Join(e.paths.RuntimeDir, "worktree-"+e.proj.ID+"-"+o.Name+".lock"))
	if err != nil {
		return worktree.Worktree{}, err
	}
	defer unlock()
	git := hostgit.Runner{}
	if o.GC {
		// Packing the loose objects closes the window in which the agent
		// could overwrite them (spec 5.3, residual risk).
		if _, err := git.Run(ctx, e.proj.Root, "gc", "--quiet"); err != nil {
			return worktree.Worktree{}, fmt.Errorf("git gc: %w", err)
		}
	}
	dirs, err := worktree.Dirs(e.paths.DataDir, e.proj.Root, e.proj.ID, hostVolumes)
	if err != nil {
		return worktree.Worktree{}, err
	}
	dir, err := worktreeRunDir(dirs, o.Name)
	if err != nil {
		return worktree.Worktree{}, err
	}
	wt, err := worktree.Ensure(ctx, git, worktree.Input{
		Root:      e.proj.Root,
		ProjectID: e.proj.ID,
		Name:      o.Name,
		Dir:       dir,
		Home:      e.paths.Home,
		Copy:      cfg.WorktreeCopy,
		Log:       os.Stderr,
	})
	if err != nil {
		return worktree.Worktree{}, err
	}
	if wt.Created {
		fmt.Fprintf(os.Stderr, "agent-sandbox: created worktree %s on branch %s\n", wt.Path, wt.Branch)
	}
	return wt, nil
}

// workdir maps cwd into the mounted tree, falling back to the tree's root
// when the directory does not exist there (a worktree of an older commit).
func workdir(cwd, root, tree string) string {
	w := project.MapWorkdir(cwd, root, tree)
	if fi, err := os.Stat(w); err != nil || !fi.IsDir() {
		return tree
	}
	return w
}

// sessionSecrets reads the values only on macOS. Linux keeps the podman
// env-file path.
func sessionSecrets(goos string, ctx context.Context, store secrets.Store, keys []string) ([]string, []string, error) {
	if goos != "darwin" {
		return nil, nil, nil
	}
	return readStoreEnv(ctx, store, keys)
}

// readStoreEnv reads each key exactly once and returns the K=V values for
// the exec process and the names for argv. The caller reuses both on a retry.
func readStoreEnv(ctx context.Context, store secrets.Store, keys []string) ([]string, []string, error) {
	var env, names []string
	for _, key := range keys {
		value, err := store.Get(ctx, key)
		// Store errors name keys and paths, never values, so the cause is
		// shown: a symlinked or unreadable file is not fixed by setup alone.
		if err != nil {
			return nil, nil, fmt.Errorf("cannot read %s from the %s secrets store: %w; fix it or run `agent-sandbox setup`", key, store.Name(), err)
		}
		env = append(env, key+"="+value)
		names = append(names, key)
	}
	return env, names, nil
}

// sessionEnv is the wrapper's own session env: cache presets, git settings
// in worktree mode, and the proxy in allowlist mode.
func sessionEnv(cfg config.Config, plan mounts.Plan, gitEnv []string) []string {
	env := append(append([]string{}, plan.Env...), gitEnv...)
	if cfg.Network == "allowlist" {
		env = append(env, sandbox.ProxyEnv(initd.ProxyAddr)...)
	}
	return env
}
