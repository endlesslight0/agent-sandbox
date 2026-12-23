package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/credstore"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/hostgit"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/scan"
	"k8c.io/agent-sandbox/internal/selfbin"
	"k8c.io/agent-sandbox/internal/volstore"
	"k8c.io/agent-sandbox/internal/worktree"

	"golang.org/x/term"
)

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
	uid, gid  int
	hostAddrs []netip.Prefix
	binHash   string
	command   []string
	tty       bool
	// profileEnv is the session's credential profile (spec 3.6): its keys go
	// on the exec argv as key-only --env KEY, its values only into the exec
	// CLI's environment (newSandbox's Stdio.Env).
	profileEnv map[string]string
	// networkCreated is set by buildRun (Apple) when this start created the
	// sandbox network, or may have (an ambiguous create error); a failed
	// start then removes it under the sandbox lock (withSandboxLock).
	networkCreated bool

	runArgv       []string
	cfgHash       string
	guestOverlaid []string
	stage         func() error
}

// defaultNetworkCleanupTimeout bounds a failed start's network cleanup
// (container listing and network removal), which runs on a non-cancelled
// context so a cancelled start still cleans up. env.networkCleanupTimeout
// overrides it in tests.
const defaultNetworkCleanupTimeout = 15 * time.Second

// postScanInspectTimeout bounds the post-session engine inspect and
// postScanLockTimeout the wait for the project state lock: the wrapper ignores
// signals while the scan runs, so neither may block forever. On timeout the
// scan falls back to this run's mount plan, or reports findings without
// updating the baseline.
const (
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
func mountDestinationsBounded(ctx context.Context, pm mountDestinationsLister, container string, timeout time.Duration) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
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
// hold, only when no container of the sandbox remains.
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
// holds the sandbox lock (withSandboxLock).
func (e *env) removeSandboxNetworkLocked(ctx context.Context, proj project.Project, sandboxName, container string, created bool) {
	if !created {
		return
	}
	timeout := e.networkCleanupTimeout
	if timeout <= 0 {
		timeout = defaultNetworkCleanupTimeout
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	cs, err := e.pm.ListContainers(ctx, labels.Lookup(proj.ID, sandboxName))
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: removing the sandbox network: listing containers: %v\n", err)
		return
	}
	if len(cs) > 0 {
		return
	}
	if rmErr := e.pm.NetworkRemove(ctx, container, labels.Network(proj, sandboxName)); rmErr != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: removing the sandbox network: %v\n", rmErr)
	}
}

// RunOptions are the main command's arguments.
type RunOptions struct {
	Name    string
	Cmd     []string // after --; empty means config command or bash -l
	Strict  bool     // refuse to start while earlier scan findings exist
	GC      bool     // worktree mode: git gc on the host before starting
	Replace bool     // replace a running sandbox that does not match
	Git     string   // overrides the config's git mode for this run; "" means the config's
	// Profile is the credential profile for this session when ProfileSet
	// (the --profile flag was given; "" then means none); otherwise the
	// config's profile key applies (spec 3.6).
	Profile    string
	ProfileSet bool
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
	e, err := resolve()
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
	state, err := e.checkTrust()
	if err != nil {
		return 1, err
	}
	p, proj := e.paths, e.proj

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
	// As soon as the approved config names it, before any host state is
	// created (runtime dir, worktree, baseline, images, container): a
	// missing profile or an unreachable keychain must leave nothing behind.
	profileEnv, err := e.loadProfile(ctx, sessionProfile(o, cfg))
	if err != nil {
		return 1, err
	}
	gitDir, caseDirs, err := e.projectGitDirs(proj.Root)
	if err != nil {
		return 1, err
	}
	caseFold, err := e.caseGate(cfg, caseDirs)
	if err != nil {
		return 1, err
	}
	statePath := scan.StatePath(p.DataDir, proj.ID)
	if o.Strict || cfg.Strict {
		recorded, err := scan.Load(statePath)
		if err != nil {
			return 1, err
		}
		if open := scan.StillPresent(recorded); len(open) > 0 {
			fmt.Fprint(os.Stderr, scan.Warning(open, statePath))
			return 1, fmt.Errorf("refusing to start (strict): %d earlier finding(s) not resolved", len(open))
		}
	}
	if err := e.prepare(ctx); err != nil {
		return 1, err
	}

	// The mounted tree and its checked deny-list, and the run input built
	// from them. They are computed here, to compare with a running sandbox,
	// and again by sb.Replan right before the container starts, once no
	// container of this sandbox runs: the agent of a replaced sandbox could
	// otherwise race these Lstat checks (spec 2.4). Except when it creates a
	// fresh worktree, this first pass must not create host files: its checks
	// can run while an old (or reused) sandbox's agent is still active.
	gcDone := !o.GC || cfg.Git != "worktree"
	if o.GC && cfg.Git == "worktree" {
		if err := e.refuseGCWhileRunning(ctx); err != nil {
			return 1, err
		}
	}
	first := o
	first.GC = false
	t, err := e.checkTree(ctx, first, cfg, false, gitDir)
	if err != nil {
		return 1, err
	}
	if cfg.Git == "worktree" {
		wtFold, err := e.caseGate(cfg, []string{t.tree, t.gitDir})
		if err != nil {
			return 1, err
		}
		caseFold = caseFold || wtFold
	}
	// With the opt-in on a case-insensitive volume, compare the protected
	// files against the baseline the user accepted, not against the start of
	// this session: a background or concurrent session must not become the
	// next baseline. The first run after trust records the baseline.
	// Deleting the findings file after a run that reported a change is the
	// user's acceptance: the next startup snapshots the current state.
	baselinePath := ""
	var baseline *scan.Baseline
	if caseFold {
		baselinePath = scan.TreeBaselinePath(p.DataDir, proj.ID, proj.Root, t.tree)
		if baseline, err = e.initBaseline(ctx, statePath, baselinePath, t.tree, t.denyPresent); err != nil {
			return 1, err
		}
	}
	hasSecrets, err := config.CheckSecrets(p.SecretsFile())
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
	// to reference in `container run`. Released before Exec.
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

	// The host's own addresses, blocked inside the sandbox (spec 4.4): pasta
	// connects from the host, so they would reach host services.
	hostAddrs, err := initd.InterfaceAddrs()
	if err != nil {
		return 1, fmt.Errorf("reading the host's interface addresses: %w", err)
	}
	container := project.ContainerName(proj.ID, o.Name)
	envFile := ""
	if hasSecrets {
		envFile = p.SecretsFile()
	}
	var plan mounts.Plan
	assemblePlan := func() error {
		var err error
		plan, err = mounts.Build(mounts.Input{Root: t.tree, Deny: t.denyPresent, Worktree: t.gitMount, ID: proj.ID, Home: p.Home, Binary: binPath, Config: cfg, HostVolumeDir: hostVolumeDir})
		return err
	}
	if err := assemblePlan(); err != nil {
		return 1, err
	}
	uid, gid := os.Getuid(), os.Getgid()
	command := o.Cmd
	if len(command) == 0 {
		command = cfg.Command
	}
	if len(command) == 0 {
		command = []string{"bash", "-l"}
	}
	rs := &runState{
		ctx: ctx, o: o, cfg: cfg, plan: plan, proj: proj, im: im,
		container: container, envFile: envFile, dataDir: p.DataDir,
		uid: uid, gid: gid, hostAddrs: hostAddrs, binHash: binHash,
		command: command, tty: term.IsTerminal(int(os.Stdin.Fd())),
		profileEnv: profileEnv,
	}
	replan := func(ctx context.Context) ([]string, string, error) {
		pass := o
		pass.GC = false
		if !gcDone {
			if err := e.refuseGCWhileRunning(ctx); err != nil {
				return nil, "", err
			}
			pass.GC = true
		}
		checked, err := e.checkTree(ctx, pass, cfg, true, gitDir)
		if err != nil {
			return nil, "", err
		}
		if pass.GC {
			gcDone = true
		}
		t = checked
		if err := assemblePlan(); err != nil {
			return nil, "", err
		}
		rs.plan = plan
		if err := e.buildRun(rs); err != nil {
			return nil, "", err
		}
		return rs.runArgv, rs.cfgHash, nil
	}
	sb, err := e.ensureSandbox(ctx, rs, replan)
	if err != nil {
		return 1, err
	}
	releaseBinStage()
	binStageHeld = false
	releasePrune()
	if o.GC && !gcDone {
		return 1, fmt.Errorf("refusing --gc: sandbox %s is already running; stop it first", container)
	}
	execArgv := e.buildExecArgv(rs, plan, t.tree, t.gitEnv)
	return runSession(ctx, func(ctx context.Context) (int, error) {
		return sb.Exec(ctx, execArgv)
	}, func(ctx context.Context) {
		e.postScan(ctx, container, caseScan{
			in: scan.Input{
				Root:            t.tree,
				RootHadGit:      proj.HasGit,
				GitDir:          t.gitDir,
				Deny:            t.deny,
				CaseInsensitive: caseFold,
			},
			guestOverlaid: rs.guestOverlaid,
			plan:          plan,
			statePath:     statePath,
			baselinePath:  baselinePath,
			baseline:      baseline,
		})
	})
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
		Stdio:        engine.Stdio{In: os.Stdin, Out: os.Stdout, Err: os.Stderr, Env: credstore.Environ(rs.profileEnv)},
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
		GID:          rs.gid,
		SeedDir:      p.HomeSeedDir(),
		TmpDir:       p.RuntimeDir,
		ImageID:      rs.im.imageID,
		BinaryHash:   rs.binHash,
		GitMode:      rs.cfg.Git,
		GitOverride:  rs.o.Git != "",
		ConfigHash:   rs.cfgHash,
		Replace:      rs.o.Replace,
		Stage:        rs.stage,
		OnSession:    rs.o.OnSession,
		OnRetry:      rs.o.OnRetry,
	}
}

// checkedTree is the mounted tree, the project root or the sandbox's
// worktree, and its deny-list, checked on the host.
type checkedTree struct {
	tree, gitDir string
	gitMount     *mounts.GitMount
	gitEnv       []string
	deny         []string // every entry, for the post-session scan
	denyPresent  []string // the entries that exist, checked: no symlinks
}

// checkTree ensures the worktree in worktree mode and resolves the
// deny-list. It Lstats the mount sources, so its result is only valid while
// no agent of this sandbox runs, or for comparing with a running sandbox.
// With prepare, missing core.hooksPath and git config include paths are
// created empty; the compare pass must not do that while an agent may run.
func (e *env) checkTree(ctx context.Context, o RunOptions, cfg config.Config, prepare bool, gitDir string) (checkedTree, error) {
	t := checkedTree{tree: e.proj.Root, gitDir: gitDir}
	if cfg.Git == "worktree" {
		wt, err := e.ensureWorktree(ctx, o, cfg, !prepare)
		if err != nil {
			return checkedTree{}, err
		}
		t.tree, t.gitDir = wt.Path, wt.GitDir
		t.gitMount = &mounts.GitMount{GitDir: wt.GitDir, AdminDir: wt.AdminDir, ConfigWorktree: wt.ConfigWorktree}
		t.gitEnv = sandbox.GitSessionEnv(o.Name, cfg.GitUserName, cfg.GitUserEmail)
	}
	var err error
	if t.deny, err = e.denyList(cfg, t.tree, prepare); err != nil {
		return checkedTree{}, err
	}
	if t.denyPresent, err = mounts.ResolveDeny(t.tree, t.deny); err != nil {
		return checkedTree{}, err
	}
	return t, nil
}

// denyList is the built-in deny-list plus core.hooksPath targets and git
// config include files inside the project, and config readonly. With
// prepare, a hooksPath directory that does not exist yet is created empty, so
// it can be overlaid: git on the host runs whatever the agent would put there.
func (e *env) denyList(cfg config.Config, tree string, prepare bool) ([]string, error) {
	gitCfg, err := hostgit.RepoConfig(tree, hostgit.Env{Home: e.paths.Home, ConfigHome: e.paths.ConfigHome})
	if err != nil {
		return nil, fmt.Errorf("reading git config: %w", err)
	}
	hooks, err := hostgit.HooksPathsInside(gitCfg, tree, e.paths.Home)
	if err != nil {
		return nil, err
	}
	for _, rel := range hooks {
		dir := filepath.Join(tree, rel)
		if _, err := mounts.ExistsNoSymlink(tree, rel); err != nil {
			return nil, fmt.Errorf("core.hooksPath %s is a symlink or lies under one; agent-sandbox cannot protect it read-only", dir)
		}
		if prepare {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("creating core.hooksPath %s: %w", dir, err)
			}
		}
	}
	deny := mounts.DenyList(hooks, cfg.ReadOnly)
	inside, err := hostgit.IncludesInside(gitCfg, tree)
	if err != nil {
		return nil, err
	}
	includes, err := gitIncludes(inside, tree, deny, prepare)
	if err != nil {
		return nil, err
	}
	return mounts.DenyList(deny, includes), nil
}

// gitIncludes returns the git config include targets inside the project
// that no deny-list entry covers yet. With prepare, a missing target is
// created empty, so it can be overlaid: host git reads whatever would appear
// there. A target under a missing covering entry is created too (which also
// creates that entry, so its overlay covers the target and it is not added
// again); a target under an existing covering entry is already covered.
// Every target is checked for symlinks, covered or not: the overlay of a
// covering entry follows a symlink below it.
func gitIncludes(rels []string, tree string, deny []string, prepare bool) ([]string, error) {
	create := func(path string) error {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fmt.Errorf("creating git config include %s: %w", path, err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		switch {
		case err == nil:
			return f.Close()
		case errors.Is(err, fs.ErrExist):
			return nil
		default:
			return fmt.Errorf("creating git config include %s: %w", path, err)
		}
	}
	var out []string
	for _, rel := range rels {
		path := filepath.Join(tree, rel)
		if _, err := mounts.ExistsNoSymlink(tree, rel); err != nil {
			return nil, fmt.Errorf("git config include %s is a symlink or lies under one; agent-sandbox cannot protect it read-only", path)
		}
		covered, existing := false, false
		for _, d := range deny {
			d = filepath.Join(tree, d)
			if !fspath.Within(path, d) {
				continue
			}
			covered = true
			if _, err := os.Lstat(d); err == nil {
				existing = true
				break
			}
		}
		if covered {
			// A missing covering entry is materialized by creating the
			// target, so ResolveDeny will overlay the entry and cover it.
			if prepare && !existing {
				if err := create(path); err != nil {
					return nil, err
				}
			}
			continue
		}
		if prepare {
			if err := create(path); err != nil {
				return nil, err
			}
		}
		out = append(out, rel)
	}
	return out, nil
}

// caseScan bundles the per-tree scan state and baseline update that postScan
// needs after a session.
type caseScan struct {
	in            scan.Input
	guestOverlaid []string
	plan          mounts.Plan
	statePath     string
	baselinePath  string
	baseline      *scan.Baseline
}

// initBaseline loads the tree's protected-file baseline under the per-project
// state lock, records one on the first run or after the user deleted the
// findings file following a reported change, and adds protected files that
// appeared since the baseline was recorded while keeping old keys so their
// deletion is still reported.
func (e *env) initBaseline(ctx context.Context, statePath, baselinePath, tree string, deny []string) (*scan.Baseline, error) {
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
		files, err := scan.Snapshot(tree, deny)
		if err != nil {
			return nil, fmt.Errorf("recording protected files: %w", err)
		}
		baseline = &scan.Baseline{Files: files}
		if err := scan.SaveBaseline(baselinePath, *baseline); err != nil {
			return nil, fmt.Errorf("saving protected-file baseline: %w", err)
		}
		return baseline, nil
	}
	current, err := scan.Snapshot(tree, deny)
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

// postScan runs the post-session scan (spec 7) and records and prints its
// findings. Failures are warnings: the session has already run. The
// protected-file snapshot/compare and all findings/baseline updates happen
// under the per-project state lock, serialized with every other session.
func (e *env) postScan(ctx context.Context, container string, cs caseScan) {
	overlaid := map[string]bool{}
	dsts, err := mountDestinationsBounded(ctx, e.pm, container, postScanInspectTimeout)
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
	snap := cs.baselinePath != ""
	// Serialize with other sessions of the project: a clean scan must never
	// load or replace a baseline another session just marked, or delete a
	// finding it wrote.
	unlock, err := scan.LockStateWithin(cs.statePath, postScanLockTimeout)
	if err != nil {
		current := append([]scan.Finding{}, scanned...)
		if snap {
			if after, serr := scan.Snapshot(cs.in.Root, cs.in.Deny); serr != nil {
				fmt.Fprintf(os.Stderr, "agent-sandbox: recording protected files after the session: %v\n", serr)
			} else if cs.baseline != nil {
				current = append(current, scan.Compare(cs.baseline.Files, after)...)
			}
		}
		fmt.Fprintf(os.Stderr, "agent-sandbox: locking %s: %v\n", cs.statePath, err)
		if len(current) > 0 {
			fmt.Fprint(os.Stderr, scan.Warning(current, cs.statePath))
		}
		return
	}
	defer unlock()
	var extra []scan.Finding
	var after map[string]scan.FileState
	if snap {
		var serr error
		after, serr = scan.Snapshot(cs.in.Root, cs.in.Deny)
		if serr != nil {
			fmt.Fprintf(os.Stderr, "agent-sandbox: recording protected files after the session: %v\n", serr)
			after = nil
		} else if cs.baseline != nil {
			extra = scan.Compare(cs.baseline.Files, after)
		}
	}
	current := append(scanned, extra...)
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
	saved := true
	if err := scan.Save(cs.statePath, all); err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: recording scan findings: %v\n", err)
		saved = false
	}
	if len(all) > 0 {
		fmt.Fprint(os.Stderr, scan.Warning(all, cs.statePath))
		// Remember that this run reported a finding of this tree, including
		// scan-only findings (a newly created deny-list path or nested .git).
		// If the user then deletes the findings file, the next startup
		// accepts the current protected files as the baseline; a clean
		// session does not need this marker because it replaces the baseline
		// below. Only findings of this session mark this tree's baseline:
		// findings recorded for other trees must not pin it. A findings file
		// that could not be saved must not mark the baseline as reported.
		if saved && len(current) > 0 && cs.baselinePath != "" {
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
	if saved && len(current) == 0 && cs.baselinePath != "" && after != nil {
		loaded, lerr := scan.LoadBaseline(cs.baselinePath)
		switch {
		case lerr != nil:
			fmt.Fprintf(os.Stderr, "agent-sandbox: reading protected-file baseline: %v\n", lerr)
		case loaded != nil && loaded.Findings:
			// Another session reported a finding for this tree; preserve
			// its acceptance marker until the user reviews the findings.
		default:
			if err := scan.SaveBaseline(cs.baselinePath, scan.Baseline{Files: after}); err != nil {
				fmt.Fprintf(os.Stderr, "agent-sandbox: saving protected-file baseline: %v\n", err)
			}
		}
	}
}

// projectGitDirs looks up the project's git directories once and returns the
// git dir alongside the case-gate directories derived from the same lookup,
// so a concurrent .git change cannot make the case gate and mount/scan use
// different git dirs.
func (e *env) projectGitDirs(root string) (string, []string, error) {
	lookup := e.gitDirs
	if lookup == nil {
		lookup = hostgit.GitDirs
	}
	gitDir, _, ok, err := lookup(root)
	if err != nil {
		return "", nil, err
	}
	return gitDir, projectCaseDirsFor(root, gitDir, ok), nil
}

// projectCaseDirsFor returns the project root and its main .git directory
// (when present), so the case gate covers the main .git in both git modes
// (spec 7). A .git file's pointed-to git dir is included only when it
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
// read-write config mount. caseFold is true when the opt-in is set too: on a
// case-sensitive volume the opt-in still enables the case-folded scan and
// protected-file baseline (spec 7).
func checkCaseGate(cfg config.Config, dirs []string, detect func(string) (bool, error)) (bool, error) {
	detected, err := fspath.CheckCaseSensitive(caseDirs(cfg, dirs), cfg.AllowCaseInsensitiveFS, detect)
	if err != nil {
		return false, err
	}
	return cfg.AllowCaseInsensitiveFS || detected, nil
}

func (e *env) caseGate(cfg config.Config, dirs []string) (bool, error) {
	return checkCaseGate(cfg, dirs, hostfs.CaseSensitive)
}

// caseDirs returns the paths whose case-insensitivity matters: the project,
// worktree and main .git, plus read-write mounts. Read-only directory mounts
// are enforced at the dentry; staged file copies are private read-only dirs.
func caseDirs(cfg config.Config, dirs []string) []string {
	all := slices.Clone(dirs)
	for _, m := range cfg.Mounts {
		if !m.RO {
			all = append(all, m.Src)
		}
	}
	return all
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
func (e *env) ensureWorktree(ctx context.Context, o RunOptions, cfg config.Config, readOnly bool) (worktree.Worktree, error) {
	unlock, err := flock.Lock(filepath.Join(e.paths.RuntimeDir, "worktree-"+e.proj.ID+"-"+o.Name+".lock"))
	if err != nil {
		return worktree.Worktree{}, err
	}
	defer unlock()
	dirs, err := worktree.Dirs(e.paths.DataDir, e.proj.Root, e.proj.ID, hostVolumes())
	if err != nil {
		return worktree.Worktree{}, err
	}
	dir, err := worktreeRunDir(dirs, o.Name)
	if err != nil {
		return worktree.Worktree{}, err
	}
	wt, err := worktree.Ensure(ctx, hostgit.Runner{}, worktree.Input{
		Root:     e.proj.Root,
		Name:     o.Name,
		Dir:      dir,
		Home:     e.paths.Home,
		GC:       o.GC,
		ReadOnly: readOnly,
		Copy:     cfg.WorktreeCopy,
		Log:      os.Stderr,
	})
	if err != nil {
		return worktree.Worktree{}, err
	}
	if wt.Created {
		fmt.Fprintf(os.Stderr, "agent-sandbox: created worktree %s on branch %s\n", wt.Path, wt.Branch)
	}
	return wt, nil
}

// refuseGCWhileRunning refuses git gc while any sandbox of this project is
// running: each sandbox's agent can write its own worktree admin dir, so it
// could race the symlink check and git gc. Callers hold the project start
// lock (Sandbox.ProjectLock), so no other sandbox can start between the
// check and gc.
func (e *env) refuseGCWhileRunning(ctx context.Context) error {
	cs, err := e.pm.ListContainers(ctx, map[string]string{labels.ProjectID: e.proj.ID})
	if err != nil {
		return err
	}
	for _, c := range cs {
		if c.State != "running" {
			continue
		}
		name := c.Labels[labels.Name]
		if name == "" {
			name = c.ID
		}
		return fmt.Errorf("refusing git gc: sandbox %s of this project is running; stop it first", name)
	}
	return nil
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

// sessionEnv is the wrapper's own session env: cache presets, git settings
// in worktree mode, and the proxy in allowlist mode.
func sessionEnv(cfg config.Config, plan mounts.Plan, gitEnv []string) []string {
	env := append(append([]string{}, plan.Env...), gitEnv...)
	if cfg.Network == "allowlist" {
		env = append(env, sandbox.ProxyEnv(initd.ProxyAddr)...)
	}
	return env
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
// risk; staged files are copied from one no-follow descriptor.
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

// verifyAppleHostVolumeMarkers refuses a symlinked or non-regular internal
// volume marker in any host-backed volume directory immediately before
// container run. Lowering passes the marker path to the native --masked-path,
// which follows symlinks; a session-writable home could otherwise swap the
// marker for a symlink and hide another guest path. A missing marker is
// allowed (the runtime skips missing masked paths; there is no host marker to
// protect).
func verifyAppleHostVolumeMarkers(plan mounts.Plan) error {
	for _, m := range plan.Mounts {
		if !m.HostVolume {
			continue
		}
		p := filepath.Join(m.Src, engine.VolumeMarker)
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("host volume marker %s is not a regular file; refusing to start", p)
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
