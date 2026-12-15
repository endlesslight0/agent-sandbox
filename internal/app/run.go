package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/term"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/fspath"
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
)

// RunOptions are the main command's arguments.
type RunOptions struct {
	Name    string
	Cmd     []string // after --; empty means config command or bash -l
	Strict  bool     // refuse to start while earlier scan findings exist
	GC      bool     // worktree mode: git gc on the host before starting
	Replace bool     // replace a running sandbox that does not match
	Git     string   // overrides the config's git mode for this run; "" means the config's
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
	caseInsensitive, err := e.caseCheck(cfg, []string{proj.Root})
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

	// The mounted tree: the project root, or the sandbox's worktree.
	tree := proj.Root
	gitDir, _, _, err := hostgit.GitDirs(proj.Root)
	if err != nil {
		return 1, err
	}
	var gitMount *mounts.GitMount
	var gitEnv []string
	if cfg.Git == "worktree" {
		wt, err := e.ensureWorktree(ctx, o, cfg)
		if err != nil {
			return 1, err
		}
		wtCI, err := e.caseCheck(cfg, []string{wt.Path, wt.GitDir})
		if err != nil {
			return 1, err
		}
		caseInsensitive = caseInsensitive || wtCI
		tree, gitDir = wt.Path, wt.GitDir
		gitMount = &mounts.GitMount{GitDir: wt.GitDir, AdminDir: wt.AdminDir, ConfigWorktree: wt.ConfigWorktree}
		gitEnv = sandbox.GitSessionEnv(o.Name, cfg.GitUserName, cfg.GitUserEmail)
	}
	deny, err := e.denyList(cfg, tree)
	if err != nil {
		return 1, err
	}
	denyPresent, err := mounts.ResolveDeny(tree, deny)
	if err != nil {
		return 1, err
	}
	baselinePath := ""
	var baseline *scan.Baseline
	var externalFiles []scan.ExternalFile
	hasSecrets, err := config.CheckSecrets(p.SecretsFile())
	if err != nil {
		return 1, err
	}
	// Validate names and reserved keys on every OS, not only where the file is
	// parsed into --env NAME argv: Linux passes the file to podman run, and a
	// secret called HOME or HTTPS_PROXY would override the wrapper's values
	// there too. Values are never printed.
	var secretVars []config.EnvVar
	if hasSecrets {
		if secretVars, err = config.ReadEnvFile(p.SecretsFile()); err != nil {
			return 1, err
		}
	}
	im, err := e.ensureImages(ctx, state, cfg.Base, image.BuildOptions{}, false)
	if err != nil {
		return 1, err
	}
	exe, err := executable()
	if err != nil {
		return 1, err
	}
	binPath, binHash, err := selfbin.StageForHost(exe, p.DataDir)
	if err != nil {
		return 1, fmt.Errorf("staging the agent-sandbox binary: %w", err)
	}
	volumesDir := ""
	if runtime.GOOS == "darwin" {
		// Apple container attaches a named volume to one VM at a time, so
		// home and cache state are per-project host directories shared by
		// every sandbox VM (spec 3.5, 12.3).
		volumesDir = volstore.Root(p.DataDir)
	}
	plan, err := mounts.Build(mounts.Input{
		Root: tree, Deny: denyPresent, Worktree: gitMount, ID: proj.ID,
		Home: p.Home, Binary: binPath, Config: cfg, VolumesDir: volumesDir,
	})
	if err != nil {
		return 1, err
	}
	// Protected files outside the mounted tree that are exposed as guest
	// read-only file binds: worktree admin files and a read-only file inside
	// an external read-write directory mount. On a case-insensitive volume
	// the file's dentry can be written through another casing, so these files
	// belong in the baseline and the post-session scan too (spec 12.6).
	externalFiles = protectedFileBinds(tree, plan.Mounts)
	if gitMount != nil {
		for _, name := range []string{"commondir", "gitdir", "config.worktree"} {
			p := filepath.Join(gitMount.AdminDir, name)
			externalFiles = appendExternal(externalFiles, scan.ExternalFile{Path: p, Guest: p})
		}
	}
	externalPaths := make([]string, len(externalFiles))
	for i, ex := range externalFiles {
		externalPaths[i] = ex.Path
	}
	// With the opt-in on a case-insensitive volume, compare the protected
	// files against the baseline the user accepted, not against the start of
	// this session: a background or concurrent session must not become the
	// next baseline (spec 12.6). The first run after trust records the baseline.
	// Deleting the findings file after a run that reported a change is the
	// user's acceptance: the next startup snapshots the current state.
	if caseInsensitive {
		baselinePath = scan.TreeBaselinePath(p.DataDir, proj.ID, proj.Root, tree)
		if baseline, err = e.initBaseline(statePath, baselinePath, tree, denyPresent, externalPaths); err != nil {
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
	if hasSecrets {
		envFile = p.SecretsFile()
	}
	uid, gid := os.Getuid(), os.Getgid()
	command := o.Cmd
	if len(command) == 0 {
		command = cfg.Command
	}
	if len(command) == 0 {
		command = []string{"bash", "-l"}
	}
	execIn := sandbox.ExecInput{
		Container: container,
		UID:       uid,
		GID:       gid,
		Workdir:   workdir(e.cwd, proj.Root, tree),
		TTY:       term.IsTerminal(int(os.Stdin.Fd())),
		Env:       sandbox.SessionEnv(cfg.Env, sessionEnv(cfg, plan, gitEnv)),
		Cmd:       command,
	}

	var runArgv, execArgv []string
	var cfgHash string
	var guestOverlaid []string
	var secretEnv []string
	var secretNames []string
	var stage func() error
	if runtime.GOOS == "darwin" && hasSecrets {
		for _, v := range secretVars {
			secretEnv = append(secretEnv, v.Name+"="+v.Value)
			secretNames = append(secretNames, v.Name)
		}
		execIn.SecretNames = secretNames
	}
	if runtime.GOOS == "darwin" {
		// The sandbox's own network outlives its container (a replaced
		// container reuses it); stop and prune remove it. It is ensured
		// before lowering, as spec 12.5 describes, so the gateway can enter
		// the PID 1 command in the single lowering pass.
		gateway, err := e.pm.EnsureNetwork(ctx, container, labels.Network(proj, o.Name))
		if err != nil {
			return 1, err
		}
		hostname := project.Hostname(proj.Root)
		in := applecontainer.Input{
			Container: container,
			Labels:    labels.Container(proj, o.Name, cfg.Git, im.imageID, binHash),
			Resources: cfg.Resources,
			Plan:      plan,
			Image:     im.tag,
			DataDir:   p.DataDir,
			Stat:      statPath,
			Resolve:   filepath.EvalSymlinks,
			CommandWithBinds: func(binds applecontainer.GuestBinds) []string {
				return applecontainer.InitCommand(cfg, uid, hostAddrs, hostname, gateway, binds)
			},
		}
		lowered, binds, err := applecontainer.Lower(in)
		if err != nil {
			if rmErr := e.pm.NetworkRemove(context.WithoutCancel(ctx), container); rmErr != nil {
				fmt.Fprintf(os.Stderr, "agent-sandbox: removing the sandbox network: %v\n", rmErr)
			}
			return 1, err
		}
		stage = func() error {
			if err := applecontainer.PrepareStaged(p.DataDir, container, lowered.Staged); err != nil {
				return fmt.Errorf("staging file mounts: %w", err)
			}
			return nil
		}
		runArgv, cfgHash = lowered.Args, lowered.Hash
		guestOverlaid = slices.Clone(binds.Ro)
		// Every mount destination counts, as podman lists them all on Linux.
		for _, rf := range slices.Concat(binds.RoFrom, binds.RwFrom) {
			if _, dst, ok := strings.Cut(rf, ":"); ok {
				guestOverlaid = append(guestOverlaid, dst)
			}
		}
		// Apple container starts exec processes without a passwd entry for
		// the host uid, so HOME would be "/" (verified). The home volume is
		// mounted at the host user's home: say so explicitly.
		execIn.Env = append(execIn.Env, "HOME="+p.Home)
		// Right after the sandbox starts, the roots of the virtiofs mounts
		// (the project, the main .git) show as owned by 0:0 in the guest;
		// after about a second they show as the session user's (verified).
		// git refuses a repository owned by another uid ("dubious
		// ownership"), so an early session, such as the first command of a
		// fresh sandbox, fails in both git modes. Inside the sandbox the host
		// user owns everything the session can see, so trust every directory.
		execIn.Env = sandbox.GitConfigAdd(execIn.Env, "safe.directory", "*")
		execArgv = applecontainer.ExecArgs(execIn)
	} else {
		runIn := sandbox.RunInput{
			Container: container,
			Labels:    labels.Container(proj, o.Name, cfg.Git, im.imageID, binHash),
			Hostname:  project.Hostname(proj.Root),
			Resources: cfg.Resources,
			Mounts:    plan.Mounts,
			EnvFile:   envFile,
			Image:     im.tag,
			Command:   sandbox.InitCommand(cfg, uid, hostAddrs),
		}
		runArgv = sandbox.RunArgs(runIn)
		cfgHash = sandbox.ConfigHash(runIn)
		execArgv = sandbox.ExecArgs(execIn)
	}

	sb := &sandbox.Sandbox{
		Engine:       e.pm,
		Stdio:        engine.Stdio{In: os.Stdin, Out: os.Stdout, Err: os.Stderr},
		Log:          os.Stderr,
		Container:    container,
		DataDir:      p.DataDir,
		Lookup:       labels.Lookup(proj.ID, o.Name),
		RunArgv:      runArgv,
		LockDir:      p.RuntimeDir,
		PruneLock:    p.PruneLock(),
		Volumes:      plan.Volumes,
		VolumeLabels: labels.Volume(proj),
		VolumeImage:  im.base,
		UID:          uid,
		GID:          gid,
		SeedDir:      p.HomeSeedDir(),
		TmpDir:       p.RuntimeDir,
		ImageID:      im.imageID,
		BinaryHash:   binHash,
		GitMode:      cfg.Git,
		GitOverride:  o.Git != "",
		ConfigHash:   cfgHash,
		Replace:      o.Replace,
		SessionEnv:   secretEnv,
		Stage:        stage,
	}
	if err := sb.Ensure(ctx); err != nil {
		// A network created for this start would otherwise linger until
		// prune; if a still-running container uses it Apple refuses removal,
		// which is harmless. Use a cleanup context so a cancelled start can
		// still remove its network.
		if rmErr := e.pm.NetworkRemove(context.WithoutCancel(ctx), container); rmErr != nil {
			fmt.Fprintf(os.Stderr, "agent-sandbox: removing the sandbox network: %v\n", rmErr)
		}
		return 1, err
	}
	releasePrune()
	code, err := sb.Exec(ctx, execArgv)
	if err != nil {
		return code, err
	}
	var extra []scan.Finding
	var after map[string]scan.FileState
	if caseInsensitive {
		after, err = scan.Snapshot(tree, denyPresent, externalPaths...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agent-sandbox: recording protected files after the session: %v\n", err)
			after = nil
		} else {
			extra = scan.Compare(baseline.Files, after)
		}
	}
	e.postScan(ctx, container, scan.Input{
		Root:            tree,
		RootHadGit:      proj.HasGit,
		GitDir:          gitDir,
		Deny:            deny,
		External:        externalFiles,
		CaseInsensitive: caseInsensitive,
	}, extra, guestOverlaid, plan, statePath, baselinePath, baseline, after)
	return code, nil
}

// initBaseline loads the tree's protected-file baseline under the per-project
// state lock, records one on the first run or after the user deleted the
// findings file following a reported change, and adds protected files that
// appeared since the baseline was recorded while keeping old keys so their
// deletion is still reported.
func (e *env) initBaseline(statePath, baselinePath, tree string, deny, extra []string) (*scan.Baseline, error) {
	unlock, err := scan.LockState(statePath)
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

// statPath reports whether path is a directory, for the Apple lowering.
func statPath(path string) (bool, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return fi.IsDir(), nil
}

// caseCheck runs the case-insensitivity gate over dirs and every read-write
// config mount, and reports whether any of them is on a case-insensitive
// volume (the opt-in was then given, otherwise the gate refused).
func (e *env) caseCheck(cfg config.Config, dirs []string) (bool, error) {
	all := caseDirs(cfg, dirs)
	if err := fspath.CheckCaseSensitive(all, cfg.AllowCaseInsensitiveFS, fspath.CaseSensitive); err != nil {
		return false, err
	}
	for _, d := range all {
		cs, err := fspath.CaseSensitive(d)
		if err != nil {
			return false, err
		}
		if !cs {
			return true, nil
		}
	}
	return false, nil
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

// postScan runs the post-session scan (spec 7) and records and prints its
// findings. Failures are warnings: the session has already run.
func (e *env) postScan(ctx context.Context, container string, in scan.Input, extra []scan.Finding, guestOverlaid []string, plan mounts.Plan, statePath, baselinePath string, baseline *scan.Baseline, after map[string]scan.FileState) {
	overlaid := map[string]bool{}
	dsts, err := e.pm.MountDestinations(ctx, container)
	if err != nil { // the sandbox is gone; fall back to this run's plan
		for _, m := range plan.Mounts {
			dsts = append(dsts, m.Dst)
		}
	}
	for _, d := range dsts {
		overlaid[d] = true
	}
	for _, d := range guestOverlaid {
		overlaid[d] = true
	}
	in.Overlaid = overlaid
	current := append(scan.Scan(in), extra...)
	// Serialize with other sessions of the project: a clean scan must never
	// load, then delete a finding another session just wrote.
	unlock, err := scan.LockState(statePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: locking %s: %v\n", statePath, err)
		return
	}
	defer unlock()
	recorded, err := scan.Load(statePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: reading %s: %v\n", statePath, err)
		if len(current) > 0 {
			fmt.Fprint(os.Stderr, scan.Warning(current, statePath))
		}
		// Do not replace or remove a findings file we could not read.
		return
	}
	all := scan.Merge(recorded, current)
	if err := scan.Save(statePath, all); err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: recording scan findings: %v\n", err)
	}
	if len(all) > 0 {
		fmt.Fprint(os.Stderr, scan.Warning(all, statePath))
		// Remember that this run reported a finding of this tree, including
		// scan-only findings (a newly created deny-list path or nested .git).
		// If the user then deletes the findings file, the next startup
		// accepts the current protected files as the baseline; a clean
		// session does not need this marker because it replaces the baseline
		// below.
		if len(current) > 0 && baselinePath != "" {
			cur := baseline
			if loaded, lerr := scan.LoadBaseline(baselinePath); lerr != nil {
				fmt.Fprintf(os.Stderr, "agent-sandbox: reading protected-file baseline: %v\n", lerr)
			} else if loaded != nil {
				cur = loaded
			}
			if cur != nil && !cur.Findings {
				marked := *cur
				marked.Findings = true
				if err := scan.SaveBaseline(baselinePath, marked); err != nil {
					fmt.Fprintf(os.Stderr, "agent-sandbox: saving protected-file baseline: %v\n", err)
				}
			}
		}
		return
	}
	// A clean session accepts the current protected files as the baseline.
	if baselinePath != "" && after != nil {
		if err := scan.SaveBaseline(baselinePath, scan.Baseline{Files: after}); err != nil {
			fmt.Fprintf(os.Stderr, "agent-sandbox: saving protected-file baseline: %v\n", err)
		}
	}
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
	dirs, err := worktree.Dirs(e.paths.DataDir, e.proj.Root, e.proj.ID, worktree.HostVolumes)
	if err != nil {
		return worktree.Worktree{}, err
	}
	dir := filepath.Dir(worktree.Find(dirs, o.Name))
	if dir != dirs[0] && !cfg.AllowCaseInsensitiveFS {
		// Dirs has a second entry only when the data dir is case-insensitive.
		return worktree.Worktree{}, fmt.Errorf("worktree %s is on a case-insensitive disk: it was created before agent-sandbox put worktrees on the project's volume. Commit its work, remove it with 'agent-sandbox worktree rm %s' (branch %s stays), and run again: the new worktree goes into %s", filepath.Join(dir, o.Name), o.Name, worktree.Branch(o.Name), dirs[0])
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

// sessionEnv is the wrapper's own session env: cache presets, git settings
// in worktree mode, and the proxy in allowlist mode.
func sessionEnv(cfg config.Config, plan mounts.Plan, gitEnv []string) []string {
	env := append(append([]string{}, plan.Env...), gitEnv...)
	if cfg.Network == "allowlist" {
		env = append(env, sandbox.ProxyEnv(initd.ProxyAddr)...)
	}
	return env
}
