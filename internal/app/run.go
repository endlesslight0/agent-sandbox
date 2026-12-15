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
	// With the opt-in on a case-insensitive volume, compare the protected
	// files against the baseline the user accepted, not against the start of
	// this session: a background or concurrent session must not become the
	// next baseline (D2). The first run after trust records the baseline.
	// Deleting the findings file after a run that reported a change is the
	// user's acceptance: the next startup snapshots the current state.
	baselinePath := ""
	var baseline *scan.Baseline
	if caseInsensitive {
		baselinePath = scan.TreeBaselinePath(p.DataDir, proj.ID, proj.Root, tree)
		if baseline, err = scan.LoadBaseline(baselinePath); err != nil {
			return 1, fmt.Errorf("reading protected-file baseline: %w", err)
		}
		findingsExist := false
		if _, statErr := os.Stat(statePath); statErr == nil {
			findingsExist = true
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			return 1, fmt.Errorf("checking scan findings: %w", statErr)
		}
		if baseline == nil || scan.AcceptAfterReview(baseline, findingsExist) {
			files, err := scan.Snapshot(tree, denyPresent)
			if err != nil {
				return 1, fmt.Errorf("recording protected files: %w", err)
			}
			baseline = &scan.Baseline{Files: files}
			if err := scan.SaveBaseline(baselinePath, *baseline); err != nil {
				return 1, fmt.Errorf("saving protected-file baseline: %w", err)
			}
		}
	}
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
		in := applecontainer.Input{
			Container: container,
			Labels:    labels.Container(proj, o.Name, cfg.Git, im.imageID, binHash),
			Resources: cfg.Resources,
			Plan:      plan,
			Image:     im.tag,
			DataDir:   p.DataDir,
			Stat:      statPath,
			Resolve:   filepath.EvalSymlinks,
			// Lower is called once to learn the guest binds that the PID 1
			// command must carry, then again with the real command.
			Command: []string{"_init"},
		}
		_, binds, err := applecontainer.Lower(in)
		if err != nil {
			return 1, err
		}
		// The sandbox's own network outlives its container (a replaced
		// container reuses it); stop and prune remove it.
		gateway, err := e.pm.EnsureNetwork(ctx, container, labels.Network(proj, o.Name))
		if err != nil {
			return 1, err
		}
		in.Command = applecontainer.InitCommand(cfg, uid, hostAddrs, project.Hostname(proj.Root), gateway, binds)
		lowered, _, err := applecontainer.Lower(in)
		if err != nil {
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
		// which is harmless.
		if rmErr := e.pm.NetworkRemove(ctx, container); rmErr != nil {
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
		after, err = scan.Snapshot(tree, denyPresent)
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
		CaseInsensitive: caseInsensitive,
	}, extra, guestOverlaid, plan, statePath, baselinePath, baseline, after)
	return code, nil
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
// worktree and main .git, plus read-write mounts. Read-only mounts are
// staged copies (files) or host-enforced directory binds (spec 12.6), so
// the case bypass does not apply to them.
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
		if fspath.Real(dir) != dir {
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
		if fspath.Real(path) != path {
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
	recorded, err := scan.Load(statePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: reading %s: %v\n", statePath, err)
	}
	all := scan.Merge(recorded, current)
	if err := scan.Save(statePath, all); err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: recording scan findings: %v\n", err)
	}
	if len(all) > 0 {
		fmt.Fprint(os.Stderr, scan.Warning(all, statePath))
		// Remember that this run reported a protected-file change. If the
		// user then deletes the findings file, the next startup accepts the
		// current files as the baseline; a clean session does not need this
		// marker because it replaces the baseline below.
		if len(extra) > 0 && baseline != nil && baselinePath != "" {
			marked := *baseline
			marked.Findings = true
			if err := scan.SaveBaseline(baselinePath, marked); err != nil {
				fmt.Fprintf(os.Stderr, "agent-sandbox: saving protected-file baseline: %v\n", err)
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
