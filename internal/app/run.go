package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/term"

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
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/scan"
	"k8c.io/agent-sandbox/internal/selfbin"
	"k8c.io/agent-sandbox/internal/worktree"
)

// hostGitDirs is hostgit.GitDirs, injectable in tests to assert the project's
// git directories are resolved once for the case gate.
var hostGitDirs = hostgit.GitDirs

// postScanLockTimeout bounds the wait for the project state lock: the wrapper
// ignores signals while the scan runs, so it must not block forever.
const postScanLockTimeout = 15 * time.Second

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
	if err := checkRunSupported(); err != nil {
		return 1, err
	}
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
	gitDir, caseDirs, err := projectGitDirs(proj.Root)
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
	// and again by sb.Replan right before podman run, once no container of
	// this sandbox runs: the agent of a replaced sandbox could otherwise race
	// these Lstat checks (spec 2.4). Except when it creates a fresh
	// worktree, this first pass must not create host files: its checks can
	// run while an old (or reused) sandbox's agent is still active.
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
	binPath, binHash, err := selfbin.StageForHost(exe, p.DataDir)
	if err != nil {
		return 1, fmt.Errorf("staging the agent-sandbox binary: %w", err)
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
	var runIn sandbox.RunInput
	assemble := func() error {
		var err error
		plan, err = mounts.Build(mounts.Input{Root: t.tree, Deny: t.denyPresent, Worktree: t.gitMount, ID: proj.ID, Home: p.Home, Binary: binPath, Config: cfg})
		if err != nil {
			return err
		}
		runIn = sandbox.RunInput{
			Container: container,
			Labels:    labels.Container(proj, o.Name, cfg.Git, im.imageID, binHash),
			Hostname:  project.Hostname(proj.Root),
			Resources: cfg.Resources,
			Mounts:    plan.Mounts,
			EnvFile:   envFile,
			Image:     im.tag,
			Command:   sandbox.InitCommand(cfg, os.Getuid(), hostAddrs),
		}
		return nil
	}
	if err := assemble(); err != nil {
		return 1, err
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
		if err := assemble(); err != nil {
			return nil, "", err
		}
		return sandbox.RunArgs(runIn), sandbox.ConfigHash(runIn), nil
	}

	sb := &sandbox.Sandbox{
		Engine:       e.pm,
		Stdio:        engine.Stdio{In: os.Stdin, Out: os.Stdout, Err: os.Stderr},
		Log:          os.Stderr,
		Container:    container,
		Lookup:       labels.Lookup(proj.ID, o.Name),
		RunArgv:      sandbox.RunArgs(runIn),
		LockDir:      p.RuntimeDir,
		PruneLock:    p.PruneLock(),
		ProjectLock:  filepath.Join(p.RuntimeDir, "project-"+proj.ID+".lock"),
		Volumes:      plan.Volumes,
		VolumeLabels: labels.Volume(proj),
		VolumeImage:  im.base,
		UID:          os.Getuid(),
		GID:          os.Getgid(),
		SeedDir:      p.HomeSeedDir(),
		TmpDir:       p.RuntimeDir,
		ImageID:      im.imageID,
		BinaryHash:   binHash,
		GitMode:      cfg.Git,
		GitOverride:  o.Git != "",
		ConfigHash:   sandbox.ConfigHash(runIn),
		Replace:      o.Replace,
		Replan:       replan,
	}
	if err := sb.Ensure(ctx); err != nil {
		return 1, err
	}
	releasePrune()
	if o.GC && !gcDone {
		return 1, fmt.Errorf("refusing --gc: sandbox %s is already running; stop it first", container)
	}

	// After Ensure: Replan may have rebuilt the plan.
	command := o.Cmd
	if len(command) == 0 {
		command = cfg.Command
	}
	if len(command) == 0 {
		command = []string{"bash", "-l"}
	}
	execArgv := sandbox.ExecArgs(sandbox.ExecInput{
		Container: container,
		UID:       os.Getuid(),
		GID:       os.Getgid(),
		Workdir:   workdir(e.cwd, proj.Root, t.tree),
		TTY:       term.IsTerminal(int(os.Stdin.Fd())),
		Env:       sandbox.SessionEnv(cfg.Env, sessionEnv(cfg, plan, t.gitEnv)),
		Cmd:       command,
	})
	code, err := sb.Exec(ctx, execArgv)
	if err != nil {
		return code, err
	}
	e.postScan(ctx, container, caseScan{
		in: scan.Input{
			Root:            t.tree,
			RootHadGit:      proj.HasGit,
			GitDir:          t.gitDir,
			Deny:            t.deny,
			CaseInsensitive: caseFold,
		},
		plan:         plan,
		statePath:    statePath,
		baselinePath: baselinePath,
		baseline:     baseline,
	})
	return code, nil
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
	in           scan.Input
	plan         mounts.Plan
	statePath    string
	baselinePath string
	baseline     *scan.Baseline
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
	dsts, err := e.pm.MountDestinations(ctx, container)
	if err != nil { // the sandbox is gone; fall back to this run's plan
		for _, m := range cs.plan.Mounts {
			dsts = append(dsts, m.Dst)
		}
	}
	for _, d := range dsts {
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
func projectGitDirs(root string) (string, []string, error) {
	gitDir, _, ok, err := hostGitDirs(root)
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
	if err := fspath.CheckCaseSensitive(caseDirs(cfg, dirs), cfg.AllowCaseInsensitiveFS, detect); err != nil {
		return false, err
	}
	return cfg.AllowCaseInsensitiveFS, nil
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

// ensureWorktree creates or resumes the sandbox's worktree (spec 5.3) under
// a lock, so parallel invocations do not race on git worktree add.
func (e *env) ensureWorktree(ctx context.Context, o RunOptions, cfg config.Config, readOnly bool) (worktree.Worktree, error) {
	unlock, err := flock.Lock(filepath.Join(e.paths.RuntimeDir, "worktree-"+e.proj.ID+"-"+o.Name+".lock"))
	if err != nil {
		return worktree.Worktree{}, err
	}
	defer unlock()
	wt, err := worktree.Ensure(ctx, hostgit.Runner{}, worktree.Input{
		Root:      e.proj.Root,
		ProjectID: e.proj.ID,
		Name:      o.Name,
		DataDir:   e.paths.DataDir,
		Home:      e.paths.Home,
		GC:        o.GC,
		ReadOnly:  readOnly,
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
