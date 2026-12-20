package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/relocate"
	"k8c.io/agent-sandbox/internal/setup"
	"k8c.io/agent-sandbox/internal/trust"
)

// cloneOffer runs before the trust check of a run: a project on a
// case-insensitive volume is refused (CheckCaseSensitive), so when a
// case-sensitive projects directory is known, offer to clone the project
// there and continue in the clone. The original is never changed.
type cloneOffer struct {
	root, cwd     string // the resolved project root and working directory
	dataDir       string
	global        config.Config // global config only: projects_dir is global
	interactive   bool
	prompt        setup.Prompter
	caseSensitive func(string) (bool, error)
	volumes       func() ([]string, error) // case-sensitive volumes; nil on Linux
}

// run returns the directory to continue in, or "" to go on unchanged (the
// case gate then decides).
func (c cloneOffer) run(ctx context.Context) (string, error) {
	if c.global.AllowCaseInsensitiveFS {
		return "", nil
	}
	if cs, err := c.caseSensitive(c.root); err != nil || cs {
		return "", nil // the case gate reports a detection error
	}
	dir, err := c.projectsDir()
	if err != nil || dir == "" {
		return "", err
	}
	// The next run resolves the clone's real path and CheckRoot refuses
	// characters the mount syntax cannot express: refuse before cloning,
	// not after, so no unusable clone is left behind. The base name already
	// passed CheckRoot as part of c.root.
	for _, p := range []string{dir, canonicalHostPath(dir)} {
		if err := project.CheckMountChars(p); err != nil {
			return "", fmt.Errorf("%s is on a case-insensitive filesystem and cannot be cloned there: %w; choose another volume with `agent-sandbox setup` (or set allow_case_insensitive_fs = true in the global config)", c.root, err)
		}
	}
	plan, err := relocate.Prepare(ctx, c.root, dir)
	if err != nil {
		return "", fmt.Errorf("%s is on a case-insensitive filesystem and cannot be cloned to %s: %w (or set allow_case_insensitive_fs = true in the global config)", c.root, dir, err)
	}
	if cs, err := c.caseSensitive(dir); err != nil {
		return "", fmt.Errorf("checking projects_dir %s: %w", dir, err)
	} else if !cs {
		return "", fmt.Errorf("projects_dir %s is not case-sensitive; choose another volume with `agent-sandbox setup`", dir)
	}

	if plan.Existing {
		if plan.Stale != "" {
			// Continuing would run other code than the project's HEAD:
			// never silently, and never without a terminal.
			fix := fmt.Sprintf("run agent-sandbox in %s, update it there (git pull), or remove it to clone again", plan.Dst)
			if !c.interactive {
				return "", fmt.Errorf("%s is on a case-insensitive disk and its clone %s is at another commit (%s); %s", c.root, plan.Dst, plan.Stale, fix)
			}
			c.prompt.Printf("%s is on a case-insensitive disk; its clone %s is at another commit: %s.", c.root, plan.Dst, plan.Stale)
			ok, err := c.prompt.Confirm(fmt.Sprintf("Continue in %s anyway?", plan.Dst), false)
			if err != nil {
				return "", err
			}
			if !ok {
				return "", fmt.Errorf("not continuing in the clone %s at another commit; %s", plan.Dst, fix)
			}
		} else {
			c.prompt.Printf("%s is on a case-insensitive disk; using its clone %s.", c.root, plan.Dst)
		}
	} else {
		if !c.interactive {
			return "", fmt.Errorf("%s is on a case-insensitive filesystem; run agent-sandbox in a terminal to clone it to %s and continue there (or set allow_case_insensitive_fs = true in the global config)", c.root, plan.Dst)
		}
		c.prompt.Printf("%s is on a case-insensitive disk, where a differently cased name", c.root)
		c.prompt.Printf("(.ENVRC) can change a read-only-protected file (.envrc). agent-sandbox can")
		c.prompt.Printf("clone it to %s, which is case-sensitive, and run there.", plan.Dst)
		c.prompt.Printf("The original stays as it is.")
		if len(plan.LeftBehind) > 0 {
			c.prompt.Printf("Not carried over (commit, push or copy them yourself):")
			for _, l := range plan.LeftBehind {
				c.prompt.Printf("  %s", l)
			}
		}
		ok, err := c.prompt.Confirm(fmt.Sprintf("Clone it to %s and continue there?", plan.Dst), true)
		if err != nil || !ok {
			return "", err
		}
		if err := plan.Clone(ctx); err != nil {
			return "", fmt.Errorf("cloning %s to %s: %w", c.root, plan.Dst, err)
		}
		c.prompt.Printf("Cloned %s to %s.", c.root, plan.Dst)
	}
	if err := c.carryTrust(plan.Dst); err != nil {
		return "", err
	}
	next := plan.Dst
	// Compare path components, not a string prefix: "..foo" is a
	// subdirectory, not a way out.
	if c.cwd != c.root && fspath.Within(c.cwd, c.root) {
		if rel, err := filepath.Rel(c.root, c.cwd); err == nil {
			if fi, err := os.Stat(filepath.Join(plan.Dst, rel)); err == nil && fi.IsDir() {
				next = filepath.Join(plan.Dst, rel)
			}
		}
	}
	c.prompt.Printf("From now on, run agent-sandbox in %s.", plan.Dst)
	return next, nil
}

// projectsDir is projects_dir, or the only case-sensitive volume, or the one
// the user picks; "" when there is none.
func (c cloneOffer) projectsDir() (string, error) {
	if c.global.ProjectsDir != "" {
		return c.global.ProjectsDir, nil
	}
	if c.volumes == nil {
		return "", nil
	}
	vols, err := c.volumes()
	if err != nil {
		// The case gate would refuse anyway; say why no clone is offered.
		return "", fmt.Errorf("%s is on a case-insensitive filesystem, and looking for a case-sensitive volume to clone it to failed: %w (set projects_dir, or allow_case_insensitive_fs = true, in the global config)", c.root, err)
	}
	if len(vols) == 0 {
		return "", nil
	}
	if len(vols) == 1 {
		return vols[0], nil
	}
	if !c.interactive {
		return "", nil
	}
	i, err := c.prompt.Choose("Which case-sensitive volume should the project be cloned to?", vols)
	if err != nil {
		return "", err
	}
	return vols[i], nil
}

// carryTrust approves the clone's .agent-sandbox/ only when it is identical
// to what the user approved for the original. Both projects are resolved
// the way the next run resolves them (resolveProject: canonical root and
// its ID), so a symlinked projects_dir cannot approve another project ID.
func (c cloneOffer) carryTrust(dst string) error {
	src := resolveProject(c.root)
	orig, err := trust.Evaluate(src.Root, trust.NewStore(c.dataDir, src.ID))
	if err != nil {
		return err
	}
	defer orig.Discard()
	if orig.State != trust.Trusted {
		return nil
	}
	cp := resolveProject(dst)
	if cp.Root != canonicalHostPath(dst) {
		return nil // dst is not the clone's git root; nothing to carry
	}
	clone, err := trust.Evaluate(cp.Root, trust.NewStore(c.dataDir, cp.ID))
	if err != nil {
		return err
	}
	defer clone.Discard()
	if clone.State != trust.Untrusted || clone.Hash != orig.Hash {
		return nil
	}
	if err := clone.Approve(); err != nil {
		return fmt.Errorf("carrying the approval of %s over: %w", trust.DirName, err)
	}
	c.prompt.Printf("Carried your approval of %s/ over: it is unchanged.", trust.DirName)
	return nil
}

// offerClone wires cloneOffer to the real environment.
func (e *env) offerClone(ctx context.Context) (string, error) {
	global, err := e.loadConfig(trust.Implicit)
	if err != nil {
		return "", nil // the run reports config errors itself
	}
	return cloneOffer{
		root: e.proj.Root, cwd: e.cwd, dataDir: e.paths.DataDir,
		global: global, interactive: interactive(),
		prompt:        setup.NewTerminal(os.Stdin, os.Stderr),
		caseSensitive: hostfs.CaseSensitive,
		volumes:       caseSensitiveVolumes(e.paths.Home),
	}.run(ctx)
}
