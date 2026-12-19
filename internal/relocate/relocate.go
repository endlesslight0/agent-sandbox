// Package relocate clones a project that sits on a case-insensitive volume
// into the case-sensitive projects directory, so agent-sandbox can run it
// with full protection. The original is never changed.
package relocate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"k8c.io/agent-sandbox/internal/hostgit"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/trust"
)

// agentSandboxDir is the project config directory. An untracked copy is
// carried into the clone, so the project keeps its config.
const agentSandboxDir = trust.DirName

// Plan is a prepared clone of Src into Dst.
type Plan struct {
	Src, Dst string
	// Existing means Dst is already a clone of Src's repository.
	Existing bool
	// LeftBehind lists what a clone does not carry over: uncommitted and
	// untracked files (except .agent-sandbox/), stash entries and linked
	// worktrees.
	LeftBehind []string
	// Stale is set for an existing clone whose HEAD differs from the source's:
	// continuing there would run older code than the project.
	Stale string
}

// Prepare plans a clone of the git work tree at src into dir/<base of src>.
// dir must exist. When the target exists it must be a clone of the same
// repository (sharing a root commit); then Plan.Existing is set.
func Prepare(ctx context.Context, src, dir string) (Plan, error) {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return Plan{}, fmt.Errorf("projects directory %s does not exist (is the volume mounted?)", dir)
	}
	// Pure-Go discovery (AGENTS.md: never host git for project discovery).
	top, hasGit := project.FindRoot(src)
	if !hasGit {
		return Plan{}, fmt.Errorf("%s is not a git repository, so it cannot be cloned; move it to %s yourself", src, dir)
	}
	if !samePath(top, src) {
		return Plan{}, fmt.Errorf("%s is not the top of its git work tree (%s)", src, top)
	}
	roots, err := rootCommits(ctx, src)
	if err != nil {
		return Plan{}, fmt.Errorf("%s has no commits to clone: %w", src, err)
	}
	p := Plan{Src: src, Dst: filepath.Join(dir, filepath.Base(src))}

	if _, err := os.Lstat(p.Dst); err == nil {
		dstRoots, err := rootCommits(ctx, p.Dst)
		if err != nil || !slices.ContainsFunc(dstRoots, func(r string) bool { return slices.Contains(roots, r) }) {
			return Plan{}, fmt.Errorf("%s already exists and is not a clone of %s; move it away or set projects_dir to another directory", p.Dst, src)
		}
		if top, err := gitOut(ctx, p.Dst, "rev-parse", "--show-toplevel"); err != nil || !samePath(top, p.Dst) {
			return Plan{}, fmt.Errorf("%s already exists and is not a clone of %s", p.Dst, src)
		}
		p.Existing = true
		srcHead, err := gitOut(ctx, src, "rev-parse", "--short", "HEAD")
		if err != nil {
			return Plan{}, err
		}
		dstHead, err := gitOut(ctx, p.Dst, "rev-parse", "--short", "HEAD")
		if err != nil {
			return Plan{}, err
		}
		if srcHead != dstHead {
			p.Stale = fmt.Sprintf("the clone is at %s, the project at %s", dstHead, srcHead)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Plan{}, err
	}

	if p.LeftBehind, err = leftBehind(ctx, src); err != nil {
		return Plan{}, err
	}
	return p, nil
}

// Clone clones Src to Dst, points Dst's origin at Src's origin (when Src has
// one) and copies an untracked Src/.agent-sandbox/ into Dst. It does nothing
// for an Existing plan.
func (p Plan) Clone(ctx context.Context) error {
	if p.Existing {
		return nil
	}
	if _, err := gitOut(ctx, filepath.Dir(p.Dst), "clone", "--quiet", "--", p.Src, p.Dst); err != nil {
		return err
	}
	if url, err := gitOut(ctx, p.Src, "remote", "get-url", "origin"); err == nil && url != "" {
		if _, err := gitOut(ctx, p.Dst, "remote", "set-url", "origin", url); err != nil {
			return err
		}
	}
	src := filepath.Join(p.Src, agentSandboxDir)
	dst := filepath.Join(p.Dst, agentSandboxDir)
	if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if _, err := os.Lstat(dst); err == nil {
		return nil // tracked: the clone has the committed version
	}
	return copyTree(src, dst)
}

func leftBehind(ctx context.Context, src string) ([]string, error) {
	var out []string
	status, err := gitRaw(ctx, src, "status", "--porcelain=v1", "--ignored")
	if err != nil {
		return nil, err
	}
	ignored := 0
	for line := range strings.SplitSeq(status, "\n") {
		if len(line) < 4 {
			continue
		}
		path := strings.TrimSuffix(line[3:], "/")
		if path == agentSandboxDir || strings.HasPrefix(path, agentSandboxDir+"/") {
			// An untracked .agent-sandbox is copied by Clone; edits to a
			// tracked one are not, so they are reported.
			if strings.HasPrefix(line, "??") {
				continue
			}
		}
		kind := "uncommitted"
		switch {
		case strings.HasPrefix(line, "??"):
			kind = "untracked"
		case strings.HasPrefix(line, "!!"):
			kind = "ignored"
			ignored++
			if ignored > 10 {
				continue
			}
		}
		out = append(out, kind+": "+line[3:])
	}
	if ignored > 10 {
		out = append(out, fmt.Sprintf("... and %d more ignored entries", ignored-10))
	}
	stash, err := gitOut(ctx, src, "stash", "list")
	if err != nil {
		return nil, err
	}
	if n := countLines(stash); n > 0 {
		out = append(out, plural(n, "stash entry", "stash entries"))
	}
	worktrees, err := gitOut(ctx, src, "worktree", "list", "--porcelain")
	if err != nil {
		return nil, err
	}
	n := -1 // the main work tree is listed too
	for line := range strings.SplitSeq(worktrees, "\n") {
		if strings.HasPrefix(line, "worktree ") {
			n++
		}
	}
	if n > 0 {
		out = append(out, plural(n, "linked worktree", "linked worktrees"))
	}
	return out, nil
}

func rootCommits(ctx context.Context, dir string) ([]string, error) {
	out, err := gitOut(ctx, dir, "rev-list", "--max-parents=0", "HEAD")
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

// copyTree copies regular files and directories, refusing anything else.
// Modes are set explicitly after creation, so the umask cannot drop bits:
// the copy's tree hash (path, mode and content; spec 3.4) matches the
// source's and the clone keeps the approval. Directories get their mode last,
// deepest first, so a read-only directory is still writable while it fills.
func copyTree(src, dst string) error {
	type dirMode struct {
		path string
		mode fs.FileMode
	}
	var dirs []dirMode
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
		switch {
		case d.IsDir():
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			dirs = append(dirs, dirMode{target, mode})
			return os.Chmod(target, 0o700)
		case info.Mode().IsRegular():
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if err := os.WriteFile(target, b, 0o600); err != nil {
				return err
			}
			return os.Chmod(target, mode)
		default:
			return fmt.Errorf("%s is a symlink or special file; %s may contain only files and directories", path, agentSandboxDir)
		}
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i].path, dirs[i].mode); err != nil {
			return err
		}
	}
	return nil
}

func gitOut(ctx context.Context, dir string, args ...string) (string, error) {
	out, err := gitRaw(ctx, dir, args...)
	return strings.TrimSpace(out), err
}

// gitRaw keeps leading spaces, which git status --porcelain uses. It runs the
// host git through hostgit.Runner: the source tree is agent-controlled, so
// hooks, fsmonitor and system config must never run (AGENTS.md, spec 5.4).
func gitRaw(ctx context.Context, dir string, args ...string) (string, error) {
	out, err := (hostgit.Runner{}).Run(ctx, dir, args...)
	if err != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return strings.TrimRight(string(out), "\n"), nil
}

func samePath(a, b string) bool {
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	return err1 == nil && err2 == nil && ra == rb
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") + 1
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
