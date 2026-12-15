// Package worktree creates and resumes the git worktree a sandbox works in
// when git = "worktree" (spec 5.3).
package worktree

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/hostgit"
)

// Worktree is a sandbox's worktree.
type Worktree struct {
	Path           string // the worktree, a real path
	GitDir         string // the main repository's .git
	AdminDir       string // GitDir/worktrees/<x>: HEAD, index, per-worktree refs
	Branch         string // asb/<name>
	ConfigWorktree bool   // AdminDir/config.worktree exists (extensions.worktreeConfig)
	Created        bool   // created by this call
}

// Branch returns the branch a sandbox works on.
func Branch(name string) string { return "asb/" + name }

// Input describes the worktree to ensure.
type Input struct {
	Root      string // the main checkout, a real path
	ProjectID string
	Name      string
	Dir       string // the directory holding the worktree: one of Dirs
	Home      string
	Copy      []string  // worktree_copy entries, root-relative
	Log       io.Writer // warnings
}

// Ensure returns the sandbox's worktree, creating it on first use. A
// worktree directory git does not know, or a registration without its
// directory, is an error: nothing is ever deleted.
func Ensure(ctx context.Context, git hostgit.Runner, in Input) (Worktree, error) {
	gitDir := filepath.Join(in.Root, ".git")
	if fi, err := os.Lstat(gitDir); err != nil || !fi.IsDir() {
		return Worktree{}, fmt.Errorf("worktree mode needs %s to be the main checkout with a .git directory", in.Root)
	}
	cfg, err := hostgit.ParseFiles(in.Home, filepath.Join(gitDir, "config"))
	if err != nil {
		return Worktree{}, err
	}
	if v, _ := cfg.Get("extensions.refStorage"); strings.EqualFold(v, "reftable") {
		return Worktree{}, errors.New("worktree mode does not support reftable repositories: refs live in .git/reftable/ and cannot be opened per branch; use git = \"ro\"")
	}

	w := Worktree{Branch: Branch(in.Name), GitDir: gitDir}
	path := filepath.Join(in.Dir, in.Name)
	if err := os.MkdirAll(in.Dir, 0o700); err != nil {
		return Worktree{}, fmt.Errorf("creating the worktree directory: %w", err)
	}
	path = fspath.Real(path)

	// If the worktree already exists, validate its admin files before git
	// reads them: a symlink planted in the writable admin directory must be
	// refused, not followed by host git or later mount plans.
	if fi, err := os.Lstat(path); err == nil && fi.IsDir() {
		if err := precheckWorktreeAdmin(path, gitDir); err != nil {
			return Worktree{}, err
		}
	}
	registered, err := registeredWorktrees(ctx, git, in.Root)
	if err != nil {
		return Worktree{}, err
	}
	_, statErr := os.Lstat(path)
	exists := statErr == nil
	switch {
	case exists && !registered[path]:
		return Worktree{}, fmt.Errorf("%s exists but git does not know it as a worktree; inspect it, then remove it or run 'git worktree prune' in %s", path, in.Root)
	case !exists && registered[path]:
		return Worktree{}, fmt.Errorf("git knows a worktree at %s but the directory is missing; run 'git worktree prune' in %s", path, in.Root)
	case !exists:
		if err := create(ctx, git, in.Root, path, w.Branch); err != nil {
			return Worktree{}, err
		}
		w.Created = true
		copyEntries(in.Root, path, in.Copy, in.Log)
	}
	w.Path = path

	wtGitFile := filepath.Join(path, ".git")
	if fi, err := os.Lstat(wtGitFile); err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		return Worktree{}, fmt.Errorf("%s is not a regular .git file", wtGitFile)
	}
	admin, err := hostgit.ReadGitFile(wtGitFile)
	if err != nil {
		return Worktree{}, err
	}
	worktreesDir := filepath.Join(gitDir, "worktrees")
	if filepath.Dir(admin) != worktreesDir || admin == worktreesDir {
		return Worktree{}, fmt.Errorf("%s/.git points to %s, not directly under %s", path, admin, worktreesDir)
	}
	admin = fspath.Canonical(admin)
	if fi, err := os.Lstat(admin); err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return Worktree{}, fmt.Errorf("worktree admin dir %s is not a directory", admin)
	}
	if fspath.Canonical(fspath.Real(admin)) != admin {
		return Worktree{}, fmt.Errorf("worktree admin dir %s is a symlink or lies under one", admin)
	}
	w.AdminDir = admin

	// Mount points for the openings (spec 5.3) must exist before mounting: a
	// read-only overlay can only cover an existing path, and without
	// objects/info the agent could create objects/info/alternates.
	for _, d := range []string{"refs/heads/asb", "logs/refs/heads/asb", "objects/pack", "objects/info"} {
		if err := os.MkdirAll(filepath.Join(gitDir, d), 0o755); err != nil {
			return Worktree{}, fmt.Errorf("preparing %s: %w", d, err)
		}
	}
	// These files are bind-mounted read-only (or overlaid) in the sandbox;
	// a symlink or non-regular file planted in the writable admin directory
	// must never be accepted as a mount source.
	for _, name := range []string{"commondir", "gitdir"} {
		if _, err := checkRegularFile(filepath.Join(admin, name), true); err != nil {
			return Worktree{}, fmt.Errorf("worktree admin file %s: %w", name, err)
		}
	}
	cw := filepath.Join(admin, "config.worktree")
	if v, _ := cfg.Get("extensions.worktreeConfig"); strings.EqualFold(v, "true") {
		exists, err := checkRegularFile(cw, false)
		if err != nil {
			return Worktree{}, fmt.Errorf("worktree admin file config.worktree: %w", err)
		}
		if !exists {
			f, err := os.OpenFile(cw, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
			switch {
			case err == nil:
				if err := f.Close(); err != nil {
					return Worktree{}, err
				}
			case errors.Is(err, fs.ErrExist):
				if _, err := checkRegularFile(cw, true); err != nil {
					return Worktree{}, fmt.Errorf("worktree admin file config.worktree: %w", err)
				}
			default:
				return Worktree{}, fmt.Errorf("creating worktree admin file config.worktree: %w", err)
			}
		}
		w.ConfigWorktree = true
	} else {
		exists, err := checkRegularFile(cw, false)
		if err != nil {
			return Worktree{}, fmt.Errorf("worktree admin file config.worktree: %w", err)
		}
		w.ConfigWorktree = exists
	}
	return w, nil
}

// precheckWorktreeAdmin validates an existing worktree's admin dir and its
// commondir, gitdir and config.worktree before git runs in the repository.
func precheckWorktreeAdmin(path, gitDir string) error {
	wtGitFile := filepath.Join(path, ".git")
	fi, err := os.Lstat(wtGitFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular .git file", wtGitFile)
	}
	admin, err := hostgit.ReadGitFile(wtGitFile)
	if err != nil {
		return err
	}
	worktreesDir := filepath.Join(gitDir, "worktrees")
	if filepath.Dir(admin) != worktreesDir || admin == worktreesDir {
		return fmt.Errorf("%s/.git points to %s, not directly under %s", path, admin, worktreesDir)
	}
	admin = fspath.Canonical(admin)
	if fi, err := os.Lstat(admin); err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("worktree admin dir %s is not a directory", admin)
	}
	if fspath.Canonical(fspath.Real(admin)) != admin {
		return fmt.Errorf("worktree admin dir %s is a symlink or lies under one", admin)
	}
	for _, name := range []string{"commondir", "gitdir"} {
		if _, err := checkRegularFile(filepath.Join(admin, name), true); err != nil {
			return fmt.Errorf("worktree admin file %s: %w", name, err)
		}
	}
	if _, err := checkRegularFile(filepath.Join(admin, "config.worktree"), false); err != nil {
		return fmt.Errorf("worktree admin file config.worktree: %w", err)
	}
	return nil
}

// checkRegularFile verifies that path, if it exists, is a regular non-symlink
// file. With mustExist it refuses a missing path too.
func checkRegularFile(path string, mustExist bool) (bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if mustExist {
			return false, fmt.Errorf("%s is missing", path)
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", path)
	}
	return true, nil
}

// registeredWorktrees returns the worktree paths git knows, as real paths.
func registeredWorktrees(ctx context.Context, git hostgit.Runner, root string) (map[string]bool, error) {
	out, err := git.Run(ctx, root, "worktree", "list", "--porcelain")
	if err != nil {
		return nil, err
	}
	paths := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if p, ok := strings.CutPrefix(line, "worktree "); ok {
			paths[fspath.Real(p)] = true
		}
	}
	return paths, nil
}

func create(ctx context.Context, git hostgit.Runner, root, path, branch string) error {
	_, err := git.Run(ctx, root, "show-ref", "--verify", "--quiet", "refs/heads/"+branch)
	var ee *hostgit.ExitError
	switch {
	case err == nil:
		_, err = git.Run(ctx, root, "worktree", "add", path, branch)
	case errors.As(err, &ee) && ee.Code == 1:
		_, err = git.Run(ctx, root, "worktree", "add", "-b", branch, path, "HEAD")
	}
	if err != nil {
		return fmt.Errorf("creating worktree: %w", err)
	}
	return nil
}

// copyEntries copies worktree_copy entries from root into a new worktree.
// Missing entries and anything reached through a symlink are skipped with
// a warning; symlinks inside entries are skipped too. The destination is a
// checkout of the agent's branch, which may hold symlinks the agent
// committed, so writes never go through a symlink there either: a
// destination that is or lies under one is refused, and all writes go
// through an os.Root at the worktree, which cannot be escaped.
func copyEntries(root, wt string, entries []string, log io.Writer) {
	r, err := os.OpenRoot(wt)
	if err != nil {
		fmt.Fprintf(log, "agent-sandbox: worktree_copy: %v, nothing copied\n", err)
		return
	}
	defer func() { _ = r.Close() }()
	for _, rel := range entries {
		src := filepath.Join(root, rel)
		if _, err := os.Lstat(src); err != nil {
			fmt.Fprintf(log, "agent-sandbox: worktree_copy: %s: not found, skipped\n", rel)
			continue
		}
		if fspath.Real(src) != src {
			fmt.Fprintf(log, "agent-sandbox: worktree_copy: %s is a symlink or lies under one, skipped\n", rel)
			continue
		}
		if err := copyTree(src, wt, r, filepath.Clean(rel), log); err != nil {
			fmt.Fprintf(log, "agent-sandbox: worktree_copy: %s: %v\n", rel, err)
		}
	}
}

// copyTree copies src to dst, a path relative to the worktree wt (a real
// path) that r is opened at.
func copyTree(src, wt string, r *os.Root, dst string, log io.Writer) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if abs := filepath.Join(wt, target); fspath.Real(abs) != abs {
			return fmt.Errorf("%s in the worktree is a symlink or lies under one (from the branch); not copied", target)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return r.MkdirAll(target, info.Mode().Perm())
		case info.Mode().IsRegular():
			if err := r.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return r.WriteFile(target, b, info.Mode().Perm())
		default:
			fmt.Fprintf(log, "agent-sandbox: worktree_copy: %s is not a regular file, skipped\n", p)
			return nil
		}
	})
}
