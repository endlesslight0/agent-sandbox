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

// ProjectsDir holds one directory of worktrees per project, named by
// project ID.
func ProjectsDir(dataDir string) string { return filepath.Join(dataDir, "worktrees") }

// Path returns where a sandbox's worktree lives.
func Path(dataDir, projectID, name string) string {
	return filepath.Join(ProjectsDir(dataDir), projectID, name)
}

// Branch returns the branch a sandbox works on.
func Branch(name string) string { return "asb/" + name }

// Input describes the worktree to ensure.
type Input struct {
	Root      string // the main checkout, a real path
	ProjectID string
	Name      string
	DataDir   string
	Home      string
	GC        bool      // run git gc on the host first (--gc)
	ReadOnly  bool      // existing worktree: inspect without creating/changing host files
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
	path := Path(in.DataDir, in.ProjectID, in.Name)
	_, pathErr := os.Lstat(path)
	pathExists := pathErr == nil
	readOnly := in.ReadOnly && pathExists
	if !readOnly {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return Worktree{}, err
		}
	}
	path = fspath.Real(path)

	// An existing worktree's admin files are validated before host git runs:
	// git reads them, and the agent can write the admin dir. A directory
	// without a .git entry, a missing admin dir or a missing admin file is
	// left to the registration check below, but every admin file that exists
	// is checked: deleting one must not skip the checks on the others.
	// checkAdmin runs again, strictly, after git.
	if _, err := os.Lstat(filepath.Join(path, ".git")); err == nil {
		if _, err := checkAdmin(path, gitDir, false); err != nil {
			return Worktree{}, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Worktree{}, fmt.Errorf("checking %s: %w", filepath.Join(path, ".git"), err)
	}
	if in.GC && !in.ReadOnly {
		// git gc reads and rewrites files in every worktree's admin dir
		// (reflogs, through lock files that follow symlinks), and each
		// sandbox's agent can write its own.
		if err := refuseSymlinks(filepath.Join(gitDir, "worktrees")); err != nil {
			return Worktree{}, fmt.Errorf("refusing git gc: %w", err)
		}
		// Packing the loose objects closes the window in which the agent
		// could overwrite them (spec 5.3, residual risk).
		if _, err := git.Run(ctx, in.Root, "gc", "--quiet"); err != nil {
			return Worktree{}, fmt.Errorf("git gc: %w", err)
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

	// Again after git ran, and for a fresh worktree: these are the mount
	// sources from here on.
	admin, err := checkAdmin(path, gitDir, true)
	if err != nil {
		return Worktree{}, err
	}
	w.AdminDir = admin

	// Mount points for the openings (spec 5.3) must exist before mounting: a
	// read-only overlay can only cover an existing path, and without
	// objects/info the agent could create objects/info/alternates.
	if !readOnly {
		for _, d := range []string{"refs/heads/asb", "logs/refs/heads/asb", "objects/pack", "objects/info"} {
			if err := os.MkdirAll(filepath.Join(gitDir, d), 0o755); err != nil {
				return Worktree{}, fmt.Errorf("preparing %s: %w", d, err)
			}
		}
	}
	cw := filepath.Join(admin, "config.worktree")
	if v, _ := cfg.Get("extensions.worktreeConfig"); strings.EqualFold(v, "true") {
		if readOnly {
			// Do not create it yet; an existing file was checked by
			// checkAdmin. Report it present so the compare plan matches a
			// container started with this extension and differs from one
			// started without it; the prepare pass creates it.
			if _, err := checkRegularFile(cw, false); err != nil {
				return Worktree{}, fmt.Errorf("worktree admin file config.worktree: %w", err)
			}
			w.ConfigWorktree = true
		} else {
			// O_NOFOLLOW|O_EXCL: never create or open a file through a
			// symlink the agent planted; an existing file was checked by
			// checkAdmin.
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
			w.ConfigWorktree = true
		}
	} else {
		exists, err := checkRegularFile(cw, false)
		if err != nil {
			return Worktree{}, fmt.Errorf("worktree admin file config.worktree: %w", err)
		}
		w.ConfigWorktree = exists
	}
	return w, nil
}

// checkAdmin validates the worktree at path and returns its admin dir. The
// admin dir is writable in the sandbox, and its files are read by host git
// and bind-mounted read-only (spec 5.3). A bind mount follows symlinks, so a
// symlink planted there would expose its target inside the sandbox. The
// worktree's .git file must be a regular file. The admin dir must lie
// directly under gitDir/worktrees and must not be or lie under a symlink.
// commondir and gitdir must be regular files, and so must config.worktree
// if it exists. Unless strict, a missing admin dir or commondir/gitdir is
// accepted (returning ""), but whatever exists is still checked.
func checkAdmin(path, gitDir string, strict bool) (string, error) {
	gitFile := filepath.Join(path, ".git")
	if _, err := checkRegularFile(gitFile, true); err != nil {
		return "", err
	}
	admin, err := hostgit.ReadGitFile(gitFile)
	if err != nil {
		return "", err
	}
	worktrees := filepath.Join(gitDir, "worktrees")
	if filepath.Dir(admin) != worktrees {
		return "", fmt.Errorf("%s points to %s, not directly under %s", gitFile, admin, worktrees)
	}
	fi, err := os.Lstat(admin)
	if errors.Is(err, fs.ErrNotExist) && !strict {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("worktree admin dir: %w", err)
	}
	if !fi.IsDir() || fspath.Real(admin) != admin {
		return "", fmt.Errorf("worktree admin dir %s is not a directory, or is or lies under a symlink", admin)
	}
	for _, name := range []string{"commondir", "gitdir"} {
		if _, err := checkRegularFile(filepath.Join(admin, name), strict); err != nil {
			return "", fmt.Errorf("worktree admin file %s: %w", name, err)
		}
	}
	if _, err := checkRegularFile(filepath.Join(admin, "config.worktree"), false); err != nil {
		return "", fmt.Errorf("worktree admin file config.worktree: %w", err)
	}
	return admin, nil
}

// refuseSymlinks refuses any symlink in the tree at dir, which may be
// missing. Nothing is followed.
func refuseSymlinks(dir string) error {
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; agent-sandbox refuses it", p)
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// checkRegularFile reports whether path exists, refusing anything but a
// regular non-symlink file. With mustExist a missing path is refused too.
func checkRegularFile(path string, mustExist bool) (bool, error) {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !mustExist:
		return false, nil
	case err != nil:
		return false, err
	case !fi.Mode().IsRegular():
		return false, fmt.Errorf("%s is not a regular file (a symlink or other file type); agent-sandbox refuses it", path)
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
