package hostgit

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"k8c.io/agent-sandbox/internal/fspath"
)

// GitDirs returns the repository's git dir and common dir for a worktree
// root whose .git is a directory or a "gitdir:" file. ok is false when
// root has no .git.
func GitDirs(root string) (gitDir, commonDir string, ok bool, err error) {
	dotgit := filepath.Join(root, ".git")
	fi, err := os.Lstat(dotgit)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	switch {
	case fi.IsDir():
		return dotgit, dotgit, true, nil
	case fi.Mode().IsRegular():
		gitDir, err = ReadGitFile(dotgit)
		if err != nil {
			return "", "", false, err
		}
	default:
		return "", "", false, fmt.Errorf("%s is neither a directory nor a regular file", dotgit)
	}
	commonDir = gitDir
	if b, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		cd := strings.TrimSpace(string(b))
		if !filepath.IsAbs(cd) {
			cd = filepath.Join(gitDir, cd)
		}
		commonDir = filepath.Clean(cd)
	}
	return gitDir, commonDir, true, nil
}

// ReadGitFile parses a .git file ("gitdir: <path>") and returns the
// absolute git dir it points to.
func ReadGitFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	line, _, _ := bytes.Cut(b, []byte("\n"))
	dir, ok := strings.CutPrefix(strings.TrimSpace(string(line)), "gitdir:")
	if !ok {
		return "", fmt.Errorf("%s: not a gitdir file", path)
	}
	dir = strings.TrimSpace(dir)
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(filepath.Dir(path), dir)
	}
	return filepath.Clean(dir), nil
}

// Env locates the config files outside the repository.
type Env struct {
	Home       string
	ConfigHome string // XDG config base
}

// RepoConfig parses the config git would use in root: system, global
// (XDG and ~/.gitconfig) and the repository's own, with includes.
func RepoConfig(root string, env Env) (Config, error) {
	files := []string{"/etc/gitconfig", filepath.Join(env.ConfigHome, "git", "config"), filepath.Join(env.Home, ".gitconfig")}
	_, commonDir, ok, err := GitDirs(root)
	if err != nil {
		return Config{}, err
	}
	if ok {
		files = append(files, filepath.Join(commonDir, "config"))
	}
	return ParseFiles(env.Home, files...)
}

// HooksPathsInside returns every core.hooksPath value, from any config
// level, that points inside root, as root-relative paths. Git resolves a
// relative hooksPath against the worktree root. Over-approximating (all
// levels, not just the effective one) is deliberate. A value that reaches
// root only through a symlink (a symlinked home, or an absolute path via a
// link) counts too; see insideRel, which also refuses a value it cannot
// protect.
func HooksPathsInside(cfg Config, root, home string) ([]string, error) {
	root = fspath.Canonical(fspath.Real(root))
	home = fspath.Canonical(fspath.Real(home))
	var out []string
	for _, v := range cfg.All("core.hooksPath") {
		p := v
		// Joined without filepath.Join, which would clean away a `..`
		// that the kernel resolves against a symlink (see insideRel).
		switch {
		case p == "":
			continue
		case strings.HasPrefix(p, "~/"):
			p = home + "/" + p[2:]
		case !filepath.IsAbs(p):
			p = root + "/" + p
		}
		rel, ok, err := insideRel(root, canonicalAliasPrefix(p))
		if err != nil {
			return nil, fmt.Errorf("core.hooksPath %q: %w", v, err)
		}
		if ok {
			out = append(out, rel)
		}
	}
	return out, nil
}

// IncludesInside returns every include target, from any config level, that
// lies inside root, as root-relative paths. Host git reads these files, so
// an agent that could write one could set core.fsmonitor, core.pager or an
// alias that runs on the host. A target outside root that reaches it
// through a symlink is returned from where it enters root; see insideRel,
// which also refuses a target it cannot protect.
func IncludesInside(cfg Config, root string) ([]string, error) {
	root = fspath.Canonical(fspath.Real(root))
	var out []string
	for _, p := range cfg.Includes() {
		rel, ok, err := insideRel(root, canonicalAliasPrefix(p))
		if err != nil {
			return nil, fmt.Errorf("git config include %q: %w", p, err)
		}
		if ok {
			out = append(out, rel)
		}
	}
	return out, nil
}

// canonicalAliasPrefix resolves the on-disk case and macOS firmlink spelling
// of p's components before the first `..`, leaving any `..` and the rest of
// the path as written so insideRel can still resolve them kernel-style and
// refuse an unsafe `..`. Paths without `..` are canonicalized whole.
func canonicalAliasPrefix(p string) string {
	comps := splitPath(p)
	for i, comp := range comps {
		if comp != ".." {
			continue
		}
		if i == 0 {
			return p
		}
		prefix := "/" + strings.Join(comps[:i], "/")
		if c := fspath.Canonical(prefix); c != prefix {
			rest := strings.Join(comps[i:], "/")
			if c == "/" {
				return "/" + rest
			}
			return c + "/" + rest
		}
		return p
	}
	return fspath.Canonical(p)
}

// insideRel returns the absolute path p relative to root (a real path) when
// p lies strictly inside root, walking it the way the kernel does (see
// followIntoRoot). p must not be cleaned beforehand: `tools/../hooks` is not
// `hooks` once the agent replaces tools with a symlink. An in-tree symlink
// on the way (`tools/hooks` with `tools -> /elsewhere`) comes back as
// written so the caller refuses it, because the agent can retarget that
// symlink; resolving it would drop the path silently.
func insideRel(root, p string) (string, bool, error) {
	p, ok, err := followIntoRoot(root, p)
	if err != nil || !ok || p == root || !fspath.Within(p, root) {
		return "", false, err
	}
	rel, err := filepath.Rel(root, p)
	return rel, err == nil, nil
}

// maxSymlinkHops bounds followIntoRoot, like the kernel's ELOOP limit.
const maxSymlinkHops = 40

// followIntoRoot walks the absolute path p one component at a time, the way
// the kernel does. Outside root it follows each symlink, so
// `/home/u/proj/tools/hooks` with `/home -> /var/home` comes back as
// `/var/home/u/proj/tools/hooks`, as does a path through an outside link
// that points at `tools`. Inside root it follows nothing: the components are
// kept as written, so an in-tree symlink stays visible to the caller. A `..`
// inside root is resolved only where the agent cannot redirect it: at root
// itself (root is real, its parent outside), and right after root/.git, a
// real directory that is always overlaid read-only and is a mount point in
// the sandbox (spec 5.2). Any other `..` below root is refused: the agent
// could replace the component before it with a symlink, and host git would
// follow it to a path nobody protects. A missing component is kept as is.
// A symlink loop reports p as not inside: host git cannot follow it either.
func followIntoRoot(root, p string) (string, bool, error) {
	cur := "/"
	rest := splitPath(p)
	for hops := 0; len(rest) > 0; {
		comp := rest[0]
		rest = rest[1:]
		if comp == "." {
			continue
		}
		if fspath.Within(cur, root) {
			// Inside root: lexical, nothing is followed.
			if comp != ".." {
				cur = filepath.Join(cur, comp)
				continue
			}
			if cur == root || (cur == filepath.Join(root, ".git") && isRealDir(cur)) {
				cur = filepath.Dir(cur)
				continue
			}
			return "", false, fmt.Errorf("%s has a `..` after %s, inside the project %s; the agent could replace %s with a symlink, so agent-sandbox cannot protect the path read-only", p, cur, root, cur)
		}
		if comp == ".." {
			// cur has no symlinks, so its lexical parent is the real one.
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, comp)
		fi, err := os.Lstat(next)
		if err != nil || fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		hops++
		if hops > maxSymlinkHops {
			return "", false, nil
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", false, fmt.Errorf("resolving %s: %w", p, err)
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		rest = append(splitPath(target), rest...)
	}
	return cur, true, nil
}

// isRealDir reports whether p is a directory and not a symlink.
func isRealDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

// splitPath returns the non-empty components of p, uncleaned: `..` after a
// symlink must be resolved against the link's target, not lexically.
func splitPath(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == filepath.Separator })
}
