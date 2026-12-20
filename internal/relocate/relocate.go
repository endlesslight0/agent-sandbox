// Package relocate clones a project that sits on a case-insensitive volume
// into the case-sensitive projects directory, so agent-sandbox can run it
// with full protection (spec 12.6, "Clone offer"). The original is never
// changed.
package relocate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/hostgit"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/trust"
	"k8c.io/agent-sandbox/internal/volstore"
)

// agentSandboxDir is the project config directory. An untracked copy is
// carried into the clone, so the project keeps its config.
const agentSandboxDir = trust.DirName

// Plan is a prepared clone of Src into Dst.
type Plan struct {
	Src, Dst string
	// Existing means Dst is already a clone of Src's repository.
	Existing bool
	// LeftBehind lists what a new clone does not carry over: uncommitted,
	// untracked and ignored files (except an untracked .agent-sandbox/,
	// which Clone copies), stash entries and linked worktrees. It is not
	// computed for an Existing plan.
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
		if p.Stale, err = existingClone(ctx, src, roots, p.Dst); err != nil {
			return Plan{}, err
		}
		p.Existing = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Plan{}, err
	}

	if !p.Existing {
		// Shown only before a new clone; git status --ignored walks the
		// whole tree, which an existing clone's run should not pay for.
		if p.LeftBehind, err = leftBehind(ctx, src); err != nil {
			return Plan{}, err
		}
	}
	return p, nil
}

// existingClone checks that dst is a clone of the repository whose root
// commits are roots (src's) and the top of its own work tree, and returns a
// description of how its HEAD differs from src's ("" when it does not).
func existingClone(ctx context.Context, src string, roots []string, dst string) (string, error) {
	dstRoots, err := rootCommits(ctx, dst)
	if err != nil || !slices.ContainsFunc(dstRoots, func(r string) bool { return slices.Contains(roots, r) }) {
		return "", fmt.Errorf("%s already exists and is not a clone of %s; move it away or set projects_dir to another directory", dst, src)
	}
	if top, err := gitOut(ctx, dst, "rev-parse", "--show-toplevel"); err != nil || !samePath(top, dst) {
		return "", fmt.Errorf("%s already exists and is not a clone of %s", dst, src)
	}
	srcHead, err := gitOut(ctx, src, "rev-parse", "--short", "HEAD")
	if err != nil {
		return "", err
	}
	dstHead, err := gitOut(ctx, dst, "rev-parse", "--short", "HEAD")
	if err != nil {
		return "", err
	}
	if srcHead != dstHead {
		return fmt.Sprintf("the clone is at %s, the project at %s", dstHead, srcHead), nil
	}
	return "", nil
}

// Clone clones Src to Dst, points Dst's origin at Src's origin (when Src has
// one) and copies an untracked Src/.agent-sandbox/ into Dst. It does nothing
// for an Existing plan.
//
// The clone is built in a temporary directory next to Dst and renamed into
// place only when complete, so a failed clone (a refused .agent-sandbox
// entry, a full disk) leaves nothing a later run would take for an existing
// clone. When another run of the same project completed the same clone
// first, Clone uses it if it is at the source's HEAD.
func (p Plan) Clone(ctx context.Context) error {
	if p.Existing {
		return nil
	}
	// The removal of a failed clone is no-follow from /, so the temporary
	// directory is named by the resolved projects directory.
	parent, err := filepath.EvalSymlinks(filepath.Dir(p.Dst))
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, "."+filepath.Base(p.Dst)+".asb-clone-")
	if err != nil {
		return err
	}
	placed := false
	defer func() {
		if !placed {
			_ = volstore.RemoveTree(tmp)
		}
	}()
	if err := p.build(ctx, tmp); err != nil {
		return err
	}
	if beforeRenameHook != nil {
		beforeRenameHook()
	}
	// os.Rename refuses an existing directory at Dst (EEXIST), and rename(2)
	// a non-empty one (ENOTEMPTY).
	if err := os.Rename(tmp, p.Dst); err != nil {
		if !errors.Is(err, fs.ErrExist) && !errors.Is(err, syscall.ENOTEMPTY) {
			return err
		}
		roots, rerr := rootCommits(ctx, p.Src)
		if rerr == nil {
			if stale, rerr := existingClone(ctx, p.Src, roots, p.Dst); rerr == nil && stale == "" {
				return nil // another run of this project cloned it meanwhile
			}
		}
		return fmt.Errorf("%s was created by something else while cloning; run agent-sandbox again", p.Dst)
	}
	placed = true
	return nil
}

// build makes the complete clone in dir. The checkout runs every filter
// driver disabled: the source is not trusted yet, and its committed
// .gitattributes select drivers from the user's global or included config
// (including one included only for repositories under projects_dir, so the
// overrides are computed inside the new clone). Files a driver would have
// smudged (Git LFS objects, for example) are checked out as committed.
func (p Plan) build(ctx context.Context, dir string) error {
	if _, err := gitOut(ctx, filepath.Dir(dir), "clone", "--quiet", "--no-checkout", "--", p.Src, dir); err != nil {
		return err
	}
	if _, err := (hostgit.Runner{}).RunWithoutFilters(ctx, dir, "reset", "--quiet", "--hard", "HEAD"); err != nil {
		return fmt.Errorf("git checkout: %w", err)
	}
	if url, err := gitOut(ctx, p.Src, "remote", "get-url", "origin"); err == nil && url != "" {
		if _, err := gitOut(ctx, dir, "remote", "set-url", "origin", url); err != nil {
			return err
		}
	}
	src := filepath.Join(p.Src, agentSandboxDir)
	dst := filepath.Join(dir, agentSandboxDir)
	if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if _, err := os.Lstat(dst); err == nil {
		return nil // tracked: the clone has the committed version
	}
	return copyTree(src, dst)
}

// maxListed is how many entries of each kind leftBehind lists; the rest are
// counted. The source is agent-writable, so the list must stay bounded.
const maxListed = 10

func leftBehind(ctx context.Context, src string) ([]string, error) {
	var out []string
	// This runs before the trust check, so status must execute nothing the
	// repository configures: filter drivers are disabled, and dirty
	// submodules are not inspected (that runs git, with the submodule's own
	// config, inside each one); a submodule at another commit is still listed.
	// Clone copies .agent-sandbox whole (untracked and ignored files alike)
	// exactly when HEAD tracks nothing in it; a tracked one comes from the
	// clone, and none of its other files are carried over.
	tracked, err := gitOut(ctx, src, "ls-tree", "-r", "--name-only", "HEAD", "--", agentSandboxDir)
	if err != nil {
		return nil, err
	}
	kinds := []string{"uncommitted", "untracked", "ignored"}
	listed := map[string][]string{}
	count := map[string]int{}
	// The status is streamed: the tree is agent-writable, so its size is
	// not bounded.
	lines := &lineWriter{fn: func(line string) {
		if len(line) < 4 {
			return
		}
		path := strings.TrimSuffix(line[3:], "/")
		if tracked == "" && (path == agentSandboxDir || strings.HasPrefix(path, agentSandboxDir+"/")) {
			return
		}
		kind := kinds[0]
		switch {
		case strings.HasPrefix(line, "??"):
			kind = kinds[1]
		case strings.HasPrefix(line, "!!"):
			kind = kinds[2]
		}
		count[kind]++
		if count[kind] <= maxListed {
			listed[kind] = append(listed[kind], kind+": "+line[3:])
		}
	}}
	if err := (hostgit.Runner{}).StreamWithoutFilters(ctx, src, lines, "status", "--porcelain=v1", "--ignored", "--ignore-submodules=dirty"); err != nil {
		return nil, fmt.Errorf("git status: %w", err)
	}
	lines.flush()
	for _, kind := range kinds {
		out = append(out, listed[kind]...)
		if n := count[kind] - maxListed; n > 0 {
			out = append(out, fmt.Sprintf("... and %d more %s entries", n, kind))
		}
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

// lineWriter calls fn for each newline-terminated line written to it,
// holding at most one line (git quotes unusual paths, so a line is bounded
// by the path length) plus a cap, beyond which a line is cut.
type lineWriter struct {
	fn  func(string)
	buf []byte
}

const maxLine = 64 << 10

func (w *lineWriter) Write(b []byte) (int, error) {
	n := len(b)
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			w.buf = append(w.buf, b[:min(len(b), max(0, maxLine-len(w.buf)))]...)
			break
		}
		w.buf = append(w.buf, b[:min(i, max(0, maxLine-len(w.buf)))]...)
		w.fn(string(w.buf))
		w.buf = w.buf[:0]
		b = b[i+1:]
	}
	return n, nil
}

func (w *lineWriter) flush() {
	if len(w.buf) > 0 {
		w.fn(string(w.buf))
		w.buf = w.buf[:0]
	}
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
//
// .agent-sandbox is on the deny list and another host-side writer may change
// it while it is copied, so the walk is fd-relative and never follows a
// symlink (AGENTS.md): every directory is opened no-follow from its pinned
// parent, every file is opened no-follow and copied from that descriptor with
// the mode fstat reports for it, and an entry swapped for a symlink or
// special file after its kind was checked is refused.
func copyTree(src, dst string) error {
	root, err := hostfs.OpenDirTrusted(src)
	if err != nil {
		return fmt.Errorf("%s: %w; %s may contain only files and directories", src, err, agentSandboxDir)
	}
	defer func() { _ = root.Close() }()
	type dirMode struct {
		path string
		mode fs.FileMode
	}
	var dirs []dirMode
	var walk func(d *hostfs.Dir, target string) error
	walk = func(d *hostfs.Dir, target string) error {
		var st unix.Stat_t
		if err := unix.Fstat(int(d.Fd()), &st); err != nil {
			return &os.PathError{Op: "fstat", Path: d.Path(), Err: err}
		}
		if err := os.MkdirAll(target, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(target, 0o700); err != nil {
			return err
		}
		dirs = append(dirs, dirMode{target, copyMode(uint32(st.Mode))})
		names, err := d.Names()
		if err != nil {
			return err
		}
		for _, name := range names {
			path := filepath.Join(d.Path(), name)
			kind, err := d.Stat(name)
			if err != nil {
				return err
			}
			if copyTreeHook != nil {
				copyTreeHook(path)
			}
			switch kind {
			case hostfs.KindDir:
				child, err := d.OpenDir(name)
				if err != nil {
					return fmt.Errorf("%s changed while copying: %w", path, err)
				}
				err = walk(child, filepath.Join(target, name))
				_ = child.Close()
				if err != nil {
					return err
				}
			case hostfs.KindFile:
				if err := copyFile(d, name, path, filepath.Join(target, name)); err != nil {
					return err
				}
			default:
				return fmt.Errorf("%s is a symlink or special file; %s may contain only files and directories", path, agentSandboxDir)
			}
		}
		return nil
	}
	if err := walk(root, dst); err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i].path, dirs[i].mode); err != nil {
			return err
		}
	}
	return nil
}

// copyTreeHook, when set by a test, runs after an entry's kind was checked
// and before it is opened: the window a concurrent swap would use.
var copyTreeHook func(path string)

// beforeRenameHook, when set by a test, runs after the clone was built and
// before it is renamed into place: the window a concurrent run would use.
var beforeRenameHook func()

// copyFile copies the regular file name in d to target from one descriptor
// opened without following symlinks.
func copyFile(d *hostfs.Dir, name, path, target string) error {
	f, fi, err := d.OpenRegular(name)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("%s changed while copying (a symlink or special file now); %s may contain only files and directories", path, agentSandboxDir)
	}
	defer func() { _ = f.Close() }()
	// Streamed: .agent-sandbox is agent-writable in a project without one,
	// so a file's size is not bounded.
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, f); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(target, fi.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky))
}

// copyMode keeps the permission, setuid, setgid and sticky bits of a raw
// directory stat mode, which the tree hash covers (files use their fstat
// FileInfo).
func copyMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	if m&unix.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if m&unix.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if m&unix.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode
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
