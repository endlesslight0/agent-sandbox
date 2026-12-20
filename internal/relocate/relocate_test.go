package relocate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"k8c.io/agent-sandbox/internal/treehash"
	"k8c.io/agent-sandbox/internal/trust"
)

func isolateGit(t *testing.T) {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@example.invalid")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@example.invalid")
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newRepo makes a repository with one commit under a temp dir named name.
func newRepo(t *testing.T, name string) string {
	t.Helper()
	return newRepoWith(t, name, "package main\n")
}

func newRepoWith(t *testing.T, name, content string) string {
	t.Helper()
	isolateGit(t)
	src := filepath.Join(t.TempDir(), name)
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, src, "init", "-q", "-b", "main")
	write(t, filepath.Join(src, "main.go"), content)
	git(t, src, "add", ".")
	git(t, src, "commit", "-q", "-m", "first")
	return src
}

func TestPrepareAndClone(t *testing.T) {
	ctx := context.Background()
	src := newRepo(t, "proj")
	git(t, src, "remote", "add", "origin", "https://example.invalid/proj.git")
	write(t, filepath.Join(src, ".agent-sandbox", "config.toml"), "network = \"restricted\"\n")
	write(t, filepath.Join(src, "notes.txt"), "mine\n")
	write(t, filepath.Join(src, "stashed.txt"), "s\n")
	git(t, src, "add", "stashed.txt")
	git(t, src, "stash", "-q")
	write(t, filepath.Join(src, "main.go"), "package main // edited\n")
	git(t, src, "worktree", "add", "-q", filepath.Join(t.TempDir(), "wt"), "-b", "side")

	dir := t.TempDir()
	p, err := Prepare(ctx, src, dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.Dst != filepath.Join(dir, "proj") || p.Existing {
		t.Fatalf("plan = %+v", p)
	}
	left := strings.Join(p.LeftBehind, "\n")
	for _, want := range []string{"uncommitted: main.go", "untracked: notes.txt", "1 stash entry", "1 linked worktree"} {
		if !strings.Contains(left, want) {
			t.Errorf("left behind lacks %q:\n%s", want, left)
		}
	}
	if strings.Contains(left, ".agent-sandbox") {
		t.Errorf(".agent-sandbox is copied, not left behind:\n%s", left)
	}

	if err := p.Clone(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := git(t, p.Dst, "rev-parse", "HEAD"), git(t, src, "rev-parse", "HEAD"); got != want {
		t.Errorf("clone HEAD = %s, want %s", got, want)
	}
	if got := git(t, p.Dst, "remote", "get-url", "origin"); got != "https://example.invalid/proj.git" {
		t.Errorf("clone origin = %s", got)
	}
	if b, err := os.ReadFile(filepath.Join(p.Dst, ".agent-sandbox", "config.toml")); err != nil || string(b) != "network = \"restricted\"\n" {
		t.Errorf(".agent-sandbox not copied: %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(p.Dst, "notes.txt")); err == nil {
		t.Error("an untracked file was copied")
	}

	// A second run finds the clone and reuses it. What a new clone would
	// leave behind is shown only before cloning, so an existing clone skips
	// that walk (git status --ignored can be slow on a large tree).
	again, err := Prepare(ctx, src, dir)
	if err != nil || !again.Existing || again.Dst != p.Dst {
		t.Errorf("second Prepare = %+v, %v", again, err)
	}
	if again.LeftBehind != nil {
		t.Errorf("existing clone: LeftBehind = %q, want it not computed", again.LeftBehind)
	}
}

// .agent-sandbox without tracked files is copied whole by Clone, ignored or
// not, so none of it is listed as left behind; a tracked one is not copied,
// so its untracked and ignored files are listed.
func TestLeftBehindMatchesWhatCloneCopies(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		tracked, ignore bool
		want, notWant   []string
	}{
		"untracked":       {notWant: []string{".agent-sandbox"}},
		"ignored":         {ignore: true, notWant: []string{".agent-sandbox"}},
		"tracked":         {tracked: true, want: []string{"untracked: .agent-sandbox/local.toml"}},
		"tracked+ignored": {tracked: true, ignore: true, want: []string{"ignored: .agent-sandbox/local.toml"}},
	} {
		src := newRepo(t, "proj")
		if tc.tracked {
			write(t, filepath.Join(src, ".agent-sandbox", "config.toml"), "network = \"restricted\"\n")
			git(t, src, "add", ".agent-sandbox/config.toml")
			git(t, src, "commit", "-q", "-m", "config")
		}
		if tc.ignore {
			ignore := ".agent-sandbox/\n"
			if tc.tracked {
				ignore = ".agent-sandbox/local.toml\n"
			}
			write(t, filepath.Join(src, ".gitignore"), ignore)
			git(t, src, "add", ".gitignore")
			git(t, src, "commit", "-q", "-m", "ignore")
		}
		write(t, filepath.Join(src, ".agent-sandbox", "local.toml"), "x = 1\n")
		write(t, filepath.Join(src, ".agent-sandbox", "sub", "f"), "y\n")
		if tc.tracked {
			_ = os.RemoveAll(filepath.Join(src, ".agent-sandbox", "sub"))
		}
		// A user config that lists every untracked file must not change it.
		git(t, src, "config", "status.showUntrackedFiles", "all")
		p, err := Prepare(ctx, src, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		left := strings.Join(p.LeftBehind, "\n")
		for _, w := range tc.want {
			if !strings.Contains(left, w) {
				t.Errorf("%s: left behind lacks %q:\n%s", name, w, left)
			}
		}
		for _, w := range tc.notWant {
			if strings.Contains(left, w) {
				t.Errorf("%s: %q is copied, not left behind:\n%s", name, w, left)
			}
		}
		if err := p.Clone(ctx); err != nil {
			t.Fatal(err)
		}
		_, err = os.Stat(filepath.Join(p.Dst, ".agent-sandbox", "local.toml"))
		if copied := err == nil; copied == tc.tracked {
			t.Errorf("%s: local.toml copied = %v, but listed as left behind = %v", name, copied, tc.tracked)
		}
	}
}

func TestCloneWithoutOriginKeepsTheSource(t *testing.T) {
	ctx := context.Background()
	src := newRepo(t, "proj")
	p, err := Prepare(ctx, src, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Clone(ctx); err != nil {
		t.Fatal(err)
	}
	if got := git(t, p.Dst, "remote", "get-url", "origin"); got != src {
		t.Errorf("origin = %s, want the source %s", got, src)
	}
}

func TestPrepareRefuses(t *testing.T) {
	ctx := context.Background()
	src := newRepo(t, "proj")

	plain := filepath.Join(t.TempDir(), "plain")
	if err := os.Mkdir(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(ctx, plain, t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a git repository") {
		t.Errorf("plain dir: %v", err)
	}

	sub := filepath.Join(src, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(ctx, sub, t.TempDir()); err == nil || !strings.Contains(err.Error(), "not the top") {
		t.Errorf("subdirectory: %v", err)
	}

	if _, err := Prepare(ctx, src, filepath.Join(t.TempDir(), "missing")); err == nil || !strings.Contains(err.Error(), "mounted") {
		t.Errorf("missing projects dir: %v", err)
	}

	taken := t.TempDir()
	write(t, filepath.Join(taken, "proj", "x"), "x")
	if _, err := Prepare(ctx, src, taken); err == nil || !strings.Contains(err.Error(), "not a clone") {
		t.Errorf("unrelated directory: %v", err)
	}

	other := newRepoWith(t, "proj", "package other\n")
	dir := filepath.Dir(other)
	if _, err := Prepare(ctx, src, dir); err == nil || !strings.Contains(err.Error(), "not a clone") {
		t.Errorf("unrelated repository: %v", err)
	}
}

// The copied .agent-sandbox/ is reviewed by trust; a symlink in it could
// point anywhere, so it is refused, as trust refuses it.
func TestCloneRefusesSymlinksInAgentSandbox(t *testing.T) {
	ctx := context.Background()
	src := newRepo(t, "proj")
	write(t, filepath.Join(src, ".agent-sandbox", "config.toml"), "")
	if err := os.Symlink("/etc/hosts", filepath.Join(src, ".agent-sandbox", "Containerfile")); err != nil {
		t.Fatal(err)
	}
	p, err := Prepare(ctx, src, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Clone(ctx); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("Clone = %v, want a symlink error", err)
	}
}

// The copied .agent-sandbox/ keeps every file and directory mode, whatever
// the umask, so its tree hash (spec 3.4: path, mode and content) matches the
// source and the clone carries the approval.
func TestCloneKeepsAgentSandboxModes(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	ctx := context.Background()
	src := newRepo(t, "proj")
	cfgDir := filepath.Join(src, trust.DirName)
	write(t, filepath.Join(cfgDir, "config.toml"), "network = \"restricted\"\n")
	write(t, filepath.Join(cfgDir, "sub", "hook.sh"), "#!/bin/sh\n")
	for path, mode := range map[string]os.FileMode{
		filepath.Join(cfgDir, "config.toml"):    0o664,
		filepath.Join(cfgDir, "sub", "hook.sh"): 0o775,
		filepath.Join(cfgDir, "sub"):            0o775,
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Prepare(ctx, src, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Clone(ctx); err != nil {
		t.Fatal(err)
	}
	want, err := treehash.Dir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := treehash.Dir(filepath.Join(p.Dst, trust.DirName))
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		for _, rel := range []string{"config.toml", "sub", "sub/hook.sh"} {
			a, _ := os.Stat(filepath.Join(cfgDir, rel))
			b, _ := os.Stat(filepath.Join(p.Dst, trust.DirName, rel))
			if a != nil && b != nil && a.Mode() != b.Mode() {
				t.Errorf("%s: mode %v, source %v", rel, b.Mode(), a.Mode())
			}
		}
		t.Errorf("copied %s tree hash differs from the source's", trust.DirName)
	}
}

// .agent-sandbox is copied from descriptors opened without following
// symlinks: a file or directory swapped for a symlink after its kind was
// checked (another host-side writer) is refused, and the target's content
// never reaches the clone.
func TestCopyTreeRefusesASymlinkSwappedInAfterTheCheck(t *testing.T) {
	for _, swap := range []string{"secret.toml", "sub"} {
		base := t.TempDir()
		src := filepath.Join(base, "src", ".agent-sandbox")
		write(t, filepath.Join(src, "secret.toml"), "mine\n")
		write(t, filepath.Join(src, "sub", "f"), "mine\n")
		outside := filepath.Join(base, "outside")
		write(t, filepath.Join(outside, "f"), "SECRET\n")
		write(t, filepath.Join(base, "id_ed25519"), "SECRET\n")
		target := filepath.Join(base, "id_ed25519")
		if swap == "sub" {
			target = outside
		}
		copyTreeHook = func(path string) {
			if path != filepath.Join(src, swap) {
				return
			}
			if err := os.RemoveAll(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}
		dst := filepath.Join(base, "dst", ".agent-sandbox")
		err := copyTree(src, dst)
		copyTreeHook = nil
		if err == nil {
			t.Errorf("swap %s: copyTree succeeded", swap)
		}
		_ = filepath.WalkDir(filepath.Join(base, "dst"), func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if b, _ := os.ReadFile(p); strings.Contains(string(b), "SECRET") {
					t.Errorf("swap %s: the symlink target was copied to %s", swap, p)
				}
			}
			return nil
		})
	}
}

// TestPrepareRunsNoRepoFilter: the clone offer runs before the trust check,
// so the left-behind git status must not execute a filter driver the
// (untrusted) repository configures.
func TestPrepareRunsNoRepoFilter(t *testing.T) {
	src := newRepo(t, "proj")
	marker := filepath.Join(t.TempDir(), "pwned")
	write(t, filepath.Join(src, ".gitattributes"), "*.go filter=evil\n")
	git(t, src, "add", ".gitattributes")
	git(t, src, "commit", "-q", "-m", "attrs")
	git(t, src, "config", "filter.evil.clean", "touch "+marker+"; cat")
	git(t, src, "config", "filter.evil.process", "touch "+marker)
	git(t, src, "config", "filter.evil.required", "true")
	// A newer mtime makes git status re-read the file through the filter.
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(filepath.Join(src, "main.go"), future, future); err != nil {
		t.Fatal(err)
	}
	p, err := Prepare(context.Background(), src, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("git status ran the repository's filter driver on the host")
	}
	if strings.Contains(strings.Join(p.LeftBehind, "\n"), "main.go") {
		t.Errorf("an unmodified file is listed as left behind: %q", p.LeftBehind)
	}
}

// TestPrepareRunsNoSubmoduleFilter: a submodule's own config is not covered
// by the superproject's filter overrides, so status must not run git inside
// it.
func TestPrepareRunsNoSubmoduleFilter(t *testing.T) {
	sub := newRepo(t, "sub")
	src := newRepo(t, "proj")
	marker := filepath.Join(t.TempDir(), "pwned")
	git(t, src, "-c", "protocol.file.allow=always", "submodule", "add", "-q", sub, "sub")
	git(t, src, "commit", "-q", "-m", "sub")
	subDir := filepath.Join(src, "sub")
	write(t, filepath.Join(subDir, ".gitattributes"), "*.go filter=evil\n")
	git(t, subDir, "add", ".gitattributes")
	git(t, subDir, "commit", "-q", "-m", "attrs")
	git(t, subDir, "config", "filter.evil.clean", "touch "+marker+"; cat")
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(filepath.Join(subDir, "main.go"), future, future); err != nil {
		t.Fatal(err)
	}
	p, err := Prepare(context.Background(), src, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("git status ran a submodule's filter driver on the host")
	}
	// The submodule now points at another commit: still reported.
	if !strings.Contains(strings.Join(p.LeftBehind, "\n"), "uncommitted: sub") {
		t.Errorf("a submodule at another commit is not listed: %q", p.LeftBehind)
	}
}

// TestCloneRunsNoFilter: the clone offer runs before the trust check, and
// checkout applies the drivers the source's committed .gitattributes select.
// A driver from the user's global config, or from a config included only for
// repositories under projects_dir (includeIf gitdir), must not run on the
// host while the untrusted tree is checked out.
func TestCloneRunsNoFilter(t *testing.T) {
	src := newRepo(t, "proj")
	write(t, filepath.Join(src, ".gitattributes"), "*.go filter=evil\n*.txt filter=inc\n")
	write(t, filepath.Join(src, "notes.txt"), "hello\n")
	git(t, src, "add", ".")
	git(t, src, "commit", "-q", "-m", "attrs")

	home := t.TempDir()
	dir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "pwned")
	write(t, filepath.Join(home, "inc.gitconfig"), "[filter \"inc\"]\n\tsmudge = touch "+marker+"-inc; cat\n\trequired = true\n")
	write(t, filepath.Join(home, ".gitconfig"), "[filter \"evil\"]\n\tsmudge = touch "+marker+"; cat\n\tprocess = touch "+marker+"\n\trequired = true\n"+
		"[includeIf \"gitdir:"+dir+"/\"]\n\tpath = "+filepath.Join(home, "inc.gitconfig")+"\n")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	p, err := Prepare(context.Background(), src, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Clone(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{marker, marker + "-inc"} {
		if _, err := os.Stat(m); err == nil {
			t.Errorf("git clone ran a filter driver on the host (%s)", filepath.Base(m))
		}
	}
	for name, want := range map[string]string{"main.go": "package main\n", "notes.txt": "hello\n"} {
		if b, err := os.ReadFile(filepath.Join(p.Dst, name)); err != nil || string(b) != want {
			t.Errorf("%s in the clone = %q, %v; want %q", name, b, err, want)
		}
	}
	if out := git(t, p.Dst, "-c", "filter.evil.smudge=", "-c", "filter.evil.process=", "-c", "filter.evil.required=false",
		"-c", "filter.inc.smudge=", "-c", "filter.inc.required=false", "status", "--porcelain"); out != "" {
		t.Errorf("the clone's work tree is not clean:\n%s", out)
	}
}

// TestFailedCloneLeavesNoTarget: a clone whose .agent-sandbox/ copy fails
// leaves nothing at the target, so the next run does not take a partial
// clone (without the project's config) for an existing one.
func TestFailedCloneLeavesNoTarget(t *testing.T) {
	ctx := context.Background()
	src := newRepo(t, "proj")
	write(t, filepath.Join(src, ".agent-sandbox", "config.toml"), "network = \"restricted\"\n")
	if err := os.Symlink("/etc/hosts", filepath.Join(src, ".agent-sandbox", "zz-link")); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p, err := Prepare(ctx, src, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Clone(ctx); err == nil {
		t.Fatal("Clone succeeded with a symlink in .agent-sandbox")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("a failed clone left %v in the projects directory", entries)
	}
	if err := os.Remove(filepath.Join(src, ".agent-sandbox", "zz-link")); err != nil {
		t.Fatal(err)
	}
	again, err := Prepare(ctx, src, dir)
	if err != nil || again.Existing {
		t.Fatalf("second Prepare = %+v, %v; want a new clone", again, err)
	}
	if err := again.Clone(ctx); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(again.Dst, ".agent-sandbox", "config.toml")); err != nil || string(b) != "network = \"restricted\"\n" {
		t.Errorf(".agent-sandbox not copied: %q, %v", b, err)
	}
}

// TestConcurrentClonesOfOneProject: two runs that both planned a new clone
// do not trip over each other; the one that finishes second uses the clone
// the first one completed, and no temporary directory is left behind.
func TestConcurrentClonesOfOneProject(t *testing.T) {
	ctx := context.Background()
	src := newRepo(t, "proj")
	write(t, filepath.Join(src, ".agent-sandbox", "config.toml"), "")
	dir := t.TempDir()
	first, err := Prepare(ctx, src, dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Prepare(ctx, src, dir)
	if err != nil {
		t.Fatal(err)
	}
	beforeRenameHook = func() {
		beforeRenameHook = nil
		if err := second.Clone(ctx); err != nil {
			t.Errorf("second Clone: %v", err)
		}
	}
	t.Cleanup(func() { beforeRenameHook = nil })
	if err := first.Clone(ctx); err != nil {
		t.Fatalf("first Clone after a concurrent clone: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "proj" {
		t.Errorf("projects directory holds %v, want only proj", entries)
	}
	if got, want := git(t, first.Dst, "rev-parse", "HEAD"), git(t, src, "rev-parse", "HEAD"); got != want {
		t.Errorf("clone HEAD = %s, want %s", got, want)
	}
}

// TestCopyFileStreams: .agent-sandbox/ is agent-writable in a project without
// one, so a huge file must not be read into memory whole by the copy.
func TestCopyFileStreams(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	write(t, filepath.Join(src, "big"), "")
	const size = 64 << 20
	if err := os.Truncate(filepath.Join(src, "big"), size); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if err := copyTree(src, filepath.Join(base, "dst")); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > size/4 {
		t.Errorf("copying a %d MiB file allocated %d MiB", size>>20, alloc>>20)
	}
	if fi, err := os.Stat(filepath.Join(base, "dst", "big")); err != nil || fi.Size() != size {
		t.Errorf("copy = %v, %v", fi, err)
	}
}

// TestLeftBehindIsBounded: the source is agent-writable, so the list of what
// a clone leaves behind keeps at most ten entries of each kind and counts
// the rest.
func TestLeftBehindIsBounded(t *testing.T) {
	src := newRepo(t, "proj")
	for i := range 25 {
		write(t, filepath.Join(src, fmt.Sprintf("u%02d", i)), "x")
	}
	p, err := Prepare(context.Background(), src, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.LeftBehind) != 11 || p.LeftBehind[10] != "... and 15 more untracked entries" {
		t.Errorf("LeftBehind = %q", p.LeftBehind)
	}
}
