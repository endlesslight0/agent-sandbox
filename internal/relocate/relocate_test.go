package relocate

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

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

	// A second run finds the clone and reuses it.
	again, err := Prepare(ctx, src, dir)
	if err != nil || !again.Existing || again.Dst != p.Dst {
		t.Errorf("second Prepare = %+v, %v", again, err)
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
