package worktree

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/hostgit"
)

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRepo(t *testing.T, initArgs ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	gitCmd(t, root, append([]string{"init", "-q", "-b", "main"}, initArgs...)...)
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, root, "add", ".")
	gitCmd(t, root, "commit", "-q", "-m", "init")
	return root
}

func input(t *testing.T, root string) Input {
	t.Helper()
	data, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return Input{Root: root, Name: "default", Dir: filepath.Join(ProjectsDir(data), "p-1"), Home: t.TempDir(), Log: &bytes.Buffer{}}
}

func TestEnsureCreatesAndResumes(t *testing.T) {
	root := newRepo(t)
	if err := os.RemoveAll(filepath.Join(root, ".git", "objects", "info")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env.local"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := input(t, root)
	in.Copy = []string{".env.local", "missing"}

	w, err := Ensure(context.Background(), hostgit.Runner{}, in)
	if err != nil {
		t.Fatal(err)
	}
	if !w.Created || w.Path != filepath.Join(in.Dir, "default") || w.Branch != "asb/default" {
		t.Errorf("worktree = %+v", w)
	}
	if got := gitCmd(t, w.Path, "rev-parse", "--abbrev-ref", "HEAD"); got != "asb/default" {
		t.Errorf("branch = %q", got)
	}
	if w.AdminDir != filepath.Join(root, ".git", "worktrees", "default") {
		t.Errorf("AdminDir = %q", w.AdminDir)
	}
	for _, d := range []string{"refs/heads/asb", "logs/refs/heads/asb", "objects/pack", "objects/info"} {
		if fi, err := os.Stat(filepath.Join(root, ".git", d)); err != nil || !fi.IsDir() {
			t.Errorf("%s not prepared: %v", d, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(w.Path, ".env.local")); string(b) != "SECRET=1\n" {
		t.Errorf("worktree_copy: %q", b)
	}
	if !strings.Contains(in.Log.(*bytes.Buffer).String(), "missing: not found") {
		t.Errorf("no warning for a missing worktree_copy entry: %q", in.Log)
	}

	// A commit on the branch survives; the next Ensure resumes.
	gitCmd(t, w.Path, "commit", "-q", "--allow-empty", "-m", "agent work")
	w2, err := Ensure(context.Background(), hostgit.Runner{}, in)
	if err != nil || w2.Created || w2.Path != w.Path {
		t.Fatalf("resume: %+v, %v", w2, err)
	}
	if got := gitCmd(t, root, "log", "-1", "--format=%s", "asb/default"); got != "agent work" {
		t.Errorf("branch tip = %q", got)
	}
}

func TestEnsureReusesExistingBranch(t *testing.T) {
	root := newRepo(t)
	gitCmd(t, root, "branch", "asb/default")
	gitCmd(t, root, "commit", "-q", "--allow-empty", "-m", "main moves on")
	w, err := Ensure(context.Background(), hostgit.Runner{}, input(t, root))
	if err != nil {
		t.Fatal(err)
	}
	if got := gitCmd(t, w.Path, "log", "-1", "--format=%s"); got != "init" {
		t.Errorf("existing branch not checked out: tip %q", got)
	}
}

func TestEnsureMismatchDeletesNothing(t *testing.T) {
	root := newRepo(t)
	in := input(t, root)
	stray := filepath.Join(in.Dir, "default")
	if err := os.MkdirAll(stray, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stray, "keep"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(context.Background(), hostgit.Runner{}, in); err == nil || !strings.Contains(err.Error(), "git worktree prune") {
		t.Errorf("unregistered dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stray, "keep")); err != nil {
		t.Error("stray dir content deleted")
	}

	root2 := newRepo(t)
	in2 := input(t, root2)
	w, err := Ensure(context.Background(), hostgit.Runner{}, in2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(w.Path); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(context.Background(), hostgit.Runner{}, in2); err == nil || !strings.Contains(err.Error(), "directory is missing") {
		t.Errorf("registration without dir: %v", err)
	}
}

func TestEnsureRefusesReftableAndNonMain(t *testing.T) {
	root := newRepo(t, "--ref-format=reftable")
	if _, err := Ensure(context.Background(), hostgit.Runner{}, input(t, root)); err == nil || !strings.Contains(err.Error(), "reftable") {
		t.Errorf("reftable: %v", err)
	}
	if _, err := Ensure(context.Background(), hostgit.Runner{}, input(t, t.TempDir())); err == nil {
		t.Error("a directory without .git accepted")
	}
}

func TestEnsureWorktreeConfig(t *testing.T) {
	root := newRepo(t)
	gitCmd(t, root, "config", "extensions.worktreeConfig", "true")
	w, err := Ensure(context.Background(), hostgit.Runner{}, input(t, root))
	if err != nil {
		t.Fatal(err)
	}
	if !w.ConfigWorktree {
		t.Error("ConfigWorktree not set")
	}
	if _, err := os.Stat(filepath.Join(w.AdminDir, "config.worktree")); err != nil {
		t.Errorf("config.worktree not created: %v", err)
	}
}

func TestCopySkipsSymlinks(t *testing.T) {
	root := newRepo(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	in := input(t, root)
	in.Copy = []string{"linked", "linked/secret"}
	w, err := Ensure(context.Background(), hostgit.Runner{}, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"linked", "linked/secret"} {
		if _, err := os.Lstat(filepath.Join(w.Path, p)); err == nil && p == "linked/secret" {
			t.Errorf("%s copied through a symlink", p)
		}
	}
	if !strings.Contains(in.Log.(*bytes.Buffer).String(), "symlink") {
		t.Errorf("no symlink warning: %q", in.Log)
	}
}

// The agent commits symlinks on its asb/ branch; when the worktree is
// recreated from that branch, worktree_copy must not write through them.
func TestCopyRefusesSymlinksFromBranch(t *testing.T) {
	root := newRepo(t)
	outside := t.TempDir()
	victim := filepath.Join(outside, "bashrc")
	if err := os.WriteFile(victim, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Plant the symlinks on asb/default from a scratch worktree.
	scratch := filepath.Join(t.TempDir(), "scratch")
	gitCmd(t, root, "worktree", "add", "-q", "-b", "asb/default", scratch)
	if err := os.Symlink(victim, filepath.Join(scratch, ".env.local")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(scratch, "config")); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, scratch, "add", ".")
	gitCmd(t, scratch, "commit", "-q", "-m", "plant")
	gitCmd(t, root, "worktree", "remove", scratch)

	for name, content := range map[string]string{".env.local": "SECRET=1\n", "config/app.env": "X=1\n", "ok.env": "OK=1\n"} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	in := input(t, root)
	in.Copy = []string{".env.local", "config", "ok.env"}
	w, err := Ensure(context.Background(), hostgit.Runner{}, in)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "original\n" {
		t.Errorf("wrote through a file symlink: %q", b)
	}
	if _, err := os.Lstat(filepath.Join(outside, "app.env")); err == nil {
		t.Error("wrote through a directory symlink")
	}
	if b, err := os.ReadFile(filepath.Join(w.Path, "ok.env")); err != nil || string(b) != "OK=1\n" {
		t.Errorf("ordinary entry not copied: %q, %v", b, err)
	}
	if got := strings.Count(in.Log.(*bytes.Buffer).String(), "symlink or lies under one"); got != 2 {
		t.Errorf("want 2 refusals, log: %q", in.Log)
	}
}

// The admin dir is writable in the sandbox. A symlink planted there for
// commondir, gitdir or config.worktree must never be followed: host git
// reads these files, and a bind mount of one would expose its target.
func TestEnsureRefusesSymlinkAdminFiles(t *testing.T) {
	remove := func(t *testing.T, p string) {
		t.Helper()
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name           string
		worktreeConfig bool
		// plant returns the path to replace with a symlink, after removing
		// whatever is there.
		plant func(t *testing.T, w Worktree) string
	}{
		{name: "commondir", plant: func(t *testing.T, w Worktree) string {
			p := filepath.Join(w.AdminDir, "commondir")
			remove(t, p)
			return p
		}},
		{name: "gitdir", plant: func(t *testing.T, w Worktree) string {
			p := filepath.Join(w.AdminDir, "gitdir")
			remove(t, p)
			return p
		}},
		{name: "config.worktree without the extension", plant: func(t *testing.T, w Worktree) string {
			return filepath.Join(w.AdminDir, "config.worktree")
		}},
		{name: "config.worktree with the extension", worktreeConfig: true, plant: func(t *testing.T, w Worktree) string {
			p := filepath.Join(w.AdminDir, "config.worktree")
			remove(t, p)
			return p
		}},
		{name: "worktree .git file", plant: func(t *testing.T, w Worktree) string {
			p := filepath.Join(w.Path, ".git")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			// A symlink to an identical copy: only the file type is wrong.
			cp := filepath.Join(t.TempDir(), "gitfile")
			if err := os.WriteFile(cp, b, 0o644); err != nil {
				t.Fatal(err)
			}
			remove(t, p)
			if err := os.Symlink(cp, p); err != nil {
				t.Fatal(err)
			}
			return ""
		}},
		{name: "admin dir", plant: func(t *testing.T, w Worktree) string {
			moved := filepath.Join(t.TempDir(), "admin")
			if err := os.Rename(w.AdminDir, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, w.AdminDir); err != nil {
				t.Fatal(err)
			}
			return ""
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outside := filepath.Join(t.TempDir(), "secret")
			if err := os.WriteFile(outside, []byte("original\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			root := newRepo(t)
			if tc.worktreeConfig {
				gitCmd(t, root, "config", "extensions.worktreeConfig", "true")
			}
			in := input(t, root)
			w, err := Ensure(context.Background(), hostgit.Runner{}, in)
			if err != nil {
				t.Fatal(err)
			}
			if p := tc.plant(t, w); p != "" {
				if err := os.Symlink(outside, p); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Ensure(context.Background(), hostgit.Runner{}, in)
			if err == nil {
				t.Fatalf("symlinked %s accepted: %+v", tc.name, got)
			}
			if !strings.Contains(err.Error(), "not a regular file") && !strings.Contains(err.Error(), "symlink") {
				t.Errorf("unexpected error: %v", err)
			}
			if b, _ := os.ReadFile(outside); string(b) != "original\n" {
				t.Errorf("outside file changed: %q", b)
			}
		})
	}
}

// The .git file must point directly under .git/worktrees, as the mount plan
// requires; a deeper path is refused before anything is mounted.
func TestEnsureRefusesNestedAdminDir(t *testing.T) {
	root := newRepo(t)
	in := input(t, root)
	w, err := Ensure(context.Background(), hostgit.Runner{}, in)
	if err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(w.AdminDir, "nested")
	if err := os.WriteFile(filepath.Join(w.Path, ".git"), []byte("gitdir: "+nested+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(context.Background(), hostgit.Runner{}, in); err == nil || !strings.Contains(err.Error(), "not directly under") {
		t.Errorf("err = %v", err)
	}
}

// A worktree whose admin dir was deleted by hand gets the registration
// error with its prune hint, not a symlink refusal; nothing is deleted.
func TestEnsureMissingAdminDirSuggestsPrune(t *testing.T) {
	root := newRepo(t)
	in := input(t, root)
	w, err := Ensure(context.Background(), hostgit.Runner{}, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(w.AdminDir); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(context.Background(), hostgit.Runner{}, in); err == nil || !strings.Contains(err.Error(), "git worktree prune") {
		t.Errorf("err = %v, want the prune hint", err)
	}
	if _, err := os.Lstat(filepath.Join(w.Path, ".git")); err != nil {
		t.Errorf("worktree .git file gone: %v", err)
	}
}

// Deleting one admin file must not skip the pre-git checks on the others:
// host git would follow a symlinked gitdir.
func TestEnsureMissingCommondirStillChecksGitdir(t *testing.T) {
	root := newRepo(t)
	in := input(t, root)
	w, err := Ensure(context.Background(), hostgit.Runner{}, in)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"commondir", "gitdir"} {
		if err := os.Remove(filepath.Join(w.AdminDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(w.AdminDir, "gitdir")); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(context.Background(), hostgit.Runner{}, in); err == nil || !strings.Contains(err.Error(), "gitdir") {
		t.Errorf("err = %v, want the symlinked gitdir refused", err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "original\n" {
		t.Errorf("outside file changed: %q", b)
	}
}

// An unreadable .git entry is not treated as absent: host git must not run
// against admin files that were not checked.
func TestEnsureRefusesInaccessibleGitEntry(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	root := newRepo(t)
	in := input(t, root)
	w, err := Ensure(context.Background(), hostgit.Runner{}, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(w.Path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(w.Path, 0o755) })
	// A missing runner binary would be an exec error if host git were run.
	_, err = Ensure(context.Background(), hostgit.Runner{Bin: "/nonexistent-git"}, in)
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("err = %v, want the inaccessible .git error before git runs", err)
	}
}

// The compare pass does not create config.worktree for an existing worktree,
// but still plans to overlay it once the prepare pass has created it.
func TestEnsureReadOnlyDoesNotCreateConfigWorktree(t *testing.T) {
	root := newRepo(t)
	in := input(t, root)
	w, err := Ensure(context.Background(), hostgit.Runner{}, in)
	if err != nil {
		t.Fatal(err)
	}
	gitCmd(t, root, "config", "extensions.worktreeConfig", "true")
	cw := filepath.Join(w.AdminDir, "config.worktree")
	in.ReadOnly = true
	got, err := Ensure(context.Background(), hostgit.Runner{}, in)
	if err != nil {
		t.Fatal(err)
	}
	if !got.ConfigWorktree {
		t.Error("read-only pass: ConfigWorktree = false, want the planned overlay")
	}
	if _, err := os.Lstat(cw); err == nil {
		t.Error("read-only pass created config.worktree")
	}
	in.ReadOnly = false
	if _, err := Ensure(context.Background(), hostgit.Runner{}, in); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(cw); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("prepare pass did not create config.worktree: %v", err)
	}
}

// --gc refuses symlinks in any worktree's admin dir before git gc runs: it
// rewrites reflogs there through lock files that follow symlinks.
func TestEnsureGCRefusesSymlinksInAdminDirs(t *testing.T) {
	root := newRepo(t)
	in := input(t, root)
	if _, err := Ensure(context.Background(), hostgit.Runner{}, in); err != nil {
		t.Fatal(err)
	}
	other := input(t, root)
	other.Name = "other"
	w, err := Ensure(context.Background(), hostgit.Runner{}, other)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logHead := filepath.Join(w.AdminDir, "logs", "HEAD")
	if err := os.Remove(logHead); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, logHead); err != nil {
		t.Fatal(err)
	}
	in.GC = true
	if _, err := Ensure(context.Background(), hostgit.Runner{}, in); err == nil || !strings.Contains(err.Error(), "refusing git gc") {
		t.Errorf("err = %v, want git gc refused", err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "original\n" {
		t.Errorf("outside file changed: %q", b)
	}
}
