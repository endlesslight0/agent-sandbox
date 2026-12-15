//go:build linux

package initd

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestEnsureEmptyFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a", "b", "config")
	if err := ensureEmptyFile(p); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("target not created: %v", err)
	}
	// An existing file is left alone.
	if err := ensureEmptyFile(p); err != nil {
		t.Errorf("existing file: %v", err)
	}
	if err := ensureEmptyFile(filepath.Join(dir, "a")); err == nil {
		t.Error("directory target accepted")
	}
	// The session user controls this tree: a symlinked target or parent
	// must not redirect _init's root write.
	target := filepath.Join(dir, "real-config")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureEmptyFile(link); err == nil {
		t.Error("symlinked target accepted")
	}
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := ensureEmptyFile(filepath.Join(linkDir, "newconfig")); err == nil {
		t.Error("symlinked parent accepted")
	}
	// The same for a file that exists already: it is reached through the
	// symlink, so the bind would land on whatever the link points to.
	if err := ensureEmptyFile(filepath.Join(linkDir, "real-config")); err == nil {
		t.Error("existing file under a symlinked parent accepted")
	}
}

// Nothing may be created through a planted symlink, not even the directories
// before the check refuses.
func TestEnsureEmptyFileCreatesNothingThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(dir, "home")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".kube")); err != nil {
		t.Fatal(err)
	}
	if err := ensureEmptyFile(filepath.Join(home, ".kube", "sub", "dir", "config")); err == nil {
		t.Fatal("path through a symlink accepted")
	}
	if es, _ := os.ReadDir(outside); len(es) != 0 {
		t.Errorf("created through the symlink: %v", es)
	}
}

// Missing components belong to the owner of the nearest existing ancestor,
// not to root: the session user must be able to write next to the mount (a
// cache in ~/.kube). The container has no CAP_CHOWN, so the owner is set by
// creating them with that owner's filesystem ids. Without root the owner can
// only be the test's own user; with root it is another one.
func TestEnsureEmptyFileOwnership(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	if os.Geteuid() == 0 {
		uid, gid = 1234, 1235
	}
	// t.TempDir()'s parent is 0700 and root's: the owner must be able to
	// traverse down to the directory, as in the guest, where the home's
	// parents are 0755.
	base := t.TempDir()
	for _, d := range []string{filepath.Dir(base), base} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	home := filepath.Join(base, "home")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(home, uid, gid); err != nil {
		t.Skipf("cannot give %s to %d: %v", home, uid, err)
	}
	if err := ensureEmptyFile(filepath.Join(home, ".kube", "nested", "config")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{".kube", ".kube/nested", ".kube/nested/config"} {
		fi, err := os.Lstat(filepath.Join(home, p))
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if int(st.Uid) != uid || int(st.Gid) != gid {
			t.Errorf("%s is owned by %d:%d, want %d:%d", p, st.Uid, st.Gid, uid, gid)
		}
	}
	// The filesystem ids are back to normal afterwards.
	if got := currentFsuid(); got != os.Geteuid() {
		t.Errorf("fsuid left at %d", got)
	}
}

// Under a root-owned parent the new components stay root's, as before.
func TestEnsureEmptyFileRootParentStaysRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	d := t.TempDir()
	if err := os.Chown(d, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := ensureEmptyFile(filepath.Join(d, "x", "config")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(d, "x"))
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 {
		t.Errorf("owner = %d, want 0", st.Uid)
	}
}
