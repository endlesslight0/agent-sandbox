//go:build linux

package initd

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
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

// Concurrent starts of sandboxes sharing one home may create the same bind
// target; EEXIST must be idempotent once the entry verifies as a regular
// non-symlink file.
func TestEnsureEmptyFileConcurrent(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(home, ".kube", "nested", "config")
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for range 32 {
		wg.Go(func() {
			errs <- ensureEmptyFile(target)
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent ensureEmptyFile: %v", err)
		}
	}
	if fi, err := os.Lstat(target); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("target after concurrent creates = %v, %v", fi, err)
	}
}

// A target or parent swapped for a symlink between ensureEmptyFile and bind
// must be refused before mount(2) can follow it, for writable and read-only
// binds alike.
func TestBindRefusesSwappedSymlinkTarget(t *testing.T) {
	for name, bindFn := range map[string]func(string, string) error{"bind": bind, "bindRO": bindRO} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			src := filepath.Join(base, "src")
			if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			home := filepath.Join(base, "home")
			dst := filepath.Join(home, ".kube", "config")
			if err := ensureEmptyFile(dst); err != nil {
				t.Fatal(err)
			}
			// A symlinked source is refused too.
			linkSrc := filepath.Join(base, "link-src")
			if err := os.Symlink(src, linkSrc); err != nil {
				t.Fatal(err)
			}
			if err := bindFn(linkSrc, dst); err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Errorf("bind from symlink source: %v, want symlink refusal", err)
			}
			outside := filepath.Join(base, "outside")
			if err := os.WriteFile(outside, []byte("safe"), 0o600); err != nil {
				t.Fatal(err)
			}
			// Swap the final target for a symlink.
			if err := os.Remove(dst); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, dst); err != nil {
				t.Fatal(err)
			}
			if err := bindFn(src, dst); err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Errorf("bind through final symlink: %v, want symlink refusal", err)
			}
			// Swap the parent directory for a symlink too.
			if err := os.RemoveAll(filepath.Join(home, ".kube")); err != nil {
				t.Fatal(err)
			}
			outsideDir := filepath.Join(base, "outside-dir")
			if err := os.MkdirAll(outsideDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outsideDir, filepath.Join(home, ".kube")); err != nil {
				t.Fatal(err)
			}
			if err := bindFn(src, dst); err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Errorf("bind through parent symlink: %v, want symlink refusal", err)
			}
			if b, _ := os.ReadFile(outside); string(b) != "safe" {
				t.Errorf("outside file changed: %q", b)
			}
			if ents, _ := os.ReadDir(outsideDir); len(ents) != 0 {
				t.Errorf("bind created entries outside: %v", ents)
			}
		})
	}
}

// Continuously swapping the parent directory for a symlink must never make
// root _init create the target outside the shared home.
func TestEnsureEmptyFileSymlinkSwapNeverEscapes(t *testing.T) {
	outside := t.TempDir()
	for range 50 {
		home := t.TempDir()
		link := filepath.Join(home, ".kube")
		if err := os.Mkdir(link, 0o755); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			real := link + ".real"
			for {
				select {
				case <-done:
					return
				default:
				}
				_ = os.Rename(link, real)
				_ = os.Remove(link)
				_ = os.Symlink(outside, link)
				_ = os.Remove(link)
				_ = os.Rename(real, link)
			}
		})
		_ = ensureEmptyFile(filepath.Join(link, "nested", "config"))
		close(done)
		wg.Wait()
		if ents, err := os.ReadDir(outside); err != nil || len(ents) != 0 {
			t.Fatalf("created outside the home through a symlink: %v, %v", ents, err)
		}
	}
}

// Lock ancestor directories are created fd-relative no-follow when missing,
// refusing symlinked or non-directory components.
func TestEnsureBindDirCreatesMissingNoFollow(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "a", "b")
	if err := ensureBindDir(target); err != nil {
		t.Fatalf("ensureBindDir missing: %v", err)
	}
	if fi, err := os.Lstat(target); err != nil || !fi.IsDir() {
		t.Fatalf("lock ancestor dir not created: %v, %v", fi, err)
	}
	if err := ensureBindDir(target); err != nil {
		t.Errorf("ensureBindDir existing: %v", err)
	}
	outside := t.TempDir()
	link := filepath.Join(base, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureBindDir(filepath.Join(link, "x")); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlinked lock ancestor parent = %v, want symlink refusal", err)
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Errorf("created through symlink: %v", ents)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureBindDir(filepath.Join(file, "x")); err == nil {
		t.Error("non-directory lock ancestor parent accepted")
	}
}

// Missing lock-ancestor directories belong to the nearest existing
// ancestor's owner, like bind targets, so the session user can create files
// next to the mount without CAP_CHOWN.
func TestEnsureBindDirOwnership(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	if os.Geteuid() == 0 {
		uid, gid = 1234, 1235
	}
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
	if err := ensureBindDir(filepath.Join(home, ".claude", "nested")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{".claude", ".claude/nested"} {
		fi, err := os.Lstat(filepath.Join(home, p))
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if int(st.Uid) != uid || int(st.Gid) != gid {
			t.Errorf("%s is owned by %d:%d, want %d:%d", p, st.Uid, st.Gid, uid, gid)
		}
	}
	if got := currentFsuid(); got != os.Geteuid() {
		t.Errorf("fsuid left at %d", got)
	}
}

// runMountNamespaceTest runs the calling test as a helper inside a private
// mount namespace via unshare. Sandboxed CI environments (for example a Prow
// pod) may allow unshare but not changing mount propagation. Probe the exact
// namespace setup and skip instead of failing a test that needs real mount
// privileges, unless ASB_REQUIRE_MOUNTNS is set (any non-empty value):
// privileged CI sets it so a broken namespace setup fails instead of silently
// skipping mount tests.
func runMountNamespaceTest(t *testing.T, helperEnv string) {
	t.Helper()
	skip := t.Skipf
	if os.Getenv("ASB_REQUIRE_MOUNTNS") != "" {
		skip = t.Fatalf
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		skip("unshare unavailable: %v", err)
	}
	if out, err := exec.Command("unshare", "-rm", "--propagation", "private", "true").CombinedOutput(); err != nil {
		skip("mount namespaces unavailable: %v\n%s", err, out)
	}
	cmd := exec.Command("unshare", "-rm", "--propagation", "private", os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), helperEnv+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mount-namespace helper failed: %v\n%s", err, out)
	}
}

// Renaming a parent directory of a read-only overlay would move the mount
// with it and leave a writable path on the host (the original critical
// bypass). With the ancestor lock applied, the parent is a mount point and
// rename fails with EBUSY, and a native runtime read-only path below it stays
// mounted read-only. Run in a private mount namespace via unshare.
func TestApplyBindsLocksAncestorAgainstParentRename(t *testing.T) {
	if os.Getenv("ASB_MOUNT_LOCK_HELPER") == "1" {
		base := t.TempDir()
		claude := filepath.Join(base, ".claude")
		hooks := filepath.Join(claude, "hooks")
		if err := os.MkdirAll(hooks, 0o755); err != nil {
			t.Fatal(err)
		}
		settings := filepath.Join(claude, "settings.json")
		if err := os.WriteFile(settings, []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Simulate the runtime's native --read-only-path overlays, which are
		// applied before _init runs.
		for _, p := range []string{hooks, settings} {
			if err := unix.Mount(p, p, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
				t.Fatalf("bind %s: %v", p, err)
			}
			if err := unix.Mount("", p, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
				t.Fatalf("remount %s ro: %v", p, err)
			}
		}
		if err := applyBinds(nil, nil, nil, []string{claude}, []string{hooks, settings}); err != nil {
			t.Fatalf("applyBinds: %v", err)
		}
		t.Cleanup(func() {
			_ = unix.Unmount(settings, unix.MNT_DETACH)
			_ = unix.Unmount(hooks, unix.MNT_DETACH)
			_ = unix.Unmount(claude, unix.MNT_DETACH)
		})
		if err := os.Rename(claude, filepath.Join(base, ".claude2")); !errors.Is(err, syscall.EBUSY) {
			t.Fatalf("rename parent = %v, want EBUSY", err)
		}
		if _, err := os.Lstat(claude); err != nil {
			t.Errorf("protected parent disappeared: %v", err)
		}
		if err := os.WriteFile(filepath.Join(hooks, "pre-commit"), []byte("evil\n"), 0o755); !errors.Is(err, syscall.EROFS) && !errors.Is(err, syscall.EACCES) {
			t.Errorf("writing a new hook in the read-only directory = %v, want EROFS/EACCES", err)
		}
		if b, err := os.ReadFile(settings); err != nil || string(b) != "{}\n" {
			t.Errorf("protected settings changed: %q, %v", b, err)
		}
		return
	}
	runMountNamespaceTest(t, "ASB_MOUNT_LOCK_HELPER")
}

// A read-write file bind stays writable and reaches the shared file, then
// the shared parent directory is detached so its siblings are unreachable;
// read-only overlays applied afterwards still win where they overlap.
func TestApplyBindsRWFileDetachAndReadOnlyOverlap(t *testing.T) {
	if os.Getenv("ASB_MOUNT_RW_HELPER") == "1" {
		base := t.TempDir()
		srcDir := filepath.Join(base, "src")
		shared := filepath.Join(base, "share")
		for _, d := range []string{srcDir, shared} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(srcDir, "cfg"), []byte("one\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "sibling"), []byte("secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mount(srcDir, shared, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			t.Fatalf("mounting shared dir: %v", err)
		}
		t.Cleanup(func() { _ = unix.Unmount(shared, unix.MNT_DETACH) })
		dst := filepath.Join(base, "home", ".tool", "config")
		if err := applyBinds(nil, []Bind{{Src: filepath.Join(shared, "cfg"), Dst: dst}}, []string{shared}, nil, nil); err != nil {
			t.Fatalf("applyBinds rw bind: %v", err)
		}
		if b, err := os.ReadFile(dst); err != nil || string(b) != "one\n" {
			t.Fatalf("bound file = %q, %v; want one", b, err)
		}
		if err := os.WriteFile(dst, []byte("two\n"), 0o600); err != nil {
			t.Fatalf("writing the rw bind: %v", err)
		}
		if b, err := os.ReadFile(filepath.Join(srcDir, "cfg")); err != nil || string(b) != "two\n" {
			t.Errorf("shared file after write = %q, %v; want two", b, err)
		}
		if ents, err := os.ReadDir(shared); err != nil || len(ents) != 0 {
			t.Errorf("detached share still exposes entries: %v, %v", ents, err)
		}
		if _, err := os.Stat(filepath.Join(shared, "sibling")); !os.IsNotExist(err) {
			t.Errorf("sibling reachable after detach: %v", err)
		}
		mi, err := os.ReadFile("/proc/self/mountinfo")
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckDetached(mi, []string{shared}); err != nil {
			t.Errorf("CheckDetached after detach = %v", err)
		}
		// A read-only overlay on the same destination applied afterwards
		// must win and be read-only.
		roSrc := filepath.Join(base, "ro")
		if err := os.WriteFile(roSrc, []byte("ro\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := applyBinds([]Bind{{Src: roSrc, Dst: dst}}, nil, nil, nil, nil); err != nil {
			t.Fatalf("applyBinds ro overlay: %v", err)
		}
		t.Cleanup(func() {
			// The read-only overlay is stacked on the read-write bind.
			for range 2 {
				_ = unix.Unmount(dst, unix.MNT_DETACH)
			}
		})
		if b, err := os.ReadFile(dst); err != nil || string(b) != "ro\n" {
			t.Errorf("read-only overlay did not win: %q, %v", b, err)
		}
		if err := os.WriteFile(dst, []byte("x\n"), 0o600); !errors.Is(err, syscall.EROFS) && !errors.Is(err, syscall.EACCES) {
			t.Errorf("writing the read-only overlay = %v, want EROFS/EACCES", err)
		}
		// Detaching a directory that is not mounted fails closed.
		if err := applyBinds(nil, nil, []string{shared}, nil, nil); err == nil || !strings.Contains(err.Error(), "detaching") {
			t.Errorf("detaching a non-mount = %v, want error", err)
		}
		return
	}
	runMountNamespaceTest(t, "ASB_MOUNT_RW_HELPER")
}

// A missing read-write bind source fails before mounting anything.
func TestApplyBindsRefusesMissingRWSource(t *testing.T) {
	base := t.TempDir()
	dst := filepath.Join(base, "dst")
	if err := applyBinds(nil, []Bind{{Src: filepath.Join(base, "missing"), Dst: dst}}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "bind source") {
		t.Errorf("missing rw source = %v, want bind source refusal", err)
	}
}

// The runtime read-only directory targets are verified at the end of bind
// application, not only inside CheckReadOnlyMounts: a missing or writable
// runtime target fails the whole check.
func TestVerifyBindsChecksRuntimeTargets(t *testing.T) {
	if err := verifyBinds([]byte(mountinfoFixture), nil, nil, []string{"/Users/u/src/proj/.claude/hooks"}); err != nil {
		t.Errorf("read-only runtime target rejected: %v", err)
	}
	for name, target := range map[string]string{
		"missing":  "/Users/u/src/proj/.claude/other",
		"writable": "/Users/u/src/proj/.claude/hooks-rw",
	} {
		if err := verifyBinds([]byte(mountinfoFixture), nil, nil, []string{target}); err == nil {
			t.Errorf("%s runtime target %s accepted", name, target)
		}
	}
	// Bind targets and lock ancestors go through the same fail-closed check.
	if err := verifyBinds([]byte(mountinfoFixture), nil, []string{"/Users/u/src/proj/.claude/hooks-rw"}, nil); err == nil {
		t.Error("writable bind target accepted")
	}
	if err := verifyBinds([]byte(mountinfoFixture), []string{"/Users/u/src/proj/.claude/other"}, nil, nil); err == nil {
		t.Error("non-mountpoint lock ancestor accepted")
	}
}
