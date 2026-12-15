//go:build darwin

package volstore

import (
	"os"
	"path/filepath"
	"testing"
)

// On Darwin, chmodNoFollow pins readable directories with an O_NOFOLLOW
// descriptor and repairs unreadable directories via fchmodat(AT_SYMLINK_NOFOLLOW)
// relative to the pinned parent followed by a no-follow reopen and inode check.
func TestChmodNoFollowDarwinModesAndSymlink(t *testing.T) {
	for _, mode := range []os.FileMode{0o000, 0o100, 0o111, 0o444, 0o555, 0o755} {
		t.Run(mode.String(), func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			node := filepath.Join(base, "node")
			nested := filepath.Join(node, "sub", "deep")
			if err := os.MkdirAll(nested, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(nested, "file"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, d := range []string{nested, filepath.Join(node, "sub"), node} {
				if err := os.Chmod(d, mode); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				for _, d := range []string{node, filepath.Join(node, "sub"), nested} {
					_ = os.Chmod(d, 0o700)
				}
			})
			if err := RemoveTree(node); err != nil {
				t.Fatalf("RemoveTree(%v): %v", mode, err)
			}
			if _, err := os.Lstat(node); !os.IsNotExist(err) {
				t.Errorf("tree with mode %v survived: %v", mode, err)
			}
		})
	}
	// A symlink swapped in at the final component is never followed by
	// chmodNoFollow or RemoveTree.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "target")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	node := filepath.Join(base, "node")
	if err := os.MkdirAll(node, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(node, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTree(node); err != nil {
		t.Fatalf("RemoveTree with symlink: %v", err)
	}
	if fi, err := os.Stat(outside); err != nil || !fi.IsDir() {
		t.Errorf("symlink target changed or removed: %v, %v", fi, err)
	}
	// Direct chmodNoFollow on a symlink fails instead of changing its target.
	base2, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base2, "dir")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	if err := chmodNoFollow(int(parent.Fd()), "link", 0o700); err == nil {
		t.Error("chmodNoFollow followed a symlink")
	}
	if fi, err := os.Stat(outside); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("symlink target mode changed: %v, %v", fi, err)
	}
}
