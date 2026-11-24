//go:build linux

package initd

import (
	"os"
	"path/filepath"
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
}
