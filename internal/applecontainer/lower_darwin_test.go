//go:build darwin

package applecontainer_test

import (
	"os"
	"path/filepath"
	"testing"

	"k8c.io/agent-sandbox/internal/applecontainer"
)

// macOS's temporary directory is below a symlink (/var -> /private/var), so
// the test resolves it first; the source itself then has a symlinked parent
// of its own making.
func TestPrepareStagedRefusesSymlinkedParent(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "realdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "realdir", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "realdir"), filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := applecontainer.PrepareStaged(dir, "asb-c", stagedFor(dir, filepath.Join(dir, "linkdir", "f"))); err == nil {
		t.Error("source below a symlinked directory accepted")
	}
	// The resolved path works.
	if err := applecontainer.PrepareStaged(dir, "asb-c", stagedFor(dir, filepath.Join(dir, "realdir", "f"))); err != nil {
		t.Errorf("resolved source refused: %v", err)
	}
}
