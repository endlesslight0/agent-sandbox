package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveStaged(t *testing.T) {
	data := t.TempDir()
	dir := StagedDir(data, "asb-p-1-default")
	if err := os.MkdirAll(filepath.Join(dir, "0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "0", "secret"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveStaged(data, "asb-p-1-default"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("staging dir survived")
	}
	// Only a single path component: no traversal out of dataDir/staged.
	for _, bad := range []string{"", ".", "..", "../x", "a/b"} {
		if err := RemoveStaged(data, bad); err == nil {
			t.Errorf("RemoveStaged(%q) accepted", bad)
		}
	}
}
