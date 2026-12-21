package engine

import (
	"os"
	"path/filepath"
	"strings"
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
	// Only a single path component that matches ListStaged's container-name
	// predicate: no traversal, foreign names or upper-case entries.
	for _, bad := range []string{"", ".", "..", "../x", "a/b", "other", "asb-UPPER"} {
		if err := RemoveStaged(data, bad); err == nil {
			t.Errorf("RemoveStaged(%q) accepted", bad)
		}
	}
}

// ListStaged names the containers with staged copies: only entries that are
// a container name (asb-...), of any type, so prune can remove a planted
// symlink itself without following it; a missing staged dir is empty.
func TestListStaged(t *testing.T) {
	data := t.TempDir()
	if got, err := ListStaged(data); err != nil || len(got) != 0 {
		t.Fatalf("ListStaged without a staged dir = %q, %v", got, err)
	}
	root := filepath.Join(data, "staged")
	for _, d := range []string{"asb-p-1a2b3c4d-default/0", "other", ".hidden"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "asb-p-1a2b3c4d-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "asb-UPPER"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ListStaged(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"asb-p-1a2b3c4d-default", "asb-p-1a2b3c4d-link"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("ListStaged = %q, want %q", got, want)
	}
	// Removing the symlinked entry unlinks the link, never its target.
	if err := RemoveStaged(data, "asb-p-1a2b3c4d-link"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "asb-p-1a2b3c4d-link")); !os.IsNotExist(err) {
		t.Errorf("staged symlink survived: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Errorf("RemoveStaged followed a symlink: %v", err)
	}
}
