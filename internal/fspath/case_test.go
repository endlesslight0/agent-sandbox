package fspath

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckCaseSensitive(t *testing.T) {
	detect := func(p string) (bool, error) { return !strings.HasPrefix(p, "/vol/ci"), nil }
	dirs := []string{"/vol/cs/proj", "/vol/other"}
	if detected, err := CheckCaseSensitive(dirs, false, detect); err != nil || detected {
		t.Errorf("case-sensitive volumes: %v, %v", detected, err)
	}
	_, err := CheckCaseSensitive([]string{"/vol/cs/proj", "/vol/ci/proj"}, false, detect)
	if err == nil {
		t.Fatal("case-insensitive volume accepted without the opt-in")
	}
	for _, want := range []string{"/vol/ci/proj", "case-insensitive", ".ENVRC", "allow_case_insensitive_fs"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if detected, err := CheckCaseSensitive([]string{"/vol/ci/proj"}, true, detect); err != nil || !detected {
		t.Errorf("with the opt-in: %v, %v; want detected", detected, err)
	}
	if detected, err := CheckCaseSensitive([]string{"/vol/cs/proj"}, true, detect); err != nil || detected {
		t.Errorf("with the opt-in on a case-sensitive volume: %v, %v; want not detected", detected, err)
	}
	if _, err := CheckCaseSensitive([]string{"/vol/ci/proj"}, false, func(string) (bool, error) {
		return false, errors.New("probe failed")
	}); err == nil || !strings.Contains(err.Error(), "probe failed") {
		t.Errorf("detect error swallowed: %v", err)
	}
}

func TestWalkCasePrefersExactAndRequiresSameInodeOnlyWhenAsked(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"Exact", "Mixed"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "Exact", "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, ok := WalkCase(root, []string{"exact", "file"}, false); !ok || got != filepath.Join(root, "Exact", "file") {
		t.Errorf("folded WalkCase = %q, %v", got, ok)
	}
	if got, ok := WalkCase(root, []string{"Exact", "missing", "Child"}, false); ok || got != filepath.Join(root, "Exact", "missing", "Child") {
		t.Errorf("missing WalkCase = %q, %v", got, ok)
	}
	// Same-inode checking accepts a folded spelling only when both spellings
	// refer to the same file. On a case-insensitive volume "exact" aliases
	// "Exact" and must resolve to the on-disk spelling; on a case-sensitive
	// volume "exact" is a different (missing) name and must not be treated
	// as an alias of "Exact".
	exactPath := filepath.Join(root, "Exact")
	foldedPath := filepath.Join(root, "exact")
	fa, errA := os.Lstat(exactPath)
	fb, errB := os.Lstat(foldedPath)
	if errA == nil && errB == nil && os.SameFile(fa, fb) {
		if got, ok := WalkCase(root, []string{"exact"}, true); !ok || got != exactPath {
			t.Errorf("same-inode WalkCase on case-insensitive volume = %q, %v; want %q", got, ok, exactPath)
		}
	} else if got, ok := WalkCase(root, []string{"exact"}, true); ok || got != foldedPath {
		t.Errorf("same-inode WalkCase on case-sensitive volume = %q, %v; want %q", got, ok, foldedPath)
	}
}
