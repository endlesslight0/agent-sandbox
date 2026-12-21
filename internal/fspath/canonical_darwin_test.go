//go:build darwin

package fspath

import (
	"os"
	"path/filepath"
	"testing"

	"k8c.io/agent-sandbox/internal/hostfs"
)

func TestCanonicalCaseDarwin(t *testing.T) {
	base, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-canon-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	if cs, err := hostfs.CaseSensitive(base); err != nil {
		t.Fatal(err)
	} else if cs {
		t.Skip("home is on a case-sensitive volume")
	}
	dir := filepath.Join(base, "Parent", "CaseDir")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "File"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "parent", "casedir", "file")
	if got := Canonical(alias); got != filepath.Join(dir, "File") {
		t.Errorf("Canonical(%q) = %q, want %q", alias, got, filepath.Join(dir, "File"))
	}
	// Missing trailing components are preserved while existing ones take
	// their on-disk spelling.
	missing := filepath.Join(base, "PARENT", "CASEDIR", "Missing", "Child")
	want := filepath.Join(dir, "Missing", "Child")
	if got := Canonical(missing); got != want {
		t.Errorf("Canonical(%q) = %q, want %q", missing, got, want)
	}
}

func TestCanonicalDataVolumeRootAliasesDarwin(t *testing.T) {
	for _, p := range []string{
		"/System",
		"/System/Volumes",
		"/System/Volumes/Data",
		"/system/volumes/data",
	} {
		if got := Canonical(p); got != "/" {
			t.Errorf("Canonical(%q) = %q, want /", p, got)
		}
	}
}

func TestSameFileOrAncestorDarwin(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	if err := os.WriteFile(a, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A path below a regular file returns ENOTDIR; treat it like a missing
	// component and walk up to the deepest existing ancestor.
	if same, err := sameFileOrAncestor(filepath.Join(a, "child"), filepath.Join(a, "child")); err != nil || !same {
		t.Errorf("same missing path = %v, %v; want same ancestor", same, err)
	}
	if same, err := sameFileOrAncestor(filepath.Join(a, "child"), filepath.Join(dir, "missing")); err != nil || same {
		t.Errorf("ENOTDIR vs missing = %v, %v; want different, no error", same, err)
	}
	if same, _ := sameFileOrAncestor(a, b); same {
		t.Error("different files recognized as the same file")
	}
	if same, _ := sameFileOrAncestor(a, a); !same {
		t.Error("same file not recognized")
	}
	// A non-firmlinked pair of existing different directories is rejected.
	d1 := filepath.Join(dir, "d1")
	d2 := filepath.Join(dir, "d2")
	if err := os.MkdirAll(d1, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(d2, 0o755); err != nil {
		t.Fatal(err)
	}
	if same, _ := sameFileOrAncestor(filepath.Join(d1, "x"), filepath.Join(d2, "x")); same {
		t.Error("different directory trees recognized as the same")
	}
}
