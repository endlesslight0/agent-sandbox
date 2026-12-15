//go:build darwin

package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/hostfs"
)

// TreeBaselinePath must key a tree by its canonical path on macOS, so a
// different case or /System/Volumes/Data spelling of the same worktree uses
// the same baseline file rather than a fresh one.
func TestTreeBaselinePathDarwinAlias(t *testing.T) {
	base, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-baseline-")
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
	root := filepath.Join(base, "Proj")
	wt := filepath.Join(base, "WorkTree")
	for _, d := range []string{root, wt} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	data := t.TempDir()
	const id = "p-1"
	want := TreeBaselinePath(data, id, root, wt)
	lowerTree := filepath.Join(base, strings.ToLower("WorkTree"))
	if got := TreeBaselinePath(data, id, root, lowerTree); got != want {
		t.Errorf("case alias baseline = %q, want %q", got, want)
	}
	if alias, ok := dataVolumeAliasForTest(wt); ok {
		if got := TreeBaselinePath(data, id, root, alias); got != want {
			t.Errorf("firmlink alias baseline = %q, want %q", got, want)
		}
	}
}

func dataVolumeAliasForTest(p string) (string, bool) {
	if _, err := os.Stat("/System/Volumes/Data"); err != nil {
		return "", false
	}
	alias := "/System/Volumes/Data" + p
	a, errA := os.Stat(p)
	b, errB := os.Stat(alias)
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		return "", false
	}
	return alias, true
}
