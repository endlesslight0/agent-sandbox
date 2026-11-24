package scan

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestBaselinePersistsAcrossSessions(t *testing.T) {
	root := t.TempDir()
	env := filepath.Join(root, ".envrc")
	if err := os.WriteFile(env, []byte("export A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	deny := []string{".envrc"}
	before, err := Snapshot(root, deny)
	if err != nil {
		t.Fatal(err)
	}
	path := BaselinePath(t.TempDir(), "p-1")
	if err := SaveBaseline(path, Baseline{Files: before}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("baseline file = %v, %v", fi, err)
	}
	loaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Findings {
		t.Error("fresh baseline marked as having findings")
	}
	if diff := cmp.Diff(before, loaded.Files); diff != "" {
		t.Errorf("baseline (-want +got):\n%s", diff)
	}

	// A later session changes the file; comparing against the persisted
	// baseline reports it even though a new session never saw the old
	// content.
	if err := os.WriteFile(env, []byte("export A=2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	after, err := Snapshot(root, deny)
	if err != nil {
		t.Fatal(err)
	}
	if got := Compare(loaded.Files, after); len(got) != 1 || got[0].Path != env {
		t.Errorf("Compare = %+v", got)
	}
	// It stays a finding until the baseline is deliberately replaced.
	again, err := Snapshot(root, deny)
	if err != nil {
		t.Fatal(err)
	}
	if got := Compare(loaded.Files, again); len(got) != 1 {
		t.Errorf("finding disappeared without a new baseline: %+v", got)
	}
}

func TestLoadBaselineMissingAndCorrupt(t *testing.T) {
	if b, err := LoadBaseline(filepath.Join(t.TempDir(), "none")); err != nil || b != nil {
		t.Errorf("missing baseline = %v, %v", b, err)
	}
	path := filepath.Join(t.TempDir(), "bad")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(path); err == nil {
		t.Error("corrupt baseline accepted")
	}
}

func TestSaveBaselineConcurrent(t *testing.T) {
	path := BaselinePath(t.TempDir(), "p-1")
	state := Baseline{Files: map[string]FileState{"/p/.envrc": {Hash: "abc", Mode: 0o644}}}
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 20 {
		wg.Go(func() {
			if err := SaveBaseline(path, state); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent SaveBaseline: %v", err)
	}
	got, err := LoadBaseline(path)
	if err != nil || got == nil || len(got.Files) != 1 {
		t.Errorf("LoadBaseline after concurrent saves = %v, %v", got, err)
	}
}

func TestAcceptAfterReview(t *testing.T) {
	files := map[string]FileState{"/p/.envrc": {Hash: "abc", Mode: 0o644}}
	for name, tt := range map[string]struct {
		baseline   *Baseline
		findings   bool
		wantAccept bool
	}{
		"no baseline":                         {nil, false, false},
		"clean baseline":                      {&Baseline{Files: files}, false, false},
		"findings present":                    {&Baseline{Files: files, Findings: true}, true, false},
		"findings deleted after findings run": {&Baseline{Files: files, Findings: true}, false, true},
		"findings deleted after clean run":    {&Baseline{Files: files}, false, false},
	} {
		if got := AcceptAfterReview(tt.baseline, tt.findings); got != tt.wantAccept {
			t.Errorf("%s: AcceptAfterReview = %v, want %v", name, got, tt.wantAccept)
		}
	}
}

func TestBaselineFindingsFlagRoundTrip(t *testing.T) {
	path := BaselinePath(t.TempDir(), "p-1")
	b := Baseline{Files: map[string]FileState{"/p/.envrc": {Hash: "x", Mode: 0o600}}, Findings: true}
	if err := SaveBaseline(path, b); err != nil {
		t.Fatal(err)
	}
	got, err := LoadBaseline(path)
	if err != nil || !got.Findings || len(got.Files) != 1 {
		t.Errorf("LoadBaseline = %+v, %v", got, err)
	}
}
