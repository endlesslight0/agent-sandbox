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

// The project root keeps the existing baseline path (ro-mode compatibility
// and earlier versions' files); each worktree tree gets its own, keyed by
// its absolute path rather than by a sandbox name.
func TestTreeBaselinePath(t *testing.T) {
	data := t.TempDir()
	const id = "p-1"
	root := "/src/p"
	legacy := BaselinePath(data, id)
	if legacy != filepath.Join(data, "state", id, "case-baseline") {
		t.Fatalf("BaselinePath = %q", legacy)
	}
	if got := TreeBaselinePath(data, id, root, root); got != legacy {
		t.Errorf("project root baseline = %q, want the legacy path %q", got, legacy)
	}
	wt1 := "/data/worktrees/p-1/first"
	wt2 := "/data/worktrees/p-1/second"
	p1 := TreeBaselinePath(data, id, root, wt1)
	p2 := TreeBaselinePath(data, id, root, wt2)
	if p1 == p2 || p1 == legacy || p2 == legacy {
		t.Errorf("worktree baselines collide: %q, %q, root %q", p1, p2, legacy)
	}
	if again := TreeBaselinePath(data, id, root, wt1); again != p1 {
		t.Errorf("same tree path gave %q, then %q", p1, again)
	}

	// Each tree's baseline is independent: a change in one tree is compared
	// against that tree's files, not the other's (which would look like
	// deletions of the other tree's absolute paths).
	mk := func(dir, content string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".envrc"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tree1, tree2 := t.TempDir(), t.TempDir()
	mk(tree1, "export A=1\n")
	mk(tree2, "export B=1\n")
	deny := []string{".envrc"}
	b1, err := Snapshot(tree1, deny)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := Snapshot(tree2, deny)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveBaseline(TreeBaselinePath(data, id, root, tree1), Baseline{Files: b1}); err != nil {
		t.Fatal(err)
	}
	if err := SaveBaseline(TreeBaselinePath(data, id, root, tree2), Baseline{Files: b2}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree2, ".envrc"), []byte("export B=2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	after1, _ := Snapshot(tree1, deny)
	after2, _ := Snapshot(tree2, deny)
	loaded1, _ := LoadBaseline(TreeBaselinePath(data, id, root, tree1))
	loaded2, _ := LoadBaseline(TreeBaselinePath(data, id, root, tree2))
	if got := Compare(loaded1.Files, after1); len(got) != 0 {
		t.Errorf("tree1 compared against wrong baseline: %+v", got)
	}
	if got := Compare(loaded2.Files, after2); len(got) != 1 || got[0].Path != filepath.Join(tree2, ".envrc") {
		t.Errorf("tree2 change = %+v", got)
	}
}

// Baselines written before the Findings marker were a plain map; ro-mode
// files at the legacy path must keep loading.
func TestMergePresent(t *testing.T) {
	old := FileState{Hash: "old", Mode: 0o644}
	modified := FileState{Hash: "new", Mode: 0o600}
	added := "/p/.mcp.json"
	base := map[string]FileState{"/p/.envrc": old}
	current := map[string]FileState{
		"/p/.envrc": modified, // existing entries are never overwritten
		added:       {Hash: "x", Mode: 0o644},
	}
	got, changed := MergePresent(base, current)
	if !changed {
		t.Error("MergePresent did not report the added file")
	}
	if got["/p/.envrc"] != old {
		t.Errorf("existing baseline entry overwritten: %+v", got["/p/.envrc"])
	}
	if got[added].Hash != "x" {
		t.Errorf("new protected file missing: %+v", got)
	}
	if _, changed := MergePresent(got, current); changed {
		t.Error("MergePresent reported a change with nothing new")
	}
	// Deleted files stay in the baseline so Compare reports the deletion.
	if _, ok := got["/p/.deleted"]; ok {
		t.Error("unexpected key")
	}
}

func TestLoadBaselinePlainMap(t *testing.T) {
	path := BaselinePath(t.TempDir(), "p-1")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"/p/.envrc":{"Hash":"abc","Mode":420}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadBaseline(path)
	if err != nil || got == nil || got.Findings {
		t.Fatalf("LoadBaseline = %+v, %v", got, err)
	}
	if st := got.Files["/p/.envrc"]; st.Hash != "abc" || st.Mode != 0o644 {
		t.Errorf("file state = %+v", st)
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

func TestLoadBaselineRejectsMalformedShapesAndRelativeLegacyKeys(t *testing.T) {
	dir := t.TempDir()
	bad := map[string]string{
		"null document":       `null`,
		"null files":          `{"files":null}`,
		"null files findings": `{"files":null,"findings":false}`,
		"array files":         `{"files":[],"findings":false}`,
		"missing files":       `{"findings":false}`,
		"unknown field":       `{"files":{},"findings":false,"extra":1}`,
		"bad findings":        `{"files":{},"findings":"no"}`,
		"bad file state":      `{"files":{"/p/.envrc":{"Hash":1}}}`,
		"null file state":     `{"files":{"/p/.envrc":null}}`,
		"empty hash":          `{"files":{"/p/.envrc":{"Hash":"","Mode":420}}}`,
		"null findings":       `{"files":{},"findings":null}`,
		"relative object":     `{"files":{"relative":{"Hash":"abc","Mode":420}}}`,
		"relative legacy":     `{"relative":{"Hash":"abc","Mode":420}}`,
		"object key legacy":   `{"files":{"Hash":"abc","Mode":420}}`,
	}
	for name, body := range bad {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := LoadBaseline(path); err == nil {
			t.Errorf("%s: LoadBaseline accepted %+v", name, got)
		}
	}
	valid := map[string]string{
		"empty object": `{"files":{},"findings":false}`,
		"files only":   `{"files":{}}`,
	}
	for name, body := range valid {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadBaseline(path)
		if err != nil || got == nil || len(got.Files) != 0 || got.Findings {
			t.Errorf("%s: LoadBaseline = %+v, %v", name, got, err)
		}
	}
}
