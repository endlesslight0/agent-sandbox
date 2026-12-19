package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMergeJSONFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".claude.json")
	if err := os.WriteFile(path, []byte(`{"a":1,"nested":{"x":1,"keep":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MergeJSONFile(path, map[string]any{"b": 2, "nested": map[string]any{"x": 2}}); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"a":      float64(1),
		"b":      float64(2),
		"nested": map[string]any{"x": float64(2), "keep": true},
	}
	if diff := cmp.Diff(want, readJSON(t, path)); diff != "" {
		t.Errorf("merged (-want +got):\n%s", diff)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode())
	}
}

func TestMergeJSONFileCreatesAndRefusesBadInput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "new", "seed.json")
	if err := MergeJSONFile(path, map[string]any{"ok": true}); err != nil {
		t.Fatal(err)
	}
	if got := readJSON(t, path)["ok"]; got != true {
		t.Errorf("created = %v", got)
	}
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MergeJSONFile(path, map[string]any{"x": 1}); err == nil {
		t.Error("invalid existing JSON accepted")
	}
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := MergeJSONFile(link, map[string]any{"x": 1}); err == nil {
		t.Error("symlinked seed accepted")
	}
}

func TestMergeMapsReplacesArraysKeepsUnknownKeys(t *testing.T) {
	got := mergeMaps(
		map[string]any{"arr": []any{"old"}, "keep": true, "nested": map[string]any{"a": 1, "b": 2}},
		map[string]any{"arr": []any{"new"}, "nested": map[string]any{"b": 3}},
	)
	want := map[string]any{"arr": []any{"new"}, "keep": true, "nested": map[string]any{"a": 1, "b": 3}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("mergeMaps (-want +got):\n%s", diff)
	}
}
