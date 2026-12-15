package volstore

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/project"
)

func testRoot(t *testing.T) (string, project.Project) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "src", "proj")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	p := project.Project{Root: root, ID: project.ComputeID(root)}
	return base, p
}

func TestPathsRejectUnsafeComponents(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	for _, id := range []string{"", ".", "..", "a/b", ".hidden", `a\b`} {
		if _, err := ProjectDir(volRoot, id); err == nil {
			t.Errorf("ProjectDir accepted project ID %q", id)
		}
	}
	for _, suffix := range []string{"", ".", "..", "a/b", ".hidden", `a\b`} {
		if _, err := VolumeDir(volRoot, p.ID, suffix); err == nil {
			t.Errorf("VolumeDir accepted suffix %q", suffix)
		}
	}
	if _, err := VolumeDir("relative", p.ID, "home"); err == nil {
		t.Error("VolumeDir accepted a relative volumes root")
	}
	if _, err := EnsureProject(volRoot, p.ID, "/other/root"); err == nil {
		t.Error("EnsureProject accepted a root that does not hash to the project ID")
	}
	if _, err := EnsureProject(volRoot, p.ID, "relative/root"); err == nil {
		t.Error("EnsureProject accepted a relative project root")
	}
}

func TestEnsureProjectAndList(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	// Unknown directories and symlinks under the volumes root are ignored.
	for _, d := range []string{"unknown", "no-meta", p.ID + "-other"} {
		if err := os.MkdirAll(filepath.Join(volRoot, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(volRoot, "no-meta", "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(volRoot, "no-meta", "home", "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Concurrent EnsureProject calls for the same project are safe.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			_, err := EnsureProject(volRoot, p.ID, p.Root)
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("EnsureProject: %v", err)
		}
	}
	projectDir, err := ProjectDir(volRoot, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	// A complete home directory is listed; an unready/cache-like dir is not.
	for _, suffix := range []string{"home", "go-mod"} {
		if err := os.MkdirAll(filepath.Join(projectDir, suffix), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := MarkReady(projectDir, "home"); err != nil {
		t.Fatal(err)
	}
	// An unknown directory inside a valid project dir is skipped too.
	if err := os.MkdirAll(filepath.Join(projectDir, "mystery"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A corrupt metadata dir is skipped.
	bad := filepath.Join(volRoot, "bad-12345678")
	if err := os.MkdirAll(filepath.Join(bad, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, ".project"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, ".home.ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := List(volRoot)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{
		ProjectID: p.ID, Project: p.Root, Suffix: "home",
		Path: filepath.Join(projectDir, "home"), Home: true,
	}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("List (-want +got):\n%s", diff)
	}
}

func TestCompleteResetAndRemoveVolume(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	projectDir, err := EnsureProject(volRoot, p.ID, p.Root)
	if err != nil {
		t.Fatal(err)
	}
	home, err := VolumeDir(volRoot, p.ID, "home")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if ok, err := Complete(projectDir, "home"); err != nil || ok {
		t.Errorf("Complete without ready = %v, %v", ok, err)
	}
	// An incomplete directory is reset (only its own path), and ready removed.
	if err := MarkReady(projectDir, "home"); err != nil {
		t.Fatal(err)
	}
	if ok, err := Complete(projectDir, "home"); err != nil || !ok {
		t.Fatalf("Complete with ready = %v, %v", ok, err)
	}
	if err := ResetIncomplete(projectDir, "home"); err != nil {
		t.Fatal(err)
	}
	if ok, err := Complete(projectDir, "home"); err != nil || ok {
		t.Errorf("Complete after reset = %v, %v", ok, err)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Error("ResetIncomplete left the volume directory")
	}

	// RemoveVolume validates that the entry is exactly inside the store and
	// has valid metadata; arbitrary paths are refused.
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveVolume(volRoot, Entry{ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: outside, Home: true}); err == nil {
		t.Error("RemoveVolume accepted a path outside the volume store")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Error("RemoveVolume touched the outside path")
	}

	// Removing the last volume removes ready metadata and the project dir.
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "data"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MarkReady(projectDir, "home"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveVolume(volRoot, Entry{
		ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: home, Home: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Error("volume directory survived removal")
	}
	if _, err := os.Stat(projectDir); !os.IsNotExist(err) {
		t.Error("empty project volume dir survived removal")
	}
}

func TestCopyTreePreservesModesAndTimestamps(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()
	old := time.Unix(1700000000, 0)
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "file"), []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(src, "sub", "file"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, ".hidden"), []byte("h"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/file", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	if err := CopyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dst, "sub", "file"))
	if err != nil || string(b) != "hello" {
		t.Fatalf("copied file = %q, %v", b, err)
	}
	fi, err := os.Stat(filepath.Join(dst, "sub", "file"))
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("file mode = %v, %v", fi, err)
	}
	if !fi.ModTime().Equal(old) {
		t.Errorf("mtime = %v, want %v", fi.ModTime(), old)
	}
	dfi, err := os.Stat(filepath.Join(dst, "sub"))
	if err != nil || dfi.Mode().Perm() != 0o750 {
		t.Errorf("dir mode = %v, %v", dfi, err)
	}
	if _, err := os.Lstat(filepath.Join(dst, ".hidden")); err != nil {
		t.Errorf("hidden file not copied: %v", err)
	}
	if link, err := os.Readlink(filepath.Join(dst, "link")); err != nil || link != "sub/file" {
		t.Errorf("symlink = %q, %v", link, err)
	}
}

func TestListSkipsSymlinkVolume(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	projectDir, err := EnsureProject(volRoot, p.ID, p.Root)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(projectDir, "home")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, ".home.ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := List(volRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("List followed a symlink volume dir: %+v", got)
	}
	if err := ResetIncomplete(projectDir, "home"); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("ResetIncomplete on symlink = %v, want refusal", err)
	}
}

func stalePaths(st []Stale) []string {
	var out []string
	for _, s := range st {
		out = append(out, s.Path)
	}
	return out
}

func TestListStaleAndRemoveStale(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	projectDir, err := EnsureProject(volRoot, p.ID, p.Root)
	if err != nil {
		t.Fatal(err)
	}
	// A complete home volume stays untouched.
	if err := os.MkdirAll(filepath.Join(projectDir, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, "home", "keep"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MarkReady(projectDir, "home"); err != nil {
		t.Fatal(err)
	}
	// Stale entries: incomplete volume dir, staging dir, ready temp,
	// metadata temp.
	staleDirs := []string{
		filepath.Join(projectDir, "npm"),
		filepath.Join(projectDir, ".home.tmp-stale"),
	}
	for _, d := range staleDirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "junk"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	staleFiles := []string{
		filepath.Join(projectDir, ".home.ready-stale"),
		filepath.Join(projectDir, ".project-stale"),
	}
	for _, f := range staleFiles {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Unknown names and symlinks are not stale entries and never removed.
	unknown := filepath.Join(projectDir, "mystery")
	if err := os.MkdirAll(unknown, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unknown, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	unknownTemp := filepath.Join(projectDir, ".bogus.tmp-x")
	if err := os.MkdirAll(unknownTemp, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(projectDir, "pip")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ReadyPath(projectDir, "pip"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A project with invalid metadata is never listed or removed.
	bad := filepath.Join(volRoot, "bad-12345678")
	if err := os.MkdirAll(filepath.Join(bad, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, ".project"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ListStale(volRoot)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]string{}, staleDirs...), staleFiles...)
	slices.Sort(want)
	gotPaths := stalePaths(got)
	slices.Sort(gotPaths)
	if diff := cmp.Diff(want, gotPaths); diff != "" {
		t.Errorf("ListStale (-want +got):\n%s", diff)
	}
	// RemoveStale refuses complete volumes, outside paths, wrong roots and
	// unrecognized names.
	homeEntry := Entry{ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: filepath.Join(projectDir, "home"), Home: true}
	if err := RemoveStale(volRoot, Stale{ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: homeEntry.Path, Home: true}); err == nil {
		t.Error("RemoveStale removed a complete volume")
	}
	if err := RemoveStale(volRoot, Stale{ProjectID: p.ID, Project: p.Root, Path: outside}); err == nil {
		t.Error("RemoveStale accepted a path outside the project dir")
	}
	if err := RemoveStale(volRoot, Stale{ProjectID: p.ID, Project: "/other/root", Suffix: "npm", Path: filepath.Join(projectDir, "npm")}); err == nil {
		t.Error("RemoveStale accepted a mismatched project root")
	}
	if err := RemoveStale(volRoot, Stale{ProjectID: p.ID, Project: p.Root, Path: unknown}); err == nil {
		t.Error("RemoveStale accepted an unknown directory")
	}
	if err := RemoveStale(volRoot, Stale{ProjectID: p.ID, Project: p.Root, Suffix: "pip", Path: filepath.Join(projectDir, "pip")}); err == nil {
		t.Error("RemoveStale accepted a symlink")
	}
	for _, st := range got {
		if err := RemoveStale(volRoot, st); err != nil {
			t.Errorf("RemoveStale(%s): %v", st.Path, err)
		}
	}
	for _, p := range append(staleDirs, staleFiles...) {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("stale entry survived: %s: %v", p, err)
		}
	}
	for _, p := range []string{
		filepath.Join(projectDir, "home", "keep"),
		filepath.Join(unknown, "keep"),
		unknownTemp,
		filepath.Join(bad, ".project"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("preserved path removed: %s: %v", p, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(projectDir, "pip")); err != nil {
		t.Errorf("symlink removed: %v", err)
	}
	if _, err := os.Stat(MetaPath(projectDir)); err != nil {
		t.Errorf("metadata removed while the complete home volume remains: %v", err)
	}

	// A project with only stale entries loses its metadata and directory
	// when they are cleaned; a metadata-only project is listed as stale too.
	base2, p2 := testRoot(t)
	volRoot2 := Root(base2)
	projectDir2, err := EnsureProject(volRoot2, p2.ID, p2.Root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(projectDir2, ".home.tmp-a"), 0o700); err != nil {
		t.Fatal(err)
	}
	st2, err := ListStale(volRoot2)
	if err != nil || len(st2) != 1 {
		t.Fatalf("ListStale = %+v, %v", st2, err)
	}
	if err := RemoveStale(volRoot2, st2[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(projectDir2); !os.IsNotExist(err) {
		t.Errorf("empty project dir survived: %v", err)
	}

	base3, p3 := testRoot(t)
	volRoot3 := Root(base3)
	projectDir3, err := EnsureProject(volRoot3, p3.ID, p3.Root)
	if err != nil {
		t.Fatal(err)
	}
	st3, err := ListStale(volRoot3)
	if err != nil || len(st3) != 1 || st3[0].Path != MetaPath(projectDir3) {
		t.Fatalf("metadata-only ListStale = %+v, %v", st3, err)
	}
	if err := RemoveStale(volRoot3, st3[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(projectDir3); !os.IsNotExist(err) {
		t.Errorf("metadata-only project dir survived: %v", err)
	}
}

func TestRemoveVolumeCleansSuffixTempsAndMetadata(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	projectDir, err := EnsureProject(volRoot, p.ID, p.Root)
	if err != nil {
		t.Fatal(err)
	}
	home, err := VolumeDir(volRoot, p.ID, "home")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := MarkReady(projectDir, "home"); err != nil {
		t.Fatal(err)
	}
	tempDir := filepath.Join(projectDir, ".home.tmp-leftover")
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tempFile := filepath.Join(projectDir, ".home.ready-leftover")
	if err := os.WriteFile(tempFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveVolume(volRoot, Entry{ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: home, Home: true}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{home, tempDir, tempFile, projectDir} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s survived RemoveVolume: %v", p, err)
		}
	}
}
