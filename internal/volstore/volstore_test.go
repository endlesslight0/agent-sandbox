package volstore

import (
	"encoding/json"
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

func readMetadataDir(t *testing.T, projectDir, projectID string) (string, bool) {
	t.Helper()
	d, err := openPinnedDir(projectDir)
	if err != nil {
		return "", false
	}
	defer func() { _ = d.Close() }()
	return readMetadataAt(d, projectID)
}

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

func TestEnsureProjectRefusesSymlinkedVolumesRoot(t *testing.T) {
	base, p := testRoot(t)
	target := filepath.Join(base, "real-volumes")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "volumes-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureProject(link, p.ID, p.Root); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("EnsureProject(symlinked volumes root) = %v, want symlink refusal", err)
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Errorf("symlinked volumes root was written through: %v, %v", entries, err)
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
		Path: filepath.Join(projectDir, "home"),
	}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("List (-want +got):\n%s", diff)
	}
}

func TestVolstorePinsProjectDirNoFollow(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	projectDir := filepath.Join(volRoot, p.ID)
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(outside, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(outside, "home", "keep")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(metadata{Root: p.Root})
	if err := os.WriteFile(filepath.Join(outside, ".project"), append(meta, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, ".home.ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(volRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, projectDir); err != nil {
		t.Fatal(err)
	}
	// Project-dir operations refuse or skip the symlink and never touch the
	// target directory.
	if _, err := EnsureProject(volRoot, p.ID, p.Root); err == nil {
		t.Error("EnsureProject followed a symlinked project directory")
	}
	if err := MarkReady(projectDir, "home"); err == nil {
		t.Error("MarkReady followed a symlinked project directory")
	}
	if _, err := Complete(projectDir, "home"); err == nil {
		t.Error("Complete followed a symlinked project directory")
	}
	if err := ResetIncomplete(projectDir, "home"); err == nil {
		t.Error("ResetIncomplete followed a symlinked project directory")
	}
	if err := CleanStaging(projectDir, "home"); err == nil {
		t.Error("CleanStaging followed a symlinked project directory")
	}
	if got, err := List(volRoot); err != nil || len(got) != 0 {
		t.Errorf("List symlinked project = %+v, %v; want skipped", got, err)
	}
	if got, err := ListStale(volRoot); err != nil || len(got) != 0 {
		t.Errorf("ListStale symlinked project = %+v, %v; want skipped", got, err)
	}
	if err := RemoveVolume(volRoot, Entry{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: filepath.Join(projectDir, "home"),
	}}); err == nil {
		t.Error("RemoveVolume followed a symlinked project directory")
	}
	if err := RemoveStale(volRoot, Stale{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: filepath.Join(projectDir, "home"),
	}}); err == nil {
		t.Error("RemoveStale followed a symlinked project directory")
	}
	if b, err := os.ReadFile(keep); err != nil || string(b) != "keep" {
		t.Errorf("symlink target content changed: %q, %v", b, err)
	}
	if fi, err := os.Lstat(projectDir); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("project dir symlink changed: %v, %v", fi, err)
	}
}

func TestRemoveTreeAtRefusesSymlinkedParent(t *testing.T) {
	base, _ := testRoot(t)
	realParent := filepath.Join(base, "real-parent")
	child := filepath.Join(realParent, "child")
	if err := os.MkdirAll(filepath.Join(child, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(child, "sub", "keep")
	if err := os.WriteFile(victim, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(base, "link-parent")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTreeAt(linkParent, "child"); err == nil {
		t.Error("RemoveTreeAt followed a symlinked parent directory")
	}
	if err := RemoveTree(filepath.Join(linkParent, "child")); err == nil {
		t.Error("RemoveTree followed a symlinked parent directory")
	}
	// A symlinked grandparent (an ancestor above the pinned parent) must also
	// be refused: every component of parentDir is opened no-follow from /.
	outer := filepath.Join(base, "real-outer")
	grandchild := filepath.Join(outer, "sub", "child")
	if err := os.MkdirAll(filepath.Join(grandchild, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	grandVictim := filepath.Join(grandchild, "sub", "keep")
	if err := os.WriteFile(grandVictim, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkOuter := filepath.Join(base, "link-outer")
	if err := os.Symlink(outer, linkOuter); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTreeAt(filepath.Join(linkOuter, "sub"), "child"); err == nil {
		t.Error("RemoveTreeAt followed a symlinked grandparent directory")
	}
	if err := RemoveTree(filepath.Join(linkOuter, "sub", "child")); err == nil {
		t.Error("RemoveTree followed a symlinked grandparent directory")
	}
	if b, err := os.ReadFile(grandVictim); err != nil || string(b) != "safe" {
		t.Errorf("grandparent victim changed: %q, %v", b, err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "safe" {
		t.Errorf("victim changed: %q, %v", b, err)
	}
	if err := RemoveTreeAt(realParent, "child"); err != nil {
		t.Fatalf("RemoveTreeAt(real parent): %v", err)
	}
	if _, err := os.Lstat(child); !os.IsNotExist(err) {
		t.Errorf("child survived RemoveTreeAt: %v", err)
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
	if err := RemoveVolume(volRoot, Entry{ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: outside}); err == nil {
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
		ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: home,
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
	if err := os.Symlink("/etc/hosts", filepath.Join(src, "abslink")); err != nil {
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
	if link, err := os.Readlink(filepath.Join(dst, "abslink")); err != nil || link != "/etc/hosts" {
		t.Errorf("absolute symlink = %q, %v", link, err)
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
	if ok, err := Complete(projectDir, "home"); err != nil || ok {
		t.Errorf("Complete on symlink = %v, %v; want false, nil (incomplete)", ok, err)
	}
	// A symlink at the exact expected volume path is unlinked itself; its
	// target is never touched.
	keep := filepath.Join(outside, "keep")
	if err := os.WriteFile(keep, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ResetIncomplete(projectDir, "home"); err != nil {
		t.Fatalf("ResetIncomplete on symlink: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(projectDir, "home")); !os.IsNotExist(err) {
		t.Errorf("symlink volume not unlinked: %v", err)
	}
	if b, err := os.ReadFile(keep); err != nil || string(b) != "safe" {
		t.Errorf("symlink target changed: %q, %v", b, err)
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
	// Unknown names are not stale entries; symlinks at expected paths are
	// unlinked themselves (their targets are preserved).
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
	want = append(want, filepath.Join(projectDir, "pip"), ReadyPath(projectDir, "pip"))
	slices.Sort(want)
	gotPaths := stalePaths(got)
	slices.Sort(gotPaths)
	if diff := cmp.Diff(want, gotPaths); diff != "" {
		t.Errorf("ListStale (-want +got):\n%s", diff)
	}
	// RemoveStale refuses complete volumes, outside paths, wrong roots and
	// unrecognized names.
	homeEntry := Entry{ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: filepath.Join(projectDir, "home")}
	if err := RemoveStale(volRoot, Stale{ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: homeEntry.Path}); err == nil {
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
	if _, err := os.Lstat(filepath.Join(projectDir, "pip")); !os.IsNotExist(err) {
		t.Errorf("symlink not unlinked: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(outside, "keep")); err == nil && string(b) != "" {
		// The target directory itself must still exist.
	} else if _, serr := os.Stat(outside); serr != nil {
		t.Errorf("symlink target removed: %v", serr)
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
	if err := RemoveVolume(volRoot, Entry{ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: home}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{home, tempDir, tempFile, projectDir} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s survived RemoveVolume: %v", p, err)
		}
	}
}

// prune may plan a complete host volume and its stale staging/ready temps as
// separate items. Removing the volume cleans its suffix's temps first, so
// RemoveStale on the later already-absent stale items must succeed
// idempotently while still refusing wrong-type or otherwise invalid entries.
func TestRemoveStaleAfterRemoveVolumeCleansTempsIsIdempotent(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	projectDir, err := EnsureProject(volRoot, p.ID, p.Root)
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"home", "go-build"} {
		dir, err := VolumeDir(volRoot, p.ID, suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := MarkReady(projectDir, suffix); err != nil {
			t.Fatal(err)
		}
	}
	goBuild, err := VolumeDir(volRoot, p.ID, "go-build")
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := filepath.Join(projectDir, ".go-build.tmp-leftover")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "junk"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	readyTemp := filepath.Join(projectDir, ".go-build.ready-leftover")
	if err := os.WriteFile(readyTemp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stale, err := ListStale(volRoot)
	if err != nil {
		t.Fatal(err)
	}
	var captured []Stale
	for _, st := range stale {
		if st.Path == tmpDir || st.Path == readyTemp {
			captured = append(captured, st)
		}
	}
	if len(captured) != 2 {
		t.Fatalf("ListStale captured %+v, want go-build staging and ready temp", stale)
	}
	if err := RemoveVolume(volRoot, Entry{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "go-build", Path: goBuild,
	}}); err != nil {
		t.Fatalf("RemoveVolume(go-build): %v", err)
	}
	for _, path := range []string{goBuild, tmpDir, readyTemp} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("%s survived RemoveVolume: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(projectDir, "home")); err != nil {
		t.Fatalf("complete home volume unexpectedly removed: %v", err)
	}
	for _, st := range captured {
		for range 2 {
			if err := RemoveStale(volRoot, st); err != nil {
				t.Errorf("RemoveStale already-absent %s: %v", st.Path, err)
			}
		}
	}
	if _, ok := readMetadataDir(t, projectDir, p.ID); !ok {
		t.Error("valid project metadata removed while home volume remains")
	}

	// Wrong-type existing entries are still refused.
	wrongStaging := filepath.Join(projectDir, ".go-build.tmp-wrong")
	if err := os.WriteFile(wrongStaging, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveStale(volRoot, Stale{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "go-build", Path: wrongStaging,
	}}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("RemoveStale(wrong staging type) = %v, want refusal", err)
	}
	wrongReady := filepath.Join(projectDir, ".go-build.ready-wrong")
	if err := os.Mkdir(wrongReady, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveStale(volRoot, Stale{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "go-build", Path: wrongReady,
	}}); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("RemoveStale(wrong ready-temp type) = %v, want refusal", err)
	}
}

// When a preceding RemoveVolume removed the project's sole complete volume
// and its temps, the project directory is gone too; a later planned Stale
// item must succeed idempotently after path validation, while outside paths
// and a symlinked project directory are still refused.
func TestRemoveStaleAfterLastVolumeRemovesProjectDirIsIdempotent(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(home, "state"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MarkReady(projectDir, "home"); err != nil {
		t.Fatal(err)
	}
	tmpDir := filepath.Join(projectDir, ".home.tmp-leftover")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tmpReady := filepath.Join(projectDir, ".home.ready-leftover")
	if err := os.WriteFile(tmpReady, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stale, err := ListStale(volRoot)
	if err != nil || len(stale) != 2 {
		t.Fatalf("ListStale = %+v, %v; want the two same-suffix temps", stale, err)
	}
	entry := Entry{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: home,
	}}
	if err := RemoveVolume(volRoot, entry); err != nil {
		t.Fatalf("RemoveVolume: %v", err)
	}
	for _, path := range []string{home, tmpDir, tmpReady, projectDir} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("%s survived RemoveVolume: %v", path, err)
		}
	}
	for _, st := range stale {
		for range 2 {
			if err := RemoveStale(volRoot, st); err != nil {
				t.Errorf("RemoveStale after project directory gone for %s: %v", st.Path, err)
			}
		}
	}
	// Paths outside the project directory are refused even when it is gone.
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveStale(volRoot, Stale{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: outside,
	}}); err == nil {
		t.Error("RemoveStale accepted an outside path after the project directory was removed")
	}
	if err := RemoveStale(volRoot, Stale{Location: Location{
		ProjectID: p.ID, Project: p.Root, Path: filepath.Join(projectDir, "mystery"),
	}}); err == nil {
		t.Error("RemoveStale accepted an unrecognized stale name after the project directory was removed")
	}

	// A symlinked project directory is still refused, not treated as absent.
	base2, p2 := testRoot(t)
	volRoot2 := Root(base2)
	projectDir2, err := ProjectDir(volRoot2, p2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(volRoot2, 0o700); err != nil {
		t.Fatal(err)
	}
	outside2 := filepath.Join(base2, "outside2")
	if err := os.MkdirAll(outside2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside2, projectDir2); err != nil {
		t.Fatal(err)
	}
	if err := RemoveStale(volRoot2, Stale{Location: Location{
		ProjectID: p2.ID, Project: p2.Root, Suffix: "home", Path: filepath.Join(projectDir2, ".home.tmp-x"),
	}}); err == nil {
		t.Error("RemoveStale treated a symlinked project directory as absent")
	}
}

func TestEnsureProjectRefusesUnmarkedForeignDir(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	projectDir, err := ProjectDir(volRoot, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(projectDir, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(projectDir, "home", "keep")
	if err := os.WriteFile(keep, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	temp := filepath.Join(projectDir, ".project-also-present")
	if err := os.WriteFile(temp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureProject(volRoot, p.ID, p.Root); err == nil {
		t.Fatal("EnsureProject adopted an unmarked directory with foreign content")
	}
	if b, err := os.ReadFile(keep); err != nil || string(b) != "mine" {
		t.Errorf("foreign content changed: %q, %v", b, err)
	}
	if b, err := os.ReadFile(temp); err != nil || string(b) != "partial" {
		t.Errorf("foreign directory content was deleted: %q, %v", b, err)
	}
	if _, err := os.Lstat(MetaPath(projectDir)); !os.IsNotExist(err) {
		t.Errorf("metadata written into a foreign directory: %v", err)
	}
}

func TestEnsureProjectCleansOnlyItsMetadataTemps(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	projectDir, err := ProjectDir(volRoot, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projectDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(projectDir, ".project-leftover")
	if err := os.WriteFile(tmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureProject(volRoot, p.ID, p.Root); err != nil {
		t.Fatalf("EnsureProject after interrupted temp write: %v", err)
	}
	if _, err := os.Lstat(tmp); !os.IsNotExist(err) {
		t.Errorf("metadata temp survived: %v", err)
	}
	if _, ok := readMetadataDir(t, projectDir, p.ID); !ok {
		t.Error("metadata missing after recovery")
	}
	// A temp-looking symlink or directory is not ours and is refused.
	for _, setup := range []func(string) error{
		func(p string) error { return os.Mkdir(p, 0o700) },
		func(p string) error {
			if err := os.MkdirAll(filepath.Join(projectDir, "home"), 0o700); err != nil {
				return err
			}
			return os.Symlink(filepath.Join(projectDir, "home"), p)
		},
	} {
		base2, p2 := testRoot(t)
		volRoot2 := Root(base2)
		dir2, _ := ProjectDir(volRoot2, p2.ID)
		if err := os.MkdirAll(dir2, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := setup(filepath.Join(dir2, ".project-not-a-file")); err != nil {
			t.Fatal(err)
		}
		if _, err := EnsureProject(volRoot2, p2.ID, p2.Root); err == nil {
			t.Errorf("non-regular metadata temp adopted")
		}
	}
}

// Symlinks at exact expected volume/staging/ready paths are unlinked
// themselves by reset, remove, staging cleanup and stale listing; their
// targets are never followed or deleted.
func TestSymlinkCleanupUnlinksExactExpectedPaths(t *testing.T) {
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
	targetFile := filepath.Join(outside, "file")
	if err := os.WriteFile(targetFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	mkLink := func(path, target string) {
		t.Helper()
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	// ResetIncomplete unlinks a symlinked volume dir and ready marker.
	mkLink(filepath.Join(projectDir, "npm"), outside)
	mkLink(ReadyPath(projectDir, "npm"), targetFile)
	if err := ResetIncomplete(projectDir, "npm"); err != nil {
		t.Fatalf("ResetIncomplete symlinks: %v", err)
	}
	for _, pth := range []string{filepath.Join(projectDir, "npm"), ReadyPath(projectDir, "npm")} {
		if _, err := os.Lstat(pth); !os.IsNotExist(err) {
			t.Errorf("%s not unlinked: %v", pth, err)
		}
	}
	// CleanStaging unlinks symlinked staging dirs and ready temps.
	mkLink(filepath.Join(projectDir, ".home.tmp-link"), outside)
	mkLink(filepath.Join(projectDir, ".home.ready-link"), targetFile)
	if err := CleanStaging(projectDir, "home"); err != nil {
		t.Fatalf("CleanStaging symlinks: %v", err)
	}
	for _, pth := range []string{filepath.Join(projectDir, ".home.tmp-link"), filepath.Join(projectDir, ".home.ready-link")} {
		if _, err := os.Lstat(pth); !os.IsNotExist(err) {
			t.Errorf("%s not unlinked: %v", pth, err)
		}
	}
	// ListStale lists symlinked volume/ready/temp entries; RemoveStale
	// unlinks them.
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
	mkLink(filepath.Join(projectDir, "pip"), outside)
	mkLink(ReadyPath(projectDir, "pip"), targetFile)
	mkLink(filepath.Join(projectDir, ".home.tmp-link"), outside)
	mkLink(filepath.Join(projectDir, ".home.ready-link"), targetFile)
	mkLink(filepath.Join(projectDir, ".project-link"), targetFile)
	got, err := ListStale(volRoot)
	if err != nil {
		t.Fatal(err)
	}
	var gotPaths []string
	for _, st := range got {
		gotPaths = append(gotPaths, st.Path)
	}
	slices.Sort(gotPaths)
	want := []string{
		filepath.Join(projectDir, "pip"), ReadyPath(projectDir, "pip"),
		filepath.Join(projectDir, ".home.tmp-link"), filepath.Join(projectDir, ".home.ready-link"),
		filepath.Join(projectDir, ".project-link"),
	}
	slices.Sort(want)
	if diff := cmp.Diff(want, gotPaths); diff != "" {
		t.Errorf("ListStale symlinks (-want +got):\n%s", diff)
	}
	for _, pth := range want {
		if st, ok := func() (Stale, bool) {
			for _, x := range got {
				if x.Path == pth {
					return x, true
				}
			}
			return Stale{}, false
		}(); ok {
			if err := RemoveStale(volRoot, st); err != nil {
				t.Errorf("RemoveStale(%s): %v", pth, err)
			}
		}
	}
	for _, pth := range want {
		if _, err := os.Lstat(pth); !os.IsNotExist(err) {
			t.Errorf("%s survived stale removal: %v", pth, err)
		}
	}
	// RemoveVolume unlinks a symlinked volume path and ready marker itself.
	mkLink(filepath.Join(projectDir, "go-mod"), outside)
	mkLink(ReadyPath(projectDir, "go-mod"), targetFile)
	if err := RemoveVolume(volRoot, Entry{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "go-mod", Path: filepath.Join(projectDir, "go-mod"),
	}}); err != nil {
		t.Fatalf("RemoveVolume symlink: %v", err)
	}
	for _, pth := range []string{filepath.Join(projectDir, "go-mod"), ReadyPath(projectDir, "go-mod")} {
		if _, err := os.Lstat(pth); !os.IsNotExist(err) {
			t.Errorf("%s survived RemoveVolume: %v", pth, err)
		}
	}
	if b, err := os.ReadFile(targetFile); err != nil || string(b) != "keep" {
		t.Errorf("symlink target file changed: %q, %v", b, err)
	}
	if fi, err := os.Stat(outside); err != nil || !fi.IsDir() {
		t.Errorf("symlink target directory changed: %v, %v", fi, err)
	}
}

func TestListAndRemoveRefuseUnknownSuffix(t *testing.T) {
	base, p := testRoot(t)
	volRoot := Root(base)
	projectDir, err := EnsureProject(volRoot, p.ID, p.Root)
	if err != nil {
		t.Fatal(err)
	}
	mystery := filepath.Join(projectDir, "mystery")
	if err := os.MkdirAll(mystery, 0o700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(mystery, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, ".mystery.ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := List(volRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("List accepted unknown suffix: %+v", got)
	}
	err = RemoveVolume(volRoot, Entry{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "mystery", Path: mystery,
	}})
	if err == nil || !strings.Contains(err.Error(), "unknown volume suffix") {
		t.Fatalf("RemoveVolume unknown suffix = %v, want refusal", err)
	}
	if b, err := os.ReadFile(keep); err != nil || string(b) != "x" {
		t.Errorf("unknown suffix directory changed: %q, %v", b, err)
	}
}

func TestRemoveTreeRepairsReadOnlyDirsWithoutFollowingSymlinks(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outside, "keep")
	if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	node := filepath.Join(base, "node")
	ro := filepath.Join(node, "ro", "nested")
	if err := os.MkdirAll(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ro, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(node, "link-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(node, "link-file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(node, "ro", "nested"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(node, "ro"), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(node, "ro"), 0o755)
		_ = os.Chmod(filepath.Join(node, "ro", "nested"), 0o755)
	})
	if err := RemoveTree(node); err != nil {
		t.Fatalf("RemoveTree: %v", err)
	}
	if _, err := os.Lstat(node); !os.IsNotExist(err) {
		t.Errorf("tree survived removal: %v", err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "secret" {
		t.Errorf("symlink target changed: %q, %v", b, err)
	}
}

func TestResetAndCleanStagingHandleReadOnlyDirs(t *testing.T) {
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
	ro := filepath.Join(home, "dir")
	if err := os.MkdirAll(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ro, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o755) })
	if err := ResetIncomplete(projectDir, "home"); err != nil {
		t.Fatalf("ResetIncomplete: %v", err)
	}
	if _, err := os.Lstat(home); !os.IsNotExist(err) {
		t.Errorf("incomplete read-only volume survived: %v", err)
	}
	staging := filepath.Join(projectDir, ".home.tmp-ro")
	stagingRO := filepath.Join(staging, "dir")
	if err := os.MkdirAll(stagingRO, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagingRO, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stagingRO, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stagingRO, 0o755) })
	if err := CleanStaging(projectDir, "home"); err != nil {
		t.Fatalf("CleanStaging: %v", err)
	}
	if _, err := os.Lstat(staging); !os.IsNotExist(err) {
		t.Errorf("read-only staging survived: %v", err)
	}
	// RemoveVolume with a read-only session directory inside the volume.
	if err := os.MkdirAll(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ro, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := MarkReady(projectDir, "home"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveVolume(volRoot, Entry{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: home,
	}}); err != nil {
		t.Fatalf("RemoveVolume read-only dir: %v", err)
	}
	if _, err := os.Lstat(home); !os.IsNotExist(err) {
		t.Errorf("read-only volume survived RemoveVolume: %v", err)
	}
}

// Session-created directories can have any owner permission combination,
// including no read or execute bits at all. RemoveTree repairs them through
// a no-follow chmod of the pinned parent entry, for both nested directories
// and the volume root.
func TestRemoveTreeRepairsAllUnreadableModes(t *testing.T) {
	for _, mode := range []os.FileMode{0o000, 0o100, 0o111, 0o444, 0o555, 0o755} {
		t.Run(mode.String(), func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			node := filepath.Join(base, "node")
			nested := filepath.Join(node, "sub", "deep")
			if err := os.MkdirAll(nested, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(nested, "file"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, d := range []string{nested, filepath.Join(node, "sub"), node} {
				if err := os.Chmod(d, mode); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				for _, d := range []string{node, filepath.Join(node, "sub"), nested} {
					_ = os.Chmod(d, 0o700)
				}
			})
			if err := RemoveTree(node); err != nil {
				t.Fatalf("RemoveTree(%v): %v", mode, err)
			}
			if _, err := os.Lstat(node); !os.IsNotExist(err) {
				t.Errorf("tree with root mode %v survived: %v", mode, err)
			}
		})
	}
	// The volume root itself (and ResetIncomplete) must also be removable
	// when a session chmods it to 0000.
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
	if err := os.MkdirAll(filepath.Join(home, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "sub", "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(home, "sub"), 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o700); _ = os.Chmod(filepath.Join(home, "sub"), 0o700) })
	if err := RemoveVolume(volRoot, Entry{Location: Location{
		ProjectID: p.ID, Project: p.Root, Suffix: "home", Path: home,
	}}); err != nil {
		t.Fatalf("RemoveVolume unreadable root: %v", err)
	}
	if _, err := os.Lstat(home); !os.IsNotExist(err) {
		t.Errorf("unreadable volume root survived: %v", err)
	}
	if _, err := os.Lstat(projectDir); !os.IsNotExist(err) {
		t.Errorf("project dir survived: %v", err)
	}
}
