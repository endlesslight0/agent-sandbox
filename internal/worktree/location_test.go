package worktree

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeVolumes reports the case sensitivity of each path by prefix and one
// mount point for everything under /Volumes/cs.
func fakeVolumes(insensitive ...string) Volumes {
	return Volumes{
		CaseSensitive: func(p string) (bool, error) {
			for _, ci := range insensitive {
				if p == ci || strings.HasPrefix(p, ci+"/") {
					return false, nil
				}
			}
			return true, nil
		},
		MountPoint: func(p string) (string, error) {
			if p == "/Volumes/cs" || strings.HasPrefix(p, "/Volumes/cs/") {
				return "/Volumes/cs", nil
			}
			return "/", nil
		},
	}
}

// dataDir returns an existing data dir, which fakeVolumes callers may list
// as case-insensitive.
func dataDir(t *testing.T) string { return t.TempDir() }

func TestProjectDirInDataDirWhenItIsCaseSensitive(t *testing.T) {
	d := dataDir(t)
	dir, err := ProjectDir(d, "/Volumes/cs/proj", "p-1", fakeVolumes())
	if err != nil || dir != filepath.Join(d, "worktrees", "p-1") {
		t.Fatalf("got %q, %v", dir, err)
	}
}

func TestProjectDirOnTheProjectsVolume(t *testing.T) {
	d := dataDir(t)
	dir, err := ProjectDir(d, "/Volumes/cs/proj", "p-1", fakeVolumes(d))
	if err != nil || dir != "/Volumes/cs/.agent-sandbox-worktrees/p-1" {
		t.Fatalf("got %q, %v", dir, err)
	}
}

// A case-insensitive project keeps the data dir: the case gate decides,
// and the allow_case_insensitive_fs opt-in keeps working as before.
func TestProjectDirCaseInsensitiveProjectKeepsDataDir(t *testing.T) {
	d := dataDir(t)
	dir, err := ProjectDir(d, "/Users/me/proj", "p-1", fakeVolumes(d, "/Users"))
	if err != nil || dir != filepath.Join(d, "worktrees", "p-1") {
		t.Fatalf("got %q, %v", dir, err)
	}
}

// Worktrees at the root of a volume that is itself the project would lie
// inside the project mount.
func TestProjectDirRefusesProjectAtVolumeRoot(t *testing.T) {
	d := dataDir(t)
	_, err := ProjectDir(d, "/Volumes/cs", "p-1", fakeVolumes(d))
	if err == nil || !strings.Contains(err.Error(), "folder on the volume") {
		t.Fatalf("err = %v", err)
	}
	// Every command protects the folder, so a project at the volume root is
	// refused in any git mode.
	if _, err := VolumeBase(d, "/Volumes/cs", fakeVolumes(d)); err == nil {
		t.Fatal("VolumeBase accepted a project at the volume root")
	}
}

func TestVolumeBase(t *testing.T) {
	d := dataDir(t)
	if b, err := VolumeBase(d, "/Volumes/cs/proj", fakeVolumes(d)); err != nil || b != "/Volumes/cs/.agent-sandbox-worktrees" {
		t.Fatalf("got %q, %v", b, err)
	}
	if b, err := VolumeBase(d, "/Volumes/cs/proj", fakeVolumes()); err != nil || b != "" {
		t.Fatalf("case-sensitive data dir: got %q, %v", b, err)
	}
}

// A symlink in place of the folder would send worktrees elsewhere.
func TestVolumeBaseRefusesSymlink(t *testing.T) {
	d := dataDir(t)
	vol := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(vol, VolumeDirName)); err != nil {
		t.Fatal(err)
	}
	v := fakeVolumes(d)
	v.MountPoint = func(string) (string, error) { return vol, nil }
	if _, err := VolumeBase(d, filepath.Join(vol, "proj"), v); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err = %v", err)
	}
}

// The data dir may not exist yet: its nearest existing parent decides.
func TestProjectDirAsksAboutAnExistingParentOfTheDataDir(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "not", "yet")
	var asked []string
	v := Volumes{
		CaseSensitive: func(p string) (bool, error) {
			asked = append(asked, p)
			if strings.HasPrefix(p, "/Volumes/cs") {
				return true, nil
			}
			return false, nil
		},
		MountPoint: func(string) (string, error) { return "/Volumes/cs", nil },
	}
	dir, err := ProjectDir(data, "/Volumes/cs/proj", "p-1", v)
	if err != nil || dir != "/Volumes/cs/.agent-sandbox-worktrees/p-1" {
		t.Fatalf("got %q, %v", dir, err)
	}
	if len(asked) == 0 || asked[0] != base {
		t.Fatalf("asked %v, want %s first", asked, base)
	}
}

func TestProjectDirPassesErrorsOn(t *testing.T) {
	d := dataDir(t)
	v := fakeVolumes(d)
	v.MountPoint = func(string) (string, error) { return "", errors.New("statfs failed") }
	if _, err := ProjectDir(d, "/Volumes/cs/proj", "p-1", v); err == nil || !strings.Contains(err.Error(), "statfs failed") {
		t.Fatalf("err = %v", err)
	}
}

// Dirs lists where a project's worktrees may be: the current place first,
// then the data dir, where worktrees made before the move stay.
func TestDirsListsTheOldPlaceToo(t *testing.T) {
	d := dataDir(t)
	got, err := Dirs(d, "/Volumes/cs/proj", "p-1", fakeVolumes(d))
	want := []string{"/Volumes/cs/.agent-sandbox-worktrees/p-1", filepath.Join(d, "worktrees", "p-1")}
	if err != nil || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, %v", got, err)
	}
	got, err = Dirs(d, "/Volumes/cs/proj", "p-1", fakeVolumes())
	if err != nil || len(got) != 1 || got[0] != filepath.Join(d, "worktrees", "p-1") {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestFind(t *testing.T) {
	base := t.TempDir()
	current := filepath.Join(base, "current")
	legacy := filepath.Join(base, "legacy")
	dirs := []string{current, legacy}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(d, "wt"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := Find(dirs, "wt"); got != filepath.Join(current, "wt") {
		t.Errorf("Find in both = %q, want current %q", got, filepath.Join(current, "wt"))
	}
	if err := os.RemoveAll(filepath.Join(current, "wt")); err != nil {
		t.Fatal(err)
	}
	if got := Find(dirs, "wt"); got != filepath.Join(legacy, "wt") {
		t.Errorf("Find legacy = %q, want %q", got, filepath.Join(legacy, "wt"))
	}
	if got := Find(dirs, "missing"); got != filepath.Join(current, "missing") {
		t.Errorf("Find missing = %q, want dirs[0] fallback %q", got, filepath.Join(current, "missing"))
	}
}

func TestVolumeDirAndShadowing(t *testing.T) {
	if got := VolumeDir("/Volumes/cs/proj", fakeVolumes().MountPoint); got != "/Volumes/cs/.agent-sandbox-worktrees" {
		t.Fatalf("VolumeDir = %q", got)
	}
	if got := VolumeDir("/x", func(string) (string, error) { return "", errors.New("no") }); got != "" {
		t.Fatalf("VolumeDir on error = %q", got)
	}
	for p, want := range map[string]bool{
		"/Volumes/cs/.agent-sandbox-worktrees":          true,
		"/Volumes/cs/.agent-sandbox-worktrees/p-1/feat": true,
		"/Volumes/cs/.agent-sandbox-worktrees-other/x":  false,
		"/Volumes/cs/proj":                              false,
	} {
		if got := InVolumeDir(p); got != want {
			t.Errorf("InVolumeDir(%q) = %v", p, got)
		}
	}
}
