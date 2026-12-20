package scan

import (
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/hostfs"
)

func mk(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if strings.HasSuffix(rel, "/") {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func realTemp(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func paths(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Path)
	}
	return out
}

func TestScan(t *testing.T) {
	root := realTemp(t)
	mk(t, root, map[string]string{
		".git/config":                "",
		".git/modules/sub/config":    "",
		"sub/.git":                   "gitdir: ../.git/modules/sub\n", // submodule: fine
		"evil/.git":                  "gitdir: /tmp/attacker\n",       // points outside
		"a/b/.git/config":            "[core]\n\tfsmonitor = x\n",     // nested repo dir
		"node_modules/x/.git/config": "",                              // skipped dir
		"vendor/y/.git/config":       "",                              // skipped dir
		".envrc":                     "planted",
		".vscode/":                   "",
		".git-not/":                  "",
	})
	if err := os.Symlink("/etc", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "a"), filepath.Join(root, "loop")); err != nil {
		t.Fatal(err)
	}

	got := Scan(Input{
		Root:       root,
		RootHadGit: true,
		GitDir:     filepath.Join(root, ".git"),
		Deny:       []string{".git", ".envrc", ".vscode", ".idea"},
		Overlaid:   map[string]bool{filepath.Join(root, ".git"): true, filepath.Join(root, ".vscode"): true},
	})
	want := []string{
		filepath.Join(root, ".envrc"),
		filepath.Join(root, "a/b/.git"),
		filepath.Join(root, "evil/.git"),
	}
	if diff := cmp.Diff(want, paths(got)); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	for _, f := range got {
		if f.Reason == "" {
			t.Errorf("%s has no reason", f.Path)
		}
	}
}

func TestScanTopLevelGitInProjectWithoutGit(t *testing.T) {
	root := realTemp(t)
	mk(t, root, map[string]string{".git/config": "[core]\n\tfsmonitor = x\n"})
	got := Scan(Input{Root: root, Deny: []string{".git"}})
	if diff := cmp.Diff([]string{filepath.Join(root, ".git")}, paths(got)); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestScanUnreadableDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	root := realTemp(t)
	mk(t, root, map[string]string{"locked/x": ""})
	if err := os.Chmod(filepath.Join(root, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "locked"), 0o755) })
	got := Scan(Input{Root: root})
	if len(got) != 1 || !strings.Contains(got[0].Reason, "could not be scanned") {
		t.Errorf("got %+v", got)
	}
}

func TestStateRoundTripAndMerge(t *testing.T) {
	dir := realTemp(t)
	state := StatePath(dir, "p-1")
	if fs, err := Load(state); err != nil || fs != nil {
		t.Fatalf("missing state: %v, %v", fs, err)
	}

	kept := filepath.Join(dir, "kept")
	gone := filepath.Join(dir, "gone")
	mk(t, dir, map[string]string{"kept": "", "new": ""})
	recorded := []Finding{{kept, "old reason"}, {gone, "deleted since"}}
	current := []Finding{{filepath.Join(dir, "new"), "new reason"}}
	merged := Merge(recorded, current)
	if diff := cmp.Diff([]string{kept, filepath.Join(dir, "new")}, paths(merged)); diff != "" {
		t.Errorf("merge (-want +got):\n%s", diff)
	}

	if err := Save(state, merged); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(state)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(merged, loaded); diff != "" {
		t.Errorf("round trip (-want +got):\n%s", diff)
	}

	if err := Save(state, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Error("empty findings must remove the state file")
	}
	if err := Save(state, nil); err != nil {
		t.Errorf("removing a missing state file: %v", err)
	}
}

func TestWarning(t *testing.T) {
	w := Warning([]Finding{{"/p/a/.git", reasonNestedGit}}, "/data/state/p/findings")
	for _, want := range []string{"WARNING", "/p/a/.git", reasonNestedGit, "/data/state/p/findings", "--strict"} {
		if !strings.Contains(w, want) {
			t.Errorf("warning lacks %q:\n%s", want, w)
		}
	}
}

func TestScanFoldsDenyListCase(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".CLAUDE"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{".ENVRC", ".CLAUDE/SETTINGS.json"} {
		if err := os.WriteFile(filepath.Join(root, p), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deny := []string{".envrc", ".claude/settings.json"}
	in := Input{Root: root, Deny: deny, CaseInsensitive: true}
	got := Scan(in)
	want := []Finding{
		{Path: filepath.Join(root, ".CLAUDE/SETTINGS.json"), Reason: reasonUnprotected},
		{Path: filepath.Join(root, ".ENVRC"), Reason: reasonUnprotected},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("folded scan (-want +got):\n%s", diff)
	}
	// On a case-insensitive host the exact deny path resolves to the
	// planted file too, so only assert the non-folding behavior where the
	// filesystem can tell the names apart.
	if cs, err := hostfs.CaseSensitive(root); err == nil && cs {
		in.CaseInsensitive = false
		if got := Scan(in); len(got) != 0 {
			t.Errorf("case-sensitive scan reported %+v", got)
		}
	}
}

// A fold that cannot enumerate (here: a deny entry that is not root-relative)
// must not drop the exact configured spelling from the check.
func TestDenyCandidatesKeepsExactSpellingWhenFoldFails(t *testing.T) {
	root := realTemp(t)
	abs := filepath.Join(root, "abs")
	if err := os.WriteFile(abs, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := denyCandidates(root, "/abs", true); !slices.Contains(got, abs) {
		t.Errorf("denyCandidates = %q, want the exact spelling %q", got, abs)
	}
	// Scan resolves the exact spelling under the root even though folding
	// rejected the entry, so the path is still reported.
	got := Scan(Input{Root: root, Deny: []string{"/abs"}, CaseInsensitive: true})
	want := []Finding{{Path: abs, Reason: reasonUnprotected}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("scan with failed fold (-want +got):\n%s", diff)
	}
}

// A partial fold (one sibling directory unreadable, another case-folded
// sibling readable) still reports the folded candidate; the exact spelling
// under the unreadable directory is skipped, and the walk reports that
// directory as unscanned.
func TestScanPartialFoldWithUnreadableSibling(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	root := realTemp(t)
	if cs, err := hostfs.CaseSensitive(root); err != nil || !cs {
		t.Skip("needs a case-sensitive filesystem: a readable SUB and an unreadable sub sibling cannot coexist otherwise")
	}
	mk(t, root, map[string]string{"sub/": "", "SUB/.ENVRC": "planted"})
	if err := os.Chmod(filepath.Join(root, "sub"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "sub"), 0o755) })

	got := Scan(Input{Root: root, Deny: []string{"sub/.envrc"}, CaseInsensitive: true})
	folded := filepath.Join(root, "SUB", ".ENVRC")
	var haveFolded, haveWalkWarn bool
	for _, f := range got {
		switch f.Path {
		case folded:
			haveFolded = f.Reason == reasonUnprotected
		case filepath.Join(root, "sub"):
			haveWalkWarn = strings.Contains(f.Reason, "could not be scanned")
		case filepath.Join(root, "sub", ".envrc"):
			t.Errorf("reported the exact spelling under an unreadable directory: %+v", f)
		}
	}
	if !haveFolded || !haveWalkWarn {
		t.Errorf("findings = %+v, want folded %s and an unscanned-directory warning", got, folded)
	}
}

// When the exact spelling's parent directory cannot be opened, the no-follow
// lookup fails and the candidate is skipped: the only report is the walk's
// unscanned-directory warning. This pins the documented limit of keeping the
// exact spelling as a candidate (spec 7).
func TestScanExactSpellingUnreadableParent(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	root := realTemp(t)
	mk(t, root, map[string]string{"locked/.envrc": "x"})
	if err := os.Chmod(filepath.Join(root, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "locked"), 0o755) })

	got := Scan(Input{Root: root, Deny: []string{"locked/.envrc"}, CaseInsensitive: true})
	want := []Finding{{Path: filepath.Join(root, "locked")}}
	if len(got) != 1 || got[0].Path != want[0].Path || !strings.Contains(got[0].Reason, "could not be scanned") {
		t.Errorf("findings = %+v, want only the unscanned-directory warning for %s", got, want[0].Path)
	}
}

// With CaseInsensitive enabled on a case-sensitive filesystem, a distinct
// .ENVRC beside an overlaid .envrc must still be reported.
func TestScanDistinctCaseSiblingDenyPath(t *testing.T) {
	root := realTemp(t)
	if err := os.WriteFile(filepath.Join(root, ".envrc"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".ENVRC"), []byte("planted"), 0o644); err != nil {
		t.Fatal(err)
	}
	fa, errA := os.Lstat(filepath.Join(root, ".envrc"))
	fb, errB := os.Lstat(filepath.Join(root, ".ENVRC"))
	if errA == nil && errB == nil && os.SameFile(fa, fb) {
		t.Skip("filesystem is case-insensitive; distinct-case siblings cannot coexist (the Apple integration suite covers this on a case-sensitive volume)")
	}
	in := Input{
		Root: root, Deny: []string{".envrc"}, CaseInsensitive: true,
		Overlaid: map[string]bool{filepath.Join(root, ".envrc"): true},
	}
	got := Scan(in)
	want := []Finding{{Path: filepath.Join(root, ".ENVRC"), Reason: reasonUnprotected}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("distinct-case sibling (-want +got):\n%s", diff)
	}
}

// A top-level .GIT beside an existing .git is a planted nested repository,
// not the expected repository.
func TestScanTopLevelUpperCaseGitBesideGit(t *testing.T) {
	root := realTemp(t)
	mk(t, root, map[string]string{
		".git/config": "",
		".GIT/config": "[core]\n\tfsmonitor = x\n",
	})
	fa, errA := os.Lstat(filepath.Join(root, ".git"))
	fb, errB := os.Lstat(filepath.Join(root, ".GIT"))
	if errA == nil && errB == nil && os.SameFile(fa, fb) {
		t.Skip("filesystem is case-insensitive; distinct-case siblings cannot coexist (the Apple integration suite covers this on a case-sensitive volume)")
	}
	in := Input{
		Root: root, RootHadGit: true, GitDir: filepath.Join(root, ".git"),
		Deny:            []string{".git"},
		Overlaid:        map[string]bool{filepath.Join(root, ".git"): true},
		CaseInsensitive: true,
	}
	got := Scan(in)
	want := []Finding{{Path: filepath.Join(root, ".GIT"), Reason: reasonNestedGit}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("top-level .GIT beside .git (-want +got):\n%s", diff)
	}
}

// A top-level .GIT *file* pointing into the protected git dir is not a
// submodule or worktree link: the gitdir exception applies to nested .git
// files only, so a distinct top-level .GIT is reported (spec 7).
func TestScanTopLevelUpperCaseGitFileIntoGitDir(t *testing.T) {
	root := realTemp(t)
	if !caseSensitiveDir(t, root) {
		t.Skip("filesystem is case-insensitive; .GIT is an alias of .git there")
	}
	gitDir := filepath.Join(root, ".git")
	mk(t, root, map[string]string{
		".git/config": "",
		".GIT":        "gitdir: " + gitDir + "\n",
		"sub/.git":    "gitdir: " + filepath.Join(gitDir, "modules", "sub") + "\n",
	})
	in := Input{
		Root: root, RootHadGit: true, GitDir: gitDir,
		Deny:            []string{".git"},
		Overlaid:        map[string]bool{gitDir: true},
		CaseInsensitive: true,
	}
	got := Scan(in)
	want := []Finding{{Path: filepath.Join(root, ".GIT"), Reason: reasonNestedGit}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("top-level .GIT file (-want +got):\n%s", diff)
	}
	// Without the beside .git, a sole .GIT file is reported the same way.
	if err := os.RemoveAll(gitDir); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, Scan(in)); diff != "" {
		t.Errorf("sole top-level .GIT file (-want +got):\n%s", diff)
	}
}

// On a case-insensitive volume a nested ".GIT" is the same directory as
// ".git" for host git and must be reported too.
func TestScanNestedUpperCaseGitCaseInsensitive(t *testing.T) {
	root := realTemp(t)
	mk(t, root, map[string]string{
		".git/config":      "",
		"sub/.GIT/config":  "[core]\n\tfsmonitor = x\n",
		"sub/.GIT/hooks/x": "",
	})
	in := Input{
		Root: root, RootHadGit: true, GitDir: filepath.Join(root, ".git"),
		Deny:            []string{".git"},
		Overlaid:        map[string]bool{filepath.Join(root, ".git"): true, filepath.Join(root, ".GIT"): true},
		CaseInsensitive: true,
	}
	got := Scan(in)
	want := []Finding{{Path: filepath.Join(root, "sub/.GIT"), Reason: reasonNestedGit}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("folded .GIT scan (-want +got):\n%s", diff)
	}
	// A sole top-level .GIT is the expected repository only when the
	// filesystem really is case-insensitive (.git and .GIT are one entry).
	// With the opt-in on a case-sensitive volume, a sole .GIT is not the
	// repository's .git and is reported.
	if err := os.Rename(filepath.Join(root, ".git"), filepath.Join(root, ".GIT")); err != nil {
		t.Fatal(err)
	}
	got = Scan(in)
	want = []Finding{{Path: filepath.Join(root, "sub/.GIT"), Reason: reasonNestedGit}}
	if caseSensitiveDir(t, root) {
		want = []Finding{{Path: filepath.Join(root, ".GIT"), Reason: reasonNestedGit}, want[0]}
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("sole top-level .GIT (case-sensitive=%v) (-want +got):\n%s", caseSensitiveDir(t, root), diff)
	}
}

// A sole top-level .GIT on a case-sensitive filesystem is never the expected
// repository, even with the case-insensitive opt-in.
func TestExpectedTopGitNeedsCaseInsensitiveAlias(t *testing.T) {
	root := realTemp(t)
	if !caseSensitiveDir(t, root) {
		t.Skip("filesystem is case-insensitive; .GIT is an alias of .git there")
	}
	if err := os.MkdirAll(filepath.Join(root, ".GIT"), 0o755); err != nil {
		t.Fatal(err)
	}
	if isExpectedTopGit(filepath.Join(root, ".GIT"), root, filepath.Join(root, ".git"), true, true) {
		t.Error("sole .GIT on a case-sensitive filesystem accepted as the expected .git")
	}
}

// caseSensitiveDir probes whether dir's filesystem tells names apart by case.
func caseSensitiveDir(t *testing.T, dir string) bool {
	t.Helper()
	probe := filepath.Join(dir, ".case-probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(probe) }()
	_, err := os.Lstat(filepath.Join(dir, ".CASE-PROBE"))
	return err != nil
}

// External protected files (worktree admin files, a read-only file inside
// an external read-write mount) are scanned for unprotected paths outside
// the mounted tree.
func TestScanExternalProtectedFiles(t *testing.T) {
	root := realTemp(t)
	base := realTemp(t)
	ext := filepath.Join(base, "x.conf")
	if err := os.WriteFile(ext, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := Input{Root: root, External: []ExternalFile{{Path: ext, Guest: "/data/x.conf"}}}
	if got := Scan(in); len(got) != 1 || got[0].Path != ext || got[0].Reason != reasonUnprotected {
		t.Errorf("unprotected external file = %+v", got)
	}
	in.Overlaid = map[string]bool{"/data/x.conf": true}
	if got := Scan(in); len(got) != 0 {
		t.Errorf("overlaid external file reported: %+v", got)
	}
	// An external protected file reached through a symlinked parent is not
	// silently dropped: it is reported as unprotected, while a plain missing
	// target stays absent. Snapshots still skip the target.
	reach := filepath.Join(base, "reach")
	if err := os.Symlink(base, reach); err != nil {
		t.Fatal(err)
	}
	linkedExt := filepath.Join(reach, "x.conf")
	in = Input{Root: root, External: []ExternalFile{{Path: linkedExt, Guest: "/data/x.conf"}}}
	if got := Scan(in); len(got) != 1 || got[0].Path != linkedExt || got[0].Reason != reasonExternalSymlink {
		t.Errorf("external file through symlinked parent = %+v, want %s finding", got, linkedExt)
	}
	in = Input{Root: root, External: []ExternalFile{{Path: filepath.Join(base, "missing.conf")}}}
	if got := Scan(in); len(got) != 0 {
		t.Errorf("missing external file reported: %+v", got)
	}
	if snap, err := Snapshot(root, nil, linkedExt); err != nil || len(snap) != 0 {
		t.Errorf("Snapshot through symlinked external parent = %+v, %v; want empty", snap, err)
	}
}

func TestSnapshotExtraFilesAndCompare(t *testing.T) {
	root := realTemp(t)
	base := realTemp(t)
	ext := filepath.Join(base, "admin.conf")
	if err := os.WriteFile(ext, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := Snapshot(root, nil, ext)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 1 || before[ext].Hash == "" {
		t.Fatalf("snapshot with extra = %+v", before)
	}
	if err := os.WriteFile(ext, []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := Snapshot(root, nil, ext)
	if err != nil {
		t.Fatal(err)
	}
	if got := Compare(before, after); len(got) != 1 || got[0].Path != ext {
		t.Errorf("external change = %+v", got)
	}
	if _, err := Snapshot(root, nil, "relative/path"); err == nil {
		t.Error("relative extra path accepted")
	}
}

func TestSnapshotAndCompare(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(root, ".envrc")
	if err := os.WriteFile(env, []byte("export A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	deny := []string{".git", ".envrc", ".missing"}
	before, err := Snapshot(root, deny)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 1 || before[env].Hash == "" || before[env].Mode != 0o644 {
		t.Fatalf("snapshot = %+v", before)
	}
	after, err := Snapshot(root, deny)
	if err != nil {
		t.Fatal(err)
	}
	if got := Compare(before, after); len(got) != 0 {
		t.Errorf("unchanged files reported: %+v", got)
	}

	if err := os.WriteFile(env, []byte("export A=2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(env, 0o600); err != nil {
		t.Fatal(err)
	}
	after, err = Snapshot(root, deny)
	if err != nil {
		t.Fatal(err)
	}
	got := Compare(before, after)
	if len(got) != 1 || got[0].Path != env || !strings.Contains(got[0].Reason, "changed since the last clean session") {
		t.Errorf("changed file: %+v", got)
	}

	if err := os.Remove(env); err != nil {
		t.Fatal(err)
	}
	after, _ = Snapshot(root, deny)
	got = Compare(before, after)
	if len(got) != 1 || !strings.Contains(got[0].Reason, "deleted") {
		t.Errorf("deleted file: %+v", got)
	}
}

func TestScanFoldedDenyPathRecognizesOverlay(t *testing.T) {
	root := realTemp(t)
	envrc := filepath.Join(root, ".envrc")
	folded := filepath.Join(root, ".ENVRC")
	if err := os.WriteFile(envrc, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Model a case-insensitive alias: on a case-sensitive filesystem two
	// names referring to one file can only be modeled by a hard link; on a
	// case-insensitive filesystem the second stat already sees the same file.
	if err := os.Link(envrc, folded); err != nil {
		fa, errA := os.Stat(envrc)
		fb, errB := os.Stat(folded)
		if errA != nil || errB != nil || !os.SameFile(fa, fb) {
			t.Skipf("cannot model an alias of one file on this filesystem: %v", err)
		}
	}
	deny := []string{".envrc"}
	in := Input{
		Root: root, Deny: deny, CaseInsensitive: true,
		Overlaid: map[string]bool{envrc: true},
	}
	if got := Scan(in); len(got) != 0 {
		t.Errorf("overlaid deny path reported as unprotected: %+v", got)
	}
	// Overlaid under the folded spelling is equally protected.
	in.Overlaid = map[string]bool{folded: true}
	if got := Scan(in); len(got) != 0 {
		t.Errorf("folded overlaid deny path reported as unprotected: %+v", got)
	}
}

// A missing exact-spelling overlay key does not cover a distinct folded
// sibling that exists on a case-sensitive filesystem (with the opt-in on).
func TestScanMissingOverlayKeyDoesNotCoverDistinctFoldedSibling(t *testing.T) {
	root := realTemp(t)
	if cs, err := hostfs.CaseSensitive(root); err == nil && !cs {
		t.Skip("filesystem is case-insensitive; a missing .envrc cannot coexist with .ENVRC")
	}
	if err := os.WriteFile(filepath.Join(root, ".ENVRC"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	in := Input{
		Root: root, Deny: []string{".envrc"}, CaseInsensitive: true,
		Overlaid: map[string]bool{filepath.Join(root, ".envrc"): true},
	}
	got := Scan(in)
	want := []Finding{{Path: filepath.Join(root, ".ENVRC"), Reason: reasonUnprotected}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("missing overlay key covered folded sibling (-want +got):\n%s", diff)
	}
}

// Case-folded deny discovery and overlay lookup walk pinned descriptors, so
// a symlinked parent component is never followed into another directory.
func TestScanFoldDenyAndOverlayDoNotFollowSymlinkedParents(t *testing.T) {
	root := realTemp(t)
	outside := realTemp(t)
	if err := os.MkdirAll(filepath.Join(outside, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "nested", ".ENVRC"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".envrc"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	// Discovery must not enter the symlinked parent's target, but reports
	// the in-tree deny path reached through the symlink.
	gotSymlink := Scan(Input{Root: root, Deny: []string{"linked/nested/.envrc"}, CaseInsensitive: true})
	wantSymlink := []Finding{{Path: filepath.Join(root, "linked/nested/.envrc"), Reason: reasonSymlinkParent}}
	if diff := cmp.Diff(wantSymlink, gotSymlink); diff != "" {
		t.Errorf("folded deny discovery through symlinked parent (-want +got):\n%s", diff)
	}
	// An overlay path through a symlinked parent must not match the real
	// file's identity either.
	if err := os.Symlink(root, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	got := Scan(Input{
		Root: root, Deny: []string{".envrc"}, CaseInsensitive: true,
		Overlaid: map[string]bool{filepath.Join(root, "alias", ".envrc"): true},
	})
	want := []Finding{{Path: filepath.Join(root, ".envrc"), Reason: reasonUnprotected}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("overlay through symlinked parent (-want +got):\n%s", diff)
	}
}

// The expected top-level .GIT is decided from a pinned root descriptor whose
// final component is opened no-follow; a symlinked root is not followed.
func TestExpectedTopGitDoesNotFollowSymlinkedRoot(t *testing.T) {
	base := realTemp(t)
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, ".GIT"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if isExpectedTopGit(filepath.Join(link, ".GIT"), link, filepath.Join(link, ".git"), true, true) {
		t.Error("isExpectedTopGit followed a symlinked root")
	}
}

// A symlink in a parent component must never be followed by Snapshot or the
// deny-list scan: the host file outside the tree is not the protected path.
func TestSnapshotAndScanDoNotFollowSymlinkedParent(t *testing.T) {
	root := realTemp(t)
	outside := realTemp(t)
	if err := os.MkdirAll(filepath.Join(outside, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, ".claude", "settings.json"), []byte("host-secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	snap, err := Snapshot(root, []string{"linked/.claude/settings.json"})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap) != 0 {
		t.Errorf("Snapshot followed a symlinked parent: %+v", snap)
	}
	linkedDeny := filepath.Join(root, "linked", ".claude", "settings.json")
	got := Scan(Input{Root: root, Deny: []string{"linked/.claude/settings.json"}})
	want := []Finding{{Path: linkedDeny, Reason: reasonSymlinkParent}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Scan through symlinked parent (-want +got):\n%s", diff)
	}
	// Extra absolute host paths also walk every component no-follow.
	if snap, err := Snapshot(root, nil, linkedDeny); err != nil || len(snap) != 0 {
		t.Errorf("Snapshot extra through symlinked parent = %+v, %v", snap, err)
	}
	// The same through a deny-list directory itself replaced by a symlink.
	if err := os.Symlink(outside, filepath.Join(root, ".claude")); err != nil {
		t.Fatal(err)
	}
	if snap, err := Snapshot(root, []string{".claude/settings.json"}); err != nil || len(snap) != 0 {
		t.Errorf("Snapshot(.claude symlink) = %+v, %v", snap, err)
	}
	claudeDeny := filepath.Join(root, ".claude", "settings.json")
	got = Scan(Input{Root: root, Deny: []string{".claude/settings.json"}})
	want = []Finding{{Path: claudeDeny, Reason: reasonSymlinkParent}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Scan(.claude symlink follow) (-want +got):\n%s", diff)
	}
}

// A deny-list directory replaced by a symlink (for example .claude -> .evil
// with host hooks in the target) must be reported for the in-tree deny path,
// in both exact-spelling and case-folded modes; the target is never hashed.
func TestScanSymlinkedDenyParentReportsFindings(t *testing.T) {
	for _, tc := range []struct {
		name      string
		linkName  string
		deny      []string
		ci        bool
		wantPaths []string
	}{
		{
			name: "exact settings", linkName: ".claude", deny: []string{".claude/settings.json"},
			wantPaths: []string{".claude/settings.json"},
		},
		{
			name: "exact hooks", linkName: ".claude", deny: []string{".claude/hooks"},
			wantPaths: []string{".claude/hooks"},
		},
		{
			name: "folded settings", linkName: ".claude", deny: []string{".claude/settings.json"}, ci: true,
			wantPaths: []string{".claude/settings.json"},
		},
		{
			name: "folded hooks", linkName: ".claude", deny: []string{".claude/hooks"}, ci: true,
			wantPaths: []string{".claude/hooks"},
		},
		{
			name: "folded symlink spelling", linkName: ".CLAUDE", deny: []string{".claude/settings.json"}, ci: true,
			wantPaths: []string{".CLAUDE/settings.json", ".claude/settings.json"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := realTemp(t)
			mk(t, root, map[string]string{
				".evil/settings.json":    "{\"hooks\":{}}",
				".evil/hooks/pre-commit": "#!/bin/sh\n",
			})
			if err := os.Symlink(filepath.Join(root, ".evil"), filepath.Join(root, tc.linkName)); err != nil {
				t.Fatal(err)
			}
			snap, err := Snapshot(root, tc.deny)
			if err != nil || len(snap) != 0 {
				t.Errorf("Snapshot through symlinked parent = %+v, %v; want empty", snap, err)
			}
			got := Scan(Input{Root: root, Deny: tc.deny, CaseInsensitive: tc.ci})
			var want []Finding
			for _, rel := range tc.wantPaths {
				want = append(want, Finding{Path: filepath.Join(root, rel), Reason: reasonSymlinkParent})
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("scan symlinked deny parent (-want +got):\n%s", diff)
			}
			// The symlinked target must never be modified or followed into
			// snapshots.
			if b, err := os.ReadFile(filepath.Join(root, ".evil", "settings.json")); err != nil || string(b) != "{\"hooks\":{}}" {
				t.Errorf("target settings changed: %q, %v", b, err)
			}
		})
	}
}

// A Unix-domain socket at a protected path is a non-regular entry: snapshots
// skip it instead of failing on the nonblocking open's ENXIO.
func TestSnapshotSkipsUnixSocket(t *testing.T) {
	// sun_path is 104 bytes on macOS and t.TempDir() is longer there, so
	// bind the socket under a short directory instead of skipping.
	root, err := os.MkdirTemp("/tmp", "scan")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(root, ".claude", "settings.json")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("Unix sockets are not supported here (path %d bytes): %v", len(sock), err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	snap, err := Snapshot(root, []string{".claude/settings.json"})
	if err != nil {
		t.Fatalf("Snapshot(socket): %v", err)
	}
	if len(snap) != 0 {
		t.Errorf("snapshot of socket = %+v, want empty", snap)
	}
}

// Protected-file snapshots include setuid/setgid/sticky bits and never
// follow a symlink planted at a protected path.
func TestSnapshotModeBitsAndSymlinkBehavior(t *testing.T) {
	root := t.TempDir()
	env := filepath.Join(root, ".envrc")
	if err := os.WriteFile(env, []byte("export A=1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	before, err := Snapshot(root, []string{".envrc"})
	if err != nil {
		t.Fatal(err)
	}
	if before[env].Mode != 0o755 {
		t.Fatalf("mode = %o, want 0755", before[env].Mode)
	}
	if err := os.Chmod(env, 0o755|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky); err != nil {
		t.Skipf("cannot set special mode bits: %v", err)
	}
	after, err := Snapshot(root, []string{".envrc"})
	if err != nil {
		t.Fatal(err)
	}
	wantMode := fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky | 0o755
	if after[env].Mode != wantMode {
		t.Errorf("mode = %v, want %v", after[env].Mode, wantMode)
	}
	got := Compare(before, after)
	if len(got) != 1 || got[0].Path != env || !strings.Contains(got[0].Reason, "mode changed") {
		t.Errorf("special-bit mode change = %+v", got)
	}

	// A protected path swapped for a symlink is skipped (not hashed via its
	// target) and its target is never opened as the protected file.
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(env); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, env); err != nil {
		t.Fatal(err)
	}
	linked, err := Snapshot(root, []string{".envrc"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := linked[env]; ok {
		t.Errorf("symlinked protected path was snapshotted: %+v", linked)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "secret\n" {
		t.Errorf("symlink target changed: %q, %v", b, err)
	}
}

// The post-session scan must not hang on a held state lock (the wrapper
// ignores signals while it runs): LockStateWithin gives up, and succeeds
// once the lock is free.
func TestLockStateWithinTimesOut(t *testing.T) {
	state := filepath.Join(t.TempDir(), "findings")
	unlock, err := LockState(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockStateWithin(state, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("held lock: %v, want a timeout error", err)
	}
	unlock()
	unlock, err = LockStateWithin(state, 5*time.Second)
	if err != nil {
		t.Fatalf("free lock: %v", err)
	}
	unlock()
}

// A protected path whose no-follow lookup fails is reported, never silently
// dropped: a session sharing the parent directory read-write can make it
// unsearchable so the post-session scan cannot see a change (spec 7, 12.6).
func TestScanReportsProtectedPathsItCannotCheck(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	// An external protected file whose parent cannot be searched.
	root := realTemp(t)
	base := realTemp(t)
	ext := filepath.Join(base, "d", "x.conf")
	mk(t, base, map[string]string{"d/x.conf": "x"})
	if err := os.Chmod(filepath.Join(base, "d"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(base, "d"), 0o755) })
	got := Scan(Input{Root: root, External: []ExternalFile{{Path: ext, Guest: "/data/x.conf"}}})
	if len(got) != 1 || got[0].Path != ext || !strings.Contains(got[0].Reason, "could not be scanned") {
		t.Errorf("unsearchable external file: findings = %+v, want a could-not-be-scanned finding for %s", got, ext)
	}

	// A deny-list file below a directory that can be listed (so the walk
	// does not complain) but not searched.
	root = realTemp(t)
	mk(t, root, map[string]string{".claude/settings.json": "{}"})
	if err := os.Chmod(filepath.Join(root, ".claude"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, ".claude"), 0o755) })
	deny := filepath.Join(root, ".claude", "settings.json")
	got = Scan(Input{Root: root, Deny: []string{".claude/settings.json"}})
	var have bool
	for _, f := range got {
		have = have || (f.Path == deny && strings.Contains(f.Reason, "could not be scanned"))
	}
	if !have {
		t.Errorf("unsearchable deny-list parent: findings = %+v, want a could-not-be-scanned finding for %s", got, deny)
	}

	// A tree root that cannot be pinned.
	gone := filepath.Join(realTemp(t), "gone")
	got = Scan(Input{Root: gone, Deny: []string{".envrc"}})
	have = false
	for _, f := range got {
		have = have || (f.Path == gone && strings.Contains(f.Reason, "could not be scanned"))
	}
	if !have {
		t.Errorf("unpinnable root: findings = %+v, want a could-not-be-scanned finding for %s", got, gone)
	}
}
