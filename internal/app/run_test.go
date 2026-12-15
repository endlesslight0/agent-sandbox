package app

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/podman"
	"k8c.io/agent-sandbox/internal/podman/podmantest"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/scan"
	"k8c.io/agent-sandbox/internal/trust"
)

func TestGitIncludes(t *testing.T) {
	tree, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, ".gitconfig"), []byte("[user]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := gitIncludes([]string{".gitconfig", "conf/new.inc", ".git/local.inc"}, tree, []string{".git"})
	if err != nil {
		t.Fatal(err)
	}
	// Covered by the .git entry: neither returned nor created.
	if diff := cmp.Diff([]string{".gitconfig", "conf/new.inc"}, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if b, err := os.ReadFile(filepath.Join(tree, ".gitconfig")); err != nil || string(b) != "[user]\n" {
		t.Errorf("existing include changed: %q, %v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(tree, "conf", "new.inc")); err != nil || fi.Size() != 0 {
		t.Errorf("missing include not created empty: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tree, ".git")); err == nil {
		t.Error("created a path under a covered deny-list entry")
	}

	if err := os.Symlink(t.TempDir(), filepath.Join(tree, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := gitIncludes([]string{"linked/x.inc"}, tree, nil); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlinked include: err = %v", err)
	}
}

func TestProjectConfigIsTheApprovedSnapshot(t *testing.T) {
	e := &env{paths: paths.Paths{DataDir: "/data"}, proj: project.Project{Root: "/proj", ID: "p1"}}
	if got := e.projectConfig(trust.Trusted); got != "/data/trust/p1/snapshot/config.toml" {
		t.Errorf("trusted: %q", got)
	}
	// Implicit: .agent-sandbox/ was absent at the check; a config that
	// appears later is unapproved.
	if got := e.projectConfig(trust.Implicit); got != "" {
		t.Errorf("implicit: %q", got)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProtectedFileBindsOutsideTree(t *testing.T) {
	base := t.TempDir()
	tree := filepath.Join(base, "tree")
	writeTestFile(t, filepath.Join(tree, ".envrc"), "tree")
	data := filepath.Join(base, "data")
	inner := filepath.Join(data, "x.conf")
	writeTestFile(t, inner, "inner")
	staged := filepath.Join(base, "staged.conf")
	writeTestFile(t, staged, "staged")
	admin := filepath.Join(base, "admin")
	commondir := filepath.Join(admin, "commondir")
	gitdir := filepath.Join(admin, "gitdir")
	configWT := filepath.Join(admin, "config.worktree")
	for _, p := range []string{commondir, gitdir, configWT} {
		writeTestFile(t, p, "x")
	}
	guestData := "/guest/data"
	ms := []mounts.Mount{
		{Src: tree, Dst: tree, Relabel: true},
		{Src: data, Dst: guestData},
		{Src: inner, Dst: guestData + "/x.conf", RO: true},
		{Src: admin, Dst: admin},
		{Src: commondir, Dst: commondir, RO: true},
		{Src: gitdir, Dst: gitdir, RO: true},
		{Src: configWT, Dst: configWT, RO: true},
		{Src: staged, Dst: "/staged.conf", RO: true},
		{Src: filepath.Join(tree, ".envrc"), Dst: filepath.Join(tree, ".envrc"), RO: true},
	}
	got := protectedFileBinds(tree, ms)
	want := []scan.ExternalFile{
		{Path: commondir, Guest: commondir},
		{Path: configWT, Guest: configWT},
		{Path: gitdir, Guest: gitdir},
		{Path: inner, Guest: guestData + "/x.conf"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("protectedFileBinds (-want +got):\n%s", diff)
	}
}

func TestInitBaselineMergesNewAndAcceptsAfterReview(t *testing.T) {
	data := t.TempDir()
	e := &env{paths: paths.Paths{DataDir: data}}
	tree := t.TempDir()
	envrc := filepath.Join(tree, ".envrc")
	writeTestFile(t, envrc, "one\n")
	statePath := scan.StatePath(data, "p-1")
	baselinePath := scan.TreeBaselinePath(data, "p-1", tree, tree)
	deny := []string{".envrc", ".mcp.json"}

	b, err := e.initBaseline(statePath, baselinePath, tree, deny, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldHash := b.Files[envrc].Hash
	if oldHash == "" {
		t.Fatalf("first baseline = %+v", b.Files)
	}

	// A protected file that appears after the baseline was recorded is added
	// without overwriting existing entries; the old hash stays so a later
	// change to it is still detected.
	mcp := filepath.Join(tree, ".mcp.json")
	writeTestFile(t, mcp, "new\n")
	writeTestFile(t, envrc, "two\n")
	b, err = e.initBaseline(statePath, baselinePath, tree, deny, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b.Files[envrc].Hash != oldHash {
		t.Error("merge overwrote the existing baseline entry")
	}
	if b.Files[mcp].Hash == "" {
		t.Error("newly present protected file was not merged into the baseline")
	}

	// Deleting the findings file after a reported finding is the user's
	// acceptance: the next startup snapshots the current state, including
	// any files that appeared after the old baseline.
	marked := *b
	marked.Findings = true
	if err := scan.SaveBaseline(baselinePath, marked); err != nil {
		t.Fatal(err)
	}
	if err := scan.Save(statePath, []scan.Finding{{Path: mcp, Reason: "planted"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	b, err = e.initBaseline(statePath, baselinePath, tree, deny, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b.Findings {
		t.Error("accepted baseline still marked as having findings")
	}
	if b.Files[envrc].Hash == oldHash {
		t.Error("accepted baseline did not snapshot the current file")
	}
	if b.Files[mcp].Hash == "" {
		t.Error("accepted baseline lacks the newly protected file")
	}
}

func newPostScanEnv(t *testing.T) (*env, string) {
	t.Helper()
	data := t.TempDir()
	return &env{
		paths: paths.Paths{DataDir: data},
		pm:    podman.Client{R: &podmantest.Fake{}},
	}, data
}

// A finding that came only from the post-session scan (not from a baseline
// hash change) must still mark the baseline, so deleting the findings file
// accepts and snapshots the new protected file.
func TestPostScanScanOnlyFindingMarksBaseline(t *testing.T) {
	e, data := newPostScanEnv(t)
	tree := t.TempDir()
	statePath := scan.StatePath(data, "p-1")
	baselinePath := scan.TreeBaselinePath(data, "p-1", tree, tree)
	deny := []string{".claude/settings.json"}
	baseline := &scan.Baseline{Files: map[string]scan.FileState{}}
	if err := scan.SaveBaseline(baselinePath, *baseline); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(tree, ".claude", "settings.json")
	writeTestFile(t, settings, "{}\n")
	e.postScan(context.Background(), "c", scan.Input{
		Root: tree,
		Deny: deny,
	}, nil, nil, mounts.Plan{}, statePath, baselinePath, baseline, nil)
	fs, err := scan.Load(statePath)
	if err != nil || len(fs) == 0 || fs[0].Path != settings {
		t.Fatalf("findings = %+v, %v", fs, err)
	}
	b, err := scan.LoadBaseline(baselinePath)
	if err != nil || b == nil || !b.Findings {
		t.Fatalf("baseline after scan-only finding = %+v, %v; want Findings", b, err)
	}
	// Accepting deletes the findings file; the next startup snapshots the
	// newly protected file.
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	b, err = e.initBaseline(statePath, baselinePath, tree, deny, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b.Findings || b.Files[settings].Hash == "" {
		t.Errorf("accepted baseline = %+v", b)
	}
}

func TestPostScanKeepsFindingsFileOnLoadError(t *testing.T) {
	e, data := newPostScanEnv(t)
	tree := t.TempDir()
	statePath := scan.StatePath(data, "p-1")
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(statePath), statePath); err != nil {
		t.Fatal(err)
	}
	e.postScan(context.Background(), "c", scan.Input{Root: tree}, nil, nil, mounts.Plan{}, statePath, "", nil, nil)
	fi, err := os.Lstat(statePath)
	if err != nil {
		t.Fatalf("findings path removed: %v", err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("findings path changed: %v", fi.Mode())
	}
}

// postScan takes the per-project state lock before loading and saving, so
// it cannot overlap another session's update and delete its finding.
func TestPostScanSerializesWithStateLock(t *testing.T) {
	e, data := newPostScanEnv(t)
	tree := t.TempDir()
	keep := filepath.Join(tree, "keep")
	writeTestFile(t, keep, "x")
	statePath := scan.StatePath(data, "p-1")
	unlock, err := scan.LockState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		e.postScan(context.Background(), "c", scan.Input{Root: tree}, nil, nil, mounts.Plan{}, statePath, "", nil, nil)
		close(done)
	}()
	select {
	case <-done:
		unlock()
		t.Fatal("postScan did not wait for the state lock")
	case <-time.After(100 * time.Millisecond):
	}
	if err := scan.Save(statePath, []scan.Finding{{Path: keep, Reason: "concurrent"}}); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("postScan did not finish after the lock was released")
	}
	fs, err := scan.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Path != keep {
		t.Errorf("concurrent finding lost: %+v", fs)
	}
	if slices.ContainsFunc(fs, func(f scan.Finding) bool { return !strings.Contains(f.Path, tree) }) {
		t.Errorf("unexpected finding: %+v", fs)
	}
}

func TestCanonicalHostPathAndPaths(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(base, "Real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "Link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	if got := canonicalHostPath(filepath.Join(link, "new")); got != filepath.Join(realDir, "new") {
		t.Errorf("canonicalHostPath = %q, want %q", got, filepath.Join(realDir, "new"))
	}
	p := canonicalPaths(paths.Paths{
		Home: link, ConfigHome: filepath.Join(link, ".config"), DataHome: filepath.Join(link, ".local", "share"),
		XDGRuntime: filepath.Join(link, "run"), ConfigDir: filepath.Join(link, "cfg"),
		DataDir: filepath.Join(link, "data"), RuntimeDir: filepath.Join(link, "rt"),
	})
	want := paths.Paths{
		Home: realDir, ConfigHome: filepath.Join(realDir, ".config"), DataHome: filepath.Join(realDir, ".local", "share"),
		XDGRuntime: filepath.Join(realDir, "run"), ConfigDir: filepath.Join(realDir, "cfg"),
		DataDir: filepath.Join(realDir, "data"), RuntimeDir: filepath.Join(realDir, "rt"),
	}
	if diff := cmp.Diff(want, p); diff != "" {
		t.Errorf("canonicalPaths (-want +got):\n%s", diff)
	}
}
