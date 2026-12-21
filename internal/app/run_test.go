package app

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/hostfs"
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
	if err := os.Mkdir(filepath.Join(tree, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A compare pass creates nothing: the include is returned but the
	// missing path is left for the prepare pass.
	got, err := gitIncludes([]string{"conf/new.inc"}, tree, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"conf/new.inc"}, got); diff != "" {
		t.Errorf("compare pass (-want +got):\n%s", diff)
	}
	if _, err := os.Stat(filepath.Join(tree, "conf", "new.inc")); err == nil {
		t.Error("compare pass created a missing include")
	}

	got, err = gitIncludes([]string{".gitconfig", "conf/new.inc", ".git/local.inc"}, tree, []string{".git"}, true)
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
	if _, err := os.Stat(filepath.Join(tree, ".git", "local.inc")); err == nil {
		t.Error("created a path under a covered deny-list entry")
	}

	// A missing deny-list entry is materialized by creating the include under
	// it; the entry then exists, is overlaid, and covers the include, so the
	// include is not mounted a second time. Both passes give the same plan.
	for _, prepare := range []bool{false, true, false} {
		got, err = gitIncludes([]string{"ro/git.inc"}, tree, []string{"ro"}, prepare)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Errorf("include under a missing covering entry (prepare=%v) = %q, want none", prepare, got)
		}
	}
	if _, err := os.Stat(filepath.Join(tree, "ro", "git.inc")); err != nil {
		t.Errorf("include under a missing deny-list entry not created: %v", err)
	}
	if present, err := mounts.ResolveDeny(tree, []string{"ro"}); err != nil || !cmp.Equal(present, []string{"ro"}) {
		t.Errorf("ResolveDeny after creating include = %q, %v; want [ro]", present, err)
	}

	// A symlink below an existing covering entry is refused: the overlay
	// would follow it.
	if err := os.Mkdir(filepath.Join(tree, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tree, "conf"), filepath.Join(tree, ".vscode", "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := gitIncludes([]string{".vscode/link/new.inc"}, tree, []string{".vscode"}, true); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("include through a symlink under a covered entry: err = %v", err)
	}

	// A dangling symlink is refused too, as leaf or as a parent.
	if err := os.Symlink("../missing", filepath.Join(tree, ".vscode", "dangling")); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{".vscode/dangling", ".vscode/dangling/new.inc"} {
		if _, err := gitIncludes([]string{rel}, tree, []string{".vscode"}, false); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("include through dangling symlink %s: err = %v", rel, err)
		}
	}

	if err := os.Symlink(t.TempDir(), filepath.Join(tree, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := gitIncludes([]string{"linked/x.inc"}, tree, nil, true); err == nil || !strings.Contains(err.Error(), "symlink") {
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

func TestInitBaselineMergesNewAndAcceptsAfterReview(t *testing.T) {
	data := t.TempDir()
	e := &env{paths: paths.Paths{DataDir: data}}
	tree := t.TempDir()
	envrc := filepath.Join(tree, ".envrc")
	writeTestFile(t, envrc, "one\n")
	statePath := scan.StatePath(data, "p-1")
	baselinePath := scan.TreeBaselinePath(data, "p-1", tree, tree)
	deny := []string{".envrc", ".mcp.json"}

	b, err := e.initBaseline(context.Background(), statePath, baselinePath, tree, deny)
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
	b, err = e.initBaseline(context.Background(), statePath, baselinePath, tree, deny)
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
	b, err = e.initBaseline(context.Background(), statePath, baselinePath, tree, deny)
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
	e.postScan(context.Background(), "c", caseScan{
		in:           scan.Input{Root: tree, Deny: deny},
		statePath:    statePath,
		baselinePath: baselinePath,
		baseline:     baseline,
	})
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
	b, err = e.initBaseline(context.Background(), statePath, baselinePath, tree, deny)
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
	e.postScan(context.Background(), "c", caseScan{in: scan.Input{Root: tree}, statePath: statePath})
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
		e.postScan(context.Background(), "c", caseScan{in: scan.Input{Root: tree}, statePath: statePath})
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

// A clean session must not overwrite a baseline Findings=true marker written
// by a concurrent session for the same tree. The second session waits on the
// state lock while the marker is saved, then finishes clean.
func TestPostScanConcurrentCleanSessionPreservesFindingsMarker(t *testing.T) {
	e, data := newPostScanEnv(t)
	tree := t.TempDir()
	envrc := filepath.Join(tree, ".envrc")
	writeTestFile(t, envrc, "x\n")
	statePath := scan.StatePath(data, "p-1")
	baselinePath := scan.TreeBaselinePath(data, "p-1", tree, tree)
	files, err := scan.Snapshot(tree, []string{".envrc"})
	if err != nil {
		t.Fatal(err)
	}
	base := &scan.Baseline{Files: files}
	if err := scan.SaveBaseline(baselinePath, *base); err != nil {
		t.Fatal(err)
	}
	unlock, err := scan.LockState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	marked := *base
	marked.Findings = true
	if err := scan.SaveBaseline(baselinePath, marked); err != nil {
		unlock()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		e.postScan(context.Background(), "c", caseScan{
			in:           scan.Input{Root: tree, Deny: []string{".envrc"}},
			statePath:    statePath,
			baselinePath: baselinePath,
			baseline:     base,
		})
		close(done)
	}()
	select {
	case <-done:
		unlock()
		t.Fatal("clean postScan did not wait for the state lock")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("postScan did not finish after the lock was released")
	}
	got, err := scan.LoadBaseline(baselinePath)
	if err != nil || got == nil || !got.Findings {
		t.Errorf("clean session overwrote concurrent Findings marker: %+v, %v", got, err)
	}
}

func TestPostScanCleanTreeReplacesBaselineDespiteOtherFindings(t *testing.T) {
	e, data := newPostScanEnv(t)
	e.pm = podman.Client{R: &podmantest.Fake{Handler: func([]string) podmantest.Result {
		return podmantest.Result{Err: io.EOF}
	}}}
	tree := t.TempDir()
	statePath := scan.StatePath(data, "p-1")
	baselinePath := scan.TreeBaselinePath(data, "p-1", tree, tree)
	other := filepath.Join(t.TempDir(), "other")
	writeTestFile(t, other, "x")
	if err := scan.Save(statePath, []scan.Finding{{Path: other, Reason: "other tree"}}); err != nil {
		t.Fatal(err)
	}
	if err := scan.SaveBaseline(baselinePath, scan.Baseline{Files: map[string]scan.FileState{
		filepath.Join(tree, ".envrc"): {Hash: "old", Mode: 0o644},
	}}); err != nil {
		t.Fatal(err)
	}
	envrc := filepath.Join(tree, ".envrc")
	writeTestFile(t, envrc, "new\n")
	after, err := scan.Snapshot(tree, []string{".envrc"})
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	e.postScan(context.Background(), "c", caseScan{
		in:           scan.Input{Root: tree, Deny: []string{".envrc"}},
		plan:         mounts.Plan{Mounts: []mounts.Mount{{Src: envrc, Dst: envrc, RO: true}}},
		statePath:    statePath,
		baselinePath: baselinePath,
		baseline:     &scan.Baseline{Files: map[string]scan.FileState{}},
	})
	_ = w.Close()
	os.Stderr = old
	_, _ = io.Copy(&stderr, r)
	_ = r.Close()
	if !strings.Contains(stderr.String(), "WARNING") {
		t.Errorf("other tree's finding was not warned:\n%s", stderr.String())
	}
	got, err := scan.LoadBaseline(baselinePath)
	if err != nil || got == nil || got.Findings {
		t.Fatalf("baseline after clean tree session = %+v, %v", got, err)
	}
	if diff := cmp.Diff(after, got.Files); diff != "" {
		t.Errorf("clean tree baseline not replaced (-want +got):\n%s", diff)
	}
}

func TestPostScanLockFailureStillWarnsAboutCurrentFindings(t *testing.T) {
	e, data := newPostScanEnv(t)
	tree := t.TempDir()
	statePath := scan.StatePath(data, "p-1")
	if err := os.MkdirAll(statePath+".lock", 0o700); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(tree, "sub", ".git")
	writeTestFile(t, filepath.Join(nested, "config"), "[core]\n")
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	e.postScan(context.Background(), "c", caseScan{
		in:        scan.Input{Root: tree},
		statePath: statePath,
	})
	_ = w.Close()
	os.Stderr = old
	var stderr bytes.Buffer
	_, _ = io.Copy(&stderr, r)
	_ = r.Close()
	out := stderr.String()
	if !strings.Contains(out, "locking") || !strings.Contains(out, "WARNING") || !strings.Contains(out, nested) {
		t.Errorf("lock failure dropped current finding warning:\n%s", out)
	}
}

// Explicit `agent-sandbox trust` and the implicit trust prompt in run show
// the same global allow_case_insensitive_fs context.
func TestTrustPromptContextIncludesGlobalCaseOptIn(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	xdg := filepath.Join(base, "run")
	proj := filepath.Join(home, "src", "proj")
	for _, d := range []string{home, xdg, proj} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p := paths.Paths{
		Home: home, ConfigHome: filepath.Join(home, ".config"), DataHome: filepath.Join(home, ".local", "share"),
		XDGRuntime: xdg, ConfigDir: filepath.Join(home, ".config", "agent-sandbox"),
		DataDir: filepath.Join(home, ".local", "share", "agent-sandbox"), RuntimeDir: filepath.Join(xdg, "agent-sandbox"),
	}
	if err := os.MkdirAll(p.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, p.GlobalConfig(), "allow_case_insensitive_fs = true\n")
	e := &env{paths: p, proj: project.Project{Root: proj, ID: project.ComputeID(proj)}}
	if got := e.trustPromptContext(); !strings.Contains(got, "allow_case_insensitive_fs = true (global)") {
		t.Errorf("trust prompt context = %q, want global case opt-in warning", got)
	}
	writeTestFile(t, p.GlobalConfig(), "allow_case_insensitive_fs = false\n")
	if got := e.trustPromptContext(); got != "" {
		t.Errorf("trust prompt context without opt-in = %q, want empty", got)
	}
}

// The ro-mode case gate includes the main .git directory, not only the
// project root: a .git directory or gitdir-pointer file on a case-insensitive
// volume must be refused too. A dangling .git-file target is skipped rather
// than failing the case probe with ENOENT.
func TestProjectCaseDirsIncludesMainGitDir(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitDir, dirs, err := projectGitDirs(root)
	if err != nil {
		t.Fatal(err)
	}
	dotGit := filepath.Join(root, ".git")
	if gitDir != dotGit {
		t.Errorf("projectGitDirs gitDir = %q, want %q", gitDir, dotGit)
	}
	if !slices.Equal(dirs, []string{root, dotGit}) {
		t.Fatalf("projectCaseDirs = %q, want [%s %s]", dirs, root, dotGit)
	}
	detect := func(p string) (bool, error) { return p != dotGit, nil }
	if _, err := checkCaseGate(config.Defaults(), dirs, detect); err == nil || !strings.Contains(err.Error(), dotGit) {
		t.Errorf("case gate with folded .git = %v, want refusal naming %s", err, dotGit)
	}
	fold, err := checkCaseGate(config.Config{AllowCaseInsensitiveFS: true, Mounts: nil}, dirs, detect)
	if err != nil || !fold {
		t.Errorf("with opt-in: fold=%v err=%v; want true,nil", fold, err)
	}
	// A .git file pointing to an existing outside directory includes it.
	other := filepath.Join(t.TempDir(), "gitdir")
	if err := os.Mkdir(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: "+other+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitDir, dirs, err = projectGitDirs(root)
	if err != nil {
		t.Fatal(err)
	}
	if gitDir != other || !slices.Equal(dirs, []string{root, other}) {
		t.Errorf("projectGitDirs(.git file) = gitDir %q dirs %q, want %s [%s %s]", gitDir, dirs, other, root, other)
	}
	// A dangling .git file target is left out of the case gate (so the
	// subsequent pathconf/stat probe does not fail with ENOENT), while the
	// parsed gitDir is still returned for later mount/scan use.
	missing := filepath.Join(t.TempDir(), "missing-gitdir")
	if err := os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: "+missing+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitDir, dirs, err = projectGitDirs(root)
	if err != nil {
		t.Fatalf("dangling .git file: %v", err)
	}
	if gitDir != missing || !slices.Equal(dirs, []string{root}) {
		t.Errorf("dangling .git file = gitDir %q dirs %q, want %s [%s]", gitDir, dirs, missing, root)
	}
}

// projectGitDirs resolves hostgit.GitDirs once and passes that result to the
// case gate and later mount/scan use, so a concurrent .git change cannot
// make them disagree.
func TestProjectGitDirsLooksUpOnce(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(t.TempDir(), "first")
	second := filepath.Join(t.TempDir(), "second")
	for _, d := range []string{first, second} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := hostGitDirs
	t.Cleanup(func() { hostGitDirs = old })
	calls := 0
	hostGitDirs = func(r string) (string, string, bool, error) {
		calls++
		if calls == 1 {
			return first, first, true, nil
		}
		return second, second, true, nil
	}
	gitDir, dirs, err := projectGitDirs(root)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("GitDirs lookup calls = %d, want 1", calls)
	}
	if gitDir != first || !slices.Equal(dirs, []string{root, first}) {
		t.Errorf("projectGitDirs = gitDir %q dirs %q, want %s [%s %s]", gitDir, dirs, first, root, first)
	}
}

func TestCaseDirs(t *testing.T) {
	cfg := config.Config{Mounts: []config.Mount{
		{Src: "/ro", Dst: "/ro", RO: true},
		{Src: "/rw", Dst: "/rw"},
	}}
	got := caseDirs(cfg, []string{"/project"})
	if want := []string{"/project", "/rw"}; !slices.Equal(got, want) {
		t.Errorf("caseDirs = %q, want %q", got, want)
	}
}

// With allow_case_insensitive_fs set, the case-folded scan and protected-file
// baseline are enabled even when the filesystem itself is case-sensitive.
func TestCaseFoldOptInOnCaseSensitiveVolume(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if cs, err := hostfs.CaseSensitive(dir); err != nil || !cs {
		t.Skip("test temp dir is not on a case-sensitive filesystem")
	}
	e := &env{}
	fold, err := e.caseGate(config.Config{AllowCaseInsensitiveFS: true}, []string{dir})
	if err != nil || !fold {
		t.Errorf("opt-in on case-sensitive dir: fold=%v err=%v; want true,nil", fold, err)
	}
	fold, err = e.caseGate(config.Defaults(), []string{dir})
	if err != nil || fold {
		t.Errorf("no opt-in on case-sensitive dir: fold=%v err=%v; want false,nil", fold, err)
	}
	// Deterministic injectable version too (covers hosts whose temp dir is
	// case-insensitive).
	detectTrue := func(string) (bool, error) { return true, nil }
	fold, err = checkCaseGate(config.Config{AllowCaseInsensitiveFS: true}, []string{dir}, detectTrue)
	if err != nil || !fold {
		t.Errorf("checkCaseGate opt-in: fold=%v err=%v; want true,nil", fold, err)
	}
}
