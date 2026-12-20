package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/podman"
	"k8c.io/agent-sandbox/internal/podman/podmantest"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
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

	b, err := e.initBaseline(context.Background(), statePath, baselinePath, tree, deny, nil)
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
	b, err = e.initBaseline(context.Background(), statePath, baselinePath, tree, deny, nil)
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
	b, err = e.initBaseline(context.Background(), statePath, baselinePath, tree, deny, nil)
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
	b, err = e.initBaseline(context.Background(), statePath, baselinePath, tree, deny, nil)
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
			in:           scan.Input{Root: tree},
			statePath:    statePath,
			baselinePath: baselinePath,
			baseline:     base,
			snap:         treeSnapshot{enabled: true, tree: tree, deny: []string{".envrc"}},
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
		// Home stays the raw $HOME spelling: it is the guest home path.
		Home: link, ConfigHome: filepath.Join(realDir, ".config"), DataHome: filepath.Join(realDir, ".local", "share"),
		XDGRuntime: filepath.Join(realDir, "run"), ConfigDir: filepath.Join(realDir, "cfg"),
		DataDir: filepath.Join(realDir, "data"), RuntimeDir: filepath.Join(realDir, "rt"),
	}
	if diff := cmp.Diff(want, p); diff != "" {
		t.Errorf("canonicalPaths (-want +got):\n%s", diff)
	}
}

// A symlinked $HOME keeps the raw spelling as the guest home volume
// destination and session HOME, while host safety checks use its resolved
// path and the policy hash is unaffected by host-side canonicalization.
func TestSymlinkedHomeKeepsRawGuestDestination(t *testing.T) {
	// On macOS $TMPDIR is a protected path; create the fixture under the
	// host's real $HOME when possible, falling back to t.TempDir elsewhere.
	var base string
	if home := os.Getenv("HOME"); filepath.IsAbs(home) {
		if dir, err := os.MkdirTemp(home, ".asb-symhome-"); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			if base, err = filepath.EvalSymlinks(dir); err != nil {
				t.Fatal(err)
			}
		}
	}
	if base == "" {
		var err error
		if base, err = filepath.EvalSymlinks(t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}
	realHome := filepath.Join(base, "real-home")
	linkHome := filepath.Join(base, "home-link")
	projectRoot := filepath.Join(realHome, "src", "proj")
	xdg := filepath.Join(base, "run")
	for _, d := range []string{
		realHome, filepath.Join(realHome, ".ssh"), filepath.Join(realHome, "data"),
		projectRoot, filepath.Join(projectRoot, ".git"), xdg,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(realHome, linkHome); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realHome, "data", "kind.yaml"), []byte("kind\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realHome, ".ssh", "id"), []byte("key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", linkHome)
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	t.Setenv("AGENT_SANDBOX_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("AGENT_SANDBOX_DATA_DIR", filepath.Join(base, "data"))
	// The project lives under the resolved real home: resolve succeeds and
	// keeps the project at its real host path while the guest home volume is
	// mounted at the raw $HOME spelling.
	t.Chdir(projectRoot)
	e, err := resolve()
	if err != nil {
		t.Fatal(err)
	}
	if e.paths.Home != linkHome {
		t.Errorf("resolved Home = %q, want raw %q", e.paths.Home, linkHome)
	}
	if e.proj.Root != projectRoot {
		t.Errorf("resolved project root = %q, want real path %q", e.proj.Root, projectRoot)
	}
	if e.configEnv().Home != linkHome {
		t.Errorf("configEnv Home = %q, want raw %q", e.configEnv().Home, linkHome)
	}

	planFor := func(home string) mounts.Plan {
		plan, err := mounts.Build(mounts.Input{
			Root: projectRoot, ID: e.proj.ID, Home: home,
			Binary: filepath.Join(base, "bin", "agent-sandbox"),
			Config: config.Defaults(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	// canonicalPaths must not resolve Home: the policy hash built from the
	// canonicalized Paths is identical to one built from raw host paths, so
	// host-side path canonicalization never changes the config hash.
	rawPaths := paths.Paths{
		Home: linkHome, ConfigHome: filepath.Join(linkHome, ".config"),
		DataHome:   filepath.Join(linkHome, ".local", "share"),
		XDGRuntime: xdg, ConfigDir: filepath.Join(linkHome, "cfg"),
		DataDir: filepath.Join(linkHome, "data"), RuntimeDir: filepath.Join(xdg, "agent-sandbox"),
	}
	canonicalized := canonicalPaths(rawPaths)
	if canonicalized.Home != linkHome {
		t.Errorf("canonicalPaths changed Home to %q, want raw %q", canonicalized.Home, linkHome)
	}
	rawPlan, canonPlan := planFor(rawPaths.Home), planFor(canonicalized.Home)
	var homeDst []string
	var projectMount *mounts.Mount
	for i := range rawPlan.Mounts {
		m := &rawPlan.Mounts[i]
		if m.Volume && m.Dst != "/cache" && !strings.HasPrefix(m.Dst, "/cache/") {
			homeDst = append(homeDst, m.Dst)
		}
		if !m.Volume && !m.HostVolume && m.Src == projectRoot && m.Dst == projectRoot {
			projectMount = m
		}
	}
	if !slices.Contains(homeDst, linkHome) || slices.Contains(homeDst, realHome) {
		t.Errorf("home volume mount destinations = %q, want raw %q and not %q", homeDst, linkHome, realHome)
	}
	// Documented geometry: the home volume mounts at the raw $HOME link
	// spelling, while the project stays mounted at its real host path (it is
	// not lexically nested under the raw guest $HOME).
	if projectMount == nil {
		t.Fatalf("plan lacks project mount at real path %s: %+v", projectRoot, rawPlan.Mounts)
	}
	if strings.HasPrefix(projectRoot+"/", filepath.Clean(linkHome)+"/") {
		t.Errorf("project root %s is unexpectedly under raw guest home %s", projectRoot, linkHome)
	}
	hash := func(p mounts.Plan) string {
		return sandbox.ConfigHash(sandbox.RunInput{Container: "asb-x-default", Mounts: p.Mounts, Image: "img"})
	}
	if got, want := hash(canonPlan), hash(rawPlan); got != want {
		t.Errorf("config hash changed by host-side canonicalization: %q != %q", got, want)
	}
	if got, want := hash(planFor(e.paths.Home)), hash(rawPlan); got != want {
		t.Errorf("resolved env config hash differs from raw HOME plan: %q != %q", got, want)
	}

	// Config validation expands ~ against the raw guest HOME but resolves
	// host sources and protected-path checks through the symlink.
	env := e.configEnv()
	env.ConfigHome = filepath.Join(realHome, ".config")
	env.DataHome = filepath.Join(realHome, ".local", "share")
	env.DataDir = filepath.Join(realHome, ".local", "share", "agent-sandbox")
	env.ProjectRoot = projectRoot
	global := filepath.Join(base, "global.toml")
	if err := os.WriteFile(global, []byte(`mounts = [{ src = "~/data/kind.yaml", dst = "~/.kube/config", ro = true }]`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(global, "", env)
	if err != nil {
		t.Fatalf("config with symlinked HOME: %v", err)
	}
	if len(cfg.Mounts) != 1 || cfg.Mounts[0].Src != filepath.Join(realHome, "data", "kind.yaml") ||
		cfg.Mounts[0].Dst != filepath.Join(linkHome, ".kube", "config") {
		t.Errorf("resolved mount = %+v, want host source under %s and guest destination under %s", cfg.Mounts, realHome, linkHome)
	}
	if err := os.WriteFile(global, []byte(`mounts = [{ src = "~/.ssh", dst = "/x", ro = true }]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(global, "", env); err == nil || !strings.Contains(err.Error(), "protected") {
		t.Errorf("symlinked HOME .ssh mount = %v, want protected refusal", err)
	}

	// A project at the resolved home is refused even though $HOME is a
	// symlink spelling.
	if err := os.Mkdir(filepath.Join(realHome, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(realHome)
	if _, err := resolve(); err == nil || !strings.Contains(err.Error(), "$HOME") {
		t.Errorf("resolve at resolved home = %v, want $HOME refusal", err)
	}
}

func TestPostScanCleanTreeReplacesBaselineDespiteOtherFindings(t *testing.T) {
	e, data := newPostScanEnv(t)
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
	after := map[string]scan.FileState{
		filepath.Join(tree, ".envrc"): {Hash: "new", Mode: 0o600},
	}
	var stderr bytes.Buffer
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	e.postScan(context.Background(), "c", caseScan{
		in:           scan.Input{Root: tree},
		statePath:    statePath,
		baselinePath: baselinePath,
		baseline:     &scan.Baseline{Files: map[string]scan.FileState{}},
		after:        after,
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

func TestWorktreeRunDirRefusesLegacyLocationWithoutOptIn(t *testing.T) {
	base := t.TempDir()
	current := filepath.Join(base, "new", "p-1")
	legacy := filepath.Join(base, "old", "p-1")
	writeTestFile(t, filepath.Join(legacy, "wt", "keep"), "x")
	dirs := []string{current, legacy}
	_, err := worktreeRunDir(dirs, "wt")
	if err == nil || !strings.Contains(err.Error(), "worktree rm wt") || !strings.Contains(err.Error(), current) {
		t.Fatalf("legacy worktree dir = %v, want refusal with removal instructions", err)
	}
	// A worktree in the current directory is accepted.
	writeTestFile(t, filepath.Join(current, "wt", "keep"), "x")
	got, err := worktreeRunDir(dirs, "wt")
	if err != nil || got != current {
		t.Errorf("current worktree dir = %q, %v", got, err)
	}
}

func TestLiveBinaryHashes(t *testing.T) {
	h1 := strings.Repeat("1", 64)
	h2 := strings.Repeat("2", 64)
	f := &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		if args[0] == "ps" {
			return podmantest.Result{Out: `[
				{"Id":"a","Labels":{"` + labels.Binary + `":"` + h1 + `"}},
				{"Id":"b","Labels":{}},
				{"Id":"c","Labels":{"` + labels.Binary + `":"` + h2 + `"}}
			]`}
		}
		return podmantest.Result{}
	}}
	e := &env{pm: podman.Client{R: f}}
	got, ok := liveBinaryHashes(context.Background(), e.pm)
	if !ok || !slices.Equal(got, []string{h1, h2}) {
		t.Errorf("liveBinaryHashes = %q, %v", got, ok)
	}
	f.Handler = func(args []string) podmantest.Result { return podmantest.Result{Err: context.Canceled} }
	if got, ok := liveBinaryHashes(context.Background(), e.pm); ok || got != nil {
		t.Errorf("failed list = %q, %v; want nil, false", got, ok)
	}
}

func TestStatPathRefusesSymlinkAndSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	dirlink := filepath.Join(dir, "dirlink")
	if err := os.Symlink(dir, dirlink); err != nil {
		t.Fatal(err)
	}
	if isDir, err := statPath(dir); err != nil || !isDir {
		t.Errorf("statPath(dir) = %v, %v", isDir, err)
	}
	if isDir, err := statPath(file); err != nil || isDir {
		t.Errorf("statPath(file) = %v, %v", isDir, err)
	}
	for _, p := range []string{link, dirlink} {
		if _, err := statPath(p); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("statPath(%s) = %v, want symlink refusal", p, err)
		}
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := statPath(fifo); err == nil || !strings.Contains(err.Error(), "neither") {
		t.Errorf("statPath(fifo) = %v, want special-file refusal", err)
	}
}

func TestVerifyAppleMountSourcesRefusesSymlinkSwap(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(base, "src")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(src, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := mounts.Plan{Mounts: []mounts.Mount{{Src: src, Dst: src}}}
	sources := []applecontainer.SourceCheck{{Mount: 0, Path: src, Type: applecontainer.SourceDirectory}}
	if err := verifyAppleMountSources(sources, nil); err != nil {
		t.Fatalf("valid plan: %v", err)
	}
	if err := os.RemoveAll(src); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base, src); err != nil {
		t.Fatal(err)
	}
	plan.Mounts = []mounts.Mount{{Src: src, Dst: src}}
	sources = []applecontainer.SourceCheck{{Mount: 0, Path: src, Type: applecontainer.SourceDirectory}}
	if err := verifyAppleMountSources(sources, nil); err == nil || !strings.Contains(err.Error(), "symlink") && !strings.Contains(err.Error(), "resolves") {
		t.Errorf("swapped source = %v, want symlink/resolve refusal", err)
	}
}

// Stage revalidates the source type Lower recorded, refusing a directory
// swapped to a file (or back) instead of silently skipping nested-target
// validation for the new type.
func TestVerifyAppleMountSourcesRefusesTypeSwaps(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dirPath := filepath.Join(base, "dir")
	filePath := filepath.Join(base, "file")
	if err := os.Mkdir(dirPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	asDir := []applecontainer.SourceCheck{{Mount: 0, Path: dirPath, Type: applecontainer.SourceDirectory}}
	asFile := []applecontainer.SourceCheck{{Mount: 0, Path: filePath, Type: applecontainer.SourceFile}}
	if err := verifyAppleMountSources(asDir, nil); err != nil {
		t.Fatalf("directory source: %v", err)
	}
	if err := verifyAppleMountSources(asFile, nil); err != nil {
		t.Fatalf("file source: %v", err)
	}
	// Directory -> regular file at the same path.
	if err := os.RemoveAll(dirPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dirPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountSources(asDir, nil); err == nil || !strings.Contains(err.Error(), "changed type") ||
		!strings.Contains(err.Error(), "directory -> file") {
		t.Errorf("directory->file swap = %v, want type refusal", err)
	}
	// File -> directory at the same path.
	if err := os.Remove(filePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filePath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountSources(asFile, nil); err == nil || !strings.Contains(err.Error(), "changed type") ||
		!strings.Contains(err.Error(), "file -> directory") {
		t.Errorf("file->directory swap = %v, want type refusal", err)
	}
}

// Host volume directories may be created after Lower runs; Lower validates
// their canonical volume-store path lexically, and Stage revalidates the
// created directory with Resolve(src)==src and the recorded directory type,
// following neither symlinks nor non-directory swaps.
func TestAppleStageRevalidatesHostVolumeSource(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	projectRoot := filepath.Join(base, "proj")
	homeDir := filepath.Join(dataDir, "volumes", "proj-1", "home")
	for _, d := range []string{dataDir, projectRoot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Defaults()
	plan := mounts.Plan{Mounts: []mounts.Mount{
		{Src: projectRoot, Dst: projectRoot},
		{Src: homeDir, Dst: "/Users/u", HostVolume: true},
	}}
	in := applecontainer.Input{
		Container: "asb-proj-1-default",
		Resources: cfg.Resources,
		Plan:      plan,
		DataDir:   dataDir,
		Stat: func(p string) (bool, error) {
			if p == projectRoot {
				return true, nil
			}
			t.Fatalf("unexpected Stat(%q)", p)
			return false, nil
		},
		Resolve: filepath.EvalSymlinks,
		CommandWithBinds: func(b applecontainer.GuestBinds) []string {
			return applecontainer.InitCommand(cfg, 502, nil, project.Hostname(projectRoot), "192.168.65.1", b, initd.SessionUser{})
		},
	}
	lowered, _, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatalf("Lower before host volume exists: %v", err)
	}
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountSources(lowered.Sources, nil); err != nil {
		t.Fatalf("Stage valid host volume source: %v", err)
	}
	// Swap the host volume directory for a symlink after Lower/Stage's
	// volume creation: Stage must refuse instead of following it.
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(homeDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, homeDir); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountSources(lowered.Sources, nil); err == nil ||
		!strings.Contains(err.Error(), "symlink") && !strings.Contains(err.Error(), "resolves") {
		t.Errorf("host volume swapped to symlink = %v, want symlink/resolve refusal", err)
	}
	// Replace the symlink with a regular file (non-directory): the recorded
	// SourceDirectory type must fail the type check.
	if err := os.Remove(homeDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(homeDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountSources(lowered.Sources, nil); err == nil || !strings.Contains(err.Error(), "changed type") {
		t.Errorf("host volume swapped to file = %v, want changed-type refusal", err)
	}
}

// A read-write file mount shares its parent directory with the VM. Lower
// records that directory as its own source check, and Stage revalidates it
// (resolution and type) and re-runs CheckShare on it immediately before
// container run: a parent replaced at the same path after lowering by one
// that may not be shared (here: the root of a volume, whose worktree folder
// the share would expose) is refused, as is a missing CheckShare.
func TestAppleStageRevalidatesSharedParentDirectory(t *testing.T) {
	// Outside $TMPDIR, which config validation protects on macOS.
	tmp := t.TempDir()
	if runtime.GOOS == "darwin" {
		var err error
		if tmp, err = os.MkdirTemp("/private/tmp", "asb-app-test-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	}
	base, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "home")
	projectRoot := filepath.Join(home, "src", "proj")
	notes := filepath.Join(home, "notes")
	file := filepath.Join(notes, "todo.txt")
	for _, d := range []string{projectRoot, notes} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, file, "x")
	volumeRoot := "/" // what MountPoint reports for every path
	env := config.Env{
		Home:        home,
		DataDir:     filepath.Join(base, "data"),
		ProjectRoot: projectRoot,
		MountPoint:  func(string) (string, error) { return volumeRoot, nil },
	}
	checkShare := func(dir string) error { return config.CheckShare(dir, env) }
	cfg := config.Defaults()
	in := applecontainer.Input{
		Container: "asb-proj-1-default",
		Resources: cfg.Resources,
		Plan: mounts.Plan{Mounts: []mounts.Mount{
			{Src: projectRoot, Dst: projectRoot},
			{Src: file, Dst: "/Users/u/todo.txt"},
		}},
		DataDir:    env.DataDir,
		Stat:       statPath,
		Resolve:    filepath.EvalSymlinks,
		CheckShare: checkShare,
		CommandWithBinds: func(b applecontainer.GuestBinds) []string {
			return applecontainer.InitCommand(cfg, 502, nil, project.Hostname(projectRoot), "192.168.65.1", b, initd.SessionUser{})
		},
	}
	lowered, _, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	want := applecontainer.SourceCheck{Mount: 1, Path: notes, Type: applecontainer.SourceDirectory, Share: true}
	if !slices.Contains(lowered.Sources, want) {
		t.Fatalf("Sources lack the shared parent directory %+v: %+v", want, lowered.Sources)
	}
	if err := verifyAppleMountSources(lowered.Sources, checkShare); err != nil {
		t.Fatalf("valid shared parent: %v", err)
	}
	if err := verifyAppleMountSources(lowered.Sources, nil); err == nil || !strings.Contains(err.Error(), "CheckShare") {
		t.Errorf("shared parent without CheckShare = %v, want refusal", err)
	}

	// Replace the parent with another directory at the same path, holding a
	// file of the same name, that is now a volume root: the file's own
	// source check still passes, but the folder may no longer be shared.
	if err := os.RemoveAll(notes); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(notes, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, file, "other")
	volumeRoot = notes
	var fileOnly []applecontainer.SourceCheck
	for _, sc := range lowered.Sources {
		if !sc.Share {
			fileOnly = append(fileOnly, sc)
		}
	}
	if err := verifyAppleMountSources(fileOnly, checkShare); err != nil {
		t.Fatalf("file-only checks = %v; the replacement must pass them for this test to prove anything", err)
	}
	if err := verifyAppleMountSources(lowered.Sources, checkShare); err == nil || !strings.Contains(err.Error(), "worktrees") {
		t.Errorf("replaced shared parent = %v, want a CheckShare refusal", err)
	}

	// A parent swapped to a symlink is refused without being followed.
	volumeRoot = "/"
	if err := os.RemoveAll(notes); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(home, "other")
	if err := os.Mkdir(other, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(other, "todo.txt"), "x")
	if err := os.Symlink(other, notes); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountSources(lowered.Sources, checkShare); err == nil ||
		!strings.Contains(err.Error(), "symlink") && !strings.Contains(err.Error(), "resolves") {
		t.Errorf("shared parent swapped to symlink = %v, want symlink/resolve refusal", err)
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
	if _, _, err := checkCaseGate(config.Defaults(), dirs, detect); err == nil || !strings.Contains(err.Error(), dotGit) {
		t.Errorf("case gate with folded .git = %v, want refusal naming %s", err, dotGit)
	}
	detected, fold, err := checkCaseGate(config.Config{AllowCaseInsensitiveFS: true, Mounts: nil}, dirs, detect)
	if err != nil || !detected || !fold {
		t.Errorf("with opt-in: detected=%v fold=%v err=%v; want true,true,nil", detected, fold, err)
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
	standalone, err := projectCaseDirs(root)
	if err != nil || !slices.Equal(standalone, []string{root}) {
		t.Errorf("projectCaseDirs(dangling) = %q, %v; want [%s], nil", standalone, err, root)
	}
}

// Run/projectGitDirs resolves hostgit.GitDirs once and passes that result to
// the case gate and later mount/scan use, so a concurrent .git change cannot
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
	detected, fold, err := e.caseGate(config.Config{AllowCaseInsensitiveFS: true}, []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if detected || !fold {
		t.Errorf("opt-in on case-sensitive dir: detected=%v fold=%v; want false,true", detected, fold)
	}
	detected, fold, err = e.caseGate(config.Defaults(), []string{dir})
	if err != nil || detected || fold {
		t.Errorf("no opt-in on case-sensitive dir: detected=%v fold=%v err=%v; want false,false,nil", detected, fold, err)
	}
	// Deterministic injectable version too (covers hosts whose temp dir is
	// case-insensitive).
	detectTrue := func(string) (bool, error) { return true, nil }
	detected, fold, err = checkCaseGate(config.Config{AllowCaseInsensitiveFS: true}, []string{dir}, detectTrue)
	if err != nil || detected || !fold {
		t.Errorf("checkCaseGate opt-in: detected=%v fold=%v err=%v; want false,true,nil", detected, fold, err)
	}
}

// testSourceChecks records each non-volume mount's current host type, as
// Lower would have recorded it for the plan.
func testSourceChecks(t *testing.T, plan mounts.Plan) []applecontainer.SourceCheck {
	t.Helper()
	var out []applecontainer.SourceCheck
	for i, m := range plan.Mounts {
		if m.Volume {
			continue
		}
		fi, err := os.Lstat(m.Src)
		if err != nil {
			t.Fatalf("lstat %s: %v", m.Src, err)
		}
		typ := applecontainer.SourceFile
		if fi.IsDir() {
			typ = applecontainer.SourceDirectory
		}
		out = append(out, applecontainer.SourceCheck{Mount: i, Path: m.Src, Type: typ})
	}
	return out
}

// A config directory mount destination under the home volume must not be
// redirected through a session-planted symlink component onto a reserved
// guest path before _init runs.
func TestVerifyAppleHomeMountTargets(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	homeHost := filepath.Join(base, "volume-home")
	if err := os.MkdirAll(homeHost, 0o700); err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join(base, "host-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcFile := filepath.Join(base, "host-file")
	if err := os.WriteFile(srcFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	homeDst := "/Users/u"
	plan := mounts.Plan{Mounts: []mounts.Mount{
		{Src: homeHost, Dst: homeDst, HostVolume: true},
		{Src: srcDir, Dst: homeDst + "/tools/bin"},
		{Src: srcDir, Dst: homeDst + "/src/proj"},
		{Src: srcFile, Dst: homeDst + "/.kube/config", RO: true},
	}}
	// Missing components are allowed, and existing real directories pass;
	// file mounts are skipped (handled no-follow by _init) even under a
	// symlink parent.
	if err := verifyAppleMountTargets(plan, testSourceChecks(t, plan)); err != nil {
		t.Fatalf("missing components: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(homeHost, "tools", "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(homeHost, "src", "proj"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountTargets(plan, testSourceChecks(t, plan)); err != nil {
		t.Fatalf("real directories: %v", err)
	}
	// A symlinked component (for example ~/tools -> /opt/agent-sandbox) is
	// refused.
	if err := os.RemoveAll(filepath.Join(homeHost, "tools")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/agent-sandbox", filepath.Join(homeHost, "tools")); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountTargets(plan, testSourceChecks(t, plan)); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlinked component = %v, want symlink refusal", err)
	}
	// A regular file in place of a directory is refused too.
	if err := os.Remove(filepath.Join(homeHost, "tools")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeHost, "tools"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountTargets(plan, testSourceChecks(t, plan)); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("non-directory component = %v, want refusal", err)
	}
}

// Nested-target validation uses the source types Lower recorded and Stage
// validated: swapping a directory mount source to a file must not skip
// validation of a nested destination target.
func TestVerifyAppleMountTargetsUsesValidatedType(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(base, "data")
	innerSrc := filepath.Join(base, "inner-src")
	for _, d := range []string{data, innerSrc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	plan := mounts.Plan{Mounts: []mounts.Mount{
		{Src: data, Dst: "/mnt/data"},
		{Src: innerSrc, Dst: "/mnt/data/tools/bin"},
	}}
	sources := []applecontainer.SourceCheck{
		{Mount: 0, Path: data, Type: applecontainer.SourceDirectory},
		{Mount: 1, Path: innerSrc, Type: applecontainer.SourceDirectory},
	}
	if err := os.Remove(innerSrc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(innerSrc, []byte("swapped\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/agent-sandbox", filepath.Join(data, "tools")); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountTargets(plan, sources); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("nested target validation after source swap = %v, want symlink refusal", err)
	}
}

// A config mount destination nested under another writable config directory
// mount is validated against that outer host directory too: a session-planted
// tools -> /opt/agent-sandbox symlink inside the outer mount is refused.
func TestVerifyAppleMountTargetsRefusesNestedConfigSymlink(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(base, "data")
	payload := filepath.Join(base, "payload")
	for _, d := range []string{data, payload} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	plan := mounts.Plan{Mounts: []mounts.Mount{
		{Src: data, Dst: "/mnt/data"},
		{Src: payload, Dst: "/mnt/data/tools/bin"},
	}}
	// Missing components are allowed.
	if err := verifyAppleMountTargets(plan, testSourceChecks(t, plan)); err != nil {
		t.Fatalf("missing nested target: %v", err)
	}
	// A real non-symlink nested destination is accepted.
	if err := os.MkdirAll(filepath.Join(data, "tools", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountTargets(plan, testSourceChecks(t, plan)); err != nil {
		t.Fatalf("real nested target: %v", err)
	}
	// A symlinked component in the outer writable host directory is refused.
	if err := os.RemoveAll(filepath.Join(data, "tools")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/agent-sandbox", filepath.Join(data, "tools")); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountTargets(plan, testSourceChecks(t, plan)); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlinked nested component = %v, want symlink refusal", err)
	}
	// A regular file in place of a directory component is refused.
	if err := os.Remove(filepath.Join(data, "tools")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "tools"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyAppleMountTargets(plan, testSourceChecks(t, plan)); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("non-directory nested component = %v, want refusal", err)
	}
	// A nested destination under a named volume cannot be inspected and is
	// refused conservatively.
	plan = mounts.Plan{Mounts: []mounts.Mount{
		{Src: "asb-p-home", Dst: "/home/u", Volume: true},
		{Src: payload, Dst: "/home/u/tools/bin"},
	}}
	if err := verifyAppleMountTargets(plan, testSourceChecks(t, plan)); err == nil || !strings.Contains(err.Error(), "named volume") {
		t.Errorf("nested under named volume = %v, want refusal", err)
	}
}

// A signal that arrived during startup still ends the run without a session.
func TestRunSessionStartupCancelSkipsSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ran := false
	code, err := runSession(ctx, func(context.Context) (int, error) {
		ran = true
		return 0, nil
	}, func(context.Context) { ran = true })
	if ran || code != 1 || err != context.Canceled {
		t.Errorf("ran=%v code=%d err=%v; want the startup cancellation without a session", ran, code, err)
	}
}

// Once the session starts, a cancellation of the run context does not reach
// the post-session scan, which always runs after it on an uncancelled
// context; the session itself may see the cancellation (its exec does not).
func TestRunSessionAlwaysScansAfterSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code, err := runSession(ctx, func(context.Context) (int, error) {
		cancel() // a late cancellation must not leak into the scan
		return 7, nil
	}, func(sctx context.Context) {
		if sctx.Err() != nil {
			t.Error("post-scan context was cancelled")
		}
	})
	if code != 7 || err != nil {
		t.Errorf("code %d, err %v; want the session's 7", code, err)
	}
}

// The scan runs even when the session returns an engine error: it is the
// detection step, and its result does not change the session's outcome.
func TestRunSessionScansAfterSessionError(t *testing.T) {
	scanned := false
	wantErr := errors.New("engine failed")
	code, err := runSession(context.Background(), func(context.Context) (int, error) {
		return 3, wantErr
	}, func(context.Context) { scanned = true })
	if !scanned || code != 3 || !errors.Is(err, wantErr) {
		t.Errorf("scanned=%v code=%d err=%v; want the scan and the session's error", scanned, code, err)
	}
}

// newSandbox wires the CLI signal hooks into the sandbox: OnSession marks the
// session, OnRetry re-arms startup handling for the idle-race retry.
func TestNewSandboxWiresSessionHooks(t *testing.T) {
	var got []string
	rs := &runState{o: RunOptions{
		OnSession: func() { got = append(got, "session") },
		OnRetry:   func() { got = append(got, "retry") },
	}}
	sb := (&env{}).newSandbox(rs)
	if sb.OnSession == nil || sb.OnRetry == nil {
		t.Fatal("session hooks not wired into the sandbox")
	}
	sb.OnSession()
	sb.OnRetry()
	if want := []string{"session", "retry"}; !slices.Equal(got, want) {
		t.Errorf("hooks = %q, want %q", got, want)
	}
}

// The post-session inspect is bounded: a wedged engine CLI returns on the
// timeout instead of hanging the scan.
func TestMountDestinationsBounded(t *testing.T) {
	old := postScanInspectTimeout
	postScanInspectTimeout = 50 * time.Millisecond
	defer func() { postScanInspectTimeout = old }()
	// The outer deadline makes the test fail (not hang) if the bound is
	// removed: the call would then return only when this context expires.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := mountDestinationsBounded(ctx, blockingMountLister{}, "c"); err == nil {
		t.Fatal("blocking inspect returned no error")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("inspect returned after %v, want the 50ms bound", d)
	}
}

type blockingMountLister struct{}

func (blockingMountLister) MountDestinations(ctx context.Context, _ string) ([]string, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// A destination covered by two mounts of the same depth is ambiguous, so it is
// refused instead of mounted under an arbitrary one.
func TestVerifyAppleMountTargetsRefusesAmbiguousCover(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, b, inner := filepath.Join(base, "a"), filepath.Join(base, "b"), filepath.Join(base, "inner")
	for _, d := range []string{a, b, inner} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	plan := mounts.Plan{Mounts: []mounts.Mount{
		{Src: a, Dst: "/mnt/data"},
		{Src: b, Dst: "/mnt/data"},
		{Src: inner, Dst: "/mnt/data/x"},
	}}
	if err := verifyAppleMountTargets(plan, testSourceChecks(t, plan)); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Errorf("ambiguous cover = %v, want refusal", err)
	}
}

// A session that never ran leaves nothing to scan for; the error is kept.
func TestRunSessionSkipsScanWhenSessionDidNotStart(t *testing.T) {
	scanned := false
	code, err := runSession(context.Background(), func(context.Context) (int, error) {
		return 1, fmt.Errorf("%w: %w", sandbox.ErrSessionNotStarted, context.Canceled)
	}, func(context.Context) { scanned = true })
	if scanned || code != 1 || !errors.Is(err, sandbox.ErrSessionNotStarted) {
		t.Errorf("scanned=%v code=%d err=%v; want no scan and the session error", scanned, code, err)
	}
}

// A handled signal (context cancellation) ends the wait for the sandbox lock
// instead of blocking until the concurrent start finishes.
func TestWithSandboxLockHonoursContext(t *testing.T) {
	rt := t.TempDir()
	e := &env{paths: paths.Paths{RuntimeDir: rt}}
	rs := &runState{container: "asb-x-default"}
	unlock, err := flock.Lock(filepath.Join(rt, rs.container+".lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithCancel(context.Background())
	started := false
	done := make(chan error, 1)
	go func() {
		done <- e.withSandboxLock(ctx, rs, func() error { started = true; return nil })
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want the cancellation", err)
		}
		if started {
			t.Error("start ran after cancellation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("withSandboxLock did not return after cancellation")
	}
}

// The gate probes every path once: a second probe could cost another
// pathconf/name probe and, if it failed or answered differently, turn a pass
// into an error or disagree with the gate's own decision.
func TestCheckCaseGateProbesEachPathOnce(t *testing.T) {
	calls := map[string]int{}
	detect := func(p string) (bool, error) {
		calls[p]++
		return p != "/ci", nil
	}
	cfg := config.Config{AllowCaseInsensitiveFS: true, Mounts: []config.Mount{{Src: "/rw"}, {Src: "/ro", RO: true}}}
	detected, fold, err := checkCaseGate(cfg, []string{"/cs", "/ci"}, detect)
	if err != nil || !detected || !fold {
		t.Fatalf("detected=%v fold=%v err=%v; want true,true,nil", detected, fold, err)
	}
	if diff := cmp.Diff(map[string]int{"/cs": 1, "/ci": 1, "/rw": 1}, calls); diff != "" {
		t.Errorf("probes per path (-want +got):\n%s", diff)
	}
}

// Run asks the clone offer right after resolving, before anything is keyed by
// the project (prune lock, trust, config), and when it returns a directory
// continues there: it re-resolves, so trust, volumes and state are keyed by
// the clone, and keeps the subdirectory the user ran in (spec 12.6).
func TestResolveRunContinuesInTheOfferedClone(t *testing.T) {
	// On macOS $TMPDIR is protected and refused as a project location; use
	// the host's real $HOME when possible, as TestSymlinkedHomeKeepsRawGuestDestination does.
	var base string
	if home := os.Getenv("HOME"); filepath.IsAbs(home) {
		if dir, err := os.MkdirTemp(home, ".asb-resolverun-"); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			if base, err = filepath.EvalSymlinks(dir); err != nil {
				t.Fatal(err)
			}
		}
	}
	if base == "" {
		var err error
		if base, err = filepath.EvalSymlinks(t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}
	home := filepath.Join(base, "home")
	orig := filepath.Join(home, "src", "proj")
	clone := filepath.Join(home, "code", "proj")
	xdg := filepath.Join(base, "run")
	for _, d := range []string{filepath.Join(orig, ".git"), filepath.Join(orig, "sub"),
		filepath.Join(clone, ".git"), filepath.Join(clone, "sub"), xdg} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	t.Setenv("AGENT_SANDBOX_CONFIG_DIR", filepath.Join(base, "cfg"))
	t.Setenv("AGENT_SANDBOX_DATA_DIR", filepath.Join(base, "data"))
	t.Chdir(filepath.Join(orig, "sub"))

	var offered []string
	e, err := resolveRun(context.Background(), func(_ context.Context, e *env) (string, error) {
		offered = append(offered, e.proj.Root)
		return filepath.Join(clone, "sub"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(offered, []string{orig}) {
		t.Errorf("offer asked for %q, want once for %s", offered, orig)
	}
	if e.proj.Root != clone || e.cwd != filepath.Join(clone, "sub") || e.proj.ID != project.ComputeID(clone) {
		t.Errorf("continued in root %q cwd %q id %q; want the clone %s", e.proj.Root, e.cwd, e.proj.ID, clone)
	}

	// No offer: the run stays where it is.
	t.Chdir(filepath.Join(orig, "sub"))
	e, err = resolveRun(context.Background(), func(context.Context, *env) (string, error) { return "", nil })
	if err != nil || e.proj.Root != orig {
		t.Errorf("without a clone: root %q, %v; want %s", e.proj.Root, err, orig)
	}
	// An offer error stops the run before anything else.
	if _, err := resolveRun(context.Background(), func(context.Context, *env) (string, error) {
		return "", errors.New("declined")
	}); err == nil || err.Error() != "declined" {
		t.Errorf("offer error = %v", err)
	}
}

func TestSessionCommand(t *testing.T) {
	for _, tc := range []struct{ cmdline, configured, want []string }{
		{[]string{"claude"}, []string{"opencode"}, []string{"claude"}},
		{nil, []string{"opencode"}, []string{"opencode"}},
		{nil, nil, []string{"bash", "-l"}},
	} {
		if got := sessionCommand(tc.cmdline, tc.configured); !slices.Equal(got, tc.want) {
			t.Errorf("sessionCommand(%q, %q) = %q, want %q", tc.cmdline, tc.configured, got, tc.want)
		}
	}
}
