package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/trust"
)

// answers is a scripted setup.Prompter.
type answers struct {
	out      strings.Builder
	confirms []bool
	choices  []int
	asked    []string
}

func (a *answers) Printf(format string, args ...any) { fmt.Fprintf(&a.out, format+"\n", args...) }
func (a *answers) Confirm(q string, _ bool) (bool, error) {
	a.asked = append(a.asked, q)
	if len(a.confirms) == 0 {
		return false, fmt.Errorf("unexpected question %q", q)
	}
	v := a.confirms[0]
	a.confirms = a.confirms[1:]
	return v, nil
}
func (a *answers) Choose(q string, _ []string) (int, error) {
	a.asked = append(a.asked, q)
	if len(a.choices) == 0 {
		return 0, fmt.Errorf("unexpected choice %q", q)
	}
	v := a.choices[0]
	a.choices = a.choices[1:]
	return v, nil
}
func (a *answers) Input(q, _ string) (string, error) { return "", fmt.Errorf("unexpected input %q", q) }
func (a *answers) Secret(q string) (string, error)   { return "", fmt.Errorf("unexpected secret %q", q) }

// cloneFixture is a git project on a "case-insensitive" disk (insensitive)
// and a "case-sensitive" projects dir, told apart by the fake detector.
type cloneFixture struct {
	root, projects, data string
}

func newCloneFixture(t *testing.T) cloneFixture {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	for _, k := range []string{"GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"} {
		t.Setenv(k, "t")
	}
	for _, k := range []string{"GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"} {
		t.Setenv(k, "t@example.invalid")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root = filepath.Join(root, "insensitive", "newjob")
	projects, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := cloneFixture{root: root, projects: projects, data: t.TempDir()}
	for _, d := range []string{filepath.Join(root, "cmd"), filepath.Join(root, ".agent-sandbox")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "cmd", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "cmd"}, {"commit", "-q", "-m", "first"}} {
		if out, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(root, ".agent-sandbox", "config.toml"), []byte("network = \"restricted\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f cloneFixture) offer(pr *answers, interactive bool, global config.Config) cloneOffer {
	return cloneOffer{
		root: f.root, cwd: filepath.Join(f.root, "cmd"), dataDir: f.data,
		global: global, interactive: interactive, prompt: pr,
		caseSensitive: func(p string) (bool, error) {
			return !strings.Contains(p, string(filepath.Separator)+"insensitive"+string(filepath.Separator)), nil
		},
		volumes: func() ([]string, error) { return nil, nil },
	}
}

func (f cloneFixture) approveOriginal(t *testing.T) {
	t.Helper()
	c, err := trust.Evaluate(f.root, trust.NewStore(f.data, project.Resolve(f.root).ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Approve(); err != nil {
		t.Fatal(err)
	}
}

func trustState(t *testing.T, data, root string) trust.State {
	t.Helper()
	c, err := trust.Evaluate(root, trust.NewStore(data, project.Resolve(root).ID))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Discard()
	return c.State
}

func TestCloneOfferClonesAndContinuesInTheClone(t *testing.T) {
	f := newCloneFixture(t)
	f.approveOriginal(t)
	pr := &answers{confirms: []bool{true}}
	dir, err := f.offer(pr, true, config.Config{ProjectsDir: f.projects}).run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(f.projects, "newjob")
	if dir != filepath.Join(dst, "cmd") {
		t.Errorf("continue in %q, want the same subdirectory of the clone", dir)
	}
	if _, err := os.Stat(filepath.Join(dst, "cmd", "main.go")); err != nil {
		t.Errorf("not cloned: %v", err)
	}
	// The copy is byte-identical to what was approved for the original.
	if got := trustState(t, f.data, dst); got != trust.Trusted {
		t.Errorf("clone trust = %v, want the approval carried over", got)
	}
	if out := pr.out.String(); !strings.Contains(out, "From now on") || !strings.Contains(out, dst) {
		t.Errorf("output:\n%s", out)
	}

	// The next run from the original reuses the clone without asking.
	pr2 := &answers{}
	dir, err = f.offer(pr2, false, config.Config{ProjectsDir: f.projects}).run(context.Background())
	if err != nil || dir != filepath.Join(dst, "cmd") || len(pr2.asked) != 0 {
		t.Errorf("second run = %q, %v, asked %q", dir, err, pr2.asked)
	}
}

// A config that changed since it was approved is not approved for the clone.
func TestCloneOfferKeepsTrustGateForChangedConfig(t *testing.T) {
	f := newCloneFixture(t)
	f.approveOriginal(t)
	if err := os.WriteFile(filepath.Join(f.root, ".agent-sandbox", "config.toml"), []byte("network = \"open\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.offer(&answers{confirms: []bool{true}}, true, config.Config{ProjectsDir: f.projects}).run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := trustState(t, f.data, filepath.Join(f.projects, "newjob")); got != trust.Untrusted {
		t.Errorf("clone trust = %v, want untrusted", got)
	}
}

func TestCloneOfferDeclinedOrNotApplicable(t *testing.T) {
	ctx := context.Background()
	f := newCloneFixture(t)
	cfg := config.Config{ProjectsDir: f.projects}

	if dir, err := f.offer(&answers{confirms: []bool{false}}, true, cfg).run(ctx); dir != "" || err != nil {
		t.Errorf("declined = %q, %v", dir, err)
	}
	if _, err := os.Stat(filepath.Join(f.projects, "newjob")); err == nil {
		t.Error("cloned although declined")
	}
	optIn := config.Config{ProjectsDir: f.projects, AllowCaseInsensitiveFS: true}
	if dir, err := f.offer(&answers{}, true, optIn).run(ctx); dir != "" || err != nil {
		t.Errorf("with the opt-in = %q, %v", dir, err)
	}
	if dir, err := f.offer(&answers{}, true, config.Config{}).run(ctx); dir != "" || err != nil {
		t.Errorf("no projects dir and no volume = %q, %v", dir, err)
	}
	sensitive := f.offer(&answers{}, true, cfg)
	sensitive.caseSensitive = func(string) (bool, error) { return true, nil }
	if dir, err := sensitive.run(ctx); dir != "" || err != nil {
		t.Errorf("already case-sensitive = %q, %v", dir, err)
	}
}

func TestCloneOfferWithoutTerminalExplains(t *testing.T) {
	f := newCloneFixture(t)
	_, err := f.offer(&answers{}, false, config.Config{ProjectsDir: f.projects}).run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "in a terminal") || !strings.Contains(err.Error(), filepath.Join(f.projects, "newjob")) {
		t.Errorf("err = %v", err)
	}
}

// Without projects_dir, setup's volume is found: one is used, several are
// offered.
func TestCloneOfferFindsTheVolume(t *testing.T) {
	f := newCloneFixture(t)
	other := t.TempDir()
	pr := &answers{choices: []int{1}, confirms: []bool{true}}
	o := f.offer(pr, true, config.Config{})
	o.volumes = func() ([]string, error) { return []string{other, f.projects}, nil }
	dir, err := o.run(context.Background())
	if err != nil || !strings.HasPrefix(dir, filepath.Join(f.projects, "newjob")) {
		t.Errorf("run = %q, %v", dir, err)
	}
}

// A failed volume scan is reported, not taken for "no volume": the run is
// refused either way, and the user learns why no clone was offered.
func TestCloneOfferReportsAVolumeScanError(t *testing.T) {
	f := newCloneFixture(t)
	o := f.offer(&answers{}, true, config.Config{})
	o.volumes = func() ([]string, error) { return nil, errors.New("reading /Volumes: permission denied") }
	dir, err := o.run(context.Background())
	if err == nil || dir != "" || !strings.Contains(err.Error(), "reading /Volumes: permission denied") ||
		!strings.Contains(err.Error(), "allow_case_insensitive_fs") {
		t.Errorf("run = %q, %v", dir, err)
	}
}

// A project that cannot be cloned still learns about the opt-in.
func TestCloneOfferUncloneableKeepsTheOptInHint(t *testing.T) {
	f := newCloneFixture(t)
	if err := os.RemoveAll(filepath.Join(f.root, ".git")); err != nil {
		t.Fatal(err)
	}
	_, err := f.offer(&answers{}, true, config.Config{ProjectsDir: f.projects}).run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not a git repository") || !strings.Contains(err.Error(), "allow_case_insensitive_fs") {
		t.Errorf("err = %v", err)
	}
}

func TestCloneOfferRefusesAnInsensitiveProjectsDir(t *testing.T) {
	f := newCloneFixture(t)
	bad := filepath.Join(filepath.Dir(f.root), "projects")
	if err := os.Mkdir(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := f.offer(&answers{}, true, config.Config{ProjectsDir: bad}).run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not case-sensitive") {
		t.Errorf("err = %v", err)
	}
}

// A clone under a target a run would refuse (',' everywhere, '=' on macOS:
// the engine's mount syntax cannot express it) is refused before cloning,
// so no unusable clone is left behind.
func TestCloneOfferRefusesATargetTheMountSyntaxCannotExpress(t *testing.T) {
	// Subtest names stay plain: t.TempDir paths include them.
	names := map[string]string{"comma": "My,Vol"}
	if runtime.GOOS == "darwin" {
		names["equals"] = "My=Vol"
	}
	for sub, name := range names {
		t.Run(sub, func(t *testing.T) {
			f := newCloneFixture(t)
			dir := filepath.Join(f.projects, name)
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			pr := &answers{confirms: []bool{true}}
			_, err := f.offer(pr, true, config.Config{ProjectsDir: dir}).run(context.Background())
			if err == nil || !strings.Contains(err.Error(), "mount syntax cannot express") || !strings.Contains(err.Error(), "agent-sandbox setup") {
				t.Errorf("err = %v", err)
			}
			if len(pr.asked) != 0 {
				t.Errorf("asked %q", pr.asked)
			}
			if _, err := os.Lstat(filepath.Join(dir, filepath.Base(f.root))); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a clone was left behind: %v", err)
			}
		})
	}
}

// A subdirectory whose name starts with ".." (here "..foo") is inside the
// project: the run continues in the same subdirectory of the clone.
func TestCloneOfferContinuesInDotDotPrefixedSubdir(t *testing.T) {
	f := newCloneFixture(t)
	sub := filepath.Join(f.root, "..foo")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "x"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "--", "..foo"}, {"commit", "-q", "-m", "dotdot"}} {
		if out, err := exec.Command("git", append([]string{"-C", f.root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	o := f.offer(&answers{confirms: []bool{true}}, true, config.Config{ProjectsDir: f.projects})
	o.cwd = sub
	dir, err := o.run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(f.projects, "newjob", "..foo"); dir != want {
		t.Errorf("continue in %q, want %q", dir, want)
	}
}

// projects_dir reached through a symlink: the approval is carried to the
// canonical clone path the next run resolves, not the symlinked spelling
// (whose project ID differs).
func TestCloneOfferCarriesTrustToCanonicalClonePath(t *testing.T) {
	f := newCloneFixture(t)
	f.approveOriginal(t)
	link := filepath.Join(t.TempDir(), "projects-link")
	if err := os.Symlink(f.projects, link); err != nil {
		t.Fatal(err)
	}
	if _, err := f.offer(&answers{confirms: []bool{true}}, true, config.Config{ProjectsDir: link}).run(context.Background()); err != nil {
		t.Fatal(err)
	}
	real := canonicalHostPath(filepath.Join(f.projects, "newjob"))
	if got := trustState(t, f.data, real); got != trust.Trusted {
		t.Errorf("canonical clone trust = %v, want the approval carried over", got)
	}
	if got := trustState(t, f.data, filepath.Join(link, "newjob")); got == trust.Trusted && project.Resolve(filepath.Join(link, "newjob")).ID != project.Resolve(real).ID {
		t.Errorf("symlinked spelling %s was approved", filepath.Join(link, "newjob"))
	}
}

// An existing clone at another HEAD than the project would run older (or
// different) code: without a terminal the run refuses, with one it asks
// (default No), and only an explicit yes continues there.
func TestCloneOfferStaleCloneNeedsConfirmation(t *testing.T) {
	ctx := context.Background()
	f := newCloneFixture(t)
	cfg := config.Config{ProjectsDir: f.projects}
	if _, err := f.offer(&answers{confirms: []bool{true}}, true, cfg).run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "cmd", "main.go"), []byte("package main // v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "cmd"}, {"commit", "-q", "-m", "second"}} {
		if out, err := exec.Command("git", append([]string{"-C", f.root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	dst := filepath.Join(f.projects, "newjob")

	if dir, err := f.offer(&answers{}, false, cfg).run(ctx); err == nil || dir != "" || !strings.Contains(err.Error(), dst) {
		t.Errorf("stale clone without a terminal = %q, %v; want a refusal naming the clone", dir, err)
	}
	declined := &answers{confirms: []bool{false}}
	if dir, err := f.offer(declined, true, cfg).run(ctx); err == nil || dir != "" {
		t.Errorf("stale clone declined = %q, %v; want a refusal", dir, err)
	}
	if len(declined.asked) != 1 {
		t.Errorf("asked %q, want one confirmation", declined.asked)
	}
	if dir, err := f.offer(&answers{confirms: []bool{true}}, true, cfg).run(ctx); err != nil || dir != filepath.Join(dst, "cmd") {
		t.Errorf("stale clone accepted = %q, %v; want to continue in the clone", dir, err)
	}
}
