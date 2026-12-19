package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/paths"
)

func writeConfig(t *testing.T, p paths.Paths, fixture string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p.GlobalConfig()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.GlobalConfig(), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertConfig(t *testing.T, path, fixture string) {
	t.Helper()
	want, err := os.ReadFile(filepath.Join("testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("config mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestEditGlobalConfigCreatesFile(t *testing.T) {
	p := testPaths(t)
	pr := &fakePrompter{}
	applied, err := EditGlobalConfig(p, []ConfigEdit{
		{Key: "command", Value: `["claude"]`},
		{Key: "network", Value: `"allowlist"`},
	}, pr)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 2 {
		t.Errorf("applied = %q", applied)
	}
	if len(pr.prompts) != 0 {
		t.Errorf("prompts for a new file: %q", pr.prompts)
	}
	assertConfig(t, p.GlobalConfig(), "config-created.toml")
	if _, err := config.Load(p.GlobalConfig(), "", validationEnv(p)); err != nil {
		t.Errorf("created config does not validate: %v", err)
	}
}

func TestEditGlobalConfigAppendsBeforeTables(t *testing.T) {
	p := testPaths(t)
	writeConfig(t, p, "config-before.toml")
	applied, err := EditGlobalConfig(p, []ConfigEdit{{Key: "command", Value: `["claude"]`}}, &fakePrompter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 || applied[0] != "command" {
		t.Errorf("applied = %q", applied)
	}
	assertConfig(t, p.GlobalConfig(), "config-after-append.toml")
}

func TestEditGlobalConfigReplaceAsksAndKeepsComment(t *testing.T) {
	p := testPaths(t)
	writeConfig(t, p, "config-replace-before.toml")
	pr := &fakePrompter{confirms: []bool{true, true}}
	applied, err := EditGlobalConfig(p, []ConfigEdit{
		{Key: "command", Value: `["opencode"]`},
		{Key: "network", Value: `"allowlist"`},
	}, pr)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 2 {
		t.Errorf("applied = %q", applied)
	}
	assertConfig(t, p.GlobalConfig(), "config-replace-after.toml")
	if len(pr.prompts) != 2 {
		t.Fatalf("prompts = %q", pr.prompts)
	}
	for i, want := range []string{`["claude"]`, `["opencode"]`, "network"} {
		if !strings.Contains(strings.Join(pr.prompts, "\n"), want) && i < 2 {
			t.Errorf("prompts lack %q: %q", want, pr.prompts)
		}
	}
}

func TestEditGlobalConfigDeclineLeavesFile(t *testing.T) {
	p := testPaths(t)
	writeConfig(t, p, "config-replace-before.toml")
	before, err := os.ReadFile(p.GlobalConfig())
	if err != nil {
		t.Fatal(err)
	}
	applied, err := EditGlobalConfig(p, []ConfigEdit{
		{Key: "command", Value: `["opencode"]`},
		{Key: "network", Value: `"allowlist"`},
	}, &fakePrompter{confirms: []bool{false, false}})
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 0 {
		t.Errorf("applied = %q", applied)
	}
	after, err := os.ReadFile(p.GlobalConfig())
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Errorf("file changed after decline:\n%s", after)
	}
}

func TestEditGlobalConfigRefusesAmbiguousValue(t *testing.T) {
	p := testPaths(t)
	writeConfig(t, p, "config-multiline.toml")
	before, err := os.ReadFile(p.GlobalConfig())
	if err != nil {
		t.Fatal(err)
	}
	_, err = EditGlobalConfig(p, []ConfigEdit{{Key: "command", Value: `["opencode"]`}}, &fakePrompter{})
	if err == nil {
		t.Fatal("accepted a multiline command")
	}
	if !strings.Contains(err.Error(), "line 2") && !strings.Contains(err.Error(), "by hand") {
		t.Errorf("error does not say where to edit: %v", err)
	}
	after, err := os.ReadFile(p.GlobalConfig())
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Error("ambiguous file was changed")
	}
}

func TestEditGlobalConfigRejectsInvalidValue(t *testing.T) {
	p := testPaths(t)
	_, err := EditGlobalConfig(p, []ConfigEdit{{Key: "network", Value: `"bogus"`}}, &fakePrompter{})
	if err == nil {
		t.Fatal("wrote an invalid network")
	}
	if _, statErr := os.Stat(p.GlobalConfig()); !os.IsNotExist(statErr) {
		t.Error("invalid config was written")
	}
}

func TestEditGlobalConfigRemovesKey(t *testing.T) {
	p := testPaths(t)
	writeConfig(t, p, "config-replace-before.toml")
	applied, err := EditGlobalConfig(p, []ConfigEdit{{Key: "command", Remove: true}}, &fakePrompter{confirms: []bool{true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 || applied[0] != "command" {
		t.Errorf("applied = %q", applied)
	}
	b, err := os.ReadFile(p.GlobalConfig())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "command") {
		t.Errorf("command still present:\n%s", b)
	}
	if !strings.Contains(string(b), `network = "open"`) || !strings.Contains(string(b), "[resources]") {
		t.Errorf("other keys lost:\n%s", b)
	}
	if _, err := config.Load(p.GlobalConfig(), "", validationEnv(p)); err != nil {
		t.Errorf("edited config does not validate: %v", err)
	}
}

// The candidate config is validated with the same host context as a run's
// (ConfigEnv), including the volume probe: a global mount over the
// sandboxes' worktrees directory is refused here, not only by every later
// run.
func TestEditGlobalConfigRefusesAMountOverTheWorktreesDir(t *testing.T) {
	p := testPaths(t)
	vol, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(vol, ".agent-sandbox-worktrees", "x")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	// macOS protects $TMPDIR, where the test directories are: point it
	// elsewhere so only the worktrees check can refuse the mount.
	t.Setenv("TMPDIR", filepath.Join(p.Home, "tmp"))
	old := hostMountPoint
	hostMountPoint = func(string) (string, error) { return vol, nil }
	t.Cleanup(func() { hostMountPoint = old })
	if err := os.MkdirAll(filepath.Dir(p.GlobalConfig()), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "mounts = [{ src = \"" + src + "\", dst = \"/mnt/x\", ro = true }]\n"
	if err := os.WriteFile(p.GlobalConfig(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = EditGlobalConfig(p, []ConfigEdit{{Key: "network", Value: `"allowlist"`}}, &fakePrompter{})
	if err == nil || !strings.Contains(err.Error(), "worktrees") {
		t.Errorf("EditGlobalConfig = %v, want the worktrees-overlap refusal", err)
	}
	if b, _ := os.ReadFile(p.GlobalConfig()); string(b) != cfg {
		t.Errorf("config rewritten despite the refusal:\n%s", b)
	}
}
