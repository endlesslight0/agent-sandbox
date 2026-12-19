//go:build integration && darwin

package test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/secrets"
	"k8c.io/agent-sandbox/internal/setup"
)

type fakeSetupPrompter struct {
	out      strings.Builder
	confirms []bool
	choices  []int
	inputs   []string
	secrets  []string
}

func (f *fakeSetupPrompter) Printf(format string, args ...any) {
	fmt.Fprintf(&f.out, format+"\n", args...)
}
func (f *fakeSetupPrompter) Confirm(string, bool) (bool, error) {
	v := f.confirms[0]
	f.confirms = f.confirms[1:]
	return v, nil
}
func (f *fakeSetupPrompter) Choose(string, []string) (int, error) {
	if len(f.choices) == 0 {
		return 0, nil
	}
	v := f.choices[0]
	f.choices = f.choices[1:]
	return v, nil
}
func (f *fakeSetupPrompter) Input(string, string) (string, error) {
	if len(f.inputs) == 0 {
		return "", fmt.Errorf("unexpected input")
	}
	v := f.inputs[0]
	f.inputs = f.inputs[1:]
	return v, nil
}

func (f *fakeSetupPrompter) Secret(string) (string, error) {
	v := f.secrets[0]
	f.secrets = f.secrets[1:]
	return v, nil
}

type fakeSetupCapture struct{ token string }

func (f fakeSetupCapture) Capture(context.Context, string, ...string) ([]byte, []byte, error) {
	return []byte("Your OAuth token:\n" + f.token + "\n"), nil, nil
}

func TestSetupSeedsClaudeHome(t *testing.T) {
	root := mustHomeDir(t)
	t.Cleanup(func() { cleanupProject(t, root) })
	if out, err := exec.Command("git", "init", "-q", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	cfgDir := filepath.Join(t.TempDir(), "agent-sandbox")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"),
		[]byte("network = \"open\"\nallow_case_insensitive_fs = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	const token = "sk-ant-oat01-fake-setup-token"
	pr := &fakeSetupPrompter{confirms: []bool{true, true, false, false, false}, choices: []int{1, 2}, secrets: []string{token}}
	err := setup.Run(context.Background(), setup.Options{
		Paths:     paths.Paths{ConfigDir: cfgDir, DataDir: dataDir},
		Prompter:  pr,
		Capture:   fakeSetupCapture{token: token},
		BuildBase: func(context.Context) (string, error) { return "img", nil },
		Keychain:  func(bool) (secrets.Store, error) { return nil, fmt.Errorf("test must not use the Keychain") },
		LookPath: func(name string) (string, error) {
			if name == "claude" {
				return "/bin/claude", nil
			}
			return "", os.ErrNotExist
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pr.out.String(), token) {
		t.Fatal("setup output contains the token")
	}

	cmd := exec.Command(bin, "--", "sh", "-c", "cat ~/.claude/settings.json; stat -c %u ~/.claude/settings.json")
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"AGENT_SANDBOX_CONFIG_DIR="+cfgDir,
		"AGENT_SANDBOX_DATA_DIR="+dataDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandbox session: %v\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, `"defaultMode": "bypassPermissions"`) {
		t.Errorf("seeded settings missing bypass: %s", text)
	}
	if !strings.Contains(text, "\n"+fmt.Sprint(os.Getuid())) {
		t.Errorf("seeded settings not owned by the session uid %d: %s", os.Getuid(), text)
	}

	// The seed is JSON and carries no project trust entries.
	b, err := os.ReadFile(filepath.Join(cfgDir, "home", ".claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	var claude map[string]any
	if err := json.Unmarshal(b, &claude); err != nil {
		t.Fatal(err)
	}
	if _, ok := claude["projects"]; ok {
		t.Error("seed contains project trust entries")
	}
}

func TestSetupSeedsOpenCodeHome(t *testing.T) {
	root := mustHomeDir(t)
	t.Cleanup(func() { cleanupProject(t, root) })
	if out, err := exec.Command("git", "init", "-q", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	cfgDir := filepath.Join(t.TempDir(), "agent-sandbox")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"),
		[]byte("network = \"open\"\nallow_case_insensitive_fs = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	const claudeToken = "sk-ant-oat01-fake-claude"
	const openCodeKey = "oc-fake-open-code-key-012345678901234567890"
	pr := &fakeSetupPrompter{
		confirms: []bool{true, true, true, false, false},
		choices:  []int{1, 2},
		secrets:  []string{openCodeKey},
	}
	err := setup.Run(context.Background(), setup.Options{
		Paths:     paths.Paths{Home: filepath.Join(t.TempDir(), "home"), ConfigDir: cfgDir, DataDir: dataDir},
		Prompter:  pr,
		Capture:   fakeSetupCapture{token: claudeToken},
		BuildBase: func(context.Context) (string, error) { return "img", nil },
		Keychain:  func(bool) (secrets.Store, error) { return nil, fmt.Errorf("test must not use the Keychain") },
		LookPath: func(name string) (string, error) {
			if name == "claude" {
				return "/bin/claude", nil
			}
			return "", os.ErrNotExist
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{claudeToken, openCodeKey} {
		if strings.Contains(pr.out.String(), secret) {
			t.Fatal("setup output contains a secret")
		}
	}

	cmd := exec.Command(bin, "--", "sh", "-c", "cat ~/.config/opencode/opencode.json")
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"AGENT_SANDBOX_CONFIG_DIR="+cfgDir,
		"AGENT_SANDBOX_DATA_DIR="+dataDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandbox session: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{`"action": "*"`, `"resource": "*"`, `"effect": "allow"`} {
		if !strings.Contains(text, want) {
			t.Errorf("opencode seed lacks %q: %s", want, text)
		}
	}
}
