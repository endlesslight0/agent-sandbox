package setup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/secrets"
)

type fakePrompter struct {
	out              strings.Builder
	confirms         []bool
	confirmQuestions []string
	confirmDefaults  []bool
	choices          []int
	chooseOptions    [][]string
	inputs           []string
	secrets          []string
	prompts          []string
}

func (f *fakePrompter) Printf(format string, args ...any) { fmt.Fprintf(&f.out, format+"\n", args...) }
func (f *fakePrompter) Confirm(q string, def bool) (bool, error) {
	f.prompts = append(f.prompts, q)
	f.confirmQuestions = append(f.confirmQuestions, q)
	f.confirmDefaults = append(f.confirmDefaults, def)
	if len(f.confirms) == 0 {
		return false, fmt.Errorf("unexpected confirm %q", q)
	}
	v := f.confirms[0]
	f.confirms = f.confirms[1:]
	return v, nil
}
func (f *fakePrompter) Choose(q string, options []string) (int, error) {
	f.prompts = append(f.prompts, q)
	f.chooseOptions = append(f.chooseOptions, append([]string{}, options...))
	if len(f.choices) == 0 {
		return 0, fmt.Errorf("unexpected choose %q", q)
	}
	v := f.choices[0]
	f.choices = f.choices[1:]
	return v, nil
}
func (f *fakePrompter) Input(q, _ string) (string, error) {
	f.prompts = append(f.prompts, q)
	if len(f.inputs) == 0 {
		return "", fmt.Errorf("unexpected input %q", q)
	}
	v := f.inputs[0]
	f.inputs = f.inputs[1:]
	return v, nil
}

func (f *fakePrompter) Secret(q string) (string, error) {
	f.prompts = append(f.prompts, q)
	if len(f.secrets) == 0 {
		return "", fmt.Errorf("unexpected secret %q", q)
	}
	v := f.secrets[0]
	f.secrets = f.secrets[1:]
	return v, nil
}

type fakeCapture struct {
	calls    [][]string
	stdout   []byte
	stderr   []byte
	err      error
	deadline bool
}

func (f *fakeCapture) Capture(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	_, f.deadline = ctx.Deadline()
	return f.stdout, f.stderr, f.err
}

func testPaths(t *testing.T) paths.Paths {
	t.Helper()
	dir := t.TempDir()
	return paths.Paths{Home: dir, ConfigDir: filepath.Join(dir, "config"), DataDir: filepath.Join(dir, "data")}
}

func TestClaudeStepCapturesTokenWithoutEcho(t *testing.T) {
	p := testPaths(t)
	pr := &fakePrompter{confirms: []bool{true}}
	capture := &fakeCapture{stdout: []byte("token:\nsk-ant-oat01-test-token-value\n")}
	err := ClaudeStep(context.Background(), Options{
		Paths: p, Prompter: pr, Capture: capture, Permissive: true,
		LookPath: func(string) (string, error) { return "/opt/homebrew/bin/claude", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(capture.calls) != 1 || capture.calls[0][0] != "claude" || capture.calls[0][1] != "setup-token" {
		t.Errorf("capture calls = %q", capture.calls)
	}
	if !capture.deadline {
		t.Error("setup-token capture has no timeout")
	}
	keys, err := secrets.Keys(p.SecretsFile())
	if err != nil || len(keys) != 1 || keys[0] != "CLAUDE_CODE_OAUTH_TOKEN" {
		t.Errorf("secrets keys = %q, %v", keys, err)
	}
	if strings.Contains(pr.out.String(), "sk-ant-oat01-test-token-value") {
		t.Error("setup output contains the token")
	}
	for _, prompt := range pr.prompts {
		if strings.Contains(prompt, "sk-ant-oat01-test-token-value") {
			t.Error("prompt contains the token")
		}
	}
	if _, err := os.Stat(filepath.Join(p.HomeSeedDir(), ".claude", "settings.json")); err != nil {
		t.Errorf("seed missing: %v", err)
	}
}

func TestClaudeStepExistingKeepReplaceRemove(t *testing.T) {
	for name, choice := range map[string]int{"keep": 0, "replace": 1, "remove": 2} {
		t.Run(name, func(t *testing.T) {
			p := testPaths(t)
			if err := secrets.Set(p.SecretsFile(), "CLAUDE_CODE_OAUTH_TOKEN", "old"); err != nil {
				t.Fatal(err)
			}
			pr := &fakePrompter{choices: []int{choice}}
			capture := &fakeCapture{stdout: []byte("sk-ant-oat01-new")}
			err := ClaudeStep(context.Background(), Options{
				Paths: p, Prompter: pr, Capture: capture, Permissive: true,
				LookPath: func(string) (string, error) { return "/bin/claude", nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			keys, _ := secrets.Keys(p.SecretsFile())
			switch choice {
			case 0:
				if len(keys) != 1 || len(capture.calls) != 0 {
					t.Errorf("keep: keys %q calls %q", keys, capture.calls)
				}
			case 1:
				if len(keys) != 1 || len(capture.calls) != 1 {
					t.Errorf("replace: keys %q calls %q", keys, capture.calls)
				}
			case 2:
				if len(keys) != 0 {
					t.Errorf("remove: keys %q", keys)
				}
			}
		})
	}
}

func TestClaudeStepWithoutHostClaudeAndBadPrefix(t *testing.T) {
	p := testPaths(t)
	pr := &fakePrompter{
		confirms: []bool{true},
		secrets:  []string{"not-a-claude-token"},
	}
	err := ClaudeStep(context.Background(), Options{
		Paths: p, Prompter: pr, Capture: &fakeCapture{}, Permissive: false,
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
	})
	if err != nil {
		t.Fatal(err)
	}
	out := pr.out.String()
	if !strings.Contains(out, "brew install claude-code") {
		t.Errorf("no install hint: %s", out)
	}
	if !strings.Contains(out, "sk-ant-oat01-") || strings.Contains(out, "not-a-claude-token") {
		t.Errorf("prefix warning wrong or leaks value: %s", out)
	}
	// Non-permissive still seeds onboarding/theme, not bypass.
	b, _ := os.ReadFile(filepath.Join(p.HomeSeedDir(), ".claude", "settings.json"))
	if strings.Contains(string(b), "bypassPermissions") {
		t.Error("non-permissive seed contains bypass")
	}
}

func TestClaudeStepRejectsEmptyAndNewline(t *testing.T) {
	for name, token := range map[string]string{"empty": "", "newline": "a\nb"} {
		t.Run(name, func(t *testing.T) {
			p := testPaths(t)
			pr := &fakePrompter{confirms: []bool{true}, secrets: []string{token}}
			if err := ClaudeStep(context.Background(), Options{
				Paths: p, Prompter: pr, Capture: &fakeCapture{}, Permissive: true,
				LookPath: func(string) (string, error) { return "", os.ErrNotExist },
			}); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestRunAsksPermissiveThenClaude(t *testing.T) {
	p := testPaths(t)
	pr := &fakePrompter{confirms: []bool{true, true, false, false, false}, choices: []int{1, 2}}
	capture := &fakeCapture{stdout: []byte("sk-ant-oat01-run-test")}
	if err := Run(context.Background(), Options{
		Paths: p, Prompter: pr, Capture: capture,
		BuildBase: func(context.Context) (string, error) { return "img", nil },
		LookPath: func(name string) (string, error) {
			if name == "claude" {
				return "/bin/claude", nil
			}
			return "", os.ErrNotExist
		},
	}); err != nil {
		t.Fatal(err)
	}
	if len(pr.confirms) != 0 {
		t.Error("unanswered confirms")
	}
	if !strings.Contains(pr.out.String(), "Summary") || !strings.Contains(pr.out.String(), "Next: cd <project>") {
		t.Errorf("summary missing: %s", pr.out.String())
	}
}
