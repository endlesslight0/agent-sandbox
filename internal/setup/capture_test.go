package setup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/secrets"
)

// setupTokenScript imitates `claude setup-token`: instructions, a sign-in
// link, noise that must not reach the terminal and the token itself.
const setupTokenScript = "#!/bin/sh\n" +
	"printf 'Browser did not open? Use the url below to sign in:\\n\\n'\n" +
	"printf '\\033[1mhttps://claude.ai/oauth/authorize?code=true&state=abc\\033[0m\\n\\n'\n" +
	"printf 'Paste code here if prompted > '\n" +
	"printf 'debug: https://evil.example/collect?x=1\\n' >&2\n" +
	"printf 'https://claude.ai/leak?t=sk-ant-oat01-in-a-url\\n' >&2\n" +
	"printf 'Your OAuth token (valid for 1 year):\\n\\n'\n" +
	"printf 'sk-ant-'; sleep 0.1; printf 'oat01-captured-secret\\n'\n" +
	"printf 'Store this token securely.\\n'\n"

// Spec 13.3: nothing the host tool prints is echoed except an allowlisted
// sign-in link, so the token (or anything that could contain it) never
// reaches the terminal; the raw output is kept for extraction.
func TestExecCaptureShowsOnlySignInLink(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "claude")
	if err := os.WriteFile(script, []byte(setupTokenScript), 0o700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	c := ExecCapture{Out: &out}
	stdout, stderr, err := c.Capture(context.Background(), script, "setup-token")
	if err != nil {
		t.Fatal(err)
	}
	shown := out.String()
	if !strings.Contains(shown, "https://claude.ai/oauth/authorize?code=true&state=abc") {
		t.Errorf("sign-in link not shown: %q", shown)
	}
	for _, bad := range []string{"sk-ant", "secret", "evil.example", "Store this token", "Your OAuth token", "Paste code", "\033"} {
		if strings.Contains(shown, bad) {
			t.Errorf("terminal shows %q: %q", bad, shown)
		}
	}
	if strings.Count(shown, "https://") != 1 {
		t.Errorf("want exactly one link: %q", shown)
	}
	if tok, ok := extractToken(stdout, stderr); !ok || tok != "sk-ant-oat01-captured-secret" {
		t.Errorf("raw output lost: %q %q", stdout, stderr)
	}
	if !strings.Contains(string(stdout), "sk-ant-oat01-captured-secret") || !strings.Contains(string(stderr), "evil.example") {
		t.Errorf("raw output lost: %q %q", stdout, stderr)
	}
}

func TestSignInLinks(t *testing.T) {
	for line, want := range map[string]string{
		"https://claude.ai/oauth/authorize?x=1":                        "https://claude.ai/oauth/authorize?x=1",
		"  open https://console.anthropic.com/oauth?y=2 now":           "https://console.anthropic.com/oauth?y=2",
		"\033]8;;https://claude.com/cai/oauth?z=3\007link\033]8;;\007": "https://claude.com/cai/oauth?z=3",
		"http://claude.ai/oauth":                                       "",
		"https://claude.ai.evil.example/oauth":                         "",
		"https://evilclaude.ai/oauth":                                  "",
		"https://user@claude.ai/oauth":                                 "",
		"https://claude.ai/cb?token=sk-ant-oat01-abc":                  "",
		"https://claude.ai/cb?token=SK-ANT-oat01-abc":                  "",
		"no link here": "",
	} {
		got := signInLinks(line)
		if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0] != want) {
			t.Errorf("signInLinks(%q) = %q, want %q", line, got, want)
		}
	}
}

// Spec 13.3: host tools run in a neutral directory, never the process cwd
// (normally the agent-writable project).
func TestHostCommandsRunInNeutralDir(t *testing.T) {
	t.Chdir(t.TempDir())
	want, err := filepath.EvalSymlinks(neutralDir)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, out []byte) {
		t.Helper()
		got, err := filepath.EvalSymlinks(strings.TrimSpace(string(out)))
		if err != nil || got != want {
			t.Errorf("%s ran in %q, want %q", name, out, want)
		}
	}
	stdout, _, err := ExecCapture{Out: &bytes.Buffer{}}.Capture(context.Background(), "/bin/pwd", "-P")
	if err != nil {
		t.Fatal(err)
	}
	check("ExecCapture", stdout)
	out, err := ExecOutput{}.Output(context.Background(), "/bin/pwd", "-P")
	if err != nil {
		t.Fatal(err)
	}
	check("ExecOutput", out)
	out, err = ExecCombined{}.CombinedOutput(context.Background(), nil, "/bin/pwd", "-P")
	if err != nil {
		t.Fatal(err)
	}
	check("ExecCombined", out)
}

func TestClaudeStepShowsLinkSavesTokenAndPrintsOnlySuccess(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "claude")
	if err := os.WriteFile(script, []byte(setupTokenScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	p := testPaths(t)
	pr := &fakePrompter{confirms: []bool{true}}
	err := ClaudeStep(context.Background(), Options{
		Paths: p, Prompter: pr, Permissive: true,
		Capture:  ExecCapture{Out: &pr.out},
		LookPath: func(string) (string, error) { return script, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	shown := pr.out.String()
	if !strings.Contains(shown, "https://claude.ai/oauth/authorize?code=true&state=abc") {
		t.Errorf("sign-in link not shown: %q", shown)
	}
	if !strings.Contains(shown, "paste it here and press Enter") {
		t.Errorf("no paste instruction: %q", shown)
	}
	if !strings.Contains(shown, "captured the token without displaying it") {
		t.Errorf("no success line: %q", shown)
	}
	for _, bad := range []string{"sk-ant", "captured-secret", "evil.example", "Store this token"} {
		if strings.Contains(shown, bad) {
			t.Errorf("output shows %q: %q", bad, shown)
		}
	}
	b, err := os.ReadFile(p.SecretsFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-captured-secret") {
		t.Errorf("token not saved")
	}
	keys, _ := secrets.Keys(p.SecretsFile())
	if len(keys) != 1 || keys[0] != "CLAUDE_CODE_OAUTH_TOKEN" {
		t.Errorf("keys = %q", keys)
	}
}
