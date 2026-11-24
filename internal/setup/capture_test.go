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

func TestExecCaptureStreamsAndRedacts(t *testing.T) {
	var out, errb bytes.Buffer
	c := ExecCapture{Out: &out, Err: &errb}
	stdout, stderr, err := c.Capture(context.Background(), "/bin/sh", "-c",
		`printf 'Open https://example.test/login\n'; printf 'token: sk-ant-oat01-stream-secret\n'`)
	if err != nil {
		t.Fatal(err)
	}
	shown := out.String()
	if !strings.Contains(shown, "https://example.test/login") {
		t.Errorf("URL not streamed: %q", shown)
	}
	if strings.Contains(shown, "sk-ant-oat01-stream-secret") {
		t.Errorf("token streamed: %q", shown)
	}
	if !strings.Contains(shown, "…(hidden)") {
		t.Errorf("token not redacted: %q", shown)
	}
	if strings.Contains(errb.String(), "sk-ant-oat01-stream-secret") {
		t.Errorf("token on stderr: %q", errb.String())
	}
	if !strings.Contains(string(stdout), "sk-ant-oat01-stream-secret") || len(stderr) != 0 {
		t.Errorf("raw output lost: %q %q", stdout, stderr)
	}
}

func TestClaudeStepStreamsURLAndSavesToken(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "claude")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+
		"printf 'Open https://example.test/login\\n'\n"+
		"printf 'token: sk-ant-oat01-stream-test-token\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	p := testPaths(t)
	pr := &fakePrompter{confirms: []bool{true}}
	var errb strings.Builder
	err := ClaudeStep(context.Background(), Options{
		Paths: p, Prompter: pr, Permissive: true,
		Capture:  ExecCapture{Out: &pr.out, Err: &errb},
		LookPath: func(string) (string, error) { return script, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	shown := pr.out.String()
	if !strings.Contains(shown, "https://example.test/login") {
		t.Errorf("login URL not shown: %q", shown)
	}
	if strings.Contains(shown, "sk-ant-oat01-stream-test-token") {
		t.Errorf("token shown: %q", shown)
	}
	if !strings.Contains(shown, "…(hidden)") {
		t.Errorf("token not redacted: %q", shown)
	}
	b, err := os.ReadFile(p.SecretsFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "sk-ant-oat01-stream-test-token") {
		t.Error("token not saved")
	}
	keys, _ := secrets.Keys(p.SecretsFile())
	if len(keys) != 1 || keys[0] != "CLAUDE_CODE_OAUTH_TOKEN" {
		t.Errorf("keys = %q", keys)
	}
}
