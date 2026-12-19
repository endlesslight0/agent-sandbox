package setup

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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

// lockedBuffer is a bytes.Buffer safe to read while the idle-flush timer
// goroutine writes it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestStreamRedactedFlushesPromptWithoutNewline(t *testing.T) {
	pr, pw := io.Pipe()
	var raw bytes.Buffer
	var out lockedBuffer
	done := make(chan struct{})
	go func() {
		streamRedacted(pr, &raw, &out)
		close(done)
	}()
	if _, err := pw.Write([]byte("Paste code here >")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond)
	if !strings.Contains(out.String(), "Paste code here >") {
		t.Errorf("prompt not flushed: %q", out.String())
	}
	_ = pw.Close()
	<-done
}

func TestStreamRedactedHoldsSplitToken(t *testing.T) {
	pr, pw := io.Pipe()
	var out, raw bytes.Buffer
	done := make(chan struct{})
	go func() {
		streamRedacted(pr, &raw, &out)
		close(done)
	}()
	if _, err := pw.Write([]byte("sk-ant-oa")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if strings.Contains(out.String(), "sk-ant") {
		t.Errorf("partial token flushed: %q", out.String())
	}
	if _, err := pw.Write([]byte("t01-split-secret")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if strings.Contains(out.String(), "sk-ant") || strings.Contains(out.String(), "split-secret") {
		t.Errorf("split token leaked: %q", out.String())
	}
	if _, err := pw.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	<-done
	if !strings.Contains(out.String(), "…(hidden)") || strings.Contains(out.String(), "split-secret") {
		t.Errorf("token not redacted: %q", out.String())
	}
	if !strings.Contains(raw.String(), "sk-ant-oat01-split-secret") {
		t.Errorf("raw token lost: %q", raw.String())
	}
}

func TestClaudeStepStreamsSplitTokenAndSaves(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "claude")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+
		"printf 'Open https://example.test/login\\n'\n"+
		"printf 'sk-ant-'; sleep 0.1; printf 'oat01-split-token\\n'\n"), 0o700); err != nil {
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
	if !strings.Contains(shown, "https://example.test/login") || strings.Contains(shown, "sk-ant-oat01-split-token") {
		t.Errorf("output = %q", shown)
	}
	if !strings.Contains(shown, "…(hidden)") {
		t.Errorf("token not redacted: %q", shown)
	}
	b, err := os.ReadFile(p.SecretsFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "sk-ant-oat01-split-token") {
		t.Error("split token not saved")
	}
}
