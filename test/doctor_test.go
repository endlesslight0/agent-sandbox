//go:build integration && darwin

package test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/secrets"
)

func TestDoctorRealRuntime(t *testing.T) {
	root := mustHomeDir(t)
	if out, err := exec.Command("git", "init", "-q", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	cfgDir := filepath.Join(t.TempDir(), "agent-sandbox")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "network = \"open\"\nallow_case_insensitive_fs = true\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	const claudeDummy = "dummy-claude-value-never-print"
	const openCodeDummy = "dummy-opencode-value-never-print"
	secretsFile := filepath.Join(cfgDir, "secrets.env")
	if err := secrets.Set(secretsFile, "CLAUDE_CODE_OAUTH_TOKEN", claudeDummy); err != nil {
		t.Fatal(err)
	}
	if err := secrets.Set(secretsFile, "OPENCODE_API_KEY", openCodeDummy); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin, "doctor")
	cmd.Dir = root
	cmd.Env = append(os.Environ(),
		"AGENT_SANDBOX_CONFIG_DIR="+cfgDir,
		"AGENT_SANDBOX_DATA_DIR="+t.TempDir())
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if err != nil {
		if !errors.As(err, &ee) {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	out := stdout.String()
	if code != 0 {
		t.Fatalf("doctor exit %d\nstdout:\n%s\nstderr:\n%s", code, out, stderr.String())
	}
	for _, want := range []string{"macOS", "container", "kernel", "CLAUDE_CODE_OAUTH_TOKEN", "OPENCODE_API_KEY"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output lacks %q:\n%s", want, out)
		}
	}
	for _, secret := range []string{claudeDummy, openCodeDummy} {
		if strings.Contains(out, secret) || strings.Contains(stderr.String(), secret) {
			t.Errorf("doctor output contains a secret value")
		}
	}
}
