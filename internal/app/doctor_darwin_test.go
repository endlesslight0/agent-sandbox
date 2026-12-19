//go:build darwin

package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/doctor"
)

func TestInspectSecretsKeepsModeForTheDoctorRow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(path, []byte("CLAUDE_CODE_OAUTH_TOKEN=value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	s := inspectSecrets(path, "file", "agent-sandbox-test-unit", false)
	if !s.Present || s.Mode.Perm() != 0o644 || s.Err == nil {
		t.Fatalf("inspectSecrets = %+v", s)
	}
	checks := doctor.Run(context.Background(), doctor.Probes{Secrets: s})
	var row doctor.Check
	for _, c := range checks {
		if c.Name == "secrets.env" {
			row = c
		}
	}
	if row.Status != doctor.Warn || row.Detail != "mode 0644" || !strings.Contains(row.Fix, "chmod 600 "+path) {
		t.Errorf("row = %+v", row)
	}
}

func TestInspectSecretsReadsNamesOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(path, []byte("CLAUDE_CODE_OAUTH_TOKEN=secret-value\nOPENCODE_API_KEY=other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := inspectSecrets(path, "file", "agent-sandbox-test-unit", false)
	if !s.Present || s.Mode.Perm() != 0o600 || s.Err != nil {
		t.Fatalf("inspectSecrets = %+v", s)
	}
	if strings.Join(s.Keys, ",") != "CLAUDE_CODE_OAUTH_TOKEN,OPENCODE_API_KEY" {
		t.Errorf("keys = %q", s.Keys)
	}
	for _, k := range s.Keys {
		if strings.Contains(k, "secret-value") {
			t.Error("inspectSecrets returned a value")
		}
	}
}
