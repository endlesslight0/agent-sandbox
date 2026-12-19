//go:build darwin

package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/doctor"
	"k8c.io/agent-sandbox/internal/setup"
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

// Spec 13.1/13.6: the onboarding row needs every key SeedClaude writes, not
// just hasCompletedOnboarding.
func TestInspectSeedRequiresAllClaudeOnboardingKeys(t *testing.T) {
	dir := t.TempDir()
	if err := setup.SeedClaude(dir, true); err != nil {
		t.Fatal(err)
	}
	if s := inspectSeed(dir); !s.ClaudeOnboarding || !s.ClaudePermissive {
		t.Fatalf("seeded dir: %+v", s)
	}
	for _, partial := range []string{
		`{"hasCompletedOnboarding": true}`,
		`{"hasCompletedOnboarding": true, "hasSeenAutoDefaultNotice": true, "hasSeenAutoDefaultNudge": true, "hasResetAutoModeOptInForDefaultOffer": false}`,
		`{"hasCompletedOnboarding": true, "hasSeenAutoDefaultNotice": true, "hasSeenAutoDefaultNudge": "yes", "hasResetAutoModeOptInForDefaultOffer": true}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, ".claude.json"), []byte(partial), 0o600); err != nil {
			t.Fatal(err)
		}
		if s := inspectSeed(dir); s.ClaudeOnboarding {
			t.Errorf("%s: ClaudeOnboarding = true", partial)
		}
	}
}

// Doctor resolves the project with the same canonical on-disk spelling as a
// run (resolve), so a case-variant or firmlinked cwd probes the project a run
// would use, not another spelling of it.
func TestDoctorProjectUsesTheRunSpelling(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "Proj")
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	variant := filepath.Join(dir, "proj")
	if _, err := os.Stat(variant); err != nil {
		t.Skip("temp filesystem is case-sensitive")
	}
	got, err := doctorProject(variant)
	if err != nil {
		t.Fatal(err)
	}
	want := resolveProject(canonicalHostPath(variant))
	if got.Root != want.Root || got.ID != want.ID || want.Root != root {
		t.Errorf("doctorProject(%q) = root %q id %q; want the run's root %q id %q (%q)", variant, got.Root, got.ID, want.Root, want.ID, root)
	}
}
