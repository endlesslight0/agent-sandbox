//go:build darwin

package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/doctor"
	"k8c.io/agent-sandbox/internal/engine"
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
	s := inspectSecrets(context.Background(), path, "file", "agent-sandbox-test-unit", false)
	if !s.Present || s.Mode.Perm() != 0o644 || s.Err == nil {
		t.Fatalf("inspectSecrets = %+v", s)
	}
	checks := doctor.Run(doctor.Probes{Secrets: s})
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

// Keychain reads (which can show an access prompt) run under doctor's
// context: a cancelled doctor does not keep reading the store.
func TestInspectSecretsUsesTheCommandContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := inspectSecrets(ctx, filepath.Join(t.TempDir(), "secrets.env"), "keychain", "agent-sandbox-test-unit", false)
	if !errors.Is(s.Err, context.Canceled) {
		t.Errorf("inspectSecrets with a cancelled context: Err = %v, want context.Canceled", s.Err)
	}
}

// With the file store selected, an error listing the Keychain is kept: the
// unselected store is checked for stranded keys too (spec 13.1).
func TestInspectSecretsKeepsTheUnselectedStoreError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := inspectSecrets(ctx, filepath.Join(t.TempDir(), "secrets.env"), "file", "agent-sandbox-test-unit", false)
	if !errors.Is(s.UnselectedErr, context.Canceled) {
		t.Errorf("UnselectedErr = %v, want context.Canceled", s.UnselectedErr)
	}
}

func TestInspectSecretsReadsNamesOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(path, []byte("CLAUDE_CODE_OAUTH_TOKEN=secret-value\nOPENCODE_API_KEY=other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := inspectSecrets(context.Background(), path, "file", "agent-sandbox-test-unit", false)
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

// An empty value is read fine (spec 13.3: an empty item is an empty value):
// doctor reports it as empty, never as unreadable.
func TestInspectSecretsEmptyValueIsNotUnreadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(path, []byte("CLAUDE_CODE_OAUTH_TOKEN=value\nOPENCODE_API_KEY=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := inspectSecrets(context.Background(), path, "file", "agent-sandbox-test-unit", false)
	if len(s.Unreadable) != 0 || strings.Join(s.Empty, ",") != "OPENCODE_API_KEY" {
		t.Errorf("Unreadable = %q, Empty = %q", s.Unreadable, s.Empty)
	}
	row := doctor.Check{}
	for _, c := range doctor.Run(doctor.Probes{Secrets: s}) {
		if c.Name == "agent credentials" {
			row = c
		}
	}
	if row.Status != doctor.OK || row.Detail != "CLAUDE_CODE_OAUTH_TOKEN" {
		t.Errorf("row = %+v", row)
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

// A declined permissive mode is reported as a decline, not a missing seed;
// a mix with a still-permissive agent is not a decline (spec 13.1).
func TestInspectSeedReportsADecline(t *testing.T) {
	dir := t.TempDir()
	if err := setup.SeedClaude(dir, false); err != nil {
		t.Fatal(err)
	}
	if s := inspectSeed(dir); !s.PermissiveDeclined || s.ClaudePermissive {
		t.Errorf("declined seed: %+v", s)
	}
	if err := setup.SeedOpenCode(dir, true); err != nil {
		t.Fatal(err)
	}
	if s := inspectSeed(dir); s.PermissiveDeclined {
		t.Errorf("mixed seed reported as declined: %+v", s)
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

// The CLI installs the kernel as default.kernel-<arch>, a symlink to the
// versioned vmlinux file (container CLI 1.8.0); a dangling link or a missing
// file is not installed.
func TestKernelInstalledFollowsTheDefaultLink(t *testing.T) {
	root := t.TempDir()
	kernels := filepath.Join(root, "kernels")
	if err := os.MkdirAll(kernels, 0o755); err != nil {
		t.Fatal(err)
	}
	if kernelInstalled(root, "arm64") {
		t.Error("missing kernel reported installed")
	}
	if err := os.Symlink(filepath.Join(kernels, "vmlinux-6.18.5-177"), filepath.Join(kernels, "default.kernel-arm64")); err != nil {
		t.Fatal(err)
	}
	if kernelInstalled(root, "arm64") {
		t.Error("dangling default link reported installed")
	}
	if err := os.WriteFile(filepath.Join(kernels, "vmlinux-6.18.5-177"), []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !kernelInstalled(root, "arm64") {
		t.Error("linked kernel reported missing")
	}
}

// An engine that is not the Apple container client (wrapped or replaced)
// makes the service start fail with an error, not a panic.
func TestStartContainerServiceNeedsTheAppleClient(t *testing.T) {
	start := startContainerService(nil, engine.Stdio{})
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panicked: %v", r)
		}
	}()
	if err := start(context.Background()); err == nil {
		t.Error("no error for a non-Apple engine")
	}
}
