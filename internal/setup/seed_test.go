package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestSeedClaudePermissive(t *testing.T) {
	dir := t.TempDir()
	if err := SeedClaude(dir, true); err != nil {
		t.Fatal(err)
	}
	claude := readJSON(t, filepath.Join(dir, ".claude.json"))
	for _, key := range []string{"hasCompletedOnboarding", "hasSeenAutoDefaultNotice", "hasSeenAutoDefaultNudge", "hasResetAutoModeOptInForDefaultOffer"} {
		if claude[key] != true {
			t.Errorf(".claude.json %s = %v", key, claude[key])
		}
	}
	if _, ok := claude["projects"]; ok {
		t.Error("seed must not contain project trust entries")
	}
	var settings map[string]any
	b, _ := os.ReadFile(filepath.Join(dir, ".claude", "settings.json"))
	if err := json.Unmarshal(b, &settings); err != nil {
		t.Fatal(err)
	}
	if settings["theme"] != "auto" || settings["skipDangerousModePermissionPrompt"] != true {
		t.Errorf("settings = %v", settings)
	}
	perms, _ := settings["permissions"].(map[string]any)
	if perms["defaultMode"] != "bypassPermissions" {
		t.Errorf("permissions = %v", perms)
	}
}

func TestSeedClaudeNotPermissiveAndMerges(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	existing := map[string]any{
		"theme":       "dark",
		"other":       true,
		"permissions": map[string]any{"deny": []any{"rm *"}},
	}
	b, _ := json.Marshal(existing)
	if err := os.WriteFile(filepath.Join(dir, ".claude", "settings.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SeedClaude(dir, false); err != nil {
		t.Fatal(err)
	}
	got := readJSON(t, filepath.Join(dir, ".claude", "settings.json"))
	if got["other"] != true {
		t.Error("unrelated key lost")
	}
	if got["theme"] != "auto" {
		t.Errorf("theme = %v", got["theme"])
	}
	perms, _ := got["permissions"].(map[string]any)
	if perms["defaultMode"] != "default" {
		t.Errorf("declined defaultMode = %v", perms["defaultMode"])
	}
	if _, ok := perms["deny"]; !ok {
		t.Error("unrelated permission rule lost")
	}
}

func TestSeedClaudePreservesExistingPermissions(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".claude", "settings.json"),
		[]byte(`{"permissions":{"deny":["rm *"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SeedClaude(dir, true); err != nil {
		t.Fatal(err)
	}
	got := readJSON(t, filepath.Join(dir, ".claude", "settings.json"))
	want := map[string]any{
		"theme":                             "auto",
		"skipDangerousModePermissionPrompt": true,
		"permissions": map[string]any{
			"defaultMode": "bypassPermissions",
			"deny":        []any{"rm *"},
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("settings (-want +got):\n%s", diff)
	}
}

func TestSeedClaudeDeclineResetsBypass(t *testing.T) {
	dir := t.TempDir()
	if err := SeedClaude(dir, true); err != nil {
		t.Fatal(err)
	}
	if err := SeedClaude(dir, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		Permissions struct {
			DefaultMode string `json:"defaultMode"`
		} `json:"permissions"`
		SkipDangerous bool `json:"skipDangerousModePermissionPrompt"`
	}
	if err := json.Unmarshal(b, &settings); err != nil {
		t.Fatal(err)
	}
	if settings.Permissions.DefaultMode != "default" || settings.SkipDangerous {
		t.Errorf("declined seed still permissive: %s", b)
	}
	if strings.Contains(string(b), "bypassPermissions") {
		t.Errorf("declined seed contains bypass: %s", b)
	}
}

func TestSeedOpenCodeDeclineRemovesAllowRules(t *testing.T) {
	dir := t.TempDir()
	if err := SeedOpenCode(dir, true); err != nil {
		t.Fatal(err)
	}
	if err := SeedOpenCode(dir, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, ".config", "opencode", "opencode.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Permissions []any `json:"permissions"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Permissions) != 0 {
		t.Errorf("declined seed still has permissions: %s", b)
	}
}
