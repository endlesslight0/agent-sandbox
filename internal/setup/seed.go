package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// ClaudeOnboardingKeys are the `.claude.json` keys SeedClaude sets to true
// (spec 13.6); doctor reports the onboarding seed only when all are true.
var ClaudeOnboardingKeys = []string{
	"hasCompletedOnboarding",
	"hasSeenAutoDefaultNotice",
	"hasSeenAutoDefaultNudge",
	"hasResetAutoModeOptInForDefaultOffer",
}

// Home-seed files, relative to the seed directory.
var (
	claudeJSONFile     = ".claude.json"
	claudeSettingsFile = filepath.Join(".claude", "settings.json")
	openCodeConfigFile = filepath.Join(".config", "opencode", "opencode.json")
)

// SeedClaude writes the home-seed files that skip Claude's first-run prompts
// and, when permissive is true, start it in bypass permissions. It never
// writes project trust entries: Claude asks once per interactive project
// (spec 13.6).
func SeedClaude(dir string, permissive bool) error {
	claude := map[string]any{}
	for _, k := range ClaudeOnboardingKeys {
		claude[k] = true
	}
	if err := MergeJSONFile(filepath.Join(dir, claudeJSONFile), claude); err != nil {
		return err
	}
	settings := claudePermissions(permissive)
	settings["theme"] = "auto"
	return MergeJSONFile(filepath.Join(dir, claudeSettingsFile), settings)
}

// claudePermissions are the `.claude/settings.json` permission keys. The
// declined values reset an earlier permissive seed: a re-run that declines
// must not leave bypass mode behind.
func claudePermissions(permissive bool) map[string]any {
	if permissive {
		return map[string]any{
			"permissions":                       map[string]any{"defaultMode": "bypassPermissions"},
			"skipDangerousModePermissionPrompt": true,
		}
	}
	return map[string]any{
		"permissions":                       map[string]any{"defaultMode": "default"},
		"skipDangerousModePermissionPrompt": false,
	}
}

// SeedState is what the home seed holds. Declined means the explicit values
// a declined permissive mode writes, so doctor can tell a decline from a
// missing seed (spec 13.1).
type SeedState struct {
	ClaudeOnboarding   bool
	ClaudeSettings     bool // .claude/settings.json exists
	ClaudePermissive   bool
	ClaudeDeclined     bool
	OpenCodeConfig     bool // .config/opencode/opencode.json exists
	OpenCodePermissive bool
	OpenCodeDeclined   bool
}

// ReadSeed inspects the home seed in dir. It only reads; an unparsable file
// counts as existing but neither permissive nor declined.
func ReadSeed(dir string) SeedState {
	var s SeedState
	var claude map[string]any
	if b, err := os.ReadFile(filepath.Join(dir, claudeJSONFile)); err == nil {
		_ = json.Unmarshal(b, &claude)
	}
	s.ClaudeOnboarding = claude != nil
	for _, k := range ClaudeOnboardingKeys {
		if v, _ := claude[k].(bool); !v {
			s.ClaudeOnboarding = false
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, claudeSettingsFile)); err == nil {
		s.ClaudeSettings = true
	}
	var settings struct {
		Permissions struct {
			DefaultMode string `json:"defaultMode"`
		} `json:"permissions"`
		SkipDangerous *bool `json:"skipDangerousModePermissionPrompt"`
	}
	if b, err := os.ReadFile(filepath.Join(dir, claudeSettingsFile)); err == nil && json.Unmarshal(b, &settings) == nil {
		skip := settings.SkipDangerous
		s.ClaudePermissive = settings.Permissions.DefaultMode == "bypassPermissions" && skip != nil && *skip
		s.ClaudeDeclined = settings.Permissions.DefaultMode == "default" && skip != nil && !*skip
	}
	if _, err := os.Lstat(filepath.Join(dir, openCodeConfigFile)); err == nil {
		s.OpenCodeConfig = true
	}
	var oc struct {
		Permissions *[]struct {
			Action   string `json:"action"`
			Resource string `json:"resource"`
			Effect   string `json:"effect"`
		} `json:"permissions"`
	}
	if b, err := os.ReadFile(filepath.Join(dir, openCodeConfigFile)); err == nil && json.Unmarshal(b, &oc) == nil && oc.Permissions != nil {
		s.OpenCodeDeclined = len(*oc.Permissions) == 0
		for _, r := range *oc.Permissions {
			if r.Effect == "allow" && (r.Action == "*" || r.Resource == "*") {
				s.OpenCodePermissive = true
			}
		}
	}
	return s
}

// RevokePermissive writes the declined permission values into the seed
// files that exist and do not hold them yet, and returns the files it
// wrote. setup calls it when permissive mode is declined, so the decline
// revokes an earlier permissive seed even when the Claude or OpenCode step
// is skipped or its key removed (spec 13.6). It creates no file.
func RevokePermissive(dir string) ([]string, error) {
	st := ReadSeed(dir)
	var changed []string
	if st.ClaudeSettings && !st.ClaudeDeclined {
		path := filepath.Join(dir, claudeSettingsFile)
		if err := MergeJSONFile(path, claudePermissions(false)); err != nil {
			return changed, err
		}
		changed = append(changed, path)
	}
	if st.OpenCodeConfig && !st.OpenCodeDeclined {
		path := filepath.Join(dir, openCodeConfigFile)
		if err := MergeJSONFile(path, openCodePermissions(false)); err != nil {
			return changed, err
		}
		changed = append(changed, path)
	}
	return changed, nil
}
