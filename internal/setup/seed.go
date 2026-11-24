package setup

import "path/filepath"

// SeedClaude writes the home-seed files that skip Claude's first-run prompts
// and, when permissive is true, start it in bypass permissions. It never
// writes project trust entries: Claude asks once per interactive project
// (spec 13.6).
func SeedClaude(dir string, permissive bool) error {
	claude := map[string]any{
		"hasCompletedOnboarding":               true,
		"hasSeenAutoDefaultNotice":             true,
		"hasSeenAutoDefaultNudge":              true,
		"hasResetAutoModeOptInForDefaultOffer": true,
	}
	if err := MergeJSONFile(filepath.Join(dir, ".claude.json"), claude); err != nil {
		return err
	}
	settings := map[string]any{"theme": "auto"}
	if permissive {
		settings["permissions"] = map[string]any{"defaultMode": "bypassPermissions"}
		settings["skipDangerousModePermissionPrompt"] = true
	} else {
		// Reset an earlier permissive seed: a re-run that declines must not
		// leave bypass mode behind.
		settings["permissions"] = map[string]any{"defaultMode": "default"}
		settings["skipDangerousModePermissionPrompt"] = false
	}
	return MergeJSONFile(filepath.Join(dir, ".claude", "settings.json"), settings)
}
