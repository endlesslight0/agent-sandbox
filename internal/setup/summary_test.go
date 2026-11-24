package setup

import (
	"strings"
	"testing"
)

func TestSummaryRendersWritesUndoAndNext(t *testing.T) {
	s := &Summary{}
	s.Add("secrets: /cfg/secrets.env (OPENCODE_API_KEY)", "remove that line, or re-run setup and choose remove")
	s.Add("global config: /cfg/config.toml (command, network)", "edit those lines back, or delete /cfg/config.toml")
	out := s.Render()
	for _, want := range []string{
		"secrets: /cfg/secrets.env (OPENCODE_API_KEY)",
		"undo: remove that line",
		"global config: /cfg/config.toml",
		"undo: edit those lines back",
		"Claude project trust is not seeded",
		"Next: cd <project> && agent-sandbox",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
}

func TestSummaryEmpty(t *testing.T) {
	out := (&Summary{}).Render()
	if !strings.Contains(out, "Nothing was written") || !strings.Contains(out, "Next: cd") {
		t.Errorf("empty summary = %s", out)
	}
}
