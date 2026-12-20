package applecontainer

import (
	"slices"
	"testing"
)

// The setup key verification's argv lives here with the other Apple
// container argv builders (spec 13.4): the run gets no secret, the exec gets
// the key by name only.
func TestVerifyArgs(t *testing.T) {
	run := VerifyRunArgs("agent-sandbox-verify-claude-1", "img")
	want := []string{"run", "-d", "--name", "agent-sandbox-verify-claude-1", "--network", "default", "img", "sh", "-c", "sleep 3600"}
	if !slices.Equal(run, want) {
		t.Errorf("VerifyRunArgs = %q, want %q", run, want)
	}
	exec := VerifyExecArgs("agent-sandbox-verify-claude-1", "CLAUDE_CODE_OAUTH_TOKEN", []string{"claude", "-p", "Reply with OK"})
	want = []string{"exec", "--env", "CLAUDE_CODE_OAUTH_TOKEN", "agent-sandbox-verify-claude-1", "claude", "-p", "Reply with OK"}
	if !slices.Equal(exec, want) {
		t.Errorf("VerifyExecArgs = %q, want %q", exec, want)
	}
	if got := RemoveArgs("c1"); !slices.Equal(got, []string{"delete", "--force", "c1"}) {
		t.Errorf("RemoveArgs = %q", got)
	}
}
