//go:build darwin

package secrets

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const ttyHelperEnv = "ASB_SECRETS_TTY_HELPER"

// ttyProbe reports whether the shell it runs in has a controlling terminal.
const ttyProbe = `if (exec 3</dev/tty) 2>/dev/null; then echo has-tty; else echo no-tty; fi`

// security add-generic-password -w reads the value from the controlling
// terminal when there is one, ignoring stdin: in an interactive setup it
// prompted the user instead of storing the value agent-sandbox sent. The
// runner must start security without one. The test re-runs itself under
// script(1) to get a terminal.
func TestExecRunnerDetachesFromTerminal(t *testing.T) {
	if os.Getenv(ttyHelperEnv) == "1" {
		self, _ := exec.Command("/bin/sh", "-c", ttyProbe).Output()
		out, err := ExecRunner{}.Input(context.Background(), []byte("unused\n"), "/bin/sh", "-c", ttyProbe)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("parent=%s runner=%s", strings.TrimSpace(string(self)), strings.TrimSpace(string(out)))
		return
	}
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("script(1) is not available")
	}
	cmd := exec.Command("script", "-q", "/dev/null", os.Args[0], "-test.run=^TestExecRunnerDetachesFromTerminal$", "-test.v")
	cmd.Env = append(os.Environ(), ttyHelperEnv+"=1")
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, out)
	}
	got := string(out)
	if !strings.Contains(got, "parent=has-tty") {
		t.Fatalf("the helper had no terminal, so the test proves nothing:\n%s", got)
	}
	if !strings.Contains(got, "runner=no-tty") {
		t.Errorf("a command started by ExecRunner has a controlling terminal:\n%s", got)
	}
}
