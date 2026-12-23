//go:build integration

package test

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/credstore"
)

// profileHarness drives one engine's sandbox for testProfileEnv.
type profileHarness struct {
	// run runs agent-sandbox in the project root with extra variables in its
	// environment.
	run func(extra []string, stdin string, args ...string) result
	// inspect returns the engine's inspect output for the default sandbox.
	inspect func() string
	// afterSession checks engine state for the marker once sessions ended.
	afterSession func(marker string)
}

// testProfileEnv covers credential profiles end to end (spec 3.6) on the
// real keychain, so it skips where none is reachable: the value reaches the
// session exactly, a host variable of the same name is never forwarded in
// its place, it is not in the container's configuration, a session without
// the profile does not get it, an edited profile applies to the next session
// without --replace, and a missing profile fails before anything starts.
func testProfileEnv(t *testing.T, h profileHarness) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(b)
	name := "asb-it-" + id
	marker := "pv-" + id
	value := marker + ` a=b#c 'd' "e" $f \g`

	// Skip only where no keychain can be reached: no session bus or security
	// tool, or no Secret Service on the bus. Any other login failure, such as
	// a read-back mismatch, fails the test.
	if err := credstore.CheckAvailable(); err != nil {
		t.Skipf("no keychain: %v", err)
	}
	r := h.run(nil, "ASB_IT_SECRET="+value+"\n", "login", name)
	if r.code != 0 {
		if strings.Contains(r.stderr, "org.freedesktop.secrets") {
			t.Skipf("no Secret Service provider on the session bus: %s", r.stderr)
		}
		t.Fatalf("login: exit %d\n%s", r.code, r.stderr)
	}
	t.Cleanup(func() {
		if r := h.run(nil, "", "logout", name); r.code != 0 {
			t.Errorf("logout %s: exit %d\n%s", name, r.code, r.stderr)
		}
	})
	if r := h.run(nil, "", "profiles"); r.code != 0 || !strings.Contains(r.stdout, name) || strings.Contains(r.stdout, marker) {
		t.Errorf("profiles: exit %d, stdout %q", r.code, r.stdout)
	}

	host := []string{"ASB_IT_SECRET=host-" + id}
	r = h.run(host, "", "--profile", name, "--", "printenv", "ASB_IT_SECRET")
	if r.code != 0 || r.stdout != value+"\n" {
		t.Fatalf("session with profile: exit %d, stdout %q, want %q\n%s", r.code, r.stdout, value, r.stderr)
	}
	r = h.run(host, "", "--", "printenv", "ASB_IT_SECRET")
	if r.code == 0 || r.stdout != "" {
		t.Errorf("session without profile sees the variable: exit %d, stdout %q", r.code, r.stdout)
	}
	if strings.Contains(h.inspect(), marker) {
		t.Error("the profile value is part of the container's configuration (inspect)")
	}
	h.afterSession(marker)

	edited := "pv2-" + id
	if r := h.run(nil, "ASB_IT_SECRET="+edited+"\n", "login", name); r.code == 0 || !strings.Contains(r.stderr, "--yes") {
		t.Errorf("replace without --yes: exit %d\n%s", r.code, r.stderr)
	}
	if r := h.run(nil, "ASB_IT_SECRET="+edited+"\n", "login", "--yes", name); r.code != 0 {
		t.Fatalf("login (edit): exit %d\n%s", r.code, r.stderr)
	}
	r = h.run(nil, "", "--profile", name, "--", "printenv", "ASB_IT_SECRET")
	if r.code != 0 || r.stdout != edited+"\n" {
		t.Errorf("edited profile without --replace: exit %d, stdout %q\n%s", r.code, r.stdout, r.stderr)
	}

	r = h.run(nil, "", "--profile", name+"-missing", "--", "true")
	if r.code == 0 || !strings.Contains(r.stderr, "agent-sandbox login") {
		t.Errorf("missing profile: exit %d, stderr %q", r.code, r.stderr)
	}
}
