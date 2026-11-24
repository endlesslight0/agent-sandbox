//go:build darwin

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSessionStubOutsideLinux(t *testing.T) {
	var stderr bytes.Buffer
	code := run([]string{"_session", "--", "echo"}, &stderr, (&recorder{}).cmds())
	if code != 126 || !strings.Contains(stderr.String(), "only runs inside the sandbox") {
		t.Errorf("code %d, stderr %q", code, stderr.String())
	}
}
