//go:build !linux

package initd

import (
	"strings"
	"testing"
	"time"
)

// _init only runs inside the Linux guest: the darwin build keeps the flags
// for --help compatibility but refuses to run the supervisor.
func TestMainStubOutsideLinux(t *testing.T) {
	var log strings.Builder
	code := Main(Options{Network: "open", Idle: time.Minute, UID: 1000}, &log)
	if code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	if !strings.Contains(log.String(), "only runs inside the sandbox") {
		t.Errorf("log = %q", log.String())
	}
}
