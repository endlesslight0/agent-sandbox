//go:build linux

package initd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMainRefusesOutsidePID1(t *testing.T) {
	var log strings.Builder
	if code := Main(Options{Network: "open", Idle: time.Minute, UID: 1000}, &log); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	if !strings.Contains(log.String(), "PID 1") {
		t.Errorf("log = %q", log.String())
	}
}

// The wrapper waits for a non-empty ready file (test -s): _init creates it
// empty first and marks it only after the privilege drop.
func TestMarkReadyMakesFileNonEmpty(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ready")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Size() != 0 {
		t.Fatal("not empty before markReady")
	}
	if err := markReady(f); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Size() == 0 {
		t.Error("still empty after markReady")
	}
}
