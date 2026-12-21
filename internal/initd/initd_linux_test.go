//go:build linux

package initd

import (
	"net/netip"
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

// The wrapper waits for a non-empty regular ready file (_ready): _init
// creates it empty first and marks it only after the privilege drop.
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

// The ready directory must be traversable by the nobody probe even when it
// already exists with a restrictive mode (MkdirAll is umask-masked and does
// not change an existing directory).
func TestEnsureReadyDirIsSearchable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "asb")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureReadyDir(dir); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o755 {
		t.Errorf("mode = %v, want 0755", fi.Mode().Perm())
	}
	// A missing directory is created searchable too.
	nested := filepath.Join(t.TempDir(), "a", "b")
	if err := ensureReadyDir(nested); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(nested); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o755 {
		t.Errorf("created mode = %v, want 0755", fi.Mode().Perm())
	}
	// A symlink is refused, and its target's mode is not changed.
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureReadyDir(link); err == nil {
		t.Error("ensureReadyDir followed a symlink")
	}
	if fi, err := os.Stat(target); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o700 {
		t.Errorf("symlink target mode changed: %v, want 0700", fi.Mode().Perm())
	}
}

func TestNetInputsCarriesVMNetProfileAndGateway(t *testing.T) {
	rc := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(rc, []byte("nameserver 192.168.65.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	in, err := netInputs(Options{
		Network:      "restricted",
		Profile:      "vmnet",
		VmnetGateway: "192.168.65.1",
		ResolvConf:   rc,
	})
	if err != nil {
		t.Fatal(err)
	}
	if in.Profile != "vmnet" || in.Gateway != netip.MustParseAddr("192.168.65.1") {
		t.Errorf("netInputs Profile=%q Gateway=%v, want vmnet 192.168.65.1", in.Profile, in.Gateway)
	}
}
