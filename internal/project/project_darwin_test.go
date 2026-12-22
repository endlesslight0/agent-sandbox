//go:build darwin

package project

import (
	"path/filepath"
	"strings"
	"testing"
)

// The bare Data volume root and its ancestors contain $HOME and every
// firmlinked host path, so they must never be accepted as a project root.
func TestCheckRootRejectsDataVolumeAliasesDarwin(t *testing.T) {
	base := tempReal(t)
	home := filepath.Join(base, "home")
	cfg := filepath.Join(home, ".config", "agent-sandbox")
	ssh := filepath.Join(home, ".ssh")
	mkdir(t, cfg)
	mkdir(t, ssh)
	for _, root := range []string{"/System", "/System/Volumes", "/System/Volumes/Data"} {
		if err := CheckRoot(root, home, []string{cfg, ssh}); err == nil {
			t.Errorf("CheckRoot(%q) accepted", root)
		}
	}
}

// Apple container's --mount splits on '=', so a project root containing one is
// refused up front, not only in lowering.
func TestCheckRootRejectsEqualsDarwin(t *testing.T) {
	base := tempReal(t)
	home := filepath.Join(base, "home")
	mkdir(t, home)
	root := filepath.Join(home, "src", "a=b")
	mkdir(t, root)
	if err := CheckRoot(root, home, nil); err == nil || !strings.Contains(err.Error(), "'='") {
		t.Errorf("CheckRoot(%q) = %v, want the '=' refusal", root, err)
	}
}

// A /.vol alias cannot be checked against the protected paths, so it is
// refused as a project root on macOS.
func TestCheckRootRejectsVolAliasDarwin(t *testing.T) {
	base := tempReal(t)
	home := filepath.Join(base, "home")
	mkdir(t, home)
	for _, root := range []string{"/.vol", "/.vol/16777230/66173"} {
		if err := CheckRoot(root, home, nil); err == nil || !strings.Contains(err.Error(), "/.vol") {
			t.Errorf("CheckRoot(%s) = %v, want the alias refusal", root, err)
		}
	}
}
