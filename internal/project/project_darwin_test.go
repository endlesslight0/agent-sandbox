//go:build darwin

package project

import (
	"path/filepath"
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
