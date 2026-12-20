package engine_test

import (
	"testing"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/podman"
)

// Each backend implements exactly the optional capabilities it has, so
// neither carries a refusing or no-op stub for the other's: podman keeps
// runtime named volumes and has no per-sandbox network; Apple container has
// per-sandbox networks and host-directory volumes, migrated from old named
// volumes.
func TestEngineCapabilities(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		e                             engine.Engine
		networker, initVols, migrator bool
	}{
		{"podman", podman.Client{}, false, true, false},
		{"applecontainer", applecontainer.Client{}, true, false, true},
	} {
		_, networker := tc.e.(engine.Networker)
		_, initVols := tc.e.(engine.VolumeInitializer)
		_, migrator := tc.e.(engine.VolumeMigrator)
		if networker != tc.networker || initVols != tc.initVols || migrator != tc.migrator {
			t.Errorf("%s: Networker %v, VolumeInitializer %v, VolumeMigrator %v; want %v, %v, %v",
				tc.name, networker, initVols, migrator, tc.networker, tc.initVols, tc.migrator)
		}
	}
}
