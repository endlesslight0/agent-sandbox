//go:build !darwin

package app

import (
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/podman"
)

// newEngine picks podman on non-Apple hosts.
func newEngine() engine.Engine {
	return podman.Client{R: podman.CLI{}}
}

// checkRunSupported allows starting sandboxes on podman hosts.
func checkRunSupported() error { return nil }
