//go:build darwin

package app

import (
	"errors"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/engine"
)

// newEngine picks Apple container on macOS. There is no podman path on
// macOS.
func newEngine() engine.Engine {
	return applecontainer.Client{R: engine.CLI{Bin: "container"}}
}

// checkRunSupported refuses starting a sandbox until the Apple container run
// lowering lands; fail closed rather than run the podman argv on macOS.
func checkRunSupported() error {
	return errors.New("running sandboxes on macOS is not supported yet")
}
