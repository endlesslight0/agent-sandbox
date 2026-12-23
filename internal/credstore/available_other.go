//go:build !linux && !darwin

package credstore

import (
	"fmt"
	"runtime"
)

const unavailableHint = ""

// CheckAvailable refuses hosts agent-sandbox does not support.
func CheckAvailable() error {
	return fmt.Errorf("credential profiles are not supported on %s", runtime.GOOS)
}
