//go:build darwin

package credstore

import "os"

const unavailableHint = darwinHint

// CheckAvailable reports whether the macOS keychain tool is present.
func CheckAvailable() error {
	return checkSecurity(os.Stat)
}
