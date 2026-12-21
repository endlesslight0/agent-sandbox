//go:build !darwin

package hostfs

import "errors"

// CaseSensitive reports true on non-darwin hosts: the case-variant bypass
// was measured on macOS APFS (and podman machine, which runs Linux on an APFS
// image). Linux volumes are case-sensitive, so the gate never fires.
func CaseSensitive(string) (bool, error) { return true, nil }

// MountPoint is only needed where CaseSensitive can report false.
func MountPoint(string) (string, error) {
	return "", errors.ErrUnsupported
}

// LocalMountPoints is only needed where CaseSensitive can report false.
func LocalMountPoints() ([]string, error) { return nil, nil }
