//go:build !darwin

package fspath

// CaseSensitive reports true on non-darwin hosts: the case-variant bypass
// was measured on macOS APFS (and podman machine, which runs Linux on an APFS
// image). Linux volumes are case-sensitive, so the gate never fires.
func CaseSensitive(string) (bool, error) { return true, nil }
