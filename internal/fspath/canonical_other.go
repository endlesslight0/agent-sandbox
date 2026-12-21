//go:build !darwin

package fspath

// Canonical returns p unchanged on non-darwin hosts: Linux paths are
// case-sensitive and have no firmlink aliases.
func Canonical(p string) string { return p }
