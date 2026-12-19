//go:build !darwin

package app

// caseSensitiveVolumes: only macOS has a case-insensitive default disk.
func caseSensitiveVolumes(string) func() ([]string, error) { return nil }
