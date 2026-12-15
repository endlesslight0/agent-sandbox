//go:build linux

package selfbin

// StageForHost stages the running binary on Linux. The guest runs the same
// ELF file that is running on the host.
func StageForHost(exe, dataDir string, opts ...StageOptions) (path, hash string, err error) {
	return Stage(exe, dataDir, opts...)
}

// HashForHost returns the hash StageForHost records.
func HashForHost(exe string) (string, error) {
	return Hash(exe)
}
