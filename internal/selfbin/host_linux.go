//go:build linux

package selfbin

import "runtime/debug"

// StageForHost stages the running binary on Linux. The guest runs the same
// ELF file that is running on the host.
func StageForHost(exe, dataDir string, opts ...StageOptions) (path, hash string, err error) {
	return Stage(exe, dataDir, opts...)
}

// HashForHost returns the hash StageForHost records.
func HashForHost(exe string) (string, error) {
	return Hash(exe)
}

// checkGuestStatic checks the running binary's build info: Linux stages it
// as the guest.
func checkGuestStatic() error {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	return checkStatic(bi)
}
