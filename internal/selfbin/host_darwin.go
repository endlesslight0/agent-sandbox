//go:build darwin

package selfbin

// StageForHost stages the embedded linux/arm64 binary on macOS: the running
// Mach-O executable cannot run in the guest (D3). The binary label is the
// hash of the Linux binary, which is what actually runs in the sandbox.
func StageForHost(_, dataDir string, opts ...StageOptions) (path, hash string, err error) {
	b, err := LinuxBinary()
	if err != nil {
		return "", "", err
	}
	return StageBytes(b, dataDir, opts...)
}

// HashForHost returns the hash StageForHost records.
func HashForHost(_ string) (string, error) {
	b, err := LinuxBinary()
	if err != nil {
		return "", err
	}
	return HashBytes(b), nil
}

// checkGuestStatic checks the embedded linux/arm64 guest binary. Without
// one there is nothing to check: staging refuses with the 'make build' hint.
func checkGuestStatic() error {
	b, err := LinuxBinary()
	if err != nil {
		return nil
	}
	return checkStaticBytes(b)
}
