//go:build darwin && !asb_embed

package selfbin

import "errors"

// LinuxBinary is absent in a plain `go build`: only the `make build` target
// produces and embeds the guest binary. Failing here (rather than falling
// back to the Mach-O executable) keeps `go test ./...` usable on a Mac
// without ever starting a sandbox with a binary the guest cannot exec.
func LinuxBinary() ([]byte, error) {
	return nil, errors.New("this build has no embedded Linux binary; build with 'make build'")
}
