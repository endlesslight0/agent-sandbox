//go:build darwin && asb_embed

package selfbin

import _ "embed"

// The linux/arm64 build of agent-sandbox, embedded by `make build` so that
// the darwin binary is the only file the user installs (D3). It is
// gitignored; the build recipe writes it before compiling this file.
//
//go:embed embedded/agent-sandbox-linux-arm64
var linuxBinary []byte

// LinuxBinary returns the embedded guest binary.
func LinuxBinary() ([]byte, error) { return linuxBinary, nil }
