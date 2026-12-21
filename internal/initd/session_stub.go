//go:build !linux

package initd

import (
	"fmt"
	"io"
)

// SessionMain refuses to run outside the Linux guest: it is the engine's
// session shim, never a host process.
func SessionMain(_, _ int, _ []string, log io.Writer) int {
	fmt.Fprintln(log, "agent-sandbox _session: only runs inside the sandbox (linux)")
	return 126
}
