//go:build !linux

package initd

import (
	"fmt"
	"io"
)

// Main refuses to run outside Linux: _init is the sandbox guest's PID 1.
// The darwin binary only carries the subcommand so the CLI's --help and
// argument parsing are identical on both hosts.
func Main(_ Options, log io.Writer) int {
	fmt.Fprintln(log, "agent-sandbox _init: only runs inside the sandbox (linux)")
	return 2
}
