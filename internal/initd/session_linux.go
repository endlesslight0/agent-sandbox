//go:build linux

package initd

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

// SessionMain is the hidden `_session` subcommand: the engine starts every
// session through it because Apple container has no
// --security-opt no-new-privileges (spec 3.3). It sets no_new_privs, verifies
// the uid and capability state, then execs the command. Any failure exits
// 126 without running it.
func SessionMain(cmd []string, log io.Writer) int {
	if len(cmd) == 0 {
		fmt.Fprintln(log, "agent-sandbox _session: no command")
		return 126
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fmt.Fprintf(log, "agent-sandbox _session: setting no_new_privs: %v\n", err)
		return 126
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		fmt.Fprintf(log, "agent-sandbox _session: reading /proc/self/status: %v\n", err)
		return 126
	}
	if err := CheckSessionStatus(status); err != nil {
		fmt.Fprintf(log, "agent-sandbox _session: refusing to start the command: %v\n", err)
		return 126
	}
	path, err := exec.LookPath(cmd[0])
	if err != nil {
		fmt.Fprintf(log, "agent-sandbox _session: %v\n", err)
		return 126
	}
	if err := syscall.Exec(path, cmd, os.Environ()); err != nil {
		fmt.Fprintf(log, "agent-sandbox _session: exec %s: %v\n", path, err)
		return 126
	}
	return 0
}
