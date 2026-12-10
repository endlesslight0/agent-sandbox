//go:build linux

package initd

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"

	"k8c.io/agent-sandbox/internal/seccomp"
)

// SessionMain is the hidden `_session` subcommand: the engine starts every
// session through it because Apple container has no
// --security-opt no-new-privileges or seccomp (spec 3.3). It sets
// no_new_privs, installs podman's default seccomp filter on every thread,
// verifies the uid, capability and seccomp state, then execs the command.
// Any failure exits 126 without running it.
func SessionMain(cmd []string, log io.Writer) int {
	if len(cmd) == 0 {
		fmt.Fprintln(log, "agent-sandbox _session: no command")
		return 126
	}
	// no_new_privs is per thread: set it on the thread that execs. The
	// filter's TSYNC then gives it (and the filter) to every thread.
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fmt.Fprintf(log, "agent-sandbox _session: setting no_new_privs: %v\n", err)
		return 126
	}
	prog, err := seccomp.Podman(runtime.GOARCH, seccomp.SandboxCaps)
	if err == nil {
		err = seccomp.Install(prog)
	}
	if err != nil {
		fmt.Fprintf(log, "agent-sandbox _session: %v\n", err)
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
