package initd

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// CountSessions counts the session processes in procDir: every process
// other than PID 1, zombies, and those exclude reports (the proxy's tree,
// milestone 7). A process that vanishes mid-scan is not counted.
func CountSessions(procDir string, exclude func(pid int) bool) (int, error) {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == 1 || (exclude != nil && exclude(pid)) {
			continue
		}
		state, ok := procState(procDir, pid)
		if !ok || state == 'Z' {
			continue
		}
		n++
	}
	return n, nil
}

// SessionsMain prints the session count for the hidden `_sessions`
// subcommand, which the Apple container engine runs inside the guest (the
// CLI has no top). It never runs on the host: procDir has no /proc there.
func SessionsMain(procDir string, out io.Writer) int {
	return sessionsMain(procDir, os.Getpid(), out)
}

// sessionsMain excludes the _sessions process itself: container exec puts
// it in the guest's PID namespace, where it would otherwise be counted as a
// session (verified: a lone background sleep showed 2).
func sessionsMain(procDir string, self int, out io.Writer) int {
	n, err := CountSessions(procDir, func(pid int) bool {
		if pid == self {
			return true
		}
		// PID 1 and the allowlist proxy are not sessions. The proxy runs as
		// ProxyID, and processes that arrived at nobody (NobodyID) are
		// excluded too, matching podman's SessionCount; PID 1 is excluded
		// by pid in CountSessions itself.
		uid, ok := ProcUID(procDir, pid)
		return ok && (uid == ProxyID || uid == NobodyID)
	})
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	fmt.Fprintln(out, n)
	return 0
}

// ProcUID returns a process's real uid from /proc/<pid>/status. It is used
// to keep the allowlist proxy out of the session count without knowing its
// pid.
func ProcUID(procDir string, pid int) (int, bool) {
	b, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "status"))
	if err != nil {
		return 0, false
	}
	status, err := parseProcStatus(b)
	if err != nil {
		return 0, false
	}
	v, ok := status.value("Uid")
	if !ok {
		return 0, false
	}
	f := strings.Fields(v)
	if len(f) == 0 {
		return 0, false
	}
	uid, err := strconv.Atoi(f[0])
	if err != nil {
		return 0, false
	}
	return uid, true
}

// procState returns the state letter from /proc/<pid>/stat.
func procState(procDir string, pid int) (byte, bool) {
	b, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, false
	}
	// "pid (comm) S ...": comm may contain spaces and parens, so take the
	// last ')'.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) {
		return 0, false
	}
	return b[i+2], true
}

// idleTracker decides when the sandbox has been idle long enough.
type idleTracker struct {
	timeout    time.Duration
	lastActive time.Time
}

// observe records a scan result and reports whether no session has existed
// for a continuous timeout.
func (t *idleTracker) observe(now time.Time, sessions int) bool {
	if sessions > 0 {
		t.lastActive = now
		return false
	}
	return now.Sub(t.lastActive) >= t.timeout
}
