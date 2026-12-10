package initd

import (
	"bufio"
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

// CheckSessionStatus verifies the process state the `_session` shim requires
// before it execs the agent: not root, no permitted/effective/ambient
// capabilities, no_new_privs set, and a seccomp filter (podman's default
// profile, which Apple container does not apply). Apple container has no
// user namespace, so this is what stops a setuid-root binary from regaining
// the sandbox's added capabilities (spec 3.3).
//
// The bounding set may stay non-empty: dropping it needs CAP_SETPCAP, and
// no_new_privs prevents any exec from gaining anything back.
func CheckSessionStatus(status []byte) error {
	fields := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(status))
	for sc.Scan() {
		key, val, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields[key] = strings.TrimSpace(val)
	}
	if err := sc.Err(); err != nil {
		return err
	}

	uid, ok := fields["Uid"]
	if !ok {
		return fmt.Errorf("/proc/self/status has no Uid line")
	}
	f := strings.Fields(uid)
	if len(f) == 0 {
		return fmt.Errorf("the Uid line is empty")
	}
	if f[0] == "0" {
		return fmt.Errorf("the session shim runs as root")
	}

	for _, key := range []string{"CapPrm", "CapEff", "CapAmb"} {
		val, ok := fields[key]
		if !ok {
			return fmt.Errorf("/proc/self/status has no %s line", key)
		}
		n, err := strconv.ParseUint(val, 16, 64)
		if err != nil {
			return fmt.Errorf("parsing %s %q: %w", key, val, err)
		}
		if n != 0 {
			return fmt.Errorf("%s is %s, want 0", key, val)
		}
	}
	switch fields["NoNewPrivs"] {
	case "1":
	case "":
		return fmt.Errorf("/proc/self/status has no NoNewPrivs line")
	default:
		return fmt.Errorf("NoNewPrivs is %s, want 1", fields["NoNewPrivs"])
	}
	switch fields["Seccomp"] {
	case "2": // SECCOMP_MODE_FILTER
	case "":
		return fmt.Errorf("/proc/self/status has no Seccomp line")
	default:
		return fmt.Errorf("seccomp mode is %s, want 2 (filter)", fields["Seccomp"])
	}
	return nil
}
