package initd

import (
	"bufio"
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

// parseIDLine parses the four ids of a Uid or Gid /proc status line.
func parseIDLine(fields map[string]string, key string) ([]int, error) {
	val, ok := fields[key]
	if !ok {
		return nil, fmt.Errorf("/proc/self/status has no %s line", key)
	}
	f := strings.Fields(val)
	if len(f) != 4 {
		return nil, fmt.Errorf("the %s line has %d fields, want 4", key, len(f))
	}
	out := make([]int, 4)
	for i, s := range f {
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("parsing %s %q: %w", key, val, err)
		}
		out[i] = n
	}
	return out, nil
}

// CheckSessionStatus verifies the process state the `_session` shim requires
// before it execs the agent: all four Uid fields are the requested non-root
// session uid, all four Gid fields are the requested gid, there are no
// supplementary groups other than that gid, no permitted/effective/ambient
// capabilities, no_new_privs set, and a seccomp filter (podman's default
// profile, which Apple container does not apply). Apple container has no
// user namespace, so this is what stops a setuid-root binary from regaining
// the sandbox's added capabilities (spec 4.3, 12.4).
//
// The bounding set may stay non-empty: dropping it needs CAP_SETPCAP, and
// no_new_privs prevents any exec from gaining anything back.
func CheckSessionStatus(status []byte, uid, gid int) error {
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

	if uid == 0 {
		return fmt.Errorf("the session shim runs as root")
	}
	uids, err := parseIDLine(fields, "Uid")
	if err != nil {
		return err
	}
	for i, got := range uids {
		if got != uid {
			return fmt.Errorf("uid field %d is %d, want %d", i, got, uid)
		}
	}
	gids, err := parseIDLine(fields, "Gid")
	if err != nil {
		return err
	}
	for i, got := range gids {
		if got != gid {
			return fmt.Errorf("gid field %d is %d, want %d", i, got, gid)
		}
	}
	groupsVal, ok := fields["Groups"]
	if !ok {
		return fmt.Errorf("/proc/self/status has no Groups line")
	}
	for _, f := range strings.Fields(groupsVal) {
		g, err := strconv.Atoi(f)
		if err != nil {
			return fmt.Errorf("parsing Groups %q: %w", groupsVal, err)
		}
		if g != gid {
			return fmt.Errorf("supplementary group %d is not the session gid %d", g, gid)
		}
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
