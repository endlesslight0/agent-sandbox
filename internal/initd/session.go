package initd

import (
	"fmt"
	"strconv"
	"strings"
)

// require returns the trimmed value of key, or the standard missing-line error.
func (s procStatus) require(key string) (string, error) {
	val, ok := s.value(key)
	if !ok {
		return "", fmt.Errorf("/proc/self/status has no %s line", key)
	}
	return val, nil
}

// parseIDLine parses the four ids of a Uid or Gid /proc status line.
func parseIDLine(fields procStatus, key string) ([]int, error) {
	val, err := fields.require(key)
	if err != nil {
		return nil, err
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

// checkZeroCapabilities requires every listed capability set to be present
// as a hexadecimal bitmap and zero.
func checkZeroCapabilities(fields procStatus, keys ...string) error {
	for _, key := range keys {
		val, err := fields.require(key)
		if err != nil {
			return err
		}
		n, err := strconv.ParseUint(val, 16, 64)
		if err != nil {
			return fmt.Errorf("parsing %s %q: %w", key, val, err)
		}
		if n != 0 {
			return fmt.Errorf("%s is %s, want 0", key, val)
		}
	}
	return nil
}

func checkNoNewPrivs(fields procStatus) error {
	val, err := fields.require("NoNewPrivs")
	if err != nil {
		return err
	}
	switch val {
	case "1":
		return nil
	default:
		return fmt.Errorf("NoNewPrivs is %s, want 1", val)
	}
}

func checkSeccomp(fields procStatus) error {
	val, err := fields.require("Seccomp")
	if err != nil {
		return err
	}
	switch val {
	case "2": // SECCOMP_MODE_FILTER
		return nil
	default:
		return fmt.Errorf("seccomp mode is %s, want 2 (filter)", val)
	}
}

// CheckSessionStatus verifies the process state the `_session` shim requires
// before it execs the agent: all four Uid fields are the requested non-root
// session uid, all four Gid fields are the requested gid, there are no
// supplementary groups other than that gid, no inheritable/permitted/
// effective/ambient capabilities, no_new_privs set, and a seccomp filter
// (podman's default profile, which Apple container does not apply). Apple container has no
// user namespace, so this is what stops a setuid-root binary from regaining
// the sandbox's added capabilities (spec 4.3, 12.4).
//
// The bounding set may stay non-empty: dropping it needs CAP_SETPCAP, and
// no_new_privs prevents any exec from gaining anything back.
func CheckSessionStatus(status []byte, uid, gid int) error {
	fields, err := parseProcStatus(status)
	if err != nil {
		return err
	}

	if uid <= 0 {
		return fmt.Errorf("the requested session uid %d is not a valid non-root uid", uid)
	}
	if gid <= 0 {
		return fmt.Errorf("the requested session gid %d is not a valid gid", gid)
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
	groupsVal, err := fields.require("Groups")
	if err != nil {
		return err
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

	if err := checkZeroCapabilities(fields, "CapInh", "CapPrm", "CapEff", "CapAmb"); err != nil {
		return err
	}
	if err := checkNoNewPrivs(fields); err != nil {
		return err
	}
	return checkSeccomp(fields)
}
