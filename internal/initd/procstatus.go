package initd

import (
	"bufio"
	"bytes"
	"strings"
)

// procStatus is a parsed /proc/PID/status: field name to trimmed value.
type procStatus map[string]string

// parseProcStatus parses /proc status text into a shared field map so every
// verifier uses the same line splitting and trimming rules.
func parseProcStatus(status []byte) (procStatus, error) {
	fields := make(procStatus)
	sc := bufio.NewScanner(bytes.NewReader(status))
	for sc.Scan() {
		key, val, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields[key] = strings.TrimSpace(val)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return fields, nil
}

// value returns the trimmed value of key and whether the line exists.
func (s procStatus) value(key string) (string, bool) {
	v, ok := s[key]
	return v, ok
}

// CheckUnprivileged verifies a /proc/PID/status of a process that PID 1
// started for the vmnet profile: all four Uid fields are uid and all four Gid
// fields gid, no supplementary groups (startProxy sets an empty list), no
// capabilities in the inheritable, permitted, effective or ambient sets,
// no_new_privs set and the seccomp filter in force (mode 2). It runs the
// same checks as _session's CheckSessionStatus (checkDropped); only the
// allowed supplementary groups differ. The bounding set is not checked: the
// container cannot lower it. A missing field is a failure.
func CheckUnprivileged(status []byte, uid, gid int) error {
	fields, err := parseProcStatus(status)
	if err != nil {
		return err
	}
	return checkDropped(fields, uid, gid)
}
