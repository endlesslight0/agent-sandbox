package initd

import (
	"fmt"
	"strings"
)

// CheckUnprivileged verifies a /proc/PID/status of a process that PID 1
// started for the vmnet profile: all four ids are uid, no capabilities in the
// inheritable, permitted, effective or ambient sets, no_new_privs set and
// the seccomp filter in force (mode 2). The bounding set is not checked:
// the container cannot lower it. A missing field is a failure.
func CheckUnprivileged(status []byte, uid int) error {
	ids := fmt.Sprintf("%d\t%d\t%d\t%d", uid, uid, uid, uid)
	want := map[string]string{
		"Uid":    ids,
		"CapInh": "0000000000000000", "CapPrm": "0000000000000000",
		"CapEff": "0000000000000000", "CapAmb": "0000000000000000",
		"NoNewPrivs": "1", "Seccomp": "2",
	}
	for _, line := range strings.Split(string(status), "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		w, check := want[key]
		if !check {
			continue
		}
		if got := strings.TrimSpace(val); got != w {
			return fmt.Errorf("%s is %q, want %q", key, got, w)
		}
		delete(want, key)
	}
	for key := range want {
		return fmt.Errorf("%s missing from the status", key)
	}
	return nil
}
