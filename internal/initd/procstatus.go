package initd

import (
	"bufio"
	"bytes"
	"strings"
)

// procStatus is a parsed /proc/PID/status: field name to trimmed value.
type procStatus map[string]string

// parseProcStatus parses /proc status text into a field map.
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
