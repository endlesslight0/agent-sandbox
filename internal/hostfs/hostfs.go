// Package hostfs contains host platform probes (Darwin filesystem case
// sensitivity and mount points) and the fd-relative no-follow helpers used
// for Apple host-directory mounts (spec 12.6).
package hostfs

import (
	"io/fs"
	"os"
)

// Lstat is the host probe injected into the pure mounts.ResolveDeny: it does
// not follow the final component (spec 5.2).
func Lstat(path string) (fs.FileInfo, error) { return os.Lstat(path) }

// pathconfResult interprets pathconf(_PC_CASE_SENSITIVE): only 0 and 1 are
// definite answers; -1 (with or without an error) and other values are
// indeterminate and must fall back to probing, never silently pass as
// case-sensitive.
func pathconfResult(v int, err error) (caseSensitive, definite bool) {
	if err != nil {
		return false, false
	}
	switch v {
	case 0:
		return false, true
	case 1:
		return true, true
	}
	return false, false
}
