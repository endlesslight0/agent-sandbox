//go:build darwin

package hostfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"
)

// pcCaseSensitive is _PC_CASE_SENSITIVE from <sys/unistd.h>. x/sys/unix
// exposes Pathconf but not this constant.
const pcCaseSensitive = 11

// CaseSensitive reports whether dir lies on a case-sensitive filesystem.
// It uses pathconf(_PC_CASE_SENSITIVE), which works without cgo (verified on
// macOS 26), and falls back to a read-only name probe on filesystems that do
// not support the key or return an indeterminate -1. It never writes into dir.
func CaseSensitive(dir string) (bool, error) {
	v, err := unix.Pathconf(dir, pcCaseSensitive)
	if cs, ok := pathconfResult(v, err); ok {
		return cs, nil
	}
	return probeCaseSensitive(dir)
}

// probeCaseSensitive looks for a path component with a letter, then stats its
// case-swapped sibling in the same directory. It never creates anything and
// never crosses a mount boundary to probe an unrelated filesystem.
func probeCaseSensitive(dir string) (bool, error) {
	p := filepath.Clean(dir)
	var target unix.Stat_t
	if err := unix.Stat(p, &target); err != nil {
		return false, err
	}
	for {
		base := filepath.Base(p)
		parent := filepath.Dir(p)
		if hasLetter(base) && parent != p {
			var parentSt unix.Stat_t
			if err := unix.Stat(parent, &parentSt); err != nil {
				return false, err
			}
			if parentSt.Dev != target.Dev {
				// p is a mount point root or its parent crosses a mount
				// boundary; a swapped sibling in parent would describe the
				// parent filesystem, not the target one. Fail closed.
				return false, fmt.Errorf("%w on the volume of %s without crossing its mount boundary", errNoLetter, dir)
			}
			var pst unix.Stat_t
			if err := unix.Lstat(p, &pst); err != nil {
				return false, err
			}
			if pst.Dev == target.Dev {
				orig, err := os.Lstat(p)
				if err != nil {
					return false, err
				}
				alt := filepath.Join(parent, swapCase(base))
				other, err := os.Lstat(alt)
				switch {
				case err == nil:
					return !os.SameFile(orig, other), nil
				case errors.Is(err, fs.ErrNotExist):
					return true, nil
				default:
					return false, err
				}
			}
		}
		if parent == p {
			return false, fmt.Errorf("%w in %s", errNoLetter, dir)
		}
		var parentSt unix.Stat_t
		if err := unix.Stat(parent, &parentSt); err != nil {
			return false, err
		}
		if parentSt.Dev != target.Dev {
			return false, fmt.Errorf("%w on the volume of %s without crossing its mount boundary", errNoLetter, dir)
		}
		p = parent
	}
}

// swapCase changes the case of every letter, leaving digits and punctuation.
func swapCase(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsUpper(r):
			return unicode.ToLower(r)
		case unicode.IsLower(r):
			return unicode.ToUpper(r)
		}
		return r
	}, s)
}

// MountPoint returns the mount point of the volume p lies on. p must exist.
func MountPoint(p string) (string, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(p, &st); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(st.Mntonname[:]), nil
}

// LocalMountPoints returns the mount points of local volumes: a network
// volume could hang a later read.
func LocalMountPoints() ([]string, error) {
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return nil, err
	}
	buf := make([]unix.Statfs_t, n)
	n, err = unix.Getfsstat(buf, unix.MNT_NOWAIT)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, n)
	for _, st := range buf[:n] {
		if st.Flags&unix.MNT_LOCAL != 0 {
			out = append(out, unix.ByteSliceToString(st.Mntonname[:]))
		}
	}
	return out, nil
}

// errNoLetter means no path component could be used for the probe.
var errNoLetter = errors.New("no path component contains a letter")

func hasLetter(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
	}) >= 0
}
