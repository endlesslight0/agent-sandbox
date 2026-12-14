//go:build darwin

package fspath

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
// not support the key. It never writes into dir.
func CaseSensitive(dir string) (bool, error) {
	v, err := unix.Pathconf(dir, pcCaseSensitive)
	if err == nil {
		return v != 0, nil
	}
	return probeCaseSensitive(dir)
}

// probeCaseSensitive looks for a path component with a letter, then stats its
// case-swapped sibling. It never creates anything.
func probeCaseSensitive(dir string) (bool, error) {
	p := filepath.Clean(dir)
	for {
		base := filepath.Base(p)
		if hasLetter(base) {
			orig, err := os.Lstat(p)
			if err != nil {
				return false, err
			}
			alt := filepath.Join(filepath.Dir(p), swapCase(base))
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
		parent := filepath.Dir(p)
		if parent == p {
			return false, fmt.Errorf("%w in %s", errNoLetter, dir)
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
