// Package fspath has small helpers for comparing host paths.
package fspath

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
)

// Within reports whether path is dir or lies inside dir.
// Both arguments must be clean absolute paths.
func Within(path, dir string) bool {
	if path == dir {
		return true
	}
	if dir == "/" {
		return strings.HasPrefix(path, "/")
	}
	return strings.HasPrefix(path, dir+"/")
}

// Overlap reports whether a lies inside b or b lies inside a.
func Overlap(a, b string) bool {
	return Within(a, b) || Within(b, a)
}

// Real returns the absolute path p with symlinks resolved. If p does not exist,
// its longest existing ancestor is resolved and the remaining components are
// appended unchanged.
func Real(p string) string {
	p = filepath.Clean(p)
	r, err := filepath.EvalSymlinks(p)
	if err == nil {
		return r
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return p
	}
	parent := filepath.Dir(p)
	if parent == p {
		return p
	}
	return filepath.Join(Real(parent), filepath.Base(p))
}

// IsVolAlias reports whether p is the macOS /.vol root or a
// /.vol/<fsid>/<inode> path: a synthetic alias tree of every host file that
// path-based protected-path checks cannot recognize.
func IsVolAlias(p string) bool { return p == "/.vol" || strings.HasPrefix(p, "/.vol/") }

// MountPathBadChars returns the characters in p that the container mount
// syntax cannot express: ':' and ',' everywhere, and '=' on macOS (Apple
// container's --mount splits on it).
func MountPathBadChars(p, goos string) string {
	var b strings.Builder
	for _, r := range p {
		switch {
		case r == ':' || r == ',':
			b.WriteRune(r)
		case r == '=' && goos == "darwin":
			b.WriteRune(r)
		}
	}
	return b.String()
}
