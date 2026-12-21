//go:build darwin

package fspath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const dataVolumePrefix = "/System/Volumes/Data"

// Canonical returns the path spelled with the on-disk case of its existing
// components and with the /System/Volumes/Data firmlink rewritten to /, so
// string path comparisons see aliases of the same file as equal on macOS.
// Missing trailing components are preserved as given. Non-absolute paths are
// returned clean unchanged.
func Canonical(p string) string {
	if !filepath.IsAbs(p) {
		return p
	}
	p = filepath.Clean(p)
	// firmlink aliases: /System/Volumes/Data/Users/x is /Users/x.
	for {
		next, ok := stripDataVolume(p)
		if !ok {
			break
		}
		p = next
	}
	return canonicalCase(p)
}

func stripDataVolume(p string) (string, bool) {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	// The bare Data volume root and its ancestors are aliases of / for
	// protection checks: the Data volume contains /Users (home, .ssh,
	// other projects) and every firmlinked host path, while SameFile against
	// / is false because they are distinct mounts. Fail closed by treating
	// them as / directly.
	switch {
	case len(parts) == 1 && strings.EqualFold(parts[0], "System"):
		return "/", true
	case len(parts) == 2 && strings.EqualFold(parts[0], "System") && strings.EqualFold(parts[1], "Volumes"):
		return "/", true
	}
	if len(parts) < 3 ||
		!strings.EqualFold(parts[0], "System") ||
		!strings.EqualFold(parts[1], "Volumes") ||
		!strings.EqualFold(parts[2], "Data") {
		return p, false
	}
	if len(parts) == 3 {
		return "/", true
	}
	rest := parts[3:]
	candidate := "/" + strings.Join(rest, "/")
	if _, err := os.Stat(dataVolumePrefix); err != nil {
		// Cannot verify the firmlink root; treat the spelling as the alias
		// (fail closed for protected-path comparisons).
		return candidate, true
	}
	same, err := sameFileOrAncestor(p, candidate)
	if err != nil {
		// Cannot verify the alias; fail closed by treating it as one.
		return candidate, true
	}
	if !same {
		return p, false
	}
	return candidate, true
}

// sameFileOrAncestor reports whether p and the Data-stripped candidate refer
// to the same path, comparing their deepest existing components. Only
// firmlinked paths are rewritten; a non-firmlinked path under the Data volume
// stays unchanged.
func sameFileOrAncestor(p, candidate string) (bool, error) {
	a, b := p, candidate
	for {
		fa, errA := os.Stat(a)
		fb, errB := os.Stat(b)
		if errA == nil && errB == nil {
			return os.SameFile(fa, fb), nil
		}
		if errA != nil && !errors.Is(errA, fs.ErrNotExist) && !errors.Is(errA, syscall.ENOTDIR) {
			return false, errA
		}
		if errB != nil && !errors.Is(errB, fs.ErrNotExist) && !errors.Is(errB, syscall.ENOTDIR) {
			return false, errB
		}
		if a == "/" || b == "/" {
			return false, nil
		}
		a = filepath.Dir(a)
		b = filepath.Dir(b)
	}
}

func canonicalCase(p string) string {
	if p == "/" {
		return "/"
	}
	comps := strings.Split(strings.TrimPrefix(p, "/"), "/")
	out, _ := WalkCase("/", comps, true)
	return out
}
