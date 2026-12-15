//go:build darwin

package fspath

import (
	"os"
	"path/filepath"
	"strings"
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
	if len(parts) < 3 ||
		!strings.EqualFold(parts[0], "System") ||
		!strings.EqualFold(parts[1], "Volumes") ||
		!strings.EqualFold(parts[2], "Data") {
		return p, false
	}
	if _, err := os.Stat(dataVolumePrefix); err != nil {
		return p, false
	}
	rest := parts[3:]
	if len(rest) == 0 {
		return "/", true
	}
	return "/" + strings.Join(rest, "/"), true
}

func canonicalCase(p string) string {
	if p == "/" {
		return "/"
	}
	comps := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := "/"
	for i, comp := range comps {
		if comp == "" {
			continue
		}
		entries, err := os.ReadDir(cur)
		if err != nil {
			return joinFrom(cur, comps[i:])
		}
		exact, folded := "", ""
		for _, e := range entries {
			name := e.Name()
			if name == comp {
				exact = name
				break
			}
			if folded == "" && strings.EqualFold(name, comp) {
				folded = name
			}
		}
		switch {
		case exact != "":
			cur = filepath.Join(cur, exact)
		case folded != "":
			// On a case-sensitive filesystem a differently cased name is a
			// different path, not an alias: only use the folded entry when
			// both spellings resolve to the same inode.
			a, errA := os.Lstat(filepath.Join(cur, comp))
			b, errB := os.Lstat(filepath.Join(cur, folded))
			if errA == nil && errB == nil && os.SameFile(a, b) {
				cur = filepath.Join(cur, folded)
			} else {
				return joinFrom(cur, comps[i:])
			}
		default:
			return joinFrom(cur, comps[i:])
		}
	}
	return cur
}

func joinFrom(base string, rest []string) string {
	parts := make([]string, 0, 1+len(rest))
	parts = append(parts, base)
	parts = append(parts, rest...)
	return filepath.Join(parts...)
}
