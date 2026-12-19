package fspath

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CheckCaseSensitive refuses dir when it lies on a case-insensitive volume
// and allow is false. On such a volume a write to ".ENVRC" modifies the
// read-only-protected ".envrc" on the host: the file's dentry is the same,
// so the read-only bind does not stop it (verified on macOS APFS; the same
// bypass exists under podman machine). Directories are safe.
//
// detect is injected so the decision is testable everywhere; the app passes
// CaseSensitive. Each dir is probed once; detected reports whether any of
// them is on a case-insensitive filesystem (only possible with allow).
func CheckCaseSensitive(dirs []string, allow bool, detect func(string) (bool, error)) (detected bool, err error) {
	for _, dir := range dirs {
		cs, err := detect(dir)
		if err != nil {
			return false, fmt.Errorf("checking whether %s is on a case-sensitive filesystem: %w", dir, err)
		}
		if cs {
			continue
		}
		if allow {
			detected = true
			continue
		}
		return false, fmt.Errorf("%s is on a case-insensitive filesystem: writing .ENVRC can modify the read-only-protected .envrc on the host, and the agent can plant code the host later runs. Run 'agent-sandbox setup' to create a case-sensitive volume (agent-sandbox then offers to clone the project there), or set allow_case_insensitive_fs = true in the global config to detect such changes after each session instead of preventing them", dir)
	}
	return detected, nil
}

// WalkCase resolves components below base using their exact on-disk spelling
// when present, otherwise the first case-insensitive match. It returns the
// path with matched components canonicalized and missing trailing components
// preserved as given; ok reports whether every component matched. When
// requireSameInode is true a folded match is accepted only if the requested
// and folded spellings refer to the same file (a case-sensitive filesystem
// can hold distinct names that only fold together).
func WalkCase(base string, comps []string, requireSameInode bool) (string, bool) {
	cur := base
	for i, comp := range comps {
		if comp == "" {
			continue
		}
		entries, err := os.ReadDir(cur)
		if err != nil {
			return joinParts(cur, comps[i:]), false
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
			if requireSameInode {
				a, errA := os.Lstat(filepath.Join(cur, comp))
				b, errB := os.Lstat(filepath.Join(cur, folded))
				if errA != nil || errB != nil || !os.SameFile(a, b) {
					return joinParts(cur, comps[i:]), false
				}
			}
			cur = filepath.Join(cur, folded)
		default:
			return joinParts(cur, comps[i:]), false
		}
	}
	return cur, true
}

func joinParts(base string, rest []string) string {
	parts := make([]string, 0, 1+len(rest))
	parts = append(parts, base)
	for _, r := range rest {
		if r != "" {
			parts = append(parts, r)
		}
	}
	return filepath.Join(parts...)
}
