package mounts

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// builtinDeny are overlaid read-only inside the mounted tree when they exist
// (spec 5.2). They are files the host reads or runs without the user
// deliberately running project code: git metadata and hooks, agent and
// editor settings, direnv/mise environments, and hook frameworks that run
// on the host commit.
var builtinDeny = []string{
	".agent-sandbox",
	".git",
	".claude/settings.json",
	".claude/settings.local.json",
	".claude/hooks",
	".mcp.json",
	".opencode",
	".codex",
	".pi",
	".envrc",
	".vscode",
	".idea",
	".husky",
	".pre-commit-config.yaml",
	"lefthook.yml",
	".lefthook.yml",
	"mise.toml",
	".mise.toml",
	".nvim.lua",
	".exrc",
}

// DenyList returns the built-in deny-list plus extra entries (core.hooksPath
// targets, config readonly), deduplicated, as root-relative paths.
func DenyList(extra ...[]string) []string {
	out := slices.Clone(builtinDeny)
	for _, list := range extra {
		for _, p := range list {
			p = filepath.Clean(p)
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// LstatFunc is the host probe ResolveDeny uses: os.Lstat semantics (the
// final component is not followed). The package stays pure; callers inject
// hostfs.Lstat, tests a fake.
type LstatFunc func(path string) (fs.FileInfo, error)

// missing reports whether err from an Lstat means the path genuinely does
// not exist (absent, or a parent is not a directory). Every other error is
// not proof of absence.
func missing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// ResolveDeny returns the entries of deny that exist under root. It refuses
// entries reached through a symlink: a bind mount follows symlinks, so
// overlaying `.envrc -> ~/.ssh/id_ed25519` would expose the target inside
// the sandbox, and the symlink itself could not be protected (spec 5.2).
// Each component is checked with lstat; callers pass the canonical real
// project tree.
func ResolveDeny(root string, deny []string, lstat LstatFunc) ([]string, error) {
	root = filepath.Clean(root)
	var present []string
	for _, rel := range deny {
		clean := filepath.Clean(rel)
		if filepath.IsAbs(clean) || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, fmt.Errorf("deny-list entry %q is outside the project root %s", rel, root)
		}
		cur := root
		presentEntry := true
		viaSymlink := ""
		for _, comp := range strings.Split(filepath.ToSlash(clean), "/") {
			if comp == "" || comp == "." {
				continue
			}
			next := filepath.Join(cur, comp)
			fi, err := lstat(next)
			switch {
			case missing(err):
				presentEntry = false
			case err != nil:
				return nil, err
			case fi.Mode()&fs.ModeSymlink != 0:
				viaSymlink = next
				presentEntry = false
			}
			if !presentEntry {
				break
			}
			cur = next
		}
		if viaSymlink != "" {
			// The entry itself being a symlink is always refused. Under a
			// symlinked ancestor only a genuinely missing entry is skipped
			// (a shared .claude/.vscode may lack some): lstat of the full
			// path follows the ancestor but not the entry, so a dangling
			// entry symlink is present, and any error other than "does not
			// exist" is not proof of absence and refuses the start.
			if viaSymlink != filepath.Join(root, clean) {
				if _, err := lstat(filepath.Join(root, clean)); missing(err) {
					continue
				}
			}
			return nil, fmt.Errorf("%s is a symlink or lies under one; agent-sandbox cannot protect it read-only. Replace the symlink with a regular file or directory", viaSymlink)
		}
		if presentEntry {
			present = append(present, clean)
		}
	}
	return present, nil
}
