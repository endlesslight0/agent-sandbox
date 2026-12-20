package mounts

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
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

// ResolveDeny returns the entries of deny that exist under root (a real
// path), cleaned. Entries must be root-relative: an absolute or `..` entry
// is refused. It refuses entries reached through a symlink: a bind mount
// follows symlinks, so overlaying `.envrc -> ~/.ssh/id_ed25519` would expose
// the target inside the sandbox, and the symlink itself could not be
// protected. Each component is checked with Lstat, so a symlinked parent is
// refused even when its target is missing.
func ResolveDeny(root string, deny []string) ([]string, error) {
	var present []string
	for _, rel := range deny {
		clean := filepath.Clean(rel)
		if filepath.IsAbs(clean) || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, fmt.Errorf("deny-list entry %q is outside the project root %s", rel, root)
		}
		ok, err := ExistsNoSymlink(root, clean)
		if err != nil {
			return nil, err
		}
		if ok {
			present = append(present, clean)
		}
	}
	return present, nil
}

// ExistsNoSymlink walks rel under root one component at a time. It reports
// whether rel exists, and refuses any component that is a symlink, including
// a dangling one. A missing component, or a parent that is a file, means
// nothing to protect.
func ExistsNoSymlink(root, rel string) (bool, error) {
	cur := root
	for _, comp := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, comp)
		fi, err := os.Lstat(cur)
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
			return false, nil
		case err != nil:
			return false, err
		case fi.Mode()&fs.ModeSymlink != 0:
			return false, fmt.Errorf("%s is a symlink or lies under one; agent-sandbox cannot protect it read-only. Replace the symlink with a regular file or directory", cur)
		}
	}
	return true, nil
}
