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

	"k8c.io/agent-sandbox/internal/fspath"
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

// ResolveDeny returns the entries of deny that exist under root. It refuses
// entries reached through a symlink: a bind mount follows symlinks, so
// overlaying `.envrc -> ~/.ssh/id_ed25519` would expose the target inside
// the sandbox, and the symlink itself could not be protected. Each component
// is checked with Lstat relative to the canonical root.
func ResolveDeny(root string, deny []string) ([]string, error) {
	root = fspath.Canonical(filepath.Clean(root))
	var present []string
	for _, rel := range deny {
		clean := filepath.Clean(rel)
		if filepath.IsAbs(clean) || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, fmt.Errorf("deny-list entry %q is outside the project root %s", rel, root)
		}
		cur := root
		presentEntry := true
		for _, comp := range strings.Split(filepath.ToSlash(clean), "/") {
			if comp == "" || comp == "." {
				continue
			}
			next := filepath.Join(cur, comp)
			fi, err := os.Lstat(next)
			switch {
			case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
				presentEntry = false
			case err != nil:
				return nil, err
			case fi.Mode()&os.ModeSymlink != 0:
				return nil, fmt.Errorf("%s is a symlink or lies under one; agent-sandbox cannot protect it read-only. Replace the symlink with a regular file or directory", next)
			}
			if !presentEntry {
				break
			}
			cur = next
		}
		if presentEntry {
			present = append(present, clean)
		}
	}
	return present, nil
}
