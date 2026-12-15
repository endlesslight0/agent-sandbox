package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"k8c.io/agent-sandbox/internal/hostfs"
)

// FileState is one protected file as it was before a session.
type FileState struct {
	Hash string
	Mode fs.FileMode
}

// Snapshot hashes and records the mode of every existing regular file in
// the resolved deny-list and at the extra absolute host paths (protected
// files outside the mounted tree, such as worktree admin files or a
// read-only file inside an external read-write mount). It is the detection
// half of the case-insensitive opt-in: on such a volume a write to ".ENVRC"
// changes the protected ".envrc" without changing its path (spec 12.6).
func Snapshot(root string, deny []string, extra ...string) (map[string]FileState, error) {
	out := map[string]FileState{}
	for _, rel := range deny {
		display := filepath.Join(root, rel)
		if err := snapshotAt(root, rel, display, out); err != nil {
			return nil, err
		}
	}
	for _, p := range extra {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("protected file %q is not absolute", p)
		}
		clean := filepath.Clean(p)
		if clean == "/" {
			continue
		}
		if err := snapshotAt("/", strings.TrimPrefix(clean, "/"), clean, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func snapshotAt(root, rel, display string, out map[string]FileState) error {
	// Walk every component without following symlinks and open the final
	// entry O_NOFOLLOW, then stat and hash that same descriptor: a symlink in
	// any parent component is skipped, and a path swapped between calls cannot
	// make the recorded mode describe one file and the hash another. A tree
	// root is pinned by its final component only (ancestors such as /var on
	// macOS are the host's trusted canonical path), and absolute extras walk
	// from / no-follow.
	var rootDir *hostfs.Dir
	var err error
	if root == "/" {
		rootDir, err = hostfs.OpenDirNoFollow("/")
	} else {
		rootDir, err = hostfs.OpenDirTrusted(root)
	}
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, hostfs.ErrSymlink) || errors.Is(err, hostfs.ErrNotDir) {
			return nil
		}
		return err
	}
	defer func() { _ = rootDir.Close() }()
	f, fi, err := rootDir.OpenRegular(rel)
	if err != nil {
		return err
	}
	if f == nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	mode := fi.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
	out[display] = FileState{Hash: hex.EncodeToString(h.Sum(nil)), Mode: mode}
	return nil
}

// Compare reports every protected file whose content, mode or existence
// changed during the session.
func Compare(before, after map[string]FileState) []Finding {
	var out []Finding
	for p, b := range before {
		a, ok := after[p]
		var reason string
		switch {
		case !ok:
			reason = "protected file was deleted since the last clean session"
		case a.Hash != b.Hash:
			reason = "protected file changed since the last clean session"
		case a.Mode != b.Mode:
			reason = fmt.Sprintf("protected file mode changed since the last clean session (%v -> %v)", b.Mode, a.Mode)
		}
		if reason != "" {
			out = append(out, Finding{Path: p, Reason: reason + " (a case-insensitive filesystem lets a differently cased name write it)"})
		}
	}
	slices.SortFunc(out, func(a, b Finding) int { return strings.Compare(a.Path, b.Path) })
	return out
}
