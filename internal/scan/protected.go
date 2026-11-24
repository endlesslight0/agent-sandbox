package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// FileState is one protected file as it was before a session.
type FileState struct {
	Hash string
	Mode fs.FileMode
}

// Snapshot hashes and records the mode of every existing regular file in
// the resolved deny-list. It is the detection half of the case-insensitive
// opt-in: on such a volume a write to ".ENVRC" changes the protected
// ".envrc" without changing its path (spec 3.5, D2).
func Snapshot(root string, deny []string) (map[string]FileState, error) {
	out := map[string]FileState{}
	for _, rel := range deny {
		p := filepath.Join(root, rel)
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			continue // a directory overlay is enforced at the dentry
		}
		h, err := hashFile(p)
		if err != nil {
			return nil, err
		}
		out[p] = FileState{Hash: h, Mode: fi.Mode().Perm()}
	}
	return out, nil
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

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
