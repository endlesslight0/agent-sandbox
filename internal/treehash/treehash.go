// Package treehash computes a content hash over a directory tree.
//
// The hash covers every entry's slash-separated relative path, its file mode,
// and its content (file bytes or symlink target), in lexical walk order.
// Symlinks are hashed, never followed. It is used for image tags and trust.
package treehash

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Dir returns the hex sha256 of the tree rooted at root.
func Dir(root string) (string, error) {
	h := sha256.New()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode()
		name := filepath.ToSlash(rel)
		switch {
		case mode.IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			hashFileEntry(h, name, b, mode)
		case mode&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			hashMode(h, name, mode)
			fmt.Fprintf(h, "%d\x00%s", len(target), target)
		case mode.IsDir():
			hashMode(h, name, mode)
		default:
			return fmt.Errorf("%s: unsupported file type %s", p, mode.Type())
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// File returns the hash Dir would return for a directory holding one regular
// file called name, so callers can hash an in-memory tree.
func File(name string, content []byte, mode fs.FileMode) string {
	h := sha256.New()
	hashFileEntry(h, name, content, mode)
	return hex.EncodeToString(h.Sum(nil))
}

func hashMode(w io.Writer, name string, mode fs.FileMode) {
	fmt.Fprintf(w, "%s\x00%o\x00", name, uint32(mode))
}

func hashFileEntry(w io.Writer, name string, content []byte, mode fs.FileMode) {
	hashMode(w, name, mode)
	fmt.Fprintf(w, "%d\x00", len(content))
	_, _ = w.Write(content)
}
