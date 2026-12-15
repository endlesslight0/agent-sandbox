// Package selfbin stages the agent-sandbox binary for mounting into
// sandbox containers.
//
// On Linux the binary is copied rather than mounted in place: the container
// can only execute it after an SELinux relabel (:z), and relabeling the
// original would fail for root-owned installs such as /usr/local/bin. On
// macOS the staged file is the embedded linux/arm64 binary, because the
// running Mach-O executable cannot run in the guest (D3). The copy is
// content-addressed, so a running sandbox keeps the binary it started with.
package selfbin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"time"
)

// pruneAge is how old other versions' copies must be before Stage removes them.
const pruneAge = 24 * time.Hour

// StageOptions controls pruning of older staged binaries. On macOS a running
// sandbox binds the whole content-addressed directory over virtiofs, so a
// directory referenced by any existing container must not be deleted.
type StageOptions struct {
	Keep      []string // full binary hashes referenced by existing containers
	SkipPrune bool     // e.g. the container list could not be read
}

// Stage copies exe to dataDir/bin/<hash[:16]>/agent-sandbox unless that copy
// exists, and returns the copy's path and the binary's full sha256.
func Stage(exe, dataDir string, opts ...StageOptions) (path, hash string, err error) {
	f, err := os.Open(exe)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", "", err
	}
	hash = hex.EncodeToString(h.Sum(nil))
	return stage(hash, dataDir, func(dst string) error { return copyAtomic(exe, dst) }, opts...)
}

// StageBytes stages data instead of a file. It is the darwin path: the
// bytes come from go:embed (LinuxBinary), not from os.Executable.
func StageBytes(data []byte, dataDir string, opts ...StageOptions) (path, hash string, err error) {
	hash = HashBytes(data)
	return stage(hash, dataDir, func(dst string) error { return writeAtomic(data, dst) }, opts...)
}

// Hash returns the sha256 of the binary at exe, as Stage records it.
func Hash(exe string) (string, error) {
	f, err := os.Open(exe)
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

// HashBytes returns the sha256 of data, as StageBytes records it.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func stage(hash, dataDir string, write func(dst string) error, opts ...StageOptions) (path, outHash string, err error) {
	binDir := filepath.Join(dataDir, "bin")
	dir := filepath.Join(binDir, hash[:16])
	path = filepath.Join(dir, "agent-sandbox")
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
		return path, hash, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	if err := write(path); err != nil {
		return "", "", err
	}
	prune(binDir, hash[:16], opts...)
	return path, hash, nil
}

// copyAtomic writes src to dst through a temp file and rename, so a reader
// never sees a partial binary.
func copyAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	return writeAtomicFrom(dst, in)
}

// writeAtomic writes data to dst through a temp file and rename.
func writeAtomic(data []byte, dst string) error {
	return writeAtomicFrom(dst, bytes.NewReader(data))
}

// writeAtomicFrom writes r to dst through a temp file and rename.
func writeAtomicFrom(dst string, r io.Reader) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := io.Copy(tmp, r); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

// prune removes other versions' copies older than pruneAge. On Linux a
// running sandbox's single-file bind mount holds the old inode. On macOS the
// whole directory is a live virtiofs share, so hashes in Keep (or all
// pruning when SkipPrune is set) are preserved.
func prune(binDir, keep string, opts ...StageOptions) {
	var o StageOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.SkipPrune {
		return
	}
	keepDirs := map[string]bool{keep: true}
	for _, h := range o.Keep {
		if len(h) < 16 {
			// An unrecognised hash cannot be matched safely: keep everything.
			return
		}
		keepDirs[h[:16]] = true
	}
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if keepDirs[e.Name()] {
			continue
		}
		fi, err := e.Info()
		if err != nil || time.Since(fi.ModTime()) < pruneAge {
			continue
		}
		_ = os.RemoveAll(filepath.Join(binDir, e.Name()))
	}
}
