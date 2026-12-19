package volstore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/project"
)

// openPinnedDir opens an absolute directory component-by-component from /
// with O_NOFOLLOW, refusing any symlink or non-directory component. The
// returned descriptor comes from internal/hostfs so every caller shares the
// same no-follow walk semantics.
func openPinnedDir(path string) (*hostfs.Dir, error) {
	return hostfs.OpenDirNoFollow(path)
}

func openChildPinnedDir(parent *hostfs.Dir, name string) (*hostfs.Dir, error) {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return nil, fmt.Errorf("invalid directory name %q", name)
	}
	return parent.OpenDir(name)
}

// lstatAt is the exists-aware form of hostfs.Dir.StatInfo: missing entries and
// entries below a non-directory component report exists=false without error.
func lstatAt(dir *hostfs.Dir, name string) (hostfs.StatInfo, bool, error) {
	info, err := dir.StatInfo(name)
	if err != nil {
		return hostfs.StatInfo{}, false, err
	}
	return info, info.Exists(), nil
}

func unlinkName(dir *hostfs.Dir, name, display string) error {
	if err := unix.Unlinkat(int(dir.Fd()), name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "unlinkat", Path: display, Err: err}
	}
	return nil
}

func randomTempName(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func readMetadataAt(dir *hostfs.Dir, projectID string) (string, bool) {
	f, _, err := dir.OpenRegular(metaFile)
	if err != nil || f == nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	if err != nil {
		return "", false
	}
	var m metadata
	if err := json.Unmarshal(b, &m); err != nil {
		return "", false
	}
	if !filepath.IsAbs(m.Root) || project.ComputeID(m.Root) != projectID {
		return "", false
	}
	return m.Root, true
}

func writeMetadataAt(dir *hostfs.Dir, projectRoot string) error {
	b, err := json.Marshal(metadata{Root: projectRoot})
	if err != nil {
		return err
	}
	name, err := randomTempName(".project-")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir.Path(), name)
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return &os.PathError{Op: "openat", Path: tmp, Err: err}
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer func() { _ = unlinkName(dir, name, tmp) }()
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(int(dir.Fd()), name, int(dir.Fd()), metaFile); err != nil {
		return &os.PathError{Op: "renameat", Path: MetaPath(dir.Path()), Err: err}
	}
	return nil
}

func markReadyAt(dir *hostfs.Dir, suffix string) error {
	readyName := "." + suffix + readyTail
	name, err := randomTempName("." + suffix + readyTail + "-")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir.Path(), name)
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return &os.PathError{Op: "openat", Path: tmp, Err: err}
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer func() { _ = unlinkName(dir, name, tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(int(dir.Fd()), name, int(dir.Fd()), readyName); err != nil {
		return &os.PathError{Op: "renameat", Path: ReadyPath(dir.Path(), suffix), Err: err}
	}
	return nil
}

// completeAt reports whether suffix's directory and out-of-band ready marker
// both exist and have the expected non-symlink types relative to the pinned
// project directory.
func completeAt(project *hostfs.Dir, suffix string) (bool, error) {
	dirPath := filepath.Join(project.Path(), suffix)
	info, exists, err := lstatAt(project, suffix)
	switch {
	case err != nil:
		return false, err
	case !exists:
		return false, nil
	case info.IsSymlink():
		return false, nil
	case !info.IsDir():
		return false, fmt.Errorf("volume path %s is not a directory", dirPath)
	}
	readyName := "." + suffix + readyTail
	readyPath := filepath.Join(project.Path(), readyName)
	rinfo, exists, err := lstatAt(project, readyName)
	switch {
	case err != nil:
		return false, err
	case !exists:
		return false, nil
	case rinfo.IsSymlink():
		return false, nil
	case !rinfo.IsRegular():
		return false, fmt.Errorf("volume ready marker %s is not a regular file", readyPath)
	}
	return true, nil
}

// removeTreeAt removes name inside the pinned parent directory without
// following symlinks; a final symlink or non-directory is unlinked itself.
// Directories are made owner-writable before descent (including the root).
func removeTreeAt(parent *hostfs.Dir, name, display string) error {
	info, exists, err := lstatAt(parent, name)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	parentFD := int(parent.Fd())
	if !info.IsDir() || info.IsSymlink() {
		if err := unix.Unlinkat(parentFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return &os.PathError{Op: "unlinkat", Path: display, Err: err}
		}
		return nil
	}
	fd, err := openDirForRemoval(parentFD, name)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return &os.PathError{Op: "open", Path: display, Err: err}
	}
	if err := removeDirFD(fd, display); err != nil {
		return err
	}
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "unlinkat", Path: display, Err: err}
	}
	return nil
}

func removeProjectDirAt(root *hostfs.Dir, name string, project *hostfs.Dir, display string) error {
	self, err := project.SelfInfo()
	if err != nil {
		return err
	}
	entry, exists, err := lstatAt(root, name)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if !entry.IsDir() || entry.IsSymlink() || entry.ID != self.ID {
		return fmt.Errorf("project volume directory %s changed while removing it", display)
	}
	if err := unix.Unlinkat(int(root.Fd()), name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "unlinkat", Path: display, Err: err}
	}
	return removeEnsureLockAt(root, name)
}

// removeEnsureLockAt unlinks a removed project's EnsureProject lock file, so
// the store does not keep one per project ever seen. Removal runs under the
// exclusive prune lock, and every EnsureProject caller (a start) holds the
// shared prune lock, so no one holds or waits on this lock file now. Only a
// regular file or a symlink (never followed) is unlinked.
func removeEnsureLockAt(root *hostfs.Dir, projectID string) error {
	name := ensureLockName(projectID)
	info, exists, err := lstatAt(root, name)
	if err != nil || !exists {
		return err
	}
	if !info.IsRegular() && !info.IsSymlink() {
		return nil
	}
	return unlinkName(root, name, filepath.Join(root.Path(), name))
}
