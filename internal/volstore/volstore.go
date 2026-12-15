// Package volstore is the layout of the host-directory-backed per-project
// volume state used by the Apple container engine (spec 3.5, 12.3): each project
// has a directory under <data>/volumes/<project-id>/, with one directory per
// home/cache volume, safe project-root metadata and completion markers kept
// outside the sandbox-writable directories.
package volstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"k8c.io/agent-sandbox/internal/project"
)

// DirName is the directory under the agent-sandbox data dir that holds the
// host-backed volume directories.
const DirName = "volumes"

const (
	metaFile  = ".project"
	readyTail = ".ready"
	tmpPrefix = ".tmp-"
)

// Entry is one complete host-backed volume directory.
type Entry struct {
	ProjectID string
	Project   string // absolute project root, from the project metadata
	Suffix    string // home, go-mod, ...
	Path      string // host directory
	Home      bool
}

// Root returns the root directory of the host-backed volume store.
func Root(dataDir string) string { return filepath.Join(dataDir, DirName) }

func validComponent(s string) bool {
	if s == "" || s == "." || s == ".." || strings.HasPrefix(s, ".") {
		return false
	}
	if strings.ContainsAny(s, `/\`) || filepath.Base(s) != s {
		return false
	}
	return true
}

// ProjectDir returns <volumesRoot>/<projectID>.
func ProjectDir(volumesRoot, projectID string) (string, error) {
	if !filepath.IsAbs(volumesRoot) {
		return "", fmt.Errorf("volumes root %q is not absolute", volumesRoot)
	}
	if !validComponent(projectID) {
		return "", fmt.Errorf("unsafe project ID %q for volume directory", projectID)
	}
	return filepath.Join(volumesRoot, projectID), nil
}

// VolumeDir returns <volumesRoot>/<projectID>/<suffix>.
func VolumeDir(volumesRoot, projectID, suffix string) (string, error) {
	dir, err := ProjectDir(volumesRoot, projectID)
	if err != nil {
		return "", err
	}
	if !validComponent(suffix) {
		return "", fmt.Errorf("unsafe volume suffix %q", suffix)
	}
	return filepath.Join(dir, suffix), nil
}

// MetaPath is the project-root metadata file in projectDir.
func MetaPath(projectDir string) string { return filepath.Join(projectDir, metaFile) }

// ReadyPath is the completion marker of suffix in projectDir. It is outside
// the sandbox-writable volume directory so a session cannot delete it.
func ReadyPath(projectDir, suffix string) string {
	return filepath.Join(projectDir, "."+suffix+readyTail)
}

type metadata struct {
	Root string `json:"root"`
}

func readMetadata(projectDir, projectID string) (string, bool) {
	mp := MetaPath(projectDir)
	fi, err := os.Lstat(mp)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		return "", false
	}
	b, err := os.ReadFile(mp)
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

// EnsureProject creates the project's volume directory and writes safe
// project-root metadata atomically. It verifies the metadata and refuses
// symlinks or a root that does not hash to the project ID.
func EnsureProject(volumesRoot, projectID, projectRoot string) (string, error) {
	if !filepath.IsAbs(projectRoot) {
		return "", fmt.Errorf("project root %q is not absolute", projectRoot)
	}
	if project.ComputeID(projectRoot) != projectID {
		return "", fmt.Errorf("project root %q does not match project ID %q", projectRoot, projectID)
	}
	projectDir, err := ProjectDir(volumesRoot, projectID)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(volumesRoot, 0o700); err != nil {
		return "", err
	}
	if err := os.MkdirAll(projectDir, 0o700); err != nil {
		return "", err
	}
	fi, err := os.Lstat(projectDir)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("project volume path %s is not a directory", projectDir)
	}
	if _, ok := readMetadata(projectDir, projectID); ok {
		return projectDir, nil
	}
	// A metadata file may have appeared concurrently (same root), or be
	// corrupt or for another root: validate it, failing closed on invalidity.
	if _, err := os.Lstat(MetaPath(projectDir)); err == nil {
		if _, ok := readMetadata(projectDir, projectID); ok {
			return projectDir, nil
		}
		return "", fmt.Errorf("project volume metadata %s is invalid", MetaPath(projectDir))
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	b, err := json.Marshal(metadata{Root: projectRoot})
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(projectDir, ".project-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, MetaPath(projectDir)); err != nil {
		return "", err
	}
	return projectDir, nil
}

// Complete reports whether suffix's volume directory exists and has its
// ready marker. A missing quiet or complete state is false, nil; a symlink or
// non-directory volume path is an error.
func Complete(projectDir, suffix string) (bool, error) {
	if !validComponent(suffix) {
		return false, fmt.Errorf("unsafe volume suffix %q", suffix)
	}
	dir := filepath.Join(projectDir, suffix)
	fi, err := os.Lstat(dir)
	switch {
	case err == nil:
		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("volume path %s is not a directory", dir)
		}
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
	rfi, err := os.Lstat(ReadyPath(projectDir, suffix))
	switch {
	case err == nil:
		if !rfi.Mode().IsRegular() || rfi.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("volume ready marker %s is not a regular file", ReadyPath(projectDir, suffix))
		}
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// MarkReady atomically writes the completion marker for suffix.
func MarkReady(projectDir, suffix string) error {
	if !validComponent(suffix) {
		return fmt.Errorf("unsafe volume suffix %q", suffix)
	}
	tmp, err := os.CreateTemp(projectDir, "."+suffix+".ready-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, ReadyPath(projectDir, suffix))
}

// ResetIncomplete removes a volume directory and ready marker that are not a
// complete volume. It refuses symlinks and never removes anything else.
func ResetIncomplete(projectDir, suffix string) error {
	if !validComponent(suffix) {
		return fmt.Errorf("unsafe volume suffix %q", suffix)
	}
	dir := filepath.Join(projectDir, suffix)
	fi, err := os.Lstat(dir)
	switch {
	case err == nil:
		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to remove incomplete volume %s: not a directory", dir)
		}
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	case errors.Is(err, fs.ErrNotExist):
	default:
		return err
	}
	ready := ReadyPath(projectDir, suffix)
	rfi, err := os.Lstat(ready)
	switch {
	case err == nil:
		if !rfi.Mode().IsRegular() || rfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to remove incomplete volume marker %s: not a regular file", ready)
		}
		if err := os.Remove(ready); err != nil {
			return err
		}
	case errors.Is(err, fs.ErrNotExist):
	default:
		return err
	}
	return nil
}

// CleanStaging removes stale staging directories for suffix in projectDir.
func CleanStaging(projectDir, suffix string) error {
	if !validComponent(suffix) {
		return fmt.Errorf("unsafe volume suffix %q", suffix)
	}
	entries, err := os.ReadDir(projectDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	prefix := "." + suffix + tmpPrefix
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		p := filepath.Join(projectDir, e.Name())
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	return nil
}

// List returns all complete host-backed volume directories with valid project
// metadata, sorted by project ID and suffix. Unknown directories, corrupt or
// missing metadata, symlinks and incomplete volumes are skipped.
func List(volumesRoot string) ([]Entry, error) {
	if !filepath.IsAbs(volumesRoot) {
		return nil, fmt.Errorf("volumes root %q is not absolute", volumesRoot)
	}
	ents, err := os.ReadDir(volumesRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, ent := range ents {
		name := ent.Name()
		if !validComponent(name) || !ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		projectDir := filepath.Join(volumesRoot, name)
		root, ok := readMetadata(projectDir, name)
		if !ok {
			continue
		}
		children, err := os.ReadDir(projectDir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, child := range children {
			suffix := child.Name()
			if !validComponent(suffix) || !child.IsDir() || child.Type()&os.ModeSymlink != 0 {
				continue
			}
			ready, err := os.Lstat(ReadyPath(projectDir, suffix))
			if err != nil || !ready.Mode().IsRegular() || ready.Mode()&os.ModeSymlink != 0 {
				continue
			}
			path := filepath.Join(projectDir, suffix)
			vfi, err := os.Lstat(path)
			if err != nil || !vfi.IsDir() || vfi.Mode()&os.ModeSymlink != 0 {
				continue
			}
			out = append(out, Entry{
				ProjectID: name, Project: root, Suffix: suffix, Path: path, Home: suffix == "home",
			})
		}
	}
	return out, nil
}

// RemoveVolume removes one validated host-backed volume directory and its
// ready marker; when no volumes remain it removes the project directory and
// metadata too. It never follows symlinks or removes paths outside the store.
func RemoveVolume(volumesRoot string, e Entry) error {
	projectDir, err := ProjectDir(volumesRoot, e.ProjectID)
	if err != nil {
		return err
	}
	expected, err := VolumeDir(volumesRoot, e.ProjectID, e.Suffix)
	if err != nil {
		return err
	}
	if filepath.Clean(e.Path) != expected {
		return fmt.Errorf("refusing to remove host volume %s: not at expected path %s", e.Path, expected)
	}
	if _, ok := readMetadata(projectDir, e.ProjectID); !ok {
		return fmt.Errorf("refusing to remove host volume %s: invalid project metadata", e.Path)
	}
	fi, err := os.Lstat(expected)
	switch {
	case err == nil:
		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to remove host volume %s: not a directory", expected)
		}
		if err := os.RemoveAll(expected); err != nil {
			return err
		}
	case errors.Is(err, fs.ErrNotExist):
	default:
		return err
	}
	ready := ReadyPath(projectDir, e.Suffix)
	if err := os.Remove(ready); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(projectDir)
	if err == nil {
		remaining := 0
		for _, ent := range entries {
			if ent.Name() != metaFile {
				remaining++
			}
		}
		if remaining == 0 {
			if err := os.Remove(MetaPath(projectDir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if err := os.Remove(projectDir); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// CopyTree copies the contents of directory src into the existing directory
// dst, preserving permissions and modification times (like cp -R --preserve
// mode,timestamps). Symlinks are copied as symlinks.
func CopyTree(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if err := copyEntry(filepath.Join(src, ent.Name()), filepath.Join(dst, ent.Name())); err != nil {
			return err
		}
	}
	return nil
}

func copyEntry(src, dst string) error {
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	switch mode := fi.Mode(); {
	case mode&os.ModeSymlink != 0:
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	case mode.IsDir():
		if err := os.Mkdir(dst, 0o700); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, ent := range entries {
			if err := copyEntry(filepath.Join(src, ent.Name()), filepath.Join(dst, ent.Name())); err != nil {
				return err
			}
		}
		if err := os.Chmod(dst, permBits(mode)); err != nil {
			return err
		}
		return os.Chtimes(dst, fi.ModTime(), fi.ModTime())
	case mode.IsRegular():
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		if err := os.Chmod(dst, permBits(mode)); err != nil {
			return err
		}
		return os.Chtimes(dst, fi.ModTime(), fi.ModTime())
	default:
		return fmt.Errorf("cannot copy %s: unsupported file type %s", src, mode.Type())
	}
}

func permBits(m fs.FileMode) fs.FileMode {
	return m & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
}
