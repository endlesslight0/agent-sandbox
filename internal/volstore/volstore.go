// Package volstore is the layout of the host-directory-backed per-project
// volume state used by the Apple container engine: each project has a
// directory under <data>/volumes/<project-id>/, with one directory per
// home/cache volume, safe project-root metadata and completion markers kept
// outside the sandbox-writable directories.
package volstore

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/project"
)

// dirName is the directory under the agent-sandbox data dir that holds the
// host-backed volume directories.
const dirName = "volumes"

const (
	metaFile  = ".project"
	readyTail = ".ready"
	tmpPrefix = ".tmp-"
)

// Location is the shared identity and path of a host-backed volume entry or
// stale entry.
type Location struct {
	ProjectID string
	Project   string // absolute project root, from the project metadata
	Suffix    string // known volume suffix; "" for metadata-only entries
	Path      string // absolute path under the project directory
}

// Entry is one complete host-backed volume directory.
type Entry struct {
	Location
}

// Stale is one incomplete volume directory, staging directory, temporary
// marker or metadata-only project directory inside the host volume store.
// Path is always a direct child of the validated project directory.
type Stale struct {
	Location
}

// Root returns the root directory of the host-backed volume store.
func Root(dataDir string) string { return filepath.Join(dataDir, dirName) }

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

// EnsureProject creates the project's volume directory and writes safe
// project-root metadata atomically. It verifies the metadata and refuses
// symlinks or a root that does not hash to the project ID. A pre-existing
// directory without metadata is adopted only when it is empty or contains
// only our own metadata temp files (which are cleaned); anything else is a
// foreign/unknown directory and is refused untouched. All checks, metadata
// writes and temp removals are fd-relative to the pinned volumes root and
// project directory.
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
	if fi, err := os.Lstat(volumesRoot); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("volumes root %s is a symlink", volumesRoot)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(volumesRoot, 0o700); err != nil {
		return "", err
	}
	root, err := openPinnedDir(volumesRoot)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	unlock, err := flock.Lock(filepath.Join(volumesRoot, "."+projectID+".ensure.lock"))
	if err != nil {
		return "", err
	}
	defer unlock()
	created := false
	if err := unix.Mkdirat(int(root.Fd()), projectID, 0o700); err == nil {
		created = true
	} else if !errors.Is(err, unix.EEXIST) {
		return "", &os.PathError{Op: "mkdirat", Path: projectDir, Err: err}
	}
	project, err := openChildPinnedDir(root, projectID)
	if err != nil {
		if errors.Is(err, hostfs.ErrSymlink) || errors.Is(err, hostfs.ErrNotDir) {
			return "", fmt.Errorf("project volume path %s is not a directory", projectDir)
		}
		return "", err
	}
	defer func() { _ = project.Close() }()
	if !created {
		if _, ok := readMetadataAt(project, projectID); ok {
			return projectDir, nil
		}
		// A metadata file may have appeared concurrently (same root), or be
		// corrupt or for another root: validate it, failing closed on invalidity.
		if info, exists, err := lstatAt(project, metaFile); err != nil {
			return "", err
		} else if exists {
			_ = info
			return "", fmt.Errorf("project volume metadata %s is invalid", MetaPath(projectDir))
		}
		names, err := project.Names()
		if err != nil {
			return "", err
		}
		// Refuse a foreign unmarked directory without deleting anything in
		// it. Only if every entry is one of our own metadata temp files (an
		// interrupted EnsureProject) may those temps be cleaned.
		var temps []string
		for _, name := range names {
			if strings.HasPrefix(name, ".project-") && len(name) > len(".project-") {
				info, exists, err := lstatAt(project, name)
				if err == nil && exists && info.IsRegular() && !info.IsSymlink() {
					temps = append(temps, name)
					continue
				}
			}
			return "", fmt.Errorf("project volume directory %s exists without project metadata; refusing to adopt it (%s is not ours)", projectDir, name)
		}
		for _, name := range temps {
			if err := unlinkName(project, name, filepath.Join(projectDir, name)); err != nil {
				return "", err
			}
		}
	}
	if err := writeMetadataAt(project, projectRoot); err != nil {
		return "", err
	}
	return projectDir, nil
}

// Complete reports whether suffix's volume directory exists and has its
// ready marker. A missing or incomplete state is false, nil; a symlink at
// the expected volume path or ready marker is incomplete (ResetIncomplete
// unlinks the symlink itself), while another non-directory volume path or
// non-regular marker is an error. Checks are fd-relative to the pinned
// project directory.
func Complete(projectDir, suffix string) (bool, error) {
	if !validComponent(suffix) {
		return false, fmt.Errorf("unsafe volume suffix %q", suffix)
	}
	project, err := openPinnedDir(projectDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer func() { _ = project.Close() }()
	return completeAt(project, suffix)
}

// MarkReady atomically writes the completion marker for suffix.
func MarkReady(projectDir, suffix string) error {
	if !validComponent(suffix) {
		return fmt.Errorf("unsafe volume suffix %q", suffix)
	}
	project, err := openPinnedDir(projectDir)
	if err != nil {
		return err
	}
	defer func() { _ = project.Close() }()
	return markReadyAt(project, suffix)
}

// ResetIncomplete removes a volume directory and ready marker that are not a
// complete volume. It refuses symlinks and never removes anything else.
func ResetIncomplete(projectDir, suffix string) error {
	if !validComponent(suffix) {
		return fmt.Errorf("unsafe volume suffix %q", suffix)
	}
	project, err := openPinnedDir(projectDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = project.Close() }()
	return resetIncompleteAt(project, suffix)
}

func resetIncompleteAt(project *hostfs.Dir, suffix string) error {
	dirPath := filepath.Join(project.Path(), suffix)
	info, exists, err := lstatAt(project, suffix)
	if err != nil {
		return err
	}
	if exists {
		switch {
		case info.IsSymlink():
			// Unlink the symlink itself; never remove its target.
			if err := unlinkName(project, suffix, dirPath); err != nil {
				return err
			}
		case info.IsDir():
			if err := removeTreeAt(project, suffix, dirPath); err != nil {
				return err
			}
		default:
			return fmt.Errorf("refusing to remove incomplete volume %s: not a directory", dirPath)
		}
	}
	readyName := "." + suffix + readyTail
	readyPath := filepath.Join(project.Path(), readyName)
	rinfo, exists, err := lstatAt(project, readyName)
	if err != nil {
		return err
	}
	if exists {
		if rinfo.IsSymlink() || rinfo.IsRegular() {
			if err := unlinkName(project, readyName, readyPath); err != nil {
				return err
			}
		} else {
			return fmt.Errorf("refusing to remove incomplete volume marker %s: not a regular file", readyPath)
		}
	}
	return nil
}

type tempKind int

const (
	tempNone tempKind = iota
	tempMetadata
	tempStagingDir
	tempReadyFile
)

func stageTempPrefix(suffix string) string { return "." + suffix + tmpPrefix }
func readyTempPrefix(suffix string) string { return "." + suffix + readyTail + "-" }

// classifyTemp classifies a directory entry name against the known volume
// suffixes: a metadata temp, a staging directory, or a temporary ready marker.
func classifyTemp(name string, suffixes []string) (tempKind, string) {
	if strings.HasPrefix(name, ".project-") && len(name) > len(".project-") {
		return tempMetadata, ""
	}
	for _, suffix := range suffixes {
		if p := stageTempPrefix(suffix); strings.HasPrefix(name, p) && len(name) > len(p) {
			return tempStagingDir, suffix
		}
		if p := readyTempPrefix(suffix); strings.HasPrefix(name, p) && len(name) > len(p) {
			return tempReadyFile, suffix
		}
	}
	return tempNone, ""
}

func readyMarkerSuffix(name string, suffixes []string) (string, bool) {
	for _, suffix := range suffixes {
		if name == "."+suffix+readyTail {
			return suffix, true
		}
	}
	return "", false
}

// CleanStaging removes stale staging directories and temporary ready markers
// for suffix in projectDir. Symlinks and unexpected types are left alone
// (a symlink at a staging or ready-temp name is unlinked itself). Every check
// and removal is fd-relative to the pinned project directory.
func CleanStaging(projectDir, suffix string) error {
	if !validComponent(suffix) {
		return fmt.Errorf("unsafe volume suffix %q", suffix)
	}
	project, err := openPinnedDir(projectDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = project.Close() }()
	return cleanStagingAt(project, suffix)
}

func cleanStagingAt(project *hostfs.Dir, suffix string) error {
	names, err := project.Names()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	suffixes := []string{suffix}
	for _, name := range names {
		p := filepath.Join(project.Path(), name)
		kind, _ := classifyTemp(name, suffixes)
		switch kind {
		case tempStagingDir:
			info, exists, err := lstatAt(project, name)
			if err != nil {
				return err
			}
			if !exists {
				continue
			}
			if info.IsSymlink() {
				if err := unlinkName(project, name, p); err != nil {
					return err
				}
				continue
			}
			if !info.IsDir() {
				continue
			}
			if err := removeTreeAt(project, name, p); err != nil {
				return err
			}
		case tempReadyFile:
			info, exists, err := lstatAt(project, name)
			if err != nil {
				return err
			}
			if !exists {
				continue
			}
			if info.IsSymlink() {
				if err := unlinkName(project, name, p); err != nil {
					return err
				}
				continue
			}
			if !info.IsRegular() {
				continue
			}
			if err := unlinkName(project, name, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// ListStale returns incomplete volume directories, staging directories,
// temporary ready markers and metadata-only project directories under
// volumesRoot whose project metadata is valid. Unknown directories, symlinks
// and projects with corrupt or missing metadata are skipped. Progress temp
// entries are not complete volumes; complete volumes are returned by List.
// The volumes root and each project directory are pinned no-follow and all
// entry checks are fd-relative.
func ListStale(volumesRoot string) ([]Stale, error) {
	if !filepath.IsAbs(volumesRoot) {
		return nil, fmt.Errorf("volumes root %q is not absolute", volumesRoot)
	}
	root, err := openPinnedDir(volumesRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	names, err := root.Names()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Stale
	for _, name := range names {
		if !validComponent(name) {
			continue
		}
		info, exists, err := lstatAt(root, name)
		if err != nil {
			return nil, err
		}
		if !exists || !info.IsDir() || info.IsSymlink() {
			continue
		}
		project, err := openChildPinnedDir(root, name)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, hostfs.ErrSymlink) || errors.Is(err, hostfs.ErrNotDir) {
				continue
			}
			return nil, err
		}
		rootPath, ok := readMetadataAt(project, name)
		if !ok {
			_ = project.Close()
			continue
		}
		st, err := listProjectStaleAt(project, name, rootPath)
		_ = project.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, st...)
	}
	slices.SortFunc(out, func(a, b Stale) int {
		if c := strings.Compare(a.ProjectID, b.ProjectID); c != 0 {
			return c
		}
		return strings.Compare(a.Path, b.Path)
	})
	return out, nil
}

func listProjectStaleAt(project *hostfs.Dir, projectID, root string) ([]Stale, error) {
	entries, err := project.Names()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	suffixes := config.VolumeSuffixes()
	var out []Stale
	add := func(suffix, path string) {
		out = append(out, Stale{Location: Location{
			ProjectID: projectID, Project: root, Suffix: suffix,
			Path: path,
		}})
	}
	for _, suffix := range suffixes {
		dirPath := filepath.Join(project.Path(), suffix)
		readyName := "." + suffix + readyTail
		readyPath := filepath.Join(project.Path(), readyName)
		dfi, dirExists, derr := lstatAt(project, suffix)
		if derr != nil {
			return nil, derr
		}
		rfi, readyExists, rerr := lstatAt(project, readyName)
		if rerr != nil {
			return nil, rerr
		}
		dirSymlink := dirExists && dfi.IsSymlink()
		readySymlink := readyExists && rfi.IsSymlink()
		complete := dirExists && dfi.IsDir() && !dirSymlink &&
			readyExists && rfi.IsRegular() && !readySymlink
		if complete {
			continue
		}
		if dirExists && (dirSymlink || dfi.IsDir()) {
			add(suffix, dirPath)
		}
		if readyExists && (readySymlink || rfi.IsRegular()) {
			add(suffix, readyPath)
		}
	}
	for _, name := range entries {
		if name == metaFile || name == "." || name == ".." {
			continue
		}
		p := filepath.Join(project.Path(), name)
		fi, exists, err := lstatAt(project, name)
		if err != nil {
			return nil, err
		}
		if !exists {
			continue
		}
		kind, suffix := classifyTemp(name, suffixes)
		if fi.IsSymlink() {
			switch kind {
			case tempMetadata:
				add("", p)
			case tempStagingDir, tempReadyFile:
				add(suffix, p)
			}
			continue
		}
		switch kind {
		case tempMetadata:
			if fi.IsRegular() {
				add("", p)
			}
		case tempStagingDir:
			if fi.IsDir() {
				add(suffix, p)
			}
		case tempReadyFile:
			if fi.IsRegular() {
				add(suffix, p)
			}
		}
	}
	if len(entries) == 1 && entries[0] == metaFile {
		add("", MetaPath(project.Path()))
	}
	return out, nil
}

// expectedStaleName reports whether name has the exact shape of a stale entry
// recognized by ListStale/RemoveStale (metadata, suffix volume, ready marker
// or one of our metadata/staging/ready temp names).
func expectedStaleName(name string, suffixes []string) bool {
	if name == metaFile || slices.Contains(suffixes, name) {
		return true
	}
	if _, ok := readyMarkerSuffix(name, suffixes); ok {
		return true
	}
	kind, _ := classifyTemp(name, suffixes)
	return kind != tempNone
}

// RemoveStale removes one validated stale entry. It refuses paths or names
// that are not exact expected stale entries, complete volumes, symlinks and
// invalid project metadata; after removing the entry it removes the project
// directory and metadata if nothing else remains. An expected stale entry
// that is already absent inside an existing valid project directory is
// treated as success. If the project directory itself no longer exists (for
// example because a preceding RemoveVolume removed the project's last volume
// and cleaned up its metadata), the planned stale entry is likewise treated
// as already gone after validating its path shape; a symlinked project
// directory, invalid metadata while it exists, and paths outside the project
// directory are still refused. Every check and removal is fd-relative to the
// pinned volumes root and project directory.
func RemoveStale(volumesRoot string, st Stale) error {
	projectDir, err := ProjectDir(volumesRoot, st.ProjectID)
	if err != nil {
		return err
	}
	path := filepath.Clean(st.Path)
	if filepath.Dir(path) != filepath.Clean(projectDir) {
		return fmt.Errorf("refusing to remove stale host state %s: not under %s", st.Path, projectDir)
	}
	suffixes := config.VolumeSuffixes()
	if !expectedStaleName(filepath.Base(path), suffixes) {
		return fmt.Errorf("refusing to remove unrecognized stale path %s", path)
	}
	root, err := openPinnedDir(volumesRoot)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = root.Close() }()
	project, err := openChildPinnedDir(root, st.ProjectID)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if errors.Is(err, hostfs.ErrSymlink) || errors.Is(err, hostfs.ErrNotDir) {
			return fmt.Errorf("refusing to remove stale host state %s: invalid project metadata", st.Path)
		}
		return err
	}
	defer func() { _ = project.Close() }()
	rootPath, ok := readMetadataAt(project, st.ProjectID)
	if !ok {
		return fmt.Errorf("refusing to remove stale host state %s: invalid project metadata", st.Path)
	}
	if st.Project != "" && st.Project != rootPath {
		return fmt.Errorf("refusing to remove stale host state %s: project root %q does not match metadata %q", st.Path, st.Project, rootPath)
	}
	if filepath.Dir(path) != project.Path() {
		return fmt.Errorf("refusing to remove stale host state %s: not under %s", st.Path, projectDir)
	}
	base := filepath.Base(path)
	isSuffix := func(name string) bool { return slices.Contains(suffixes, name) }
	readySuffix, isReadyMarker := readyMarkerSuffix(base, suffixes)
	switch {
	case base == metaFile:
		fi, exists, err := lstatAt(project, metaFile)
		if err != nil {
			return err
		}
		if !exists {
			break
		}
		if !fi.IsRegular() || fi.IsSymlink() {
			return fmt.Errorf("refusing to remove metadata %s: not a regular file", path)
		}
		entries, err := project.Names()
		if err != nil {
			return err
		}
		for _, name := range entries {
			if name != metaFile {
				return fmt.Errorf("refusing to remove metadata %s: %s still exists", path, name)
			}
		}
		if err := unlinkName(project, metaFile, path); err != nil {
			return err
		}
		return removeProjectDirAt(root, st.ProjectID, project, projectDir)
	case isSuffix(base):
		complete, err := completeAt(project, base)
		if err != nil {
			return err
		}
		if complete {
			return fmt.Errorf("refusing to remove complete volume %s as stale", path)
		}
		if err := resetIncompleteAt(project, base); err != nil {
			return err
		}
	case isReadyMarker:
		suffix := readySuffix
		complete, err := completeAt(project, suffix)
		if err != nil {
			return err
		}
		if complete {
			return fmt.Errorf("refusing to remove ready marker %s of a complete volume", path)
		}
		fi, exists, err := lstatAt(project, base)
		if err != nil {
			return err
		}
		if !exists {
			break
		}
		if !fi.IsRegular() && !fi.IsSymlink() {
			return fmt.Errorf("refusing to remove ready marker %s: not a regular file", path)
		}
		if err := unlinkName(project, base, path); err != nil {
			return err
		}
	default:
		kind, _ := classifyTemp(base, suffixes)
		switch kind {
		case tempMetadata:
			fi, exists, err := lstatAt(project, base)
			if err != nil {
				return err
			}
			if !exists {
				break
			}
			if !fi.IsRegular() && !fi.IsSymlink() {
				return fmt.Errorf("refusing to remove metadata temp %s: not a regular file", path)
			}
			if err := unlinkName(project, base, path); err != nil {
				return err
			}
		case tempStagingDir:
			fi, exists, err := lstatAt(project, base)
			if err != nil {
				return err
			}
			if !exists {
				break
			}
			if fi.IsSymlink() {
				if err := unlinkName(project, base, path); err != nil {
					return err
				}
				break
			}
			if !fi.IsDir() {
				return fmt.Errorf("refusing to remove staging entry %s: not a directory", path)
			}
			if err := removeTreeAt(project, base, path); err != nil {
				return err
			}
		case tempReadyFile:
			fi, exists, err := lstatAt(project, base)
			if err != nil {
				return err
			}
			if !exists {
				break
			}
			if !fi.IsRegular() && !fi.IsSymlink() {
				return fmt.Errorf("refusing to remove ready temp %s: not a regular file", path)
			}
			if err := unlinkName(project, base, path); err != nil {
				return err
			}
		default:
			return fmt.Errorf("refusing to remove unrecognized stale path %s", path)
		}
	}
	return removeMetaIfEmptyAt(root, st.ProjectID, project, projectDir)
}

func removeMetaIfEmptyAt(root *hostfs.Dir, projectID string, project *hostfs.Dir, projectDir string) error {
	entries, err := project.Names()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) != 1 || entries[0] != metaFile {
		return nil
	}
	if _, ok := readMetadataAt(project, projectID); !ok {
		return fmt.Errorf("refusing to remove project metadata in %s: invalid metadata", projectDir)
	}
	if err := unlinkName(project, metaFile, MetaPath(projectDir)); err != nil {
		return err
	}
	return removeProjectDirAt(root, filepath.Base(projectDir), project, projectDir)
}

// List returns all complete host-backed volume directories with valid project
// metadata, sorted by project ID and suffix. Unknown directories, corrupt or
// missing metadata, symlinks and incomplete volumes are skipped. The volumes
// root and project directories are pinned no-follow and all checks are
// fd-relative.
func List(volumesRoot string) ([]Entry, error) {
	if !filepath.IsAbs(volumesRoot) {
		return nil, fmt.Errorf("volumes root %q is not absolute", volumesRoot)
	}
	root, err := openPinnedDir(volumesRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	names, err := root.Names()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	suffixes := config.VolumeSuffixes()
	var out []Entry
	for _, name := range names {
		if !validComponent(name) {
			continue
		}
		info, exists, err := lstatAt(root, name)
		if err != nil {
			return nil, err
		}
		if !exists || !info.IsDir() || info.IsSymlink() {
			continue
		}
		project, err := openChildPinnedDir(root, name)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, hostfs.ErrSymlink) || errors.Is(err, hostfs.ErrNotDir) {
				continue
			}
			return nil, err
		}
		rootPath, ok := readMetadataAt(project, name)
		if !ok {
			_ = project.Close()
			continue
		}
		children, err := project.Names()
		if errors.Is(err, fs.ErrNotExist) {
			_ = project.Close()
			continue
		}
		if err != nil {
			_ = project.Close()
			return nil, err
		}
		for _, suffix := range children {
			if !validComponent(suffix) || !slices.Contains(suffixes, suffix) {
				continue
			}
			path := filepath.Join(project.Path(), suffix)
			vfi, vexists, err := lstatAt(project, suffix)
			if err != nil {
				_ = project.Close()
				return nil, err
			}
			if !vexists || !vfi.IsDir() || vfi.IsSymlink() {
				continue
			}
			readyName := "." + suffix + readyTail
			rfi, rexists, err := lstatAt(project, readyName)
			if err != nil {
				_ = project.Close()
				return nil, err
			}
			if !rexists || !rfi.IsRegular() || rfi.IsSymlink() {
				continue
			}
			out = append(out, Entry{Location: Location{
				ProjectID: name, Project: rootPath, Suffix: suffix, Path: path,
			}})
		}
		_ = project.Close()
	}
	return out, nil
}

// RemoveVolume removes one validated host-backed volume directory and its
// ready marker; when no volumes remain it removes the project directory and
// metadata too. It never follows symlinks or removes paths outside the store.
func RemoveVolume(volumesRoot string, e Entry) error {
	if !slices.Contains(config.VolumeSuffixes(), e.Suffix) {
		return fmt.Errorf("refusing to remove host volume %s: unknown volume suffix %q", e.Path, e.Suffix)
	}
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
	root, err := openPinnedDir(volumesRoot)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("refusing to remove host volume %s: invalid project metadata", e.Path)
		}
		return err
	}
	defer func() { _ = root.Close() }()
	project, err := openChildPinnedDir(root, e.ProjectID)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, hostfs.ErrSymlink) || errors.Is(err, hostfs.ErrNotDir) {
			return fmt.Errorf("refusing to remove host volume %s: invalid project metadata", e.Path)
		}
		return err
	}
	defer func() { _ = project.Close() }()
	if _, ok := readMetadataAt(project, e.ProjectID); !ok {
		return fmt.Errorf("refusing to remove host volume %s: invalid project metadata", e.Path)
	}
	info, exists, err := lstatAt(project, e.Suffix)
	if err != nil {
		return err
	}
	if exists {
		if info.IsSymlink() {
			// Unlink the symlink itself; never remove its target.
			if err := unlinkName(project, e.Suffix, expected); err != nil {
				return err
			}
		} else {
			if !info.IsDir() {
				return fmt.Errorf("refusing to remove host volume %s: not a directory", expected)
			}
			if err := removeTreeAt(project, e.Suffix, expected); err != nil {
				return err
			}
		}
	}
	readyName := "." + e.Suffix + readyTail
	readyPath := filepath.Join(project.Path(), readyName)
	rinfo, rexists, err := lstatAt(project, readyName)
	if err != nil {
		return err
	}
	if rexists {
		if rinfo.IsSymlink() || rinfo.IsRegular() {
			if err := unlinkName(project, readyName, readyPath); err != nil {
				return err
			}
		} else {
			return fmt.Errorf("refusing to remove volume ready marker %s: not a regular file", readyPath)
		}
	}
	// A volume's staging directories and temporary ready markers belong to
	// it even when an earlier removal was interrupted; clean them too.
	if err := cleanStagingAt(project, e.Suffix); err != nil {
		return err
	}
	return removeMetaIfEmptyAt(root, e.ProjectID, project, projectDir)
}

// openDirForRemoval opens a directory read-only without following symlinks.
// If the owner lacks read/execute permission (for example a session-created
// 0000, 0100, 0111, 0444 or 0555 directory), it first makes the directory
// owner-readable/writable/executable through a no-follow chmod of the pinned
// parent entry and then retries the open.
func openDirForRemoval(dirfd int, name string) (int, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		return fd, nil
	}
	if !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM) {
		return -1, err
	}
	var st unix.Stat_t
	if serr := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
		return -1, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return -1, err
	}
	if cerr := chmodNoFollow(dirfd, name, uint32(st.Mode&0o777)|0o700); cerr != nil {
		return -1, cerr
	}
	return unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// RemoveTree removes path and everything below it. Its parent directory is
// pinned with O_DIRECTORY|O_NOFOLLOW and the removal is fd-relative to it, so
// no path component is followed or re-resolved. Directories are made
// owner-writable before descent so session-created 0000, 0100, 0111, 0444
// and 0555 directories can be removed (including the root), and every
// component is opened or unlinked without following symlinks (a symlink is
// removed itself, never its target).
func RemoveTree(path string) error {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("path %s is not absolute", path)
	}
	if clean == "/" {
		return fmt.Errorf("refusing to remove %s", path)
	}
	return RemoveTreeAt(filepath.Dir(clean), filepath.Base(clean))
}

// RemoveTreeAt removes name inside parentDir, pinning the parent directory
// with O_DIRECTORY|O_NOFOLLOW and performing every operation fd-relative to
// that descriptor.
func RemoveTreeAt(parentDir, name string) error {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") || filepath.Base(name) != name {
		return fmt.Errorf("invalid entry name %q", name)
	}
	parent, err := openPinnedDir(parentDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = parent.Close() }()
	return removeTreeAt(parent, name, filepath.Join(parent.Path(), name))
}

func removeDirFD(fd int, path string) error {
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	if err := f.Chmod(fi.Mode().Perm() | 0o700); err != nil {
		return err
	}
	names, err := f.Readdirnames(-1)
	if err != nil {
		return err
	}
	dirfd := int(f.Fd())
	for _, name := range names {
		child := filepath.Join(path, name)
		cfd, err := openDirForRemoval(dirfd, name)
		if err == nil {
			if err := removeDirFD(cfd, child); err != nil {
				return err
			}
			if err := unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, syscall.ENOENT) {
				return &os.PathError{Op: "unlinkat", Path: child, Err: err}
			}
			continue
		}
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		// Only non-directories (files, symlinks, FIFOs, sockets) are
		// unlinked as plain entries. An unopenable directory is an error
		// rather than EISDIR from unlinkat.
		var st unix.Stat_t
		if serr := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); serr == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR {
			return &os.PathError{Op: "openat", Path: child, Err: err}
		}
		if err := unix.Unlinkat(dirfd, name, 0); err != nil && !errors.Is(err, syscall.ENOENT) {
			return &os.PathError{Op: "unlinkat", Path: child, Err: err}
		}
	}
	return nil
}

// CopyTree copies the contents of directory src into the existing directory
// dst, preserving permissions and modification times (like cp -R --preserve
// mode,timestamps). Symlinks are copied as symlinks. Both roots are opened
// with os.Root so no path component can escape src or dst.
func CopyTree(src, dst string) error {
	srcRoot, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer func() { _ = srcRoot.Close() }()
	dstRoot, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer func() { _ = dstRoot.Close() }()
	return copyTreeDir(srcRoot, dstRoot, ".", src)
}

func copyTreeDir(srcRoot, dstRoot *os.Root, rel, display string) error {
	dir, err := srcRoot.Open(rel)
	if err != nil {
		return err
	}
	names, err := dir.Readdirnames(-1)
	_ = dir.Close()
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, name := range names {
		child := name
		if rel != "." {
			child = filepath.Join(rel, name)
		}
		full := filepath.Join(display, name)
		fi, err := srcRoot.Lstat(child)
		if err != nil {
			return err
		}
		switch mode := fi.Mode(); {
		case mode&os.ModeSymlink != 0:
			target, err := srcRoot.Readlink(child)
			if err != nil {
				return err
			}
			if err := dstRoot.Symlink(target, child); err != nil {
				return err
			}
		case mode.IsDir():
			if err := dstRoot.Mkdir(child, 0o700); err != nil {
				return err
			}
			if err := copyTreeDir(srcRoot, dstRoot, child, full); err != nil {
				return err
			}
			if err := dstRoot.Chmod(child, permBits(mode)); err != nil {
				return err
			}
			if err := dstRoot.Chtimes(child, fi.ModTime(), fi.ModTime()); err != nil {
				return err
			}
		case mode.IsRegular():
			in, err := srcRoot.Open(child)
			if err != nil {
				return err
			}
			out, err := dstRoot.OpenFile(child, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				_ = in.Close()
				return err
			}
			_, copyErr := io.Copy(out, in)
			_ = in.Close()
			if copyErr != nil {
				_ = out.Close()
				return copyErr
			}
			if err := out.Close(); err != nil {
				return err
			}
			if err := dstRoot.Chmod(child, permBits(mode)); err != nil {
				return err
			}
			if err := dstRoot.Chtimes(child, fi.ModTime(), fi.ModTime()); err != nil {
				return err
			}
		default:
			return fmt.Errorf("cannot copy %s: unsupported file type %s", full, mode.Type())
		}
	}
	return nil
}

func permBits(m fs.FileMode) fs.FileMode {
	return m & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
}
