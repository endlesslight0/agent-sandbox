package hostfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Kind is the type of a host filesystem entry reached without following any
// symlink component.
type Kind int

const (
	KindMissing Kind = iota
	KindFile
	KindDir
	KindSymlink
	KindOther
)

// FileID is a file's device and inode identity, looked up without following
// symlinks.
type FileID struct {
	Dev, Ino uint64
}

// StatInfo is the no-follow result for one directory entry. Id is meaningful
// whenever Kind is not KindMissing. ParentSymlink is set when an intermediate
// component of StatRel/StatAbsNoFollow was a symlink; the target is never
// followed and Kind stays KindMissing.
type StatInfo struct {
	Kind          Kind
	ID            FileID
	ParentSymlink string
}

// Exists reports whether the entry was found (a missing entry or one below a
// missing, symlinked or non-directory parent has KindMissing).
func (s StatInfo) Exists() bool { return s.Kind != KindMissing }

// IsDir reports whether the entry is a real directory.
func (s StatInfo) IsDir() bool { return s.Kind == KindDir }

// IsRegular reports whether the entry is a regular file.
func (s StatInfo) IsRegular() bool { return s.Kind == KindFile }

// IsSymlink reports whether the entry is a symlink.
func (s StatInfo) IsSymlink() bool { return s.Kind == KindSymlink }

var (
	// ErrSymlink reports a symlink at or below a path that must be walked
	// without following symlinks.
	ErrSymlink = errors.New("is a symlink")
	// ErrNotDir reports a non-directory entry where a directory is required.
	ErrNotDir = errors.New("is not a directory")
)

func kindOf(mode uint32) Kind {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return KindFile
	case unix.S_IFDIR:
		return KindDir
	case unix.S_IFLNK:
		return KindSymlink
	default:
		return KindOther
	}
}

func statInfoFrom(st unix.Stat_t) StatInfo {
	return StatInfo{
		Kind: kindOf(uint32(st.Mode)),
		ID:   FileID{Dev: uint64(st.Dev), Ino: uint64(st.Ino)},
	}
}

// Dir is a pinned host directory descriptor used for component-wise
// fd-relative no-follow walks and operations. It is not safe for concurrent
// mutation; reads through Stat/StatInfo/StatRel/OpenDir/OpenRegular never
// follow symlinks.
type Dir struct {
	f    *os.File
	path string
}

// Close releases the pinned descriptor.
func (d *Dir) Close() error { return d.f.Close() }

// Path returns the absolute path of the pinned directory for diagnostics.
func (d *Dir) Path() string { return d.path }

// Fd returns the underlying descriptor for platform helpers.
func (d *Dir) Fd() uintptr { return d.f.Fd() }

// OpenDirNoFollow opens an absolute directory by walking every component from
// / with O_NOFOLLOW and O_DIRECTORY, refusing a symlink or non-directory
// component. The returned descriptor pins the directory for relative walks.
func OpenDirNoFollow(path string) (*Dir, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s is not an absolute path", path)
	}
	clean := filepath.Clean(path)
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	d := &Dir{f: os.NewFile(uintptr(fd), "/"), path: "/"}
	if clean == "/" {
		return d, nil
	}
	for _, comp := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		if comp == "" {
			continue
		}
		next, err := d.OpenDir(comp)
		if err != nil {
			_ = d.Close()
			return nil, fmt.Errorf("opening %s: %w", clean, err)
		}
		_ = d.Close()
		d = next
	}
	d.path = clean
	return d, nil
}

// OpenDirTrusted opens an absolute directory whose ancestor components are
// trusted (for example a tree root below /var on macOS), refusing a symlink or
// non-directory at the final component with O_NOFOLLOW and O_DIRECTORY. Walks
// below the returned descriptor are component-wise no-follow.
func OpenDirTrusted(path string) (*Dir, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s is not an absolute path", path)
	}
	clean := filepath.Clean(path)
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			var st unix.Stat_t
			if serr := unix.Fstatat(unix.AT_FDCWD, clean, &st, unix.AT_SYMLINK_NOFOLLOW); serr == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				return nil, fmt.Errorf("%s %w", clean, ErrSymlink)
			}
			return nil, fmt.Errorf("%s %w", clean, ErrNotDir)
		}
		return nil, &os.PathError{Op: "open", Path: clean, Err: err}
	}
	return &Dir{f: os.NewFile(uintptr(fd), clean), path: clean}, nil
}

// Names returns the directory's entry names, sorted, using a descriptor
// opened relative to the pinned directory. "." and ".." are excluded.
func (d *Dir) Names() ([]string, error) {
	fd, err := unix.Openat(int(d.f.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: d.path, Err: err}
	}
	f := os.NewFile(uintptr(fd), d.path)
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if name != "." && name != ".." {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}

// SelfInfo returns the pinned directory's own no-follow identity.
func (d *Dir) SelfInfo() (StatInfo, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(d.f.Fd()), &st); err != nil {
		return StatInfo{}, &os.PathError{Op: "fstat", Path: d.path, Err: err}
	}
	return statInfoFrom(st), nil
}

// StatInfo reports the kind and identity of name relative to d without
// following symlinks. Missing entries and entries below a non-directory
// component are KindMissing; a symlink at name is KindSymlink.
func (d *Dir) StatInfo(name string) (StatInfo, error) {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return StatInfo{}, fmt.Errorf("invalid entry name %q", name)
	}
	var st unix.Stat_t
	err := unix.Fstatat(int(d.f.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return StatInfo{}, nil
	}
	if err != nil {
		return StatInfo{}, &os.PathError{Op: "fstatat", Path: filepath.Join(d.path, name), Err: err}
	}
	return statInfoFrom(st), nil
}

// Stat reports the kind of name relative to d without following symlinks.
// Missing entries and entries below a non-directory component are
// KindMissing; a symlink at name is KindSymlink. Other errors are returned.
func (d *Dir) Stat(name string) (Kind, error) {
	info, err := d.StatInfo(name)
	return info.Kind, err
}

// RelComponents splits a clean relative path below a root into validated
// components, refusing absolute or escaping paths.
func RelComponents(rel string) ([]string, error) {
	if filepath.IsAbs(rel) {
		return nil, fmt.Errorf("path %q is absolute", rel)
	}
	clean := filepath.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return nil, fmt.Errorf("path %q is outside the root", rel)
	}
	var comps []string
	for _, c := range strings.Split(filepath.ToSlash(clean), "/") {
		if c != "" && c != "." {
			comps = append(comps, c)
		}
	}
	if len(comps) == 0 {
		return nil, fmt.Errorf("empty path %q", rel)
	}
	return comps, nil
}

// StatRel stats rel relative to d component by component without following
// symlinks. A missing final entry, or a missing/non-directory parent
// component, is KindMissing with no error. A symlink at the final component
// is KindSymlink with its own identity; a symlink at an intermediate
// component returns KindMissing with ParentSymlink set to that component's
// path, without following the target.
func (d *Dir) StatRel(rel string) (StatInfo, error) {
	comps, err := RelComponents(rel)
	if err != nil {
		return StatInfo{}, err
	}
	cur := d
	var opened []*Dir
	defer func() {
		for _, o := range opened {
			_ = o.Close()
		}
	}()
	for i, comp := range comps {
		if i == len(comps)-1 {
			return cur.StatInfo(comp)
		}
		info, err := cur.StatInfo(comp)
		if err != nil {
			return StatInfo{}, err
		}
		if info.Kind == KindSymlink {
			return StatInfo{ParentSymlink: filepath.Join(cur.path, comp)}, nil
		}
		if info.Kind != KindDir {
			return StatInfo{}, nil
		}
		next, err := cur.OpenDir(comp)
		if err != nil {
			switch {
			case errors.Is(err, fs.ErrNotExist), errors.Is(err, ErrNotDir):
				return StatInfo{}, nil
			case errors.Is(err, ErrSymlink):
				return StatInfo{ParentSymlink: filepath.Join(cur.path, comp)}, nil
			default:
				return StatInfo{}, err
			}
		}
		opened = append(opened, next)
		cur = next
	}
	return StatInfo{}, fmt.Errorf("empty path %q", rel)
}

// OpenDir opens the subdirectory name relative to d without following a
// symlink at name or any component above it (d is already pinned).
func (d *Dir) OpenDir(name string) (*Dir, error) {
	child := filepath.Join(d.path, name)
	kind, err := d.Stat(name)
	if err != nil {
		return nil, err
	}
	switch kind {
	case KindDir:
	case KindMissing:
		return nil, &os.PathError{Op: "open", Path: child, Err: fs.ErrNotExist}
	case KindSymlink:
		return nil, fmt.Errorf("%s %w", child, ErrSymlink)
	default:
		return nil, fmt.Errorf("%s %w", child, ErrNotDir)
	}
	fd, err := unix.Openat(int(d.f.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		switch {
		case errors.Is(err, unix.ENOENT):
			return nil, &os.PathError{Op: "open", Path: child, Err: fs.ErrNotExist}
		case errors.Is(err, unix.ELOOP):
			return nil, fmt.Errorf("%s %w", child, ErrSymlink)
		case errors.Is(err, unix.ENOTDIR):
			return nil, fmt.Errorf("%s %w", child, ErrNotDir)
		default:
			return nil, &os.PathError{Op: "open", Path: child, Err: err}
		}
	}
	f := os.NewFile(uintptr(fd), child)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.IsDir() {
		_ = f.Close()
		return nil, fmt.Errorf("%s %w", child, ErrNotDir)
	}
	return &Dir{f: f, path: child}, nil
}

// OpenRegular opens rel relative to d component by component without
// following symlinks and returns the open regular file with the fstat result
// of that same descriptor. A missing path, a symlinked component, a symlink
// at the final entry, or a non-regular file returns (nil, nil, nil); other
// errors are returned.
func (d *Dir) OpenRegular(rel string) (*os.File, fs.FileInfo, error) {
	comps, err := RelComponents(rel)
	if err != nil {
		return nil, nil, err
	}
	cur := d
	var opened []*Dir
	defer func() {
		for _, o := range opened {
			_ = o.Close()
		}
	}()
	for i, comp := range comps {
		if i == len(comps)-1 {
			// Check the final entry kind before opening: opening a Unix-domain
			// socket fails with ENXIO and must skip like any other non-regular
			// entry, not abort a snapshot.
			info, err := cur.StatInfo(comp)
			if err != nil {
				return nil, nil, err
			}
			if info.Kind != KindFile {
				return nil, nil, nil
			}
			fd, err := unix.Openat(int(cur.f.Fd()), comp, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) ||
				errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EOPNOTSUPP) {
				return nil, nil, nil
			}
			if err != nil {
				return nil, nil, &os.PathError{Op: "openat", Path: filepath.Join(cur.path, comp), Err: err}
			}
			f := os.NewFile(uintptr(fd), filepath.Join(cur.path, comp))
			fi, err := f.Stat()
			if err != nil {
				_ = f.Close()
				return nil, nil, err
			}
			if !fi.Mode().IsRegular() {
				_ = f.Close()
				return nil, nil, nil
			}
			return f, fi, nil
		}
		next, err := cur.OpenDir(comp)
		if err != nil {
			switch {
			case errors.Is(err, fs.ErrNotExist), errors.Is(err, ErrSymlink), errors.Is(err, ErrNotDir):
				return nil, nil, nil
			default:
				return nil, nil, err
			}
		}
		opened = append(opened, next)
		cur = next
	}
	return nil, nil, fmt.Errorf("empty path %q", rel)
}

// StatAbsNoFollow stats an absolute path component-wise no-follow from /.
// Symlinked parents are never followed; an intermediate symlink reports
// ParentSymlink with KindMissing, and missing entries report KindMissing.
func StatAbsNoFollow(path string) (StatInfo, error) {
	if !filepath.IsAbs(path) {
		return StatInfo{}, fmt.Errorf("%s is not an absolute path", path)
	}
	clean := filepath.Clean(path)
	root, err := OpenDirNoFollow("/")
	if err != nil {
		return StatInfo{}, err
	}
	defer func() { _ = root.Close() }()
	if clean == "/" {
		return root.SelfInfo()
	}
	return root.StatRel(strings.TrimPrefix(clean, "/"))
}

// CheckMountTarget verifies that the relative destination rel below the
// pinned host directory root has no symlink or non-directory existing
// component, walking component by component no-follow. Missing components
// are allowed (the runtime creates them); the walk stops at the first
// missing component.
func CheckMountTarget(root, rel string) error {
	if filepath.IsAbs(rel) {
		return fmt.Errorf("mount target %q is absolute", rel)
	}
	clean := filepath.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("mount target %q is outside %s", rel, root)
	}
	var comps []string
	for _, c := range strings.Split(filepath.ToSlash(clean), "/") {
		if c != "" && c != "." {
			comps = append(comps, c)
		}
	}
	if len(comps) == 0 {
		return nil
	}
	d, err := OpenDirNoFollow(root)
	if err != nil {
		return fmt.Errorf("checking mount target base %s: %w", root, err)
	}
	defer func() { _ = d.Close() }()
	cur := root
	for _, comp := range comps {
		cur = filepath.Join(cur, comp)
		kind, err := d.Stat(comp)
		if err != nil {
			return err
		}
		switch kind {
		case KindMissing:
			return nil
		case KindSymlink:
			return fmt.Errorf("%s is a symlink; refusing to mount there", cur)
		case KindDir:
			next, err := d.OpenDir(comp)
			if err != nil {
				switch {
				case errors.Is(err, fs.ErrNotExist):
					return nil
				case errors.Is(err, ErrSymlink):
					return fmt.Errorf("%s is a symlink; refusing to mount there", cur)
				case errors.Is(err, ErrNotDir):
					return fmt.Errorf("%s is not a directory; refusing to mount there", cur)
				default:
					return err
				}
			}
			_ = d.Close()
			d = next
		default:
			return fmt.Errorf("%s is not a directory; refusing to mount there", cur)
		}
	}
	return nil
}
