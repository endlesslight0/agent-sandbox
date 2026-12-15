//go:build linux

package initd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// applyBinds binds the read-write file mounts (rwFrom), detaches their
// shared parent directories (detach), then makes each
// read-only path read-only inside the guest and verifies the result in
// /proc/self/mountinfo before returning. Any failure is fatal: setup must
// not write /run/asb/ready with a writable deny-list path. The read-only
// overlays come last, so they win over a read-write file where they overlap.
func applyBinds(ro, roFrom, rwFrom, detach []string) error {
	for _, s := range rwFrom {
		src, dst, err := SplitBindFrom("bind-from", s)
		if err != nil {
			return err
		}
		if err := ensureEmptyFile(dst); err != nil {
			return err
		}
		if err := bind(src, dst); err != nil {
			return err
		}
	}
	if len(detach) > 0 {
		// The binds keep the files; the shared directories go, so their
		// other files are out of the sessions' reach (they cannot mount).
		for _, d := range detach {
			if err := unix.Unmount(d, unix.MNT_DETACH); err != nil {
				return fmt.Errorf("detaching %s: %w", d, err)
			}
		}
		mi, err := os.ReadFile("/proc/self/mountinfo")
		if err != nil {
			return err
		}
		if err := CheckDetached(mi, detach); err != nil {
			return err
		}
	}
	if len(ro) == 0 && len(roFrom) == 0 {
		return nil
	}
	targets := make([]string, 0, len(ro)+len(roFrom))
	for _, p := range ro {
		if err := bindRO(p, p); err != nil {
			return err
		}
		targets = append(targets, p)
	}
	for _, s := range roFrom {
		src, dst, err := SplitBindFrom("ro-bind-from", s)
		if err != nil {
			return err
		}
		if err := ensureEmptyFile(dst); err != nil {
			return err
		}
		if err := bindRO(src, dst); err != nil {
			return err
		}
		targets = append(targets, dst)
	}
	mi, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	return CheckReadOnlyMounts(mi, targets)
}

func procFD(fd int) string { return "/proc/self/fd/" + fmt.Sprint(fd) }

func closeFDs(fds ...int) {
	for _, fd := range fds {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
}

// openNoFollow opens path without following a symlink in any component and
// returns an O_PATH descriptor for the final entry. A final symlink is
// detected by its mode and refused too.
func openNoFollow(path string) (int, error) {
	if !filepath.IsAbs(path) {
		return -1, fmt.Errorf("%s is not an absolute path", path)
	}
	clean := filepath.Clean(path)
	if clean == "/" {
		return unix.Open("/", unix.O_PATH|unix.O_CLOEXEC, 0)
	}
	comps := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	dirfd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(dirfd) }()
	for i, comp := range comps {
		if i == len(comps)-1 {
			fd, err := unix.Openat(dirfd, comp, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return -1, err
			}
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				_ = unix.Close(fd)
				return -1, err
			}
			if st.Mode&unix.S_IFMT == unix.S_IFLNK {
				_ = unix.Close(fd)
				return -1, fmt.Errorf("%s is a symlink", path)
			}
			return fd, nil
		}
		next, err := unix.Openat(dirfd, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return -1, fmt.Errorf("%s is a symlink or not a directory: %w", path, err)
			}
			return -1, err
		}
		_ = unix.Close(dirfd)
		dirfd = next
	}
	return -1, fmt.Errorf("empty path %q", path)
}

// openDirNoFollow opens an existing directory without following symlinks.
func openDirNoFollow(path string) (int, error) {
	if !filepath.IsAbs(path) {
		return -1, fmt.Errorf("%s is not an absolute path", path)
	}
	clean := filepath.Clean(path)
	if clean == "/" {
		return unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	}
	comps := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	dirfd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, comp := range comps {
		next, err := unix.Openat(dirfd, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			_ = unix.Close(dirfd)
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return -1, fmt.Errorf("%s is a symlink or not a directory: %w", path, err)
			}
			return -1, err
		}
		_ = unix.Close(dirfd)
		dirfd = next
	}
	return dirfd, nil
}

func sameStat(fd1, fd2 int) (bool, error) {
	var a, b unix.Stat_t
	if err := unix.Fstat(fd1, &a); err != nil {
		return false, err
	}
	if err := unix.Fstat(fd2, &b); err != nil {
		return false, err
	}
	return a.Dev == b.Dev && a.Ino == b.Ino, nil
}

func bind(src, dst string) error {
	srcfd, err := openNoFollow(src)
	if err != nil {
		return fmt.Errorf("bind source %s: %w", src, err)
	}
	defer closeFDs(srcfd)
	dstfd, err := openNoFollow(dst)
	if err != nil {
		return fmt.Errorf("bind target %s: %w", dst, err)
	}
	defer closeFDs(dstfd)
	if err := unix.Mount(procFD(srcfd), procFD(dstfd), "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind %s over %s: %w", src, dst, err)
	}
	return nil
}

func bindRO(src, dst string) error {
	srcfd, err := openNoFollow(src)
	if err != nil {
		return fmt.Errorf("bind source %s: %w", src, err)
	}
	defer closeFDs(srcfd)
	dstfd, err := openNoFollow(dst)
	if err != nil {
		return fmt.Errorf("bind target %s: %w", dst, err)
	}
	defer closeFDs(dstfd)
	cleanDst := filepath.Clean(dst)
	parentfd, err := openDirNoFollow(filepath.Dir(cleanDst))
	if err != nil {
		return fmt.Errorf("bind target parent %s: %w", filepath.Dir(cleanDst), err)
	}
	defer closeFDs(parentfd)
	if err := unix.Mount(procFD(srcfd), procFD(dstfd), "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind %s over %s: %w", src, dst, err)
	}
	// Reopen the target through the pinned parent after the bind mount. The
	// reopened descriptor must still be the source's file (or directory);
	// otherwise the path was swapped under us and we fail instead of
	// remounting an unrelated file or mount read-only.
	mountedfd, err := unix.Openat(parentfd, filepath.Base(cleanDst), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("reopening bind target %s: %w", dst, err)
	}
	defer closeFDs(mountedfd)
	var mst unix.Stat_t
	if err := unix.Fstat(mountedfd, &mst); err != nil {
		return err
	}
	if mst.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("bind target %s became a symlink", dst)
	}
	same, err := sameStat(srcfd, mountedfd)
	if err != nil {
		return err
	}
	if !same {
		return fmt.Errorf("bind target %s changed while mounting; refusing to remount it read-only", dst)
	}
	attr := &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}
	if err := unix.MountSetattr(mountedfd, "", unix.AT_EMPTY_PATH, attr); err != nil {
		return fmt.Errorf("remount %s read-only: %w", dst, err)
	}
	return nil
}

// ensureEmptyFile creates the bind target if it is missing, so a config
// mount like ~/.kube/config works in a fresh home volume. An existing
// regular file is left alone; a directory, symlink or other file type is
// refused. Concurrent starts are idempotent: an existing entry created by
// another process is accepted only after opening it without following
// symlinks and verifying it is a regular file.
//
// The session user controls the home volume and could plant a symlink in
// any component, so the whole walk is fd-relative with O_NOFOLLOW on every
// component. Missing components are created relative to the opened parent
// with the filesystem ids of its owner, so they belong to the session user
// and the container needs no CAP_CHOWN; the operations never re-resolve a
// path name.
func ensureEmptyFile(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("file bind target %s is not an absolute path", path)
	}
	clean := filepath.Clean(path)
	if clean == "/" {
		return fmt.Errorf("file bind target %s is a directory", path)
	}
	comps := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	dirfd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirfd) }()
	for i := 0; i < len(comps)-1; i++ {
		next, err := unix.Openat(dirfd, comps[i], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(dirfd)
			dirfd = next
			continue
		}
		if errors.Is(err, unix.ENOENT) {
			var st unix.Stat_t
			if err := unix.Fstat(dirfd, &st); err != nil {
				return err
			}
			uid, gid := int(st.Uid), int(st.Gid)
			remaining := comps[i:]
			return asOwner(uid, gid, func() error {
				return createBindTarget(dirfd, remaining, path)
			})
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return fmt.Errorf("file bind target %s is under a symlink or not a directory (%s)", path, comps[i])
		}
		return err
	}
	base := comps[len(comps)-1]
	if err := verifyExistingRegular(dirfd, base, path); err == nil {
		return nil
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(dirfd, &st); err != nil {
		return err
	}
	uid, gid := int(st.Uid), int(st.Gid)
	return asOwner(uid, gid, func() error {
		return createFileAt(dirfd, base, path)
	})
}

// verifyExistingRegular opens name relative to dirfd without following a
// symlink and verifies it is a non-symlink regular file. Missing names
// return an error wrapping unix.ENOENT.
func verifyExistingRegular(dirfd int, name, path string) error {
	fd, err := unix.Openat(dirfd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer closeFDs(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		return nil
	case unix.S_IFLNK:
		return fmt.Errorf("file bind target %s is a symlink", path)
	case unix.S_IFDIR:
		return fmt.Errorf("file bind target %s is a directory", path)
	default:
		return fmt.Errorf("file bind target %s is not a regular file", path)
	}
}

// createBindTarget creates the missing components relative to parent (the
// nearest existing directory). Every existing component is opened without
// following symlinks; EEXIST from a concurrent creator is accepted only
// when the entry is the expected non-symlink directory or regular file.
func createBindTarget(parent int, comps []string, path string) error {
	cur := parent
	var opened []int
	defer func() {
		for _, fd := range opened {
			_ = unix.Close(fd)
		}
	}()
	for i, comp := range comps {
		if i == len(comps)-1 {
			return createFileAt(cur, comp, path)
		}
		if err := unix.Mkdirat(cur, comp, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("creating %s for file bind target %s: %w", comp, path, err)
		}
		next, err := unix.Openat(cur, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return fmt.Errorf("file bind target %s: %s is a symlink or not a directory", path, comp)
			}
			return fmt.Errorf("opening %s for file bind target %s: %w", comp, path, err)
		}
		opened = append(opened, next)
		cur = next
	}
	return nil
}

func createFileAt(dirfd int, name, path string) error {
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
	if err == nil {
		return unix.Close(fd)
	}
	if !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("creating file bind target %s: %w", path, err)
	}
	// Another process created it concurrently; accept it only if it is the
	// expected non-symlink regular file.
	return verifyExistingRegular(dirfd, name, path)
}

// setfsuid and setfsgid report their result only through the previous value;
// passing -1 (an invalid id) changes nothing and reads it.
func setfsuid(uid int) int {
	r, _, _ := syscall.RawSyscall(unix.SYS_SETFSUID, uintptr(uid), 0, 0)
	return int(r)
}

func setfsgid(gid int) int {
	r, _, _ := syscall.RawSyscall(unix.SYS_SETFSGID, uintptr(gid), 0, 0)
	return int(r)
}

func currentFsuid() int { return setfsuid(-1) }
func currentFsgid() int { return setfsgid(-1) }

// asOwner runs fn with the filesystem uid and gid of an owner, on a locked
// OS thread (they are per thread), and restores them. Both switches are
// verified. While the fsuid is not 0 the kernel takes the filesystem
// capabilities (CAP_DAC_OVERRIDE and friends) out of the effective set, so
// fn can only do what that owner may. If the ids cannot be restored the
// thread stays locked, and so stays out of the Go scheduler's reach, and the
// error fails the setup.
func asOwner(uid, gid int, fn func() error) error {
	// The ids are per thread: read them on the thread that will use them.
	runtime.LockOSThread()
	prevU, prevG := currentFsuid(), currentFsgid()
	if uid == prevU && gid == prevG {
		err := fn()
		runtime.UnlockOSThread()
		return err
	}
	restore := func() error {
		setfsuid(prevU)
		setfsgid(prevG)
		if currentFsuid() != prevU || currentFsgid() != prevG {
			return fmt.Errorf("could not restore the filesystem ids to %d:%d", prevU, prevG)
		}
		runtime.UnlockOSThread()
		return nil
	}
	setfsgid(gid)
	setfsuid(uid)
	if currentFsuid() != uid || currentFsgid() != gid {
		err := fmt.Errorf("could not switch the filesystem ids to %d:%d", uid, gid)
		if rerr := restore(); rerr != nil {
			err = errors.Join(err, rerr)
		}
		return err
	}
	err := fn()
	if rerr := restore(); rerr != nil {
		err = errors.Join(err, rerr)
	}
	return err
}
