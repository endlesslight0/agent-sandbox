//go:build linux

package volstore

import (
	"errors"
	"strconv"

	"golang.org/x/sys/unix"
)

// chmodNoFollow changes the mode of name relative to dirfd without following
// a symlink at the final component. It pins the entry with O_PATH first and
// changes the pinned inode, so a concurrent rename cannot redirect the chmod.
func chmodNoFollow(dirfd int, name string, perm uint32) error {
	fd, err := unix.Openat(dirfd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Fchmodat(fd, "", perm, unix.AT_EMPTY_PATH); err == nil {
		return nil
	} else if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.EINVAL) {
		return err
	}
	// Older kernels lack fchmodat2(AT_EMPTY_PATH). /proc/self/fd/N refers to
	// the pinned O_PATH descriptor itself, so following it cannot escape.
	return unix.Chmod("/proc/self/fd/"+strconv.Itoa(fd), perm)
}
