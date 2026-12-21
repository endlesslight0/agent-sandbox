//go:build darwin

package volstore

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// chmodNoFollow changes the mode of the directory name relative to dirfd
// without following a symlink at the final component.
//
// For a readable directory it pins the entry with O_RDONLY|O_DIRECTORY|
// O_NOFOLLOW and calls fchmod on that descriptor. A session-created 0000,
// 0100 or 0111 directory cannot be opened for reading; for those, after
// confirming with fstatat(AT_SYMLINK_NOFOLLOW) that the pinned parent entry
// is a directory, it calls fchmodat(AT_SYMLINK_NOFOLLOW) relative to the
// pinned parent and then reopens the entry no-follow to verify it is still
// the same directory inode before returning.
func chmodNoFollow(dirfd int, name string, perm uint32) error {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		defer func() { _ = unix.Close(fd) }()
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return fmt.Errorf("%s is not a directory", name)
		}
		return unix.Fchmod(fd, perm)
	}
	if !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM) {
		return err
	}
	var before unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%s is not a directory", name)
	}
	if err := unix.Fchmodat(dirfd, name, perm, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	fd, err = unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		return err
	}
	if after.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%s is not a directory", name)
	}
	if before.Dev != after.Dev || before.Ino != after.Ino {
		return fmt.Errorf("%s changed while repairing permissions", name)
	}
	return nil
}
