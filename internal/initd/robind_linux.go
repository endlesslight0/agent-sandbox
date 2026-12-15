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

func bind(src, dst string) error {
	if _, err := os.Lstat(src); err != nil {
		return fmt.Errorf("bind source %s: %w", src, err)
	}
	if _, err := os.Lstat(dst); err != nil {
		return fmt.Errorf("bind target %s: %w", dst, err)
	}
	if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind %s over %s: %w", src, dst, err)
	}
	return nil
}

func bindRO(src, dst string) error {
	if err := bind(src, dst); err != nil {
		return err
	}
	if err := unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
		return fmt.Errorf("remount %s read-only: %w", dst, err)
	}
	return nil
}

// ensureEmptyFile creates the bind target if it is missing, so a config
// mount like ~/.kube/config works in a fresh home volume. An existing
// directory or file is left alone; mounting over a directory fails in
// bindRO rather than silently replacing it.
//
// The session user controls the home volume and could plant a symlink in
// any component, so every existing component is checked before anything is
// created: neither the directories nor the file may be made through a
// symlink, and an existing target reached through one is refused too.
//
// Missing components are created with the filesystem ids of the owner of the
// nearest existing ancestor, so they belong to it, not to root: the session
// user must be able to write next to the mount (~/.kube/cache). The
// container has no CAP_CHOWN to hand them over afterwards.
func ensureEmptyFile(path string) error {
	missing, uid, gid, err := inspectBindTarget(filepath.Clean(path))
	if err != nil || len(missing) == 0 {
		return err
	}
	return asOwner(uid, gid, func() error {
		for _, d := range missing[:len(missing)-1] {
			if err := os.Mkdir(d, 0o755); err != nil {
				return err
			}
		}
		f, err := os.OpenFile(missing[len(missing)-1], os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
		if err != nil {
			return err
		}
		return f.Close()
	})
}

// inspectBindTarget walks path from the root without following symlinks. It
// refuses a symlink or a non-directory in any existing component and a
// directory as the target, and returns the components still missing (the
// last one is the file itself, none when the file exists) with the owner of
// the deepest existing one.
func inspectBindTarget(path string) (missing []string, uid, gid int, err error) {
	cur := "/"
	rest := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, comp := range rest {
		next := filepath.Join(cur, comp)
		fi, err := os.Lstat(next)
		if os.IsNotExist(err) {
			for j := i; j < len(rest); j++ {
				cur = filepath.Join(cur, rest[j])
				missing = append(missing, cur)
			}
			return missing, uid, gid, nil
		}
		if err != nil {
			return nil, 0, 0, err
		}
		last := i == len(rest)-1
		switch {
		case fi.Mode()&os.ModeSymlink != 0 && last:
			return nil, 0, 0, fmt.Errorf("file bind target %s is a symlink", path)
		case fi.Mode()&os.ModeSymlink != 0:
			return nil, 0, 0, fmt.Errorf("file bind target %s is under a symlink (%s)", path, next)
		case last && fi.IsDir():
			return nil, 0, 0, fmt.Errorf("file bind target %s is a directory", path)
		case !last && !fi.IsDir():
			return nil, 0, 0, fmt.Errorf("file bind target %s: %s is not a directory", path, next)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		} else {
			return nil, 0, 0, fmt.Errorf("no owner for %s", next)
		}
		cur = next
	}
	return nil, 0, 0, nil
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
		runtime.UnlockOSThread()
		return fn()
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
