//go:build linux

package initd

import (
	"fmt"
	"os"
	"path/filepath"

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
func ensureEmptyFile(path string) error {
	fi, err := os.Lstat(path)
	if err == nil {
		if fi.IsDir() {
			return fmt.Errorf("file bind target %s is a directory", path)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("file bind target %s is a symlink", path)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// The session user controls the home volume and could plant a symlink
	// where this mount's parent goes. Creating a file through it would write
	// somewhere else (possibly the project bind), so refuse.
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir {
		return fmt.Errorf("file bind target %s is under a symlink (%s)", path, real)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	return f.Close()
}
