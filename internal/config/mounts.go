package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"k8c.io/agent-sandbox/internal/fspath"
)

// Security-critical: these rules decide which host paths a project config can
// expose to the agent (spec 3.1).

var deniedSystemDirs = []string{"/etc", "/usr", "/boot", "/proc", "/sys", "/dev", "/run", "/var/run"}

// reservedDsts are container paths agent-sandbox itself mounts or relies on.
var reservedDsts = []string{"/usr/local/bin/agent-sandbox", "/cache", "/run/asb", "/proc", "/sys", "/dev"}

// appleReservedDsts are the guest paths only Apple container sandboxes use:
// the binary's directory and the staged read-only files. Package
// applecontainer cannot be imported from here; its tests check, through
// AppleReservedDsts, that its paths are covered.
var appleReservedDsts = []string{"/opt/agent-sandbox/bin", "/run/asb-files"}

// AppleReservedDsts returns a copy of the Apple-only reserved guest paths.
func AppleReservedDsts() []string { return slices.Clone(appleReservedDsts) }

// hostOS returns the host platform used for guest-path rules.
func (e Env) hostOS() string {
	if e.HostOS != "" {
		return e.HostOS
	}
	return runtime.GOOS
}

// checkReserved refuses a dst on, under or above a reserved path of goos.
func checkReserved(goos, dst string) error {
	rs := reservedDsts
	if goos == "darwin" {
		rs = append(slices.Clone(rs), AppleReservedDsts()...)
	}
	// Overlap, not Within: a mount on a parent such as /run or /usr/local/bin
	// shadows the reserved path too (a host dir on /run could hold a stale
	// /run/asb/ready that lets a session start before the network rules).
	for _, r := range rs {
		if fspath.Overlap(dst, r) {
			return fmt.Errorf("%s is reserved by agent-sandbox", r)
		}
	}
	return nil
}

// resolveMount validates one mounts entry and returns it with src resolved
// (~ expanded, symlinks resolved) and dst expanded.
func resolveMount(m Mount, env Env) (Mount, error) {
	if m.Src == "" || m.Dst == "" {
		return Mount{}, errors.New("src and dst are required")
	}
	for _, p := range []string{m.Src, m.Dst} {
		if strings.ContainsAny(p, ":,") {
			return Mount{}, fmt.Errorf("%q: ':' and ',' are not allowed in mount paths", p)
		}
	}
	src, err := expandHome(m.Src, env.Home)
	if err != nil {
		return Mount{}, fmt.Errorf("src %w", err)
	}
	real, err := filepath.EvalSymlinks(src)
	if err != nil {
		return Mount{}, fmt.Errorf("src %q: %w", m.Src, err)
	}
	// Canonical resolves the on-disk case and macOS firmlink aliases, so a
	// protected path cannot be reached under another spelling.
	real = fspath.Canonical(real)
	if err := checkSrc(real, !m.RO, env); err != nil {
		return Mount{}, fmt.Errorf("src %q (resolves to %s): %w", m.Src, real, err)
	}
	dst, err := expandHome(m.Dst, env.Home)
	if err != nil {
		return Mount{}, fmt.Errorf("dst %w", err)
	}
	if err := checkDst(dst, env); err != nil {
		return Mount{}, fmt.Errorf("dst %q: %w", m.Dst, err)
	}
	return Mount{Src: real, Dst: dst, RO: m.RO}, nil
}

func expandHome(p, home string) (string, error) {
	switch {
	case p == "~":
		p = home
	case strings.HasPrefix(p, "~/"):
		p = filepath.Join(home, p[2:])
	case strings.HasPrefix(p, "~"):
		return "", fmt.Errorf("%q: only ~ and ~/ are supported", p)
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%q must be absolute or start with ~/", p)
	}
	return filepath.Clean(p), nil
}

func checkSrc(real string, rw bool, env Env) error {
	real = fspath.Canonical(real)
	home := fspath.Canonical(fspath.Real(env.Home))
	if real == "/" || real == home {
		return errors.New("mounting / or $HOME is not allowed")
	}
	denied := append(slices.Clone(deniedSystemDirs),
		env.XDGRuntime,
		filepath.Join(env.Home, ".ssh"),
		filepath.Join(env.Home, ".gnupg"),
		filepath.Join(env.Home, ".config"),
		env.ConfigHome,
		filepath.Join(env.Home, ".local", "share", "containers"),
		filepath.Join(env.DataHome, "containers"),
		env.DataDir,
	)
	for _, d := range denied {
		if !filepath.IsAbs(d) {
			continue
		}
		if fspath.Within(real, fspath.Canonical(fspath.Real(d))) {
			return fmt.Errorf("%s is protected", d)
		}
	}
	for _, d := range []string{env.ProjectRoot, env.DataDir} {
		if !filepath.IsAbs(d) {
			continue
		}
		if fspath.Overlap(real, fspath.Canonical(fspath.Real(d))) {
			return fmt.Errorf("it overlaps %s; the project is mounted already, and mounting its parents or parts separately would bypass the read-only overlays", d)
		}
	}
	if rw {
		rel, err := filepath.Rel(home, real)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, "../") && strings.HasPrefix(rel, ".") {
			return errors.New("read-write mounts of dotfiles or anything inside dot-directories under $HOME are not allowed")
		}
		for _, d := range env.PathDirs {
			if !filepath.IsAbs(d) {
				continue
			}
			if fspath.Overlap(real, fspath.Canonical(fspath.Real(d))) {
				return fmt.Errorf("read-write mount overlaps $PATH directory %s", d)
			}
		}
	}
	return nil
}

func checkDst(dst string, env Env) error {
	raw := filepath.Clean(dst)
	canonical := fspath.Canonical(dst)
	home := fspath.Canonical(fspath.Real(env.Home))
	rawHome := fspath.Canonical(filepath.Clean(env.Home))
	if canonical == "/" || canonical == home || canonical == rawHome {
		return errors.New("must not replace / or the home volume")
	}
	if env.ProjectRoot != "" && fspath.Within(canonical, fspath.Canonical(fspath.Real(env.ProjectRoot))) {
		return errors.New("must not shadow files of the project mount")
	}
	if env.DataDir != "" && fspath.Within(canonical, fspath.Canonical(fspath.Real(env.DataDir))) {
		return errors.New("must not shadow the agent-sandbox data dir (worktrees are mounted from there)")
	}
	if err := checkDstReserved(env.hostOS(), raw, canonical); err != nil {
		return err
	}
	return nil
}

// checkDstReserved checks the reserved guest paths under both the raw
// spelling the guest gets and its host-canonicalized form: the guest's
// filesystem is case-sensitive, so only the raw spelling can actually shadow
// a reserved path, while host case canonicalization can hide it from the
// check.
func checkDstReserved(goos, raw, canonical string) error {
	if err := checkReserved(goos, raw); err != nil {
		return err
	}
	if canonical == raw {
		return nil
	}
	return checkReserved(goos, canonical)
}
