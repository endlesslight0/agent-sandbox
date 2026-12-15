package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/worktree"
)

// Security-critical: these rules decide which host paths a project config can
// expose to the agent (spec 3.1).

var deniedSystemDirs = []string{"/etc", "/usr", "/boot", "/proc", "/sys", "/dev", "/run", "/var/run"}

// reservedDsts are container paths agent-sandbox itself mounts or relies on.
var reservedDsts = []string{"/usr/local/bin/agent-sandbox", "/cache", "/run/asb", "/proc", "/sys", "/dev"}

// appleReservedDsts are the guest paths only Apple container sandboxes use:
// the binary's directory, the staged read-only files and the shared parents
// of read-write files. Package applecontainer cannot be imported from here;
// its tests check, through AppleReservedDsts, that its paths are covered.
var appleReservedDsts = []string{"/opt/agent-sandbox/bin", "/run/asb-files", "/run/asb-shares"}

// AppleReservedDsts returns a copy of the Apple-only reserved guest paths.
func AppleReservedDsts() []string { return slices.Clone(appleReservedDsts) }

// checkReserved refuses a dst on, under or above a reserved path of goos.
func checkReserved(goos, dst string) error {
	rs := reservedDsts
	if goos == "darwin" {
		rs = append(slices.Clone(rs), appleReservedDsts...)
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
	if strings.ContainsAny(real, ":,") {
		return Mount{}, fmt.Errorf("%q: ':' and ',' are not allowed in mount paths", real)
	}
	if err := checkSrc(real, !m.RO, env); err != nil {
		return Mount{}, fmt.Errorf("src %q (resolves to %s): %w", m.Src, real, err)
	}
	if !m.RO && runtime.GOOS == "darwin" {
		if fi, err := os.Stat(real); err == nil && !fi.IsDir() {
			dir := filepath.Dir(real)
			if err := checkShare(dir, env); err != nil {
				return Mount{}, fmt.Errorf("src %q: Apple container shares whole directories, so a read-write file mount shares its folder %s with the sandbox's VM, and that folder cannot be shared: %w; move the file into a folder of its own and mount it from there", m.Src, dir, err)
			}
		}
	}
	dst, err := expandHome(m.Dst, env.Home)
	if err != nil {
		return Mount{}, fmt.Errorf("dst %w", err)
	}
	dst = fspath.Canonical(dst)
	if strings.ContainsAny(dst, ":,") {
		return Mount{}, fmt.Errorf("%q: ':' and ',' are not allowed in mount paths", dst)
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
	if runtime.GOOS == "darwin" {
		if real == "/Volumes" {
			return errors.New("/Volumes is protected; mount a volume's directory instead")
		}
		if real == fspath.Canonical(fspath.Real(os.TempDir())) {
			return errors.New("$TMPDIR is protected")
		}
	}
	for _, d := range deniedPaths(env) {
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
	if env.MountPoint != nil {
		if vd := worktree.VolumeDir(real, env.MountPoint); vd != "" && fspath.Overlap(real, fspath.Canonical(vd)) {
			return fmt.Errorf("it overlaps %s, which holds the sandboxes' worktrees", vd)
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

// checkShare decides whether dir may be shared read-write with an Apple
// container VM for a read-write file mount (security-critical): it must pass
// as a read-write directory mount, and it must not contain $HOME or any
// protected path either, since the VM sees the whole folder.
func checkShare(dir string, env Env) error {
	dir = fspath.Canonical(dir)
	if err := checkSrc(dir, true, env); err != nil {
		return err
	}
	contained := append(deniedPaths(env), env.Home)
	for _, d := range contained {
		if filepath.IsAbs(d) && fspath.Within(fspath.Canonical(fspath.Real(d)), dir) {
			return fmt.Errorf("it contains %s", d)
		}
	}
	return nil
}

// deniedPaths are the host paths no mount may reach.
func deniedPaths(env Env) []string {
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
	if runtime.GOOS == "darwin" {
		// Keychains, cookies and Apple container's volume images (under
		// Library/Application Support/com.apple.container), and the whole
		// $TMPDIR subtree even when XDG_RUNTIME_DIR points elsewhere.
		denied = append(denied, filepath.Join(env.Home, "Library"), os.TempDir())
	}
	return denied
}

func checkDst(dst string, env Env) error {
	dst = fspath.Canonical(dst)
	if dst == "/" || dst == fspath.Canonical(fspath.Real(env.Home)) {
		return errors.New("must not replace / or the home volume")
	}
	if env.ProjectRoot != "" && fspath.Within(dst, fspath.Canonical(fspath.Real(env.ProjectRoot))) {
		return errors.New("must not shadow files of the project mount")
	}
	if env.DataDir != "" && fspath.Within(dst, fspath.Canonical(fspath.Real(env.DataDir))) {
		return errors.New("must not shadow the agent-sandbox data dir (worktrees are mounted from there)")
	}
	if worktree.InVolumeDir(dst) {
		return fmt.Errorf("must not shadow a worktree in %s", worktree.VolumeDirName)
	}
	return checkReserved(runtime.GOOS, dst)
}
