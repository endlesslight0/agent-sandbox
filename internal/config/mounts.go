package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// guestPathAlias normalizes known guest path aliases before reserved-path
// checks. On the Linux images /var/run is a symlink to /run, so a mount at
// /var/run/asb shadows /run/asb/ready just as /run/asb does.
func guestPathAlias(p string) string {
	p = filepath.Clean(p)
	if p == "/var/run" {
		return "/run"
	}
	if rest, ok := strings.CutPrefix(p, "/var/run/"); ok {
		return "/run/" + rest
	}
	return p
}

// checkReserved refuses a dst on, under or above a reserved path of goos.
func checkReserved(goos, dst string) error {
	rs := reservedDsts
	if goos == "darwin" {
		rs = append(slices.Clone(rs), appleReservedDsts...)
	}
	dst = guestPathAlias(dst)
	// Overlap, not Within: a mount on a parent such as /run or /usr/local/bin
	// shadows the reserved path too (a host dir on /run could hold a stale
	// /run/asb/ready that lets a session start before the network rules).
	for _, r := range rs {
		if fspath.Overlap(dst, guestPathAlias(r)) {
			return fmt.Errorf("%s is reserved by agent-sandbox", r)
		}
	}
	return nil
}

// checkMountPathChars refuses characters the engine's mount syntax cannot
// express after expansion/resolution. On macOS '=' is also refused because
// Apple container's --mount parser would split or misread it (lowering keeps
// the same fail-closed check).
func checkMountPathChars(p string) error {
	bad := fspath.MountPathBadChars(p, hostOS())
	if strings.ContainsAny(bad, ":,") {
		return fmt.Errorf("%q: ':' and ',' are not allowed in mount paths", p)
	}
	if bad != "" {
		return fmt.Errorf("%q: '=' is not allowed in mount paths on macOS (Apple container's --mount syntax cannot express it)", p)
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
		if err := checkMountPathChars(p); err != nil {
			return Mount{}, err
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
	if err := checkMountPathChars(real); err != nil {
		return Mount{}, err
	}
	if err := checkSrc(real, !m.RO, env); err != nil {
		return Mount{}, fmt.Errorf("src %q (resolves to %s): %w", m.Src, real, err)
	}
	if !m.RO && hostOS() == "darwin" {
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
	if err := checkMountPathChars(dst); err != nil {
		return Mount{}, err
	}
	// dst is a guest path: validate a canonicalized copy so host on-disk
	// case or firmlink aliases cannot bypass reserved/protected checks, but
	// return the clean expanded destination unchanged (the guest filesystem
	// is case-sensitive).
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
	if hostOS() == "darwin" && fspath.IsVolAlias(real) {
		return errors.New("/.vol paths alias another file, which cannot be checked against the protected paths")
	}
	real = fspath.Canonical(real)
	home := fspath.Canonical(fspath.Real(env.Home))
	if real == "/" || real == home {
		return errors.New("mounting / or $HOME is not allowed")
	}
	if fspath.Within(home, real) {
		return fmt.Errorf("it contains $HOME (%s), which is protected", home)
	}
	if hostOS() == "darwin" {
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
		protected := fspath.Canonical(fspath.Real(d))
		if fspath.Within(real, protected) {
			return fmt.Errorf("%s is protected", d)
		}
		if fspath.Within(protected, real) {
			return fmt.Errorf("it contains %s, which is protected", d)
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
		// Every component below $HOME counts, not only the first: a
		// dot-directory such as ~/notes/.hidden or ~/src/x/.aws is as
		// sensitive as ~/.aws. This is stricter than earlier releases on
		// every host (README, spec 3.1).
		if rel, ok := relHome(home, real); ok {
			for _, comp := range strings.Split(rel, string(filepath.Separator)) {
				if strings.HasPrefix(comp, ".") {
					return errors.New("read-write mounts of dotfiles or anything inside dot-directories under $HOME are not allowed")
				}
			}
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

// CheckShare exposes the share-directory validation for the Apple lowering
// path, which re-checks the directory it is about to share.
func CheckShare(dir string, env Env) error { return checkShare(dir, env) }

// checkShare decides whether dir may be shared read-write with an Apple
// container VM for a read-write file mount (security-critical): it must pass
// as a read-write directory mount, and it must not contain $HOME or any
// protected path either, since the VM sees the whole folder.
func checkShare(dir string, env Env) error {
	dir = fspath.Canonical(dir)
	// checkSrc already refuses a directory containing $HOME or any protected
	// path (canonicalized, including symlink and firmlink aliases).
	if err := checkSrc(dir, true, env); err != nil {
		return err
	}
	return nil
}

// relHome returns real relative to home when real lies below home.
func relHome(home, real string) (string, bool) {
	rel, err := filepath.Rel(home, real)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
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
	if hostOS() == "darwin" {
		// Keychains, cookies and Apple container's volume images (under
		// Library/Application Support/com.apple.container), and the whole
		// $TMPDIR subtree even when XDG_RUNTIME_DIR points elsewhere.
		denied = append(denied, filepath.Join(env.Home, "Library"), os.TempDir())
		// The volfs alias tree reaches every file invisibly to the other
		// protected-path spellings.
		denied = append(denied, "/.vol")
	}
	return denied
}

func checkDst(dst string, env Env) error {
	raw := filepath.Clean(dst)
	dst = fspath.Canonical(dst)
	home := fspath.Canonical(fspath.Real(env.Home))
	rawHome := fspath.Canonical(filepath.Clean(env.Home))
	if dst == "/" || dst == home || dst == rawHome {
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
	return checkDstReserved(hostOS(), raw, dst)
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
