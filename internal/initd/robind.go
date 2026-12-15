package initd

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// parseMountinfo parses /proc/self/mountinfo once into mountPoint -> readOnly.
// Lines without at least the mount point field are ignored fail-closed (a
// missing target is not considered mounted); a line without options is
// mounted but not read-only, so every check stays conservative.
func parseMountinfo(data []byte) map[string]bool {
	mounted := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		mountPoint := unescapeMountinfo(f[4])
		ro := false
		if len(f) >= 6 {
			ro = slices.Contains(strings.Split(f[5], ","), "ro")
		}
		mounted[mountPoint] = ro
	}
	return mounted
}

// CheckReadOnlyMounts verifies that every target is a mount point with the
// "ro" option in /proc/self/mountinfo. _init applies guest-side read-only
// binds (Apple container cannot mount single files from the host), and any
// failure must stop startup before /run/asb/ready exists: a writable
// .envrc or .git would silently undo the deny-list (spec 4.2, 5.2, 12.4).
func CheckReadOnlyMounts(mountinfo []byte, targets []string) error {
	mounted := parseMountinfo(mountinfo)
	for _, t := range targets {
		ro, ok := mounted[t]
		if !ok {
			return fmt.Errorf("%s is not a mount point; refusing to run with it writable", t)
		}
		if !ro {
			return fmt.Errorf("%s is not read-only; refusing to run with it writable", t)
		}
	}
	return nil
}

// CheckMountPoints verifies that every target is a mount point in
// /proc/self/mountinfo, regardless of read-only options. _init uses it to
// verify the ancestor lock binds before writing the ready file.
func CheckMountPoints(mountinfo []byte, targets []string) error {
	mounted := parseMountinfo(mountinfo)
	for _, t := range targets {
		if _, ok := mounted[t]; !ok {
			return fmt.Errorf("%s is not a mount point; refusing to run with its parent renameable", t)
		}
	}
	return nil
}

// CheckDetached verifies that no target is still a mount point. A read-write
// file's shared parent directory must be gone before the ready file exists:
// mounted, it would expose the file's siblings to sessions.
func CheckDetached(mountinfo []byte, targets []string) error {
	mounted := parseMountinfo(mountinfo)
	for _, t := range targets {
		if _, ok := mounted[t]; ok {
			return fmt.Errorf("%s is still mounted; refusing to run with it reachable", t)
		}
	}
	return nil
}

// unescapeMountinfo decodes the octal escapes the kernel uses for space,
// tab, newline and backslash in mount points.
func unescapeMountinfo(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal(s[i+1]) && isOctal(s[i+2]) && isOctal(s[i+3]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(b byte) bool { return b >= '0' && b <= '7' }

// SplitBindFrom splits a --ro-bind-from or --bind-from (flag) value
// "src:dst" and requires both sides to be absolute. Nothing expands "~", so
// a typo cannot silently bind a relative path.
func SplitBindFrom(flag, s string) (src, dst string, err error) {
	src, dst, ok := strings.Cut(s, ":")
	if !ok {
		return "", "", fmt.Errorf("--%s %q: want SRC:DST", flag, s)
	}
	if !filepath.IsAbs(src) || !filepath.IsAbs(dst) {
		return "", "", fmt.Errorf("--%s %q: both paths must be absolute", flag, s)
	}
	if src == "" || dst == "" {
		return "", "", fmt.Errorf("--%s %q: empty path", flag, s)
	}
	return src, dst, nil
}
