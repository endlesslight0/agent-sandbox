package initd

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// mountinfoEntry is one parsed mount point. valid is false for a malformed
// line that has a mount point but no mount-options field.
type mountinfoEntry struct {
	ro    bool
	valid bool
}

// parseMountinfo parses /proc/self/mountinfo into mountPoint -> entry. A line
// with at least the mount-point field is retained even when the mount-options
// field is missing (valid=false), so no predicate mistakes a malformed line for
// an absent one: the read-only and mount-point checks treat it as not a valid
// mount point, and CheckDetached treats it as mounted (all fail closed).
func parseMountinfo(data []byte) map[string]mountinfoEntry {
	mounted := map[string]mountinfoEntry{}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		mountPoint := unescapeMountinfo(f[4])
		if len(f) < 6 {
			mounted[mountPoint] = mountinfoEntry{}
			continue
		}
		mounted[mountPoint] = mountinfoEntry{
			ro:    slices.Contains(strings.Split(f[5], ","), "ro"),
			valid: true,
		}
	}
	return mounted
}

// CheckReadOnlyMounts verifies that every target is a mount point with the
// "ro" option in /proc/self/mountinfo. The Apple container runtime applies
// read-only directory mounts and native --read-only-path files (which silently
// skip missing paths), and _init applies its staged --ro-bind-from binds; any
// failure must stop startup before /run/asb/ready exists: a writable .envrc
// or .git would silently undo the deny-list (spec 4.2, 5.2).
func CheckReadOnlyMounts(mountinfo []byte, targets []string) error {
	mounted := parseMountinfo(mountinfo)
	for _, t := range targets {
		e, ok := mounted[t]
		if !ok || !e.valid {
			return fmt.Errorf("%s is not a mount point; refusing to run with it writable", t)
		}
		if !e.ro {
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
		if e, ok := mounted[t]; !ok || !e.valid {
			return fmt.Errorf("%s is not a mount point; refusing to run with its parent renameable", t)
		}
	}
	return nil
}

// CheckDetached verifies that no target is still a mount point. A read-write
// file's shared parent directory must be gone before the ready file exists:
// mounted, it would expose the file's siblings to sessions. A malformed line
// that names the target counts as mounted (fail closed).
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

// Bind is one parsed --ro-bind-from or --bind-from source/destination pair.
type Bind struct {
	Src string
	Dst string
}

// String renders the CLI flag value "SRC:DST".
func (b Bind) String() string { return b.Src + ":" + b.Dst }

// Validate requires absolute non-empty paths without ':'. The CLI encodes a
// Bind as SRC:DST, split at the first colon, so a colon in either field cannot
// round-trip and would bind a different pair. Nothing expands "~", so a typo
// cannot silently bind a relative path.
func (b Bind) Validate(flag string) error {
	if b.Src == "" || b.Dst == "" {
		return fmt.Errorf("--%s %q: empty path", flag, b.String())
	}
	if strings.Contains(b.Src, ":") || strings.Contains(b.Dst, ":") {
		return fmt.Errorf("--%s %q: SRC:DST cannot express ':' in a path", flag, b.String())
	}
	if !filepath.IsAbs(b.Src) || !filepath.IsAbs(b.Dst) {
		return fmt.Errorf("--%s %q: both paths must be absolute", flag, b.String())
	}
	return nil
}

// ParseBindFrom parses a --ro-bind-from or --bind-from CLI flag value and
// validates it; this is the only place the SRC:DST encoding is decoded.
func ParseBindFrom(flag, s string) (Bind, error) {
	src, dst, ok := strings.Cut(s, ":")
	if !ok {
		return Bind{}, fmt.Errorf("--%s %q: want SRC:DST", flag, s)
	}
	b := Bind{Src: src, Dst: dst}
	if err := b.Validate(flag); err != nil {
		return Bind{}, err
	}
	return b, nil
}
