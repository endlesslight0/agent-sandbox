package initd

import (
	"strings"
	"testing"
)

const mountinfoFixture = `36 35 98:0 / / rw,noatime shared:1 - ext4 /dev/root rw
37 36 0:22 / /Users/u rw,nosuid,nodev shared:2 - ext4 /dev/vdb rw
38 37 0:23 / /Users/u/src/proj rw,relatime shared:3 - virtiofs asb rw
39 38 0:23 / /Users/u/src/proj/.envrc ro,relatime - virtiofs asb rw
40 37 0:23 / /Users/u/.kube/config ro,relatime - virtiofs asb rw
41 37 0:23 / /Users/u/src/proj/.git ro,relatime - virtiofs asb rw
42 37 0:23 / /Users/u/src/proj/remount-ro-mount rw,relatime,errors=remount-ro - virtiofs asb rw
43 38 0:23 / /Users/u/src/proj/.claude/hooks ro,relatime - virtiofs asb rw
44 38 0:23 / /Users/u/src/proj/.claude/hooks-rw rw,relatime - virtiofs asb rw
`

func TestCheckReadOnlyMounts(t *testing.T) {
	ok := []string{"/Users/u/src/proj/.envrc", "/Users/u/.kube/config", "/Users/u/src/proj/.git"}
	if err := CheckReadOnlyMounts([]byte(mountinfoFixture), ok); err != nil {
		t.Errorf("CheckReadOnlyMounts = %v", err)
	}
	// A writable target, a missing one, and a target whose mount options
	// merely contain "ro" as a substring must all fail closed.
	for name, targets := range map[string][]string{
		"writable":  {"/Users/u/src/proj"},
		"missing":   {"/Users/u/other"},
		"substring": {"/Users/u/src/proj/remount-ro-mount"}, // rw,...,errors=remount-ro
	} {
		if err := CheckReadOnlyMounts([]byte(mountinfoFixture), targets); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := CheckReadOnlyMounts([]byte(mountinfoFixture), []string{"/Users/u/src/proj/.envrc", "/Users/u/src/proj"}); err == nil || !strings.Contains(err.Error(), "/Users/u/src/proj") {
		t.Errorf("mixed targets: %v", err)
	}
}

// A read-write file's shared parent directory must be gone before any
// session starts; still mounted, its siblings would be reachable.
func TestCheckDetached(t *testing.T) {
	if err := CheckDetached([]byte(mountinfoFixture), []string{"/run/asb-shares/0"}); err != nil {
		t.Errorf("CheckDetached = %v", err)
	}
	if err := CheckDetached([]byte(mountinfoFixture), []string{"/Users/u/src/proj"}); err == nil {
		t.Error("a mounted target passed")
	}
	// A malformed line that still names the target counts as mounted.
	const malformed = "2 0 8:1 / /short\n"
	if err := CheckDetached([]byte(malformed), []string{"/short"}); err == nil {
		t.Error("a malformed mountinfo line naming the target passed as detached")
	}
}

func TestCheckMountPoints(t *testing.T) {
	if err := CheckMountPoints([]byte(mountinfoFixture), []string{"/Users/u/src/proj", "/Users/u/src/proj/remount-ro-mount"}); err != nil {
		t.Errorf("CheckMountPoints = %v", err)
	}
	if err := CheckMountPoints([]byte(mountinfoFixture), []string{"/Users/u/other"}); err == nil || !strings.Contains(err.Error(), "/Users/u/other") {
		t.Errorf("missing mount point = %v, want error", err)
	}
}

// All three predicates share the mountinfo parser: octal-escaped mount
// points are decoded, while a malformed line without mount options is not a
// valid mount point for the read-only/mount-point checks and counts as
// mounted for CheckDetached (all fail closed).
func TestMountinfoSharedParserEscapesAndMalformedLines(t *testing.T) {
	const escaped = "1 0 8:1 / /tmp/a\\040b ro,relatime - ext4 /dev/x rw\n" +
		"2 0 8:1 / /short\n" +
		"3 0 8:1 / /rwmode rw,relatime - ext4 /dev/x rw\n"
	space := "/tmp/a b"
	if err := CheckReadOnlyMounts([]byte(escaped), []string{space}); err != nil {
		t.Errorf("escaped read-only mount = %v", err)
	}
	if err := CheckMountPoints([]byte(escaped), []string{space}); err != nil {
		t.Errorf("escaped mount point = %v", err)
	}
	if err := CheckMountPoints([]byte(escaped), []string{"/short"}); err == nil {
		t.Error("malformed line without options treated as a mount point")
	}
	if err := CheckReadOnlyMounts([]byte(escaped), []string{"/short"}); err == nil {
		t.Error("malformed line treated as read-only")
	}
	if err := CheckDetached([]byte(escaped), []string{space}); err == nil || !strings.Contains(err.Error(), space) {
		t.Errorf("detached escaped target = %v, want mounted error", err)
	}
	if err := CheckDetached([]byte(escaped), []string{"/short"}); err == nil || !strings.Contains(err.Error(), "/short") {
		t.Errorf("detached malformed target = %v, want mounted error", err)
	}
	if err := CheckDetached([]byte(escaped), []string{"/rwmode"}); err == nil || !strings.Contains(err.Error(), "/rwmode") {
		t.Errorf("detached rw target = %v, want mounted error", err)
	}
	if err := CheckDetached([]byte(escaped), []string{"/missing"}); err != nil {
		t.Errorf("missing detached target = %v, want nil", err)
	}
}

// Bind owns its SRC:DST encoding: a colon in either field cannot round-trip,
// and ParseBindFrom delegates to Validate instead of duplicating its checks.
func TestBindValidateAndParse(t *testing.T) {
	for name, b := range map[string]Bind{
		"colon in src": {Src: "/a:b", Dst: "/x"},
		"colon in dst": {Src: "/a", Dst: "/x:y"},
		"empty src":    {Dst: "/x"},
		"relative":     {Src: "a", Dst: "/x"},
	} {
		if err := b.Validate("ro-bind-from"); err == nil {
			t.Errorf("%s: Validate accepted %+v", name, b)
		}
	}
	good := Bind{Src: "/a", Dst: "/x"}
	if err := good.Validate("ro-bind-from"); err != nil {
		t.Errorf("Validate(%+v) = %v", good, err)
	}
	if got := good.String(); got != "/a:/x" {
		t.Errorf("String = %q, want /a:/x", got)
	}
	if b, err := ParseBindFrom("ro-bind-from", good.String()); err != nil || b != good {
		t.Errorf("ParseBindFrom round trip = %+v, %v; want %+v", b, err, good)
	}
	if b, err := ParseBindFrom("bind-from", good.String()); err != nil || b != good {
		t.Errorf("ParseBindFrom(bind-from) = %+v, %v; want %+v", b, err, good)
	}
	if _, err := ParseBindFrom("ro-bind-from", "/a:/x:/b"); err == nil || !strings.Contains(err.Error(), ":") {
		t.Errorf("extra colon = %v, want refusal", err)
	}
	for _, bad := range []string{"/a", ":/x", "/a:", "a:/x"} {
		if _, err := ParseBindFrom("bind-from", bad); err == nil {
			t.Errorf("ParseBindFrom(%q) accepted", bad)
		}
	}
}

// Runtime read-only directory mount targets (Apple directory overlays such
// as .claude/hooks) must still be mounted read-only after _init applies its
// locks and binds; missing or writable targets fail closed.
func TestCheckRuntimeReadOnlyDirectoryMounts(t *testing.T) {
	if err := CheckReadOnlyMounts([]byte(mountinfoFixture), []string{"/Users/u/src/proj/.claude/hooks"}); err != nil {
		t.Errorf("present read-only runtime directory rejected: %v", err)
	}
	for name, target := range map[string]string{
		"missing":   "/Users/u/src/proj/.claude/other",
		"writable":  "/Users/u/src/proj/.claude/hooks-rw",
		"substring": "/Users/u/src/proj/remount-ro-mount",
	} {
		if err := CheckReadOnlyMounts([]byte(mountinfoFixture), []string{target}); err == nil {
			t.Errorf("%s runtime directory target %s accepted", name, target)
		}
	}
}
