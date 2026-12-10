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
		"substring": {"/Users/u/src/proj"}, // rw,relatime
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
}
