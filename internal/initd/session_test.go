package initd

import (
	"strings"
	"testing"
)

const goodSessionStatus = `Name:	bash
Uid:	502	502	502	502
Gid:	20	20	20	20
Groups:	20
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	00000000000007ff
CapAmb:	0000000000000000
NoNewPrivs:	1
Seccomp:	2
Seccomp_filters:	1
`

func TestCheckSessionStatus(t *testing.T) {
	if err := CheckSessionStatus([]byte(goodSessionStatus), 502, 20); err != nil {
		t.Errorf("good status: %v", err)
	}
	// No supplementary groups is also an empty Groups line.
	emptyGroups := strings.Replace(goodSessionStatus, "Groups:\t20\n", "Groups:\t\n", 1)
	if err := CheckSessionStatus([]byte(emptyGroups), 502, 20); err != nil {
		t.Errorf("empty Groups line: %v", err)
	}
	// A status with no requested identity cannot pass either.
	if err := CheckSessionStatus([]byte(strings.Replace(goodSessionStatus, "Uid:\t502\t502\t502\t502", "Uid:\t0\t0\t0\t0", 1)), 0, 20); err == nil {
		t.Error("root session uid accepted")
	}
	if err := CheckSessionStatus([]byte(goodSessionStatus), 502, 0); err == nil {
		t.Error("requested gid 0 accepted")
	}
	if err := CheckSessionStatus([]byte(goodSessionStatus), 502, 21); err == nil {
		t.Error("mismatched requested gid accepted")
	}
	// A process that actually started with gid 0 is rejected even if the
	// requested gid was non-zero, and vice versa.
	gidZero := strings.Replace(goodSessionStatus, "Gid:\t20\t20\t20\t20", "Gid:\t0\t0\t0\t0", 1)
	if err := CheckSessionStatus([]byte(gidZero), 502, 20); err == nil {
		t.Error("actual gid 0 accepted for requested gid 20")
	}
	if err := CheckSessionStatus([]byte(gidZero), 502, 0); err == nil {
		t.Error("requested and actual gid 0 accepted")
	}

	cases := map[string]string{
		"root uid":        strings.Replace(goodSessionStatus, "Uid:\t502\t502\t502\t502", "Uid:\t0\t0\t0\t0", 1),
		"effective uid":   strings.Replace(goodSessionStatus, "Uid:\t502\t502", "Uid:\t502\t0", 1),
		"saved uid":       strings.Replace(goodSessionStatus, "Uid:\t502\t502\t502", "Uid:\t502\t502\t0", 1),
		"fs uid":          strings.Replace(goodSessionStatus, "Uid:\t502\t502\t502\t502", "Uid:\t502\t502\t502\t0", 1),
		"wrong uid":       strings.Replace(goodSessionStatus, "Uid:\t502\t502\t502\t502", "Uid:\t503\t503\t503\t503", 1),
		"uid short":       strings.Replace(goodSessionStatus, "Uid:\t502\t502\t502\t502", "Uid:\t502\t502\t502", 1),
		"uid missing":     strings.Replace(goodSessionStatus, "Uid:\t502\t502\t502\t502\n", "", 1),
		"uid line broken": strings.Replace(goodSessionStatus, "Uid:\t502\t502\t502\t502", "Uid\t502", 1),
		"gid mismatch":    strings.Replace(goodSessionStatus, "Gid:\t20\t20\t20\t20", "Gid:\t20\t20\t0\t20", 1),
		"gid short":       strings.Replace(goodSessionStatus, "Gid:\t20\t20\t20\t20", "Gid:\t20\t20", 1),
		"gid missing":     strings.Replace(goodSessionStatus, "Gid:\t20\t20\t20\t20\n", "", 1),
		"groups extra":    strings.Replace(goodSessionStatus, "Groups:\t20", "Groups:\t0", 1),
		"groups missing":  strings.Replace(goodSessionStatus, "Groups:\t20\n", "", 1),
		"inheritable cap": strings.Replace(goodSessionStatus, "CapInh:\t0000000000000000", "CapInh:\t0000000000000001", 1),
		"permitted cap":   strings.Replace(goodSessionStatus, "CapPrm:\t0000000000000000", "CapPrm:\t0000000000000001", 1),
		"effective cap":   strings.Replace(goodSessionStatus, "CapEff:\t0000000000000000", "CapEff:\t0000000000000002", 1),
		"ambient cap":     strings.Replace(goodSessionStatus, "CapAmb:\t0000000000000000", "CapAmb:\t0000000000000004", 1),
		"nnp off":         strings.Replace(goodSessionStatus, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1),
		"nnp missing":     strings.Replace(goodSessionStatus, "NoNewPrivs:\t1\n", "", 1),
		"seccomp off":     strings.Replace(goodSessionStatus, "Seccomp:\t2", "Seccomp:\t0", 1),
		"seccomp strict":  strings.Replace(goodSessionStatus, "Seccomp:\t2", "Seccomp:\t1", 1),
		"seccomp missing": strings.Replace(goodSessionStatus, "Seccomp:\t2\n", "", 1),
	}
	for name, status := range cases {
		if err := CheckSessionStatus([]byte(status), 502, 20); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The wrapper's pre-start gid check is the shim's: a gid it accepts is one
// CheckSessionStatus accepts, and gid 0 or below is refused by both.
func TestCheckSessionGID(t *testing.T) {
	for _, gid := range []int{-1, 0} {
		if err := CheckSessionGID(gid); err == nil {
			t.Errorf("CheckSessionGID(%d) accepted", gid)
		}
	}
	if err := CheckSessionGID(20); err != nil {
		t.Errorf("CheckSessionGID(20) = %v", err)
	}
	if err := CheckSessionStatus([]byte(goodSessionStatus), 502, 20); err != nil {
		t.Errorf("CheckSessionStatus with an accepted gid = %v", err)
	}
}
