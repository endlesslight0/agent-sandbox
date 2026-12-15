package initd

import (
	"strings"
	"testing"
)

const goodProxyStatus = `Name:	agent-sandbox
Uid:	65533	65533	65533	65533
Gid:	65533	65533	65533	65533
Groups:	
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
NoNewPrivs:	1
Seccomp:	2
`

func TestCheckUnprivileged(t *testing.T) {
	if err := CheckUnprivileged([]byte(goodProxyStatus), ProxyID); err != nil {
		t.Fatalf("good status refused: %v", err)
	}
	cases := map[string][2]string{
		"NoNewPrivs": {"NoNewPrivs:\t1", "NoNewPrivs:\t0"},
		"Seccomp":    {"Seccomp:\t2", "Seccomp:\t0"},
		"CapEff":     {"CapEff:\t0000000000000000", "CapEff:\t0000000000200000"},
		"CapPrm":     {"CapPrm:\t0000000000000000", "CapPrm:\t0000000000000001"},
		"CapAmb":     {"CapAmb:\t0000000000000000", "CapAmb:\t0000000000000001"},
		"Uid":        {"Uid:\t65533\t65533\t65533\t65533", "Uid:\t65533\t65533\t0\t65533"},
	}
	for key, c := range cases {
		bad := strings.Replace(goodProxyStatus, c[0], c[1], 1)
		if bad == goodProxyStatus {
			t.Fatalf("%s: test fixture did not change", key)
		}
		if err := CheckUnprivileged([]byte(bad), ProxyID); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: err = %v, want a refusal naming it", key, err)
		}
	}
	// A missing field fails closed.
	if err := CheckUnprivileged([]byte(strings.Replace(goodProxyStatus, "NoNewPrivs:\t1\n", "", 1)), ProxyID); err == nil {
		t.Error("missing NoNewPrivs accepted")
	}
}
