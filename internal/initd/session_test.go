package initd

import (
	"strings"
	"testing"
)

const goodSessionStatus = `Name:	bash
Uid:	502	502	502	502
Gid:	20	20	20	20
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
	if err := CheckSessionStatus([]byte(goodSessionStatus)); err != nil {
		t.Errorf("good status: %v", err)
	}

	cases := map[string]string{
		"root uid":        "Uid:\t0\t0\t0\t0\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\nNoNewPrivs:\t1\n",
		"permitted cap":   "Uid:\t502\t502\t502\t502\nCapPrm:\t0000000000000001\nCapEff:\t0\nCapAmb:\t0\nNoNewPrivs:\t1\n",
		"effective cap":   "Uid:\t502\t502\t502\t502\nCapPrm:\t0\nCapEff:\t0000000000000002\nCapAmb:\t0\nNoNewPrivs:\t1\n",
		"ambient cap":     "Uid:\t502\t502\t502\t502\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0000000000000004\nNoNewPrivs:\t1\n",
		"nnp off":         "Uid:\t502\t502\t502\t502\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\nNoNewPrivs:\t0\n",
		"nnp missing":     "Uid:\t502\t502\t502\t502\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n",
		"uid missing":     "CapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\nNoNewPrivs:\t1\n",
		"uid line broken": "Uid:\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\nNoNewPrivs:\t1\n",
		"seccomp off":     strings.Replace(goodSessionStatus, "Seccomp:\t2", "Seccomp:\t0", 1),
		"seccomp strict":  strings.Replace(goodSessionStatus, "Seccomp:\t2", "Seccomp:\t1", 1),
		"seccomp missing": strings.Replace(goodSessionStatus, "Seccomp:\t2\n", "", 1),
	}
	for name, status := range cases {
		if err := CheckSessionStatus([]byte(status)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
