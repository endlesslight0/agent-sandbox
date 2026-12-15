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

// Both verifiers share the status parser/field accessor while keeping their
// distinct required fields and identity rules; malformed or missing fields
// fail closed in both.
func TestProcStatusVerifierTable(t *testing.T) {
	cases := []struct {
		name       string
		session    []byte
		sessionUID int
		sessionGID int
		sessionErr string
		proxy      []byte
		proxyUID   int
		proxyErr   string
	}{
		{
			name: "good", session: []byte(goodSessionStatus), sessionUID: 502, sessionGID: 20,
			proxy: []byte(goodProxyStatus), proxyUID: ProxyID,
		},
		{
			name:    "missing NoNewPrivs",
			session: []byte(strings.Replace(goodSessionStatus, "NoNewPrivs:\t1\n", "", 1)), sessionUID: 502, sessionGID: 20,
			sessionErr: "NoNewPrivs",
			proxy:      []byte(strings.Replace(goodProxyStatus, "NoNewPrivs:\t1\n", "", 1)), proxyUID: ProxyID,
			proxyErr: "NoNewPrivs",
		},
		{
			name:    "NoNewPrivs off",
			session: []byte(strings.Replace(goodSessionStatus, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1)), sessionUID: 502, sessionGID: 20,
			sessionErr: "NoNewPrivs",
			proxy:      []byte(strings.Replace(goodProxyStatus, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1)), proxyUID: ProxyID,
			proxyErr: "NoNewPrivs",
		},
		{
			name:    "seccomp off",
			session: []byte(strings.Replace(goodSessionStatus, "Seccomp:\t2", "Seccomp:\t0", 1)), sessionUID: 502, sessionGID: 20,
			sessionErr: "seccomp",
			proxy:      []byte(strings.Replace(goodProxyStatus, "Seccomp:\t2", "Seccomp:\t0", 1)), proxyUID: ProxyID,
			proxyErr: "Seccomp",
		},
		{
			name:    "capability present",
			session: []byte(strings.Replace(goodSessionStatus, "CapEff:\t0000000000000000", "CapEff:\t0000000000000002", 1)), sessionUID: 502, sessionGID: 20,
			sessionErr: "CapEff",
			proxy:      []byte(strings.Replace(goodProxyStatus, "CapEff:\t0000000000000000", "CapEff:\t0000000000000002", 1)), proxyUID: ProxyID,
			proxyErr: "CapEff",
		},
		{
			name:    "missing Uid",
			session: []byte(strings.Replace(goodSessionStatus, "Uid:\t502\t502\t502\t502\n", "", 1)), sessionUID: 502, sessionGID: 20,
			sessionErr: "Uid",
			proxy:      []byte(strings.Replace(goodProxyStatus, "Uid:\t65533\t65533\t65533\t65533\n", "", 1)), proxyUID: ProxyID,
			proxyErr: "Uid",
		},
		{
			name:    "uid mismatch",
			session: []byte(strings.Replace(goodSessionStatus, "Uid:\t502\t502\t502\t502", "Uid:\t502\t502\t0\t502", 1)), sessionUID: 502, sessionGID: 20,
			sessionErr: "uid field",
			proxy:      []byte(strings.Replace(goodProxyStatus, "Uid:\t65533\t65533\t65533\t65533", "Uid:\t65533\t65533\t0\t65533", 1)), proxyUID: ProxyID,
			proxyErr: "Uid",
		},
		{
			name:    "session only: Gid missing",
			session: []byte(strings.Replace(goodSessionStatus, "Gid:\t20\t20\t20\t20\n", "", 1)), sessionUID: 502, sessionGID: 20,
			sessionErr: "Gid",
			proxy:      []byte(goodProxyStatus), proxyUID: ProxyID,
		},
		{
			name:    "session only: Groups missing",
			session: []byte(strings.Replace(goodSessionStatus, "Groups:\t20\n", "", 1)), sessionUID: 502, sessionGID: 20,
			sessionErr: "Groups",
			proxy:      []byte(goodProxyStatus), proxyUID: ProxyID,
		},
		{
			name:    "session only: requested gid 0",
			session: []byte(goodSessionStatus), sessionUID: 502, sessionGID: 0,
			sessionErr: "gid",
			proxy:      []byte(goodProxyStatus), proxyUID: ProxyID,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serr := CheckSessionStatus(tc.session, tc.sessionUID, tc.sessionGID)
			perr := CheckUnprivileged(tc.proxy, tc.proxyUID)
			for _, check := range []struct {
				who  string
				err  error
				want string
			}{
				{"session", serr, tc.sessionErr},
				{"proxy", perr, tc.proxyErr},
			} {
				switch {
				case check.want == "" && check.err != nil:
					t.Errorf("%s verifier refused good status: %v", check.who, check.err)
				case check.want != "" && (check.err == nil || !strings.Contains(check.err.Error(), check.want)):
					t.Errorf("%s verifier error = %v, want containing %q", check.who, check.err, check.want)
				}
			}
		})
	}
}
