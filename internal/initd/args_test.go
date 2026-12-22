package initd

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// Every _init flag reaches Options, the binds decoded by ParseBindFrom.
func TestParseArgs(t *testing.T) {
	got, err := ParseArgs([]string{
		"--network=allowlist", "--net-profile=vmnet", "--idle=10m", "--uid=501",
		"--allow-cidr=10.0.0.0/8", "--allow-domain=example.com", "--host-addr=192.168.1.2/24",
		"--ro-bind-from=/run/asb-files/0:/p/.envrc",
		"--ro-bind-from=/run/asb-files/1:/p/.mcp.json",
		"--bind-from=/run/asb-shares/0/f:/h/f", "--detach=/run/asb-shares/0",
		"--lock-ancestor=/p", "--ro-runtime=/p/.git", "--ro-runtime=/p/.envrc",
		"--hostname=asb-x", "--vmnet-gateway=192.168.64.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := Options{
		Network: "allowlist", Profile: "vmnet", Idle: 10 * time.Minute, UID: 501,
		AllowCIDRs: []string{"10.0.0.0/8"}, AllowDomains: []string{"example.com"}, HostAddrs: []string{"192.168.1.2/24"},
		RoBindFrom:    []Bind{{Src: "/run/asb-files/0", Dst: "/p/.envrc"}, {Src: "/run/asb-files/1", Dst: "/p/.mcp.json"}},
		BindFrom:      []Bind{{Src: "/run/asb-shares/0/f", Dst: "/h/f"}},
		Detach:        []string{"/run/asb-shares/0"},
		LockAncestors: []string{"/p"}, RoRuntime: []string{"/p/.git", "/p/.envrc"},
		Hostname: "asb-x", VmnetGateway: "192.168.64.1",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ParseArgs (-want +got):\n%s", diff)
	}
}

func TestParseArgsRefuses(t *testing.T) {
	for _, args := range [][]string{
		{"--ro-bind=/p/.git"},
		{"--ro-bind-from=/a:/x:/b"},
		{"--bind-from=/a"},
		{"--ro-bind-from=relative:/x"},
		{"--idle=bogus"},
		{"--uid=x"},
		{"--bogus=1"},
		{"positional"},
	} {
		if _, err := ParseArgs(args); err == nil {
			t.Errorf("ParseArgs(%q) accepted", args)
		}
	}
}

// The profile that decides the exit marker is found even when another flag
// does not parse, before or after it.
func TestArgsProfile(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--idle=bogus", "--net-profile=vmnet"}, "vmnet"},
		{[]string{"--bogus", "x", "--net-profile", "vmnet", "--uid=x"}, "vmnet"},
		{[]string{"--net-profile=pasta", "--net-profile=vmnet"}, "vmnet"},
		{[]string{"--idle=bogus"}, ""},
	} {
		if got := argsProfile(tc.args); got != tc.want {
			t.Errorf("argsProfile(%q) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

// finish writes the exit marker on the vmnet profile only; podman reports
// the exit status itself, so Linux logs stay unchanged.
func TestFinish(t *testing.T) {
	for _, tc := range []struct {
		profile string
		code    int
		want    string
	}{
		{"vmnet", 3, FormatExit(3) + "\n"},
		{"pasta", 3, ""},
		{"", 3, ""},
	} {
		var log strings.Builder
		if got := finish(tc.profile, tc.code, &log); got != tc.code || log.String() != tc.want {
			t.Errorf("finish(%q, %d) = %d, log %q; want %d, %q", tc.profile, tc.code, got, log.String(), tc.code, tc.want)
		}
	}
}

// An argument error is logged as _init output and finished like any exit:
// with the marker on the vmnet profile only.
func TestMainArgsErrorUsesExitMarker(t *testing.T) {
	var log strings.Builder
	if code := MainArgs([]string{"--idle=bogus", "--net-profile=vmnet"}, &log); code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	lines := strings.Split(strings.TrimSuffix(log.String(), "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "agent-sandbox _init: ") || lines[1] != FormatExit(1) {
		t.Errorf("log = %q, want the error and then the exit marker", log.String())
	}
	log.Reset()
	if code := MainArgs([]string{"--idle=bogus"}, &log); code != 1 || strings.Contains(log.String(), ExitMarker) {
		t.Errorf("off the vmnet profile: exit %d, log %q; want 1 without a marker", code, log.String())
	}
	log.Reset()
	if code := MainArgs([]string{"--help"}, &log); code != 0 || !strings.Contains(log.String(), "--ro-bind-from SRC:DST") {
		t.Errorf("--help: exit %d, log %q", code, log.String())
	}
}
