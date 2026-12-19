package initd

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("%s mismatch (-want +got):\n%s", path, diff)
	}
}

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func TestRestrictedRulesGolden(t *testing.T) {
	rules, err := RestrictedRules(NetInputs{
		Resolvers: addrs("169.254.1.1", "192.168.18.1", "169.254.1.1"),
		OnLink: mustPrefixes(
			"192.168.18.0/24",      // covered by 192.168.0.0/16
			"203.0.113.0/24",       // public IPv4 LAN
			"2001:db8:1:2::/64",    // global IPv6 LAN
			"2001:db8:1:2::abc/64", // same, unmasked
			"fc00:f853:ccd:e793::/64",
			"fe80::/64",
		),
		AllowCIDRs: mustPrefixes("10.0.0.5/32", "192.168.1.0/24", "fd00::1/128"),
		HostAddrs: mustPrefixes(
			"198.51.100.7/24",      // second NIC, public: its /24 (and so the address)
			"203.0.113.9/24",       // the copied interface: already on-link
			"2001:db8:9::5/64",     // public IPv6 on another NIC
			"8.8.8.8/4",            // too wide to reject whole: the address only
			"192.168.5.5/24",       // private: already rejected
			"::ffff:100.1.2.3/120", // IPv4-mapped: 100.1.2.0/24
		),
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "restricted", Render(rules))
}

func TestRestrictedRulesNeedsPastaResolver(t *testing.T) {
	if _, err := RestrictedRules(NetInputs{Resolvers: addrs("192.168.18.1", "fe80::1")}); err == nil {
		t.Error("rules built without a link-local IPv4 resolver")
	}
}

func TestParseResolvConf(t *testing.T) {
	got := ParseResolvConf([]byte("# podman\nsearch lan\nnameserver 169.254.1.1\nnameserver 192.168.18.1\nnameserver fe80::1%eth0\nnameserver bogus\noptions edns0\n"))
	want := addrs("169.254.1.1", "192.168.18.1", "fe80::1")
	if diff := cmp.Diff(want, got, cmp.Comparer(func(a, b netip.Addr) bool { return a == b })); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestNormalize(t *testing.T) {
	if got := normalize(netip.MustParsePrefix("::ffff:192.168.1.7/120")); got != netip.MustParsePrefix("192.168.1.0/24") {
		t.Errorf("4in6 = %v", got)
	}
}

func TestPrefixMask(t *testing.T) {
	for _, tt := range []struct {
		bits, n int
		want    []byte
	}{
		{8, 4, []byte{0xff, 0, 0, 0}},
		{12, 4, []byte{0xff, 0xf0, 0, 0}},
		{10, 4, []byte{0xff, 0xc0, 0, 0}},
		{32, 4, []byte{0xff, 0xff, 0xff, 0xff}},
		{7, 16, append([]byte{0xfe}, make([]byte, 15)...)},
	} {
		if got := prefixMask(tt.bits, tt.n); !cmp.Equal(got, tt.want) {
			t.Errorf("prefixMask(%d, %d) = %x, want %x", tt.bits, tt.n, got, tt.want)
		}
	}
}

func TestAllowlistRulesGolden(t *testing.T) {
	rules, err := AllowlistRules(NetInputs{
		Resolvers:  addrs("169.254.1.1"),
		OnLink:     mustPrefixes("203.0.113.0/24"),
		AllowCIDRs: mustPrefixes("10.0.0.5/32"),
	}, 65533)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "allowlist", Render(rules))
}

// vmnet: the resolver is the gateway (the Mac) at 192.168.64.1. Other
// resolvers podman/macOS may list (the LAN router) are not accepted.
func TestRestrictedRulesVMNetDNS(t *testing.T) {
	in := NetInputs{
		Profile:   "vmnet",
		Gateway:   netip.MustParseAddr("192.168.64.1"),
		Resolvers: addrs("192.168.64.1", "192.168.18.1", "192.168.64.1"),
		OnLink:    mustPrefixes("192.168.64.0/24", "2001:db8:1:2::/64"),
	}
	rules, err := RestrictedRules(in)
	if err != nil {
		t.Fatal(err)
	}
	gateway := netip.MustParsePrefix("192.168.64.1/32")
	var dns []Rule
	for _, r := range rules {
		if r.DPort == 53 {
			dns = append(dns, r)
		}
	}
	if len(dns) != 2 {
		t.Fatalf("DNS rules = %v, want udp/tcp 53 to the gateway only", dns)
	}
	for _, r := range dns {
		if r.Dst != gateway {
			t.Errorf("DNS rule destination = %v, want %v", r.Dst, gateway)
		}
	}
	in.Resolvers = addrs("192.168.18.1")
	if _, err := RestrictedRules(in); err == nil {
		t.Error("vmnet accepted without the gateway resolver")
	}
	in.Profile = "wide"
	if _, err := RestrictedRules(in); err == nil {
		t.Error("unknown profile accepted")
	}
}

func vmnetInputs() NetInputs {
	return NetInputs{
		Profile:   "vmnet",
		Gateway:   netip.MustParseAddr("192.168.64.1"),
		Resolvers: addrs("192.168.64.1"),
		OnLink: mustPrefixes(
			"192.168.64.0/24",
			"192.168.18.0/24",
			"2001:db8:1:2::/64",
			"fc00:f853:ccd:e793::/64",
			"fe80::/64",
		),
		AllowCIDRs: mustPrefixes("10.0.0.5/32", "fd00::1/128"),
		HostAddrs: mustPrefixes(
			"192.168.18.5/24",
			"192.168.64.1/24",
			"2001:db8:1:2::1/64",
			"fd4d:180f:bd57:13f1::1/64",
		),
	}
}

func TestRestrictedRulesGoldenVMNet(t *testing.T) {
	rules, err := RestrictedRules(vmnetInputs())
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "restricted-vmnet", Render(rules))
}

func TestAllowlistRulesGoldenVMNet(t *testing.T) {
	rules, err := AllowlistRules(vmnetInputs(), 65533)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "allowlist-vmnet", Render(rules))
}

// Each Apple sandbox has its own network, so the DNS forwarder is that
// network's gateway (passed by the host), not a fixed address. The resolver
// must be that gateway; a missing or different gateway fails closed.
func TestRestrictedRulesVMNetOwnNetwork(t *testing.T) {
	in := NetInputs{
		Profile:   "vmnet",
		Gateway:   netip.MustParseAddr("192.168.65.1"),
		Resolvers: addrs("192.168.65.1"),
		OnLink:    mustPrefixes("192.168.65.0/24"),
	}
	rules, err := RestrictedRules(in)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "restricted-vmnet-own-network", Render(rules))
	for name, bad := range map[string]NetInputs{
		"no gateway":           {Profile: "vmnet", Resolvers: addrs("192.168.65.1"), OnLink: in.OnLink},
		"resolver not gateway": {Profile: "vmnet", Gateway: in.Gateway, Resolvers: addrs("192.168.64.1"), OnLink: in.OnLink},
		"ipv6 gateway":         {Profile: "vmnet", Gateway: netip.MustParseAddr("fd00::1"), Resolvers: addrs("fd00::1"), OnLink: in.OnLink},
	} {
		if _, err := RestrictedRules(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The profile is one type with one validity check: Options.Validate and
// dnsForwarders refuse the same values.
func TestNetProfileValid(t *testing.T) {
	for p, want := range map[NetProfile]bool{ProfileDefault: true, ProfilePasta: true, ProfileVmnet: true, "wide": false, "VMNET": false} {
		if got := p.Valid(); got != want {
			t.Errorf("NetProfile(%q).Valid() = %v, want %v", p, got, want)
		}
		o := Options{Network: "restricted", Profile: p, Idle: time.Minute, UID: 1000}
		if p == ProfileVmnet {
			o.VmnetGateway = "192.168.65.1"
		}
		if err := o.Validate(); (err == nil) != want {
			t.Errorf("Options{Profile: %q}.Validate() = %v, want valid=%v", p, err, want)
		}
	}
}
