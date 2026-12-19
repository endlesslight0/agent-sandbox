package initd

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Security-critical: the network rules (spec 4.4). This file is pure; the
// netlink side is in nftapply.go.

// Verdict is a rule's action.
type Verdict string

const (
	Accept Verdict = "accept"
	// Reject blocks with an ICMP admin-prohibited error, so connect() fails
	// at once. A plain drop would leave agents hanging on every blocked
	// connection until the TCP timeout.
	Reject Verdict = "reject with icmpx admin-prohibited"
)

// Rule is one rule in the output chain of table inet asb. All set fields
// must match.
type Rule struct {
	MatchUID   bool         // match the owning socket's uid (meta skuid)
	UID        uint32       // the uid for MatchUID
	OIF        string       // output interface name
	Family     int          // 4 or 6; implied by Dst when that is set
	Dst        netip.Prefix // destination prefix
	Proto      uint8        // L4 protocol
	DPort      uint16       // destination port (needs Proto tcp or udp)
	ICMPv6Type uint8        // ICMPv6 type (needs Proto ipv6-icmp)
	Verdict    Verdict
}

const (
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// NetProfile selects how _init finds the DNS forwarder and whether it is
// on Apple container (--net-profile).
type NetProfile string

const (
	// ProfileDefault is podman's pasta network, like ProfilePasta.
	ProfileDefault NetProfile = ""
	// ProfilePasta is podman's pasta network on Linux: DNS forwarders in
	// 169.254.0.0/16.
	ProfilePasta NetProfile = "pasta"
	// ProfileVmnet is Apple container's per-sandbox network: the gateway
	// (the Mac) is the DNS forwarder, and _init also sets no_new_privs,
	// installs the seccomp filter and writes the exit marker.
	ProfileVmnet NetProfile = "vmnet"
)

// Valid reports whether p is a known profile.
func (p NetProfile) Valid() bool {
	switch p {
	case ProfileDefault, ProfilePasta, ProfileVmnet:
		return true
	}
	return false
}

// NetInputs are what _init reads from the container before building rules.
type NetInputs struct {
	// Profile selects the DNS forwarder: "" or "pasta" on Linux (169.254/16),
	// "vmnet" on macOS (Gateway).
	Profile NetProfile
	// Gateway is the vmnet profile's DNS forwarder: the gateway (the Mac) of
	// the sandbox's own Apple container network, passed by the host
	// (--vmnet-gateway). Unused by other profiles.
	Gateway    netip.Addr
	Resolvers  []netip.Addr   // nameservers from /etc/resolv.conf
	OnLink     []netip.Prefix // prefixes of every interface except lo
	AllowCIDRs []netip.Prefix // allow_cidrs
	// HostAddrs are the host's own interface addresses with their prefix
	// lengths (--host-addr, gathered by the wrapper). The container only sees
	// the interface pasta copied, but pasta connects from the host, so any
	// other host address, and the LAN behind it, is reachable too.
	HostAddrs []netip.Prefix
}

// Prefixes shorter than these are not rejected as a whole: rejecting a host
// address's /4 would cut off a large part of the internet. The address
// itself is always rejected.
const (
	minHostPrefix4 = 16
	minHostPrefix6 = 32
)

// hostRejects returns, for each host address, the address and, unless it
// is very wide, its on-link prefix.
func hostRejects(addrs []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range addrs {
		if !p.IsValid() {
			continue
		}
		a := p.Addr().WithZone("")
		bits := p.Bits()
		if a.Is4In6() {
			a, bits = a.Unmap(), max(bits-96, 0)
		}
		minBits := minHostPrefix6
		if a.Is4() {
			minBits = minHostPrefix4
		}
		if bits >= minBits && bits < a.BitLen() {
			out = append(out, netip.PrefixFrom(a, bits).Masked())
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

// privateSet is always rejected in restricted mode, on top of the on-link
// prefixes.
var privateSet = mustPrefixes(
	"0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
	"100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
	"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
	"::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
)

// pastaDNS is where pasta forwards DNS; only resolvers in it are reachable.
var pastaDNS = netip.MustParsePrefix("169.254.0.0/16")

// ndpTypes are the ICMPv6 neighbor discovery messages IPv6 needs to work.
// Dropping ff00::/8 and fe80::/10 would otherwise block them. They cannot
// carry data to the LAN, and pasta answers them itself.
var ndpTypes = []uint8{133, 135, 136} // router solicit, neighbor solicit, neighbor advert

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// RestrictedRules builds the restricted-mode rules, in order:
// lo, NDP, DNS to pasta's resolver, allow_cidrs, then reject the private
// set, the on-link prefixes and the host's own addresses and prefixes. The chain policy accepts everything else.
func RestrictedRules(in NetInputs) ([]Rule, error) {
	dns, err := dnsForwarders(in)
	if err != nil {
		return nil, err
	}

	rules := []Rule{{OIF: "lo", Verdict: Accept}}
	for _, t := range ndpTypes {
		rules = append(rules, Rule{Family: 6, Proto: protoICMPv6, ICMPv6Type: t, Verdict: Accept})
	}
	for _, r := range dns {
		dst := netip.PrefixFrom(r, r.BitLen())
		rules = append(rules,
			Rule{Dst: dst, Proto: protoUDP, DPort: 53, Verdict: Accept},
			Rule{Dst: dst, Proto: protoTCP, DPort: 53, Verdict: Accept})
	}
	for _, p := range dedupe(in.AllowCIDRs) {
		rules = append(rules, Rule{Dst: p, Verdict: Accept})
	}
	for _, p := range privateSet {
		rules = append(rules, Rule{Dst: p, Verdict: Reject})
	}
	var rejected []netip.Prefix
	for _, p := range dedupe(append(slices.Clone(in.OnLink), hostRejects(in.HostAddrs)...)) {
		if covered(p, privateSet) || covered(p, rejected) {
			continue
		}
		rejected = append(rejected, p)
		rules = append(rules, Rule{Dst: p, Verdict: Reject})
	}
	return rules, nil
}

// dnsForwarders selects the nameservers whose port 53 is reachable. It fails
// closed: no forwarder means no rules, and no session.
func dnsForwarders(in NetInputs) ([]netip.Addr, error) {
	var dns []netip.Addr
	switch in.Profile {
	case ProfileDefault, ProfilePasta:
		for _, r := range in.Resolvers {
			if r.Is4() && pastaDNS.Contains(r) && !slices.Contains(dns, r) {
				dns = append(dns, r)
			}
		}
		if len(dns) == 0 {
			return nil, fmt.Errorf("no link-local nameserver (pasta's DNS forwarder) in resolv.conf among %v", in.Resolvers)
		}
	case ProfileVmnet:
		// The gateway of the sandbox's own network is the Mac and the DNS
		// forwarder. Only port 53 to it is accepted before the private-range
		// rejects, which also cover the rest of the network.
		if !in.Gateway.IsValid() || !in.Gateway.Is4() {
			return nil, fmt.Errorf("the vmnet profile needs the network's IPv4 gateway, got %v", in.Gateway)
		}
		for _, r := range in.Resolvers {
			if r == in.Gateway && !slices.Contains(dns, r) {
				dns = append(dns, r)
			}
		}
		if len(dns) == 0 {
			return nil, fmt.Errorf("no vmnet gateway nameserver (%s) in resolv.conf among %v", in.Gateway, in.Resolvers)
		}
	default:
		return nil, fmt.Errorf("unknown network profile %q", in.Profile)
	}
	return dns, nil
}

// AllowlistRules builds the allowlist-mode rules (spec 4.4): loopback and
// NDP for everyone; for the proxy's uid, the restricted rules and then
// accept; everything else is rejected. Sessions therefore reach nothing but
// loopback, where the proxy listens; they cannot even resolve names.
func AllowlistRules(in NetInputs, proxyUID uint32) ([]Rule, error) {
	restricted, err := RestrictedRules(in)
	if err != nil {
		return nil, err
	}
	var rules []Rule
	for _, r := range restricted {
		if r.OIF != "lo" && r.ICMPv6Type == 0 {
			r.MatchUID, r.UID = true, proxyUID
		}
		rules = append(rules, r)
	}
	return append(rules,
		Rule{MatchUID: true, UID: proxyUID, Verdict: Accept},
		Rule{Verdict: Reject},
	), nil
}

// dedupe masks, unmaps and deduplicates prefixes, keeping order.
func dedupe(ps []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		p = normalize(p)
		if p.IsValid() && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// normalize turns an IPv4-mapped IPv6 prefix into the IPv4 prefix (pasta
// and net.Interfaces may report either form) and masks it.
func normalize(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// prefixMask returns a byte mask with the first bits bits set.
func prefixMask(bits, n int) []byte {
	m := make([]byte, n)
	for i := range m {
		switch {
		case bits >= 8:
			m[i] = 0xff
			bits -= 8
		case bits > 0:
			m[i] = byte(0xff << (8 - bits))
			bits = 0
		}
	}
	return m
}

// covered reports whether p lies inside one of set.
func covered(p netip.Prefix, set []netip.Prefix) bool {
	for _, q := range set {
		if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func (r Rule) family() int {
	if r.Dst.IsValid() {
		if r.Dst.Addr().Is4() {
			return 4
		}
		return 6
	}
	return r.Family
}

var icmpv6Names = map[uint8]string{133: "nd-router-solicit", 135: "nd-neighbor-solicit", 136: "nd-neighbor-advert"}

// String renders the rule in nft syntax.
func (r Rule) String() string {
	var parts []string
	if r.MatchUID {
		parts = append(parts, fmt.Sprintf("meta skuid %d", r.UID))
	}
	if r.OIF != "" {
		parts = append(parts, fmt.Sprintf("oifname %q", r.OIF))
	}
	switch {
	case r.Dst.IsValid():
		kw := "ip"
		if r.family() == 6 {
			kw = "ip6"
		}
		dst := r.Dst.String()
		if r.Dst.IsSingleIP() {
			dst = r.Dst.Addr().String()
		}
		parts = append(parts, kw+" daddr "+dst)
	case r.Family == 4:
		parts = append(parts, "meta nfproto ipv4")
	case r.Family == 6:
		parts = append(parts, "meta nfproto ipv6")
	}
	switch {
	case r.DPort != 0:
		parts = append(parts, fmt.Sprintf("%s dport %d", map[uint8]string{protoTCP: "tcp", protoUDP: "udp"}[r.Proto], r.DPort))
	case r.ICMPv6Type != 0:
		name := icmpv6Names[r.ICMPv6Type]
		if name == "" {
			name = fmt.Sprint(r.ICMPv6Type)
		}
		parts = append(parts, "icmpv6 type "+name)
	case r.Proto != 0:
		parts = append(parts, fmt.Sprintf("meta l4proto %d", r.Proto))
	}
	return strings.Join(append(parts, string(r.Verdict)), " ")
}

// Render renders the whole ruleset in nft syntax, as _init applies it.
func Render(rules []Rule) string {
	var b strings.Builder
	b.WriteString("table inet asb {\n\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n")
	for _, r := range rules {
		b.WriteString("\t\t")
		b.WriteString(r.String())
		b.WriteString("\n")
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}
