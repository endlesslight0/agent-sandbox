// Package initd is the sandbox container's PID 1, `agent-sandbox _init`
// (spec 4.2). It applies the network rules, writes the ready file, drops
// privileges permanently, then supervises: it reaps zombies and exits once
// no session has existed for the idle timeout.
//
// It fails closed: if any setup step fails it exits non-zero before writing
// the ready file, so no session ever runs unfiltered.
//
// The supervisor itself is Linux-only (initd_linux.go): it is the guest's
// PID 1, never a host process. The pure parts (Options, Validate,
// ParseResolvConf, InterfaceAddrs, CountSessions, netrules) build everywhere.
package initd

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"k8c.io/agent-sandbox/internal/config"
)

const (
	// ReadyFile is non-empty once setup is complete (see setup).
	ReadyFile = "/run/asb/ready"
	// NobodyID is the uid and gid PID 1 drops to.
	NobodyID = 65534
	// ProxyID is the uid and gid of the allowlist proxy. It differs from
	// PID 1's, so a compromised proxy cannot signal PID 1.
	ProxyID = 65533
	// ProxyAddr is where the allowlist proxy listens.
	ProxyAddr = "127.0.0.1:3128"
)

// Options are the _init flags plus test hooks.
type Options struct {
	Network string
	// Profile selects DNS handling: "" or "pasta" (Linux), "vmnet" (Apple
	// container's shared network).
	Profile      string
	Idle         time.Duration
	UID          int      // host uid the sessions run as
	AllowCIDRs   []string // extra reachable CIDRs (restricted, allowlist)
	AllowDomains []string // allowlist mode: hosts the proxy allows
	HostAddrs    []string // the host's own interface addresses, addr/bits
	// RoBinds and RoBindFrom are guest-side read-only overlays: Apple
	// container cannot mount single files from the host, so _init binds
	// them after nftables and before the privilege drop (spec 4.2, 12.3, 12.4).
	RoBinds    []string // paths remounted read-only in place
	RoBindFrom []Bind   // staged files bound over Dst
	// BindFrom are read-write file mounts (Apple container): files in a
	// shared parent directory bound over Dst, applied before the read-only
	// overlays so those win where they overlap. Detach are those shared
	// directories (under SharesDir), unmounted right after the binds so
	// sessions see the files and not their siblings.
	BindFrom []Bind
	Detach   []string
	// LockAncestors are guest directories that must be mountpoints so a
	// read-only overlay's parent directory cannot be renamed to move the
	// overlay away and expose a writable path (spec 12.3, 12.4).
	LockAncestors []string
	// RoRuntime are expected runtime read-only directory mount targets
	// (Apple container applies them before _init runs). _init verifies each
	// is present and read-only in /proc/self/mountinfo before writing ready.
	RoRuntime []string
	// Hostname is set by _init before the privilege drop. Apple container
	// has no --hostname, so this gives the guest the name podman's
	// --hostname gives a Linux sandbox. Empty leaves the hostname alone.
	Hostname string
	// VmnetGateway is the gateway of the sandbox's own Apple container
	// network, the vmnet profile's only DNS forwarder (required there).
	VmnetGateway string
	// User names the session user in the guest for Apple container, which
	// has no passwd entry for the host uid (--user-name, --gid, --home).
	User SessionUser

	ReadyFile  string        // default ReadyFile
	ProcDir    string        // default /proc
	ResolvConf string        // default /etc/resolv.conf
	Interval   time.Duration // session scan interval, default 5s
}

// Validate checks the flags. Network modes that this build cannot enforce
// are refused, never run unfiltered.
func (o Options) Validate() error {
	switch o.Network {
	case "open", "restricted", "allowlist":
	default:
		return fmt.Errorf("unknown network mode %q", o.Network)
	}
	switch o.Profile {
	case "", "pasta", "vmnet":
	default:
		return fmt.Errorf("unknown network profile %q", o.Profile)
	}
	if o.Idle <= 0 {
		return errors.New("--idle must be positive")
	}
	if o.UID <= 0 || o.UID == NobodyID || o.UID == ProxyID {
		return fmt.Errorf("--uid %d is not a valid session uid", o.UID)
	}
	for _, c := range o.AllowCIDRs {
		if _, err := config.ParseCIDR(c); err != nil {
			return fmt.Errorf("--allow-cidr %q: %w", c, err)
		}
	}
	for _, a := range o.HostAddrs {
		if _, err := netip.ParsePrefix(a); err != nil {
			return fmt.Errorf("--host-addr %q: %w", a, err)
		}
	}
	for _, p := range o.RoBinds {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("--ro-bind %q: path must be absolute", p)
		}
	}
	for _, b := range o.RoBindFrom {
		if err := b.Validate("ro-bind-from"); err != nil {
			return err
		}
	}
	for _, b := range o.BindFrom {
		if err := b.Validate("bind-from"); err != nil {
			return err
		}
	}
	for _, d := range o.Detach {
		if filepath.Clean(d) != d || filepath.Dir(d) != SharesDir {
			return fmt.Errorf("--detach %q: want a directory directly under %s", d, SharesDir)
		}
	}
	for _, p := range o.LockAncestors {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return fmt.Errorf("--lock-ancestor %q: want a clean absolute directory path other than /", p)
		}
	}
	for _, p := range o.RoRuntime {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return fmt.Errorf("--ro-runtime %q: want a clean absolute directory path other than /", p)
		}
	}
	switch {
	case o.Profile == "vmnet":
		if a, err := netip.ParseAddr(o.VmnetGateway); err != nil || !a.Is4() {
			return fmt.Errorf("--vmnet-gateway %q: the vmnet profile needs the network's IPv4 gateway", o.VmnetGateway)
		}
		if o.User != (SessionUser{}) {
			if err := o.User.Validate(); err != nil {
				return err
			}
		}
	case o.VmnetGateway != "":
		return fmt.Errorf("--vmnet-gateway is only for the vmnet profile")
	}
	if o.Hostname != "" && !hostnameRE.MatchString(o.Hostname) {
		return fmt.Errorf("--hostname %q: want a DNS label (lowercase letters, digits and '-', at most 63)", o.Hostname)
	}
	return nil
}

// SharesDir holds the shared parent directories of read-write file mounts
// (Apple container); --detach unmounts only directories directly in it.
const SharesDir = "/run/asb-shares"

// ExitMarker starts _init's last log line on Apple container, whose CLI does
// not report a stopped container's exit code. Only PID 1 writes the init
// log; sessions cannot, so the line cannot be forged from inside.
const ExitMarker = "agent-sandbox _init: exit status "

// FormatExit is _init's last log line for exit code code.
func FormatExit(code int) string { return ExitMarker + strconv.Itoa(code) }

// ParseExit returns the exit code from the last marker line in an init log.
func ParseExit(logs []byte) (int, bool) {
	lines := strings.Split(strings.TrimRight(string(logs), "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		rest, ok := strings.CutPrefix(lines[i], ExitMarker)
		if !ok {
			continue
		}
		code, err := strconv.Atoi(rest)
		return code, err == nil
	}
	return 0, false
}

// hostnameRE matches what project.Hostname produces: one DNS label.
var hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
