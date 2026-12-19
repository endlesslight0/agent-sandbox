package initd

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/pflag"
)

// MainArgs is `agent-sandbox _init` (spec 4.2): it parses the command line
// and runs Main. The CLI hands it the raw arguments, so every argument error
// (an unknown flag, a malformed value such as --idle=bogus or a bad SRC:DST
// bind, a positional argument) is _init output too: it is logged and, on the
// vmnet profile, followed by the exit marker like any other exit (finish).
func MainArgs(args []string, log io.Writer) int {
	o, err := ParseArgs(args)
	if errors.Is(err, pflag.ErrHelp) {
		fs := newFlagSet(&Options{})
		fmt.Fprintf(log, "Usage of agent-sandbox _init:\n%s", fs.FlagUsages())
		return finish(argsProfile(args), 0, log)
	}
	if err != nil {
		fmt.Fprintf(log, "agent-sandbox _init: %v\n", err)
		return finish(argsProfile(args), 1, log)
	}
	return Main(o, log)
}

// finish ends _init's log with the exit status and returns code. Apple
// container's CLI does not report a stopped container's exit code, so on the
// vmnet profile the last line says it (ExitMarker). Podman reports it, so
// Linux logs are unchanged. This is the only writer of the marker.
func finish(profile NetProfile, code int, log io.Writer) int {
	if profile == ProfileVmnet {
		fmt.Fprintln(log, FormatExit(code))
	}
	return code
}

// ParseArgs decodes _init's flags into Options. Only flag syntax is checked
// here (and the SRC:DST binds, whose encoding is decoded only by
// ParseBindFrom); Main's Validate checks the values.
func ParseArgs(args []string) (Options, error) {
	var o Options
	fs := newFlagSet(&o)
	if err := fs.Parse(args); err != nil {
		return Options{}, err
	}
	if fs.NArg() > 0 {
		return Options{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return o, nil
}

// argsProfile is --net-profile from args that may not parse: every other
// flag is skipped as unknown, so a bad value before or after it does not
// hide the profile that decides whether finish writes the exit marker.
func argsProfile(args []string) NetProfile {
	fs := pflag.NewFlagSet("_init", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.ParseErrorsAllowlist.UnknownFlags = true
	profile := fs.String("net-profile", "", "")
	_ = fs.Parse(args)
	return NetProfile(*profile)
}

func newFlagSet(o *Options) *pflag.FlagSet {
	fs := pflag.NewFlagSet("_init", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.SortFlags = false
	fs.StringVar(&o.Network, "network", "", "network mode")
	fs.StringVar((*string)(&o.Profile), "net-profile", "", "DNS profile: pasta (Linux) or vmnet (Apple container)")
	fs.DurationVar(&o.Idle, "idle", 0, "exit after this long without a session")
	fs.IntVar(&o.UID, "uid", 0, "host uid the sessions run as")
	fs.StringArrayVar(&o.AllowCIDRs, "allow-cidr", nil, "extra reachable CIDR")
	fs.StringArrayVar(&o.AllowDomains, "allow-domain", nil, "allowlist mode: allowed host")
	fs.StringArrayVar(&o.HostAddrs, "host-addr", nil, "host interface address (addr/bits) to block in restricted rules")
	fs.StringArrayVar(&o.RoBinds, "ro-bind", nil, "guest path remounted read-only before the privilege drop")
	fs.Var(&bindList{flag: "ro-bind-from", binds: &o.RoBindFrom}, "ro-bind-from", "SRC:DST, bind a staged read-only file over DST before the privilege drop")
	fs.Var(&bindList{flag: "bind-from", binds: &o.BindFrom}, "bind-from", "SRC:DST, bind a read-write file from a shared directory over DST before the privilege drop")
	fs.StringArrayVar(&o.Detach, "detach", nil, "shared directory to unmount once the --bind-from files are bound")
	fs.StringArrayVar(&o.LockAncestors, "lock-ancestor", nil, "guest directory to make a mountpoint so a protected overlay's parent cannot be renamed")
	fs.StringArrayVar(&o.RoRuntime, "ro-runtime", nil, "runtime read-only directory mount target to verify before the privilege drop")
	fs.StringVar(&o.Hostname, "hostname", "", "guest hostname, set before the privilege drop (Apple container)")
	fs.StringVar(&o.User.Name, "user-name", "", "session user's name, added to /etc/passwd before the privilege drop (Apple container)")
	fs.IntVar(&o.User.GID, "gid", 0, "with --user-name: the session user's gid")
	fs.StringVar(&o.User.Home, "home", "", "with --user-name: the session user's home")
	fs.StringVar(&o.VmnetGateway, "vmnet-gateway", "", "gateway of the sandbox's Apple container network, its only DNS forwarder")
	return fs
}

// bindList is a repeatable SRC:DST flag decoded by ParseBindFrom.
type bindList struct {
	flag  string
	binds *[]Bind
}

func (l *bindList) Set(s string) error {
	b, err := ParseBindFrom(l.flag, s)
	if err != nil {
		return err
	}
	*l.binds = append(*l.binds, b)
	return nil
}

func (l *bindList) String() string {
	if l.binds == nil {
		return ""
	}
	s := make([]string, len(*l.binds))
	for i, b := range *l.binds {
		s[i] = b.String()
	}
	return strings.Join(s, ",")
}

func (l *bindList) Type() string { return "SRC:DST" }
