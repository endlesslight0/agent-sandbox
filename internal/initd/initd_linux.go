//go:build linux

package initd

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/seccomp"
)

func (o *Options) defaults() {
	if o.ReadyFile == "" {
		o.ReadyFile = ReadyFile
	}
	if o.ProcDir == "" {
		o.ProcDir = "/proc"
	}
	if o.ResolvConf == "" {
		o.ResolvConf = "/etc/resolv.conf"
	}
	if o.Interval == 0 {
		o.Interval = 5 * time.Second
	}
}

// Main runs PID 1 and returns its exit code. Messages go to log, which ends
// up in the engine's logs.
func Main(o Options, log io.Writer) int {
	return finish(o.Profile, run(o, log), log)
}

func run(o Options, log io.Writer) int {
	o.defaults()
	if os.Getpid() != 1 {
		fmt.Fprintln(log, "agent-sandbox _init: must run as PID 1 of a sandbox container")
		return 2
	}
	// Subscribe before setup so that a stop during setup is not lost.
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGCHLD)
	proxyPID, err := setup(o, log)
	if err != nil {
		fmt.Fprintf(log, "agent-sandbox _init: %v\n", err)
		return 1
	}
	return supervise(o, proxyPID, sigs, log)
}

// setup applies the network rules, starts the proxy (allowlist mode), drops
// privileges and only then marks the sandbox ready. It returns the proxy's
// pid, or 0.
//
// Readiness is a non-empty ReadyFile. The file is created empty, as root,
// before anything else (truncating any stale copy), and its descriptor is
// kept: after the drop PID 1 cannot create files in /run/asb, and the
// container has no CAP_CHOWN to hand it the directory. Writing through the
// descriptor after the verified drop makes readiness the very last step.
func setup(o Options, log io.Writer) (int, error) {
	if err := o.Validate(); err != nil {
		return 0, err
	}
	if err := ensureReadyDir(filepath.Dir(o.ReadyFile)); err != nil {
		return 0, err
	}
	ready, err := os.OpenFile(o.ReadyFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return 0, fmt.Errorf("creating %s: %w", o.ReadyFile, err)
	}
	defer func() { _ = ready.Close() }()
	// 0. Apple container: the hostname (podman's --hostname does it on
	// Linux; it needs CAP_SYS_ADMIN, which the filter refuses without it),
	// then podman's default seccomp filter, which podman puts on the whole
	// Linux container, PID 1 included. The proxy and every child inherit it.
	if o.Hostname != "" {
		if err := unix.Sethostname([]byte(o.Hostname)); err != nil {
			return 0, fmt.Errorf("setting the hostname: %w", err)
		}
	}
	if o.Profile == ProfileVmnet {
		// no_new_privs first, on every thread, so the proxy (and anything
		// else PID 1 starts) cannot gain privileges through a setuid binary
		// in the image. Podman sets it for the whole container on Linux.
		if err := SetNoNewPrivs(); err != nil {
			return 0, err
		}
		prog, err := seccomp.Podman(runtime.GOARCH, seccomp.SandboxCaps)
		if err == nil {
			err = seccomp.Install(prog)
		}
		if err != nil {
			return 0, err
		}
	}
	if o.User.Name != "" {
		if err := addSessionUser("/etc/passwd", "/etc/group", o.UID, o.User, sessionShell()); err != nil {
			return 0, fmt.Errorf("naming the session user: %w", err)
		}
	}
	// 1. Network rules. Open mode has none.
	if o.Network != "open" {
		in, err := netInputs(o)
		if err != nil {
			return 0, err
		}
		var rules []Rule
		if o.Network == "allowlist" {
			rules, err = AllowlistRules(in, ProxyID)
		} else {
			rules, err = RestrictedRules(in)
		}
		if err != nil {
			return 0, err
		}
		if err := applyRules(rules); err != nil {
			return 0, fmt.Errorf("applying nftables rules: %w (is nf_tables available on the host? try: sudo modprobe nf_tables)", err)
		}
		fmt.Fprintf(log, "agent-sandbox _init: network rules:\n%s", Render(rules))
	}
	// 2. The allowlist proxy, started while PID 1 can still set its uid.
	proxyPID := 0
	if o.Network == "allowlist" {
		var err error
		if proxyPID, err = startProxy(o); err != nil {
			return 0, err
		}
	}
	// 3. Guest-side read-only overlays. Apple container cannot bind single
	// files from the host; these run while PID 1 still has CAP_SYS_ADMIN.
	if err := applyBinds(o.RoBinds, o.RoBindFrom, o.BindFrom, o.Detach, o.LockAncestors, o.RoRuntime); err != nil {
		return 0, fmt.Errorf("applying read-only binds: %w", err)
	}
	// 4. Drop privileges for good.
	if err := DropPrivileges(NobodyID, NobodyID); err != nil {
		return 0, fmt.Errorf("dropping privileges: %w", err)
	}
	// 5. Ready, last.
	if err := markReady(ready); err != nil {
		return 0, fmt.Errorf("writing %s: %w", o.ReadyFile, err)
	}
	return proxyPID, nil
}

// markReady makes the ready file non-empty, through a descriptor opened
// before the privilege drop.
func markReady(f *os.File) error {
	if _, err := f.WriteString("ready\n"); err != nil {
		return err
	}
	return f.Close()
}

// startProxy starts `agent-sandbox _proxy` as ProxyID and waits until it
// listens. The proxy gets no capabilities: it execs as a non-root uid with
// no ambient set, under no_new_privs. On the vmnet profile no_new_privs and
// the seccomp filter are inherited from PID 1 (step 0), and the proxy's real
// state is read back from /proc before anything else trusts it; a mismatch
// kills it and fails the setup.
func startProxy(o Options) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	args := []string{exe, "_proxy", "--listen=" + ProxyAddr}
	for _, d := range o.AllowDomains {
		args = append(args, "--allow-domain="+d)
	}
	for _, c := range o.AllowCIDRs {
		args = append(args, "--allow-cidr="+c)
	}
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		return 0, err
	}
	defer func() { _ = devnull.Close() }()
	p, err := os.StartProcess(exe, args, &os.ProcAttr{
		Dir:   "/",
		Env:   []string{"PATH=/usr/bin:/bin"},
		Files: []*os.File{devnull, os.Stderr, os.Stderr},
		Sys: &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: ProxyID, Gid: ProxyID, Groups: []uint32{}},
			Pdeathsig:  syscall.SIGKILL,
		},
	})
	if err != nil {
		return 0, fmt.Errorf("starting the proxy: %w", err)
	}
	if o.Profile == ProfileVmnet {
		// StartProcess returns after the exec, so this is the proxy's own
		// state, not PID 1's.
		st, err := os.ReadFile(filepath.Join(o.ProcDir, strconv.Itoa(p.Pid), "status"))
		if err == nil {
			err = CheckUnprivileged(st, ProxyID, ProxyID)
		}
		if err != nil {
			_ = p.Kill()
			_, _ = p.Wait()
			return 0, fmt.Errorf("the proxy is not confined: %w", err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", ProxyAddr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return p.Pid, nil
		}
		var ws syscall.WaitStatus
		if pid, _ := syscall.Wait4(p.Pid, &ws, syscall.WNOHANG, nil); pid == p.Pid {
			return 0, fmt.Errorf("the proxy exited during startup (%v)", ws)
		}
		if time.Now().After(deadline) {
			_ = p.Kill()
			return 0, fmt.Errorf("the proxy did not listen on %s within 5s", ProxyAddr)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// sessionExcluder reports whether pid is not a session: the allowlist proxy
// and the nobody-uid probes the Apple engine runs (`_ready`, `_sessions`),
// matching podman's SessionCount. Counting a probe would reset the idle
// timer and keep a sandbox without real sessions alive.
func sessionExcluder(procDir string) func(pid int) bool {
	return func(pid int) bool {
		uid, ok := ProcUID(procDir, pid)
		return ok && (uid == ProxyID || uid == NobodyID)
	}
}

func supervise(o Options, proxyPID int, sigs <-chan os.Signal, log io.Writer) int {
	tick := time.NewTicker(o.Interval)
	defer tick.Stop()
	idle := idleTracker{timeout: o.Idle, lastActive: time.Now()}
	for {
		select {
		case sig := <-sigs:
			if sig == syscall.SIGCHLD {
				if reap(proxyPID) {
					fmt.Fprintln(log, "agent-sandbox _init: the proxy exited, exiting")
					return 1
				}
				continue
			}
			fmt.Fprintf(log, "agent-sandbox _init: %v, exiting\n", sig)
			return 0
		case now := <-tick.C:
			if reap(proxyPID) {
				fmt.Fprintln(log, "agent-sandbox _init: the proxy exited, exiting")
				return 1
			}
			n, err := CountSessions(o.ProcDir, sessionExcluder(o.ProcDir))
			if err != nil {
				// Keep running: a scan error must not end live sessions.
				fmt.Fprintf(log, "agent-sandbox _init: scanning sessions: %v\n", err)
				continue
			}
			if idle.observe(now, n) {
				fmt.Fprintf(log, "agent-sandbox _init: no session for %v, exiting\n", o.Idle)
				return 0
			}
		}
	}
}

// netInputs gathers the rule inputs from the container.
func netInputs(o Options) (NetInputs, error) {
	rc, err := os.ReadFile(o.ResolvConf)
	if err != nil {
		return NetInputs{}, err
	}
	onLink, err := OnLinkPrefixes()
	if err != nil {
		return NetInputs{}, fmt.Errorf("reading interface addresses: %w", err)
	}
	in := NetInputs{Profile: o.Profile, Resolvers: ParseResolvConf(rc), OnLink: onLink}
	if o.VmnetGateway != "" {
		// Validate checked it; the rules fail closed if it is missing.
		in.Gateway, _ = netip.ParseAddr(o.VmnetGateway)
	}
	for _, c := range o.AllowCIDRs {
		p, err := config.ParseCIDR(c)
		if err != nil {
			return NetInputs{}, err
		}
		in.AllowCIDRs = append(in.AllowCIDRs, p)
	}
	for _, a := range o.HostAddrs {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			return NetInputs{}, err
		}
		in.HostAddrs = append(in.HostAddrs, p)
	}
	return in, nil
}

// reap collects every exited child (PID 1 inherits orphans) and reports
// whether one of them was the proxy.
func reap(proxyPID int) bool {
	proxyDied := false
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if pid <= 0 || err != nil {
			return proxyDied
		}
		if proxyPID != 0 && pid == proxyPID {
			proxyDied = true
		}
	}
}

// ensureReadyDir creates the ready file's directory and makes it
// world-searchable: the readiness probe runs as nobody (spec 4.2) and must
// traverse it, whatever the container's umask. A non-directory (including a
// symlink) is refused instead of chmod'ing through it.
func ensureReadyDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return os.Chmod(dir, 0o755)
}

// sessionShell is bash when the image has it (every base does), else sh.
func sessionShell() string {
	if _, err := os.Stat("/bin/bash"); err == nil {
		return "/bin/bash"
	}
	return "/bin/sh"
}
