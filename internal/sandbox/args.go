// Package sandbox starts sandbox containers and execs sessions in them
// (spec 2.4, 4.1, 4.3).
package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
)

// RunInput is everything podman run needs.
type RunInput struct {
	Container string
	Labels    map[string]string
	Hostname  string
	Resources config.Resources
	Mounts    []mounts.Mount
	EnvFile   string // "" if there is no secrets file
	Image     string
	Command   []string // PID 1
}

// hostAddrFlag passes a host address to _init. It is left out of ConfigHash:
// host addresses change all the time (temporary IPv6 addresses, another
// Wi-Fi), and a running sandbox cannot learn new ones anyway (spec 4.4).
const hostAddrFlag = "--host-addr="

// ConfigHash identifies everything a running sandbox enforces: the podman
// run argv without the labels, the image, the staged binary's path and the
// host addresses (network mode, allowed CIDRs and domains, idle timeout,
// mounts and deny-list overlays, resources, env file). A running sandbox with
// another hash was started under another policy and must not be reused (spec
// 2.4). Image and binary changes are only stale, see the image-id and binary
// labels.
func ConfigHash(in RunInput) string {
	in.Image = ""
	in.Mounts = mounts.NormalizeForHash(in.Mounts)
	h := sha256.New()
	for _, a := range runArgs(in, nil) {
		if strings.HasPrefix(a, hostAddrFlag) {
			continue
		}
		h.Write([]byte(a))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// RunArgs returns the podman run argv (spec 4.1), labelled with ConfigHash.
// There is deliberately no --rm: the wrapper removes exited containers
// itself after printing their logs.
func RunArgs(in RunInput) []string {
	l := maps.Clone(in.Labels)
	if l == nil {
		l = map[string]string{}
	}
	l[labels.Config] = ConfigHash(in)
	return runArgs(in, l)
}

func runArgs(in RunInput, l map[string]string) []string {
	args := []string{"run", "-d", "--name", in.Container}
	args = append(args, labels.Args(l)...)
	args = append(args,
		"--userns=keep-id", "--user", "0:0",
		"--cap-drop=all", "--cap-add=NET_ADMIN,SETUID,SETGID",
		"--security-opt", "no-new-privileges",
		"--pids-limit", strconv.Itoa(in.Resources.PIDs),
		"--memory", in.Resources.Memory,
		"--cpus", strconv.FormatFloat(in.Resources.CPUs, 'f', -1, 64),
		"--hostname", in.Hostname,
		"--network", "pasta",
	)
	for _, m := range in.Mounts {
		args = append(args, "-v", m.Arg())
	}
	if in.EnvFile != "" {
		args = append(args, "--env-file", in.EnvFile)
	}
	args = append(args, in.Image)
	return append(args, in.Command...)
}

// InitCommand is the container's PID 1: agent-sandbox _init (spec 4.2).
// hostAddrs are the host's own interface addresses (initd.InterfaceAddrs on
// the host), blocked in restricted and allowlist mode.
func InitCommand(cfg config.Config, uid int, hostAddrs []netip.Prefix) []string {
	return InitCommandAt(mounts.BinaryPath, cfg, uid, hostAddrs)
}

// InitCommandAt is InitCommand with the sandbox binary's container path
// spelled out: Apple container mounts the staged binary directory at
// /opt/agent-sandbox/bin instead of a single file at mounts.BinaryPath.
func InitCommandAt(binaryPath string, cfg config.Config, uid int, hostAddrs []netip.Prefix) []string {
	cmd := []string{
		binaryPath, "_init",
		"--network=" + cfg.Network,
		"--idle=" + cfg.IdleTimeout.String(),
		"--uid=" + strconv.Itoa(uid),
	}
	for _, c := range cfg.AllowCIDRs {
		cmd = append(cmd, "--allow-cidr="+c)
	}
	if cfg.Network != "open" {
		for _, a := range hostAddrs {
			cmd = append(cmd, hostAddrFlag+a.String())
		}
	}
	if cfg.Network == "allowlist" {
		for _, d := range cfg.AllowDomainsWithDefaults() {
			cmd = append(cmd, "--allow-domain="+d)
		}
	}
	return cmd
}

// ProxyEnv points sessions at the allowlist proxy (spec 4.4). Tools that
// ignore it fail closed: nothing else is reachable.
func ProxyEnv(addr string) []string {
	u := "http://" + addr
	return []string{
		"HTTP_PROXY=" + u, "HTTPS_PROXY=" + u, "http_proxy=" + u, "https_proxy=" + u,
		"NO_PROXY=localhost,127.0.0.1", "no_proxy=localhost,127.0.0.1",
	}
}

// ExecInput is everything podman exec needs.
type ExecInput struct {
	Container string
	UID, GID  int
	Workdir   string
	TTY       bool
	Env       []string // K=V, see SessionEnv
	// SecretNames are inherited from the exec CLI process environment by
	// name only on Apple; podman leaves it empty.
	SecretNames []string
	Cmd         []string
}

// SessionEnv orders session env: config env sorted by key, then the
// wrapper's own entries, which therefore win.
func SessionEnv(cfgEnv map[string]string, wrapperEnv []string) []string {
	var env []string
	for _, k := range slices.Sorted(maps.Keys(cfgEnv)) {
		env = append(env, k+"="+cfgEnv[k])
	}
	return append(env, wrapperEnv...)
}

// GitSessionEnv configures git for worktree-mode sessions through
// GIT_CONFIG_COUNT (spec 5.3): no automatic gc or maintenance (they would
// try to repack into the read-only objects/pack), and a commit identity.
// These are conveniences, not security: the agent can unset them.
func GitSessionEnv(name, userName, userEmail string) []string {
	if userName == "" {
		userName = "agent-sandbox (" + name + ")"
	}
	if userEmail == "" {
		userEmail = "agent-sandbox@localhost"
	}
	kv := [][2]string{{"gc.auto", "0"}, {"maintenance.auto", "0"}, {"user.name", userName}, {"user.email", userEmail}}
	env := []string{"GIT_CONFIG_COUNT=" + strconv.Itoa(len(kv))}
	for i, p := range kv {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, p[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, p[1]))
	}
	return env
}

// GitConfigAdd appends one more GIT_CONFIG_KEY_n/VALUE_n pair to env from
// GitSessionEnv, incrementing GIT_CONFIG_COUNT. The Apple container engine
// uses it for safe.directory: virtiofs files appear 0:0 in the guest, so git
// would otherwise refuse the worktree.
func GitConfigAdd(env []string, key, value string) []string {
	n := 0
	for i, kv := range env {
		if strings.HasPrefix(kv, "GIT_CONFIG_COUNT=") {
			if v, err := strconv.Atoi(strings.TrimPrefix(kv, "GIT_CONFIG_COUNT=")); err == nil {
				n = v
			}
			env[i] = "GIT_CONFIG_COUNT=" + strconv.Itoa(n+1)
			return append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", n, key), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", n, value))
		}
	}
	return append(env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0="+key, "GIT_CONFIG_VALUE_0="+value)
}

// ExecArgs returns the podman exec argv (spec 4.3). Stdin is always attached
// (-i) so piped input works; a TTY (-t) only when stdin is a terminal.
func ExecArgs(in ExecInput) []string {
	args := []string{"exec", "-i"}
	if in.TTY {
		args = append(args, "-t")
	}
	args = append(args, "--user", fmt.Sprintf("%d:%d", in.UID, in.GID), "--workdir", in.Workdir)
	args = append(args, SessionEnvArgs(in.Env)...)
	args = append(args, in.Container)
	return append(args, in.Cmd...)
}

// SessionEnvEntry is one --env entry of a session argv. HasValue is false
// for pass-through names such as HOME (--env HOME) and true for K=V entries.
type SessionEnvEntry struct {
	Key      string
	Value    string
	HasValue bool
}

// Arg returns the value passed after --env.
func (e SessionEnvEntry) Arg() string {
	if e.HasValue {
		return e.Key + "=" + e.Value
	}
	return e.Key
}

// SessionEnvEntries returns the structured session env entries shared by the
// engines: the host's terminal variables, the wrapper's anti-telemetry
// defaults, then the caller's env (config env first, wrapper env last, see
// SessionEnv). Caller entries for the wrapper's own default keys are dropped,
// so config env or a secret can never override them.
func SessionEnvEntries(env []string) []SessionEnvEntry {
	var out []SessionEnvEntry
	for _, k := range config.PassEnvKeys() {
		out = append(out, SessionEnvEntry{Key: k})
	}
	for _, kv := range config.SessionEnvDefaults() {
		key, value, _ := strings.Cut(kv, "=")
		out = append(out, SessionEnvEntry{Key: key, Value: value, HasValue: true})
	}
	for _, kv := range env {
		key, value, ok := strings.Cut(kv, "=")
		if config.SessionDefaultKey(key) {
			continue
		}
		out = append(out, SessionEnvEntry{Key: key, Value: value, HasValue: ok})
	}
	return out
}

// SessionEnvArgs returns the flat --env flags every engine's session argv
// shares, rendering SessionEnvEntries.
func SessionEnvArgs(env []string) []string {
	entries := SessionEnvEntries(env)
	args := make([]string, 0, 2*len(entries))
	for _, e := range entries {
		args = append(args, "--env", e.Arg())
	}
	return args
}
