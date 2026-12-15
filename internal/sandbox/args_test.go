package sandbox

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/seccomp"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name string, args []string) {
	t.Helper()
	got := strings.Join(args, "\n") + "\n"
	path := filepath.Join("testdata", name+".golden")
	if *update {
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

func goldenPlan(t *testing.T) (project.Project, config.Config, mounts.Plan) {
	t.Helper()
	p := project.Project{Root: "/home/u/src/proj", HasGit: true, ID: "proj-1a2b3c4d"}
	cfg := config.Defaults()
	cfg.Caches = []string{"go"}
	cfg.Env = map[string]string{"FOO": "bar", "A": "b"}
	plan, err := mounts.Build(mounts.Input{Root: p.Root, Deny: []string{".git"}, ID: p.ID, Home: "/home/u", Binary: "/home/u/.local/share/agent-sandbox/bin/0123456789abcdef/agent-sandbox", Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	return p, cfg, plan
}

func TestRunArgsGoldenRO(t *testing.T) {
	p, cfg, plan := goldenPlan(t)
	golden(t, "run-ro", RunArgs(RunInput{
		Container: project.ContainerName(p.ID, "default"),
		Labels:    labels.Container(p, "default", "ro", "feedface", "beef"),
		Hostname:  "asb-proj",
		Resources: cfg.Resources,
		Mounts:    plan.Mounts,
		EnvFile:   "/home/u/.config/agent-sandbox/secrets.env",
		Image:     "localhost/agent-sandbox-base:0123456789abcdef",
		Command:   InitCommand(cfg, 1000, nil),
	}))
}

func TestExecArgsGolden(t *testing.T) {
	p, cfg, plan := goldenPlan(t)
	golden(t, "exec-tty", ExecArgs(ExecInput{
		Container: project.ContainerName(p.ID, "default"),
		UID:       1000, GID: 1000,
		Workdir: "/home/u/src/proj/pkg",
		TTY:     true,
		Env:     SessionEnv(cfg.Env, plan.Env),
		Cmd:     []string{"claude", "--help"},
	}))
}

// SessionEnvArgs drops caller env entries for the wrapper's own default keys,
// so config env or secrets cannot shadow the pass-through or anti-telemetry
// values.
func TestSessionEnvArgsCannotOverrideDefaults(t *testing.T) {
	args := SessionEnvArgs([]string{
		"TERM=caller", "DISABLE_TELEMETRY=0",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=0", "A=b",
	})
	var envs []string
	for i := 0; i+1 < len(args); i += 2 {
		if args[i] == "--env" {
			envs = append(envs, args[i+1])
		}
	}
	for _, bad := range []string{"TERM=caller", "DISABLE_TELEMETRY=0", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=0"} {
		if slices.Contains(envs, bad) {
			t.Errorf("caller override %q emitted: %q", bad, envs)
		}
	}
	for _, want := range []string{"TERM", "DISABLE_TELEMETRY=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "A=b"} {
		if !slices.Contains(envs, want) {
			t.Errorf("env %q missing: %q", want, envs)
		}
	}
}

func TestExecArgsNoTTY(t *testing.T) {
	args := ExecArgs(ExecInput{Container: "c", UID: 1, GID: 2, Workdir: "/w", Cmd: []string{"cat"}})
	if slices.Contains(args, "-t") || !slices.Contains(args, "-i") {
		t.Errorf("without a TTY want -i and no -t: %q", args)
	}
}

func TestRunArgsNoEnvFile(t *testing.T) {
	args := RunArgs(RunInput{Container: "c", Resources: config.Defaults().Resources, Image: "img", Command: []string{"x"}})
	if slices.Contains(args, "--env-file") {
		t.Errorf("--env-file without a secrets file: %q", args)
	}
	if slices.Contains(args, "--rm") {
		t.Errorf("--rm must not be used: %q", args)
	}
}

func TestRunArgsGoldenWorktree(t *testing.T) {
	p := project.Project{Root: "/home/u/src/proj", HasGit: true, ID: "proj-1a2b3c4d"}
	cfg := config.Defaults()
	cfg.Git = "worktree"
	wt := "/home/u/.local/share/agent-sandbox/worktrees/proj-1a2b3c4d/default"
	plan, err := mounts.Build(mounts.Input{
		Root: wt, Deny: []string{".git", ".envrc"}, ID: p.ID, Home: "/home/u",
		Binary: "/home/u/.local/share/agent-sandbox/bin/0123456789abcdef/agent-sandbox", Config: cfg,
		Worktree: &mounts.GitMount{GitDir: "/home/u/src/proj/.git", AdminDir: "/home/u/src/proj/.git/worktrees/default"},
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "run-worktree", RunArgs(RunInput{
		Container: project.ContainerName(p.ID, "default"),
		Labels:    labels.Container(p, "default", "worktree", "feedface", "beef"),
		Hostname:  "asb-proj",
		Resources: cfg.Resources,
		Mounts:    plan.Mounts,
		Image:     "localhost/agent-sandbox-base:0123456789abcdef",
		Command:   InitCommand(cfg, 1000, nil),
	}))
}

func TestGitSessionEnv(t *testing.T) {
	want := []string{
		"GIT_CONFIG_COUNT=4",
		"GIT_CONFIG_KEY_0=gc.auto", "GIT_CONFIG_VALUE_0=0",
		"GIT_CONFIG_KEY_1=maintenance.auto", "GIT_CONFIG_VALUE_1=0",
		"GIT_CONFIG_KEY_2=user.name", "GIT_CONFIG_VALUE_2=agent-sandbox (dev)",
		"GIT_CONFIG_KEY_3=user.email", "GIT_CONFIG_VALUE_3=agent-sandbox@localhost",
	}
	if diff := cmp.Diff(want, GitSessionEnv("dev", "", "")); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if got := GitSessionEnv("dev", "Me", "me@x"); got[6] != "GIT_CONFIG_VALUE_2=Me" || got[8] != "GIT_CONFIG_VALUE_3=me@x" {
		t.Errorf("overrides: %q", got)
	}
}

func TestInitCommandAllowlist(t *testing.T) {
	cfg := config.Defaults()
	cfg.Network = "allowlist"
	cfg.AllowDomains = []string{"*.example.com"}
	got := InitCommand(cfg, 1000, nil)
	if !slices.Contains(got, "--network=allowlist") || !slices.Contains(got, "--allow-domain=api.anthropic.com") ||
		got[len(got)-1] != "--allow-domain=*.example.com" {
		t.Errorf("InitCommand = %q", got)
	}
	cfg.Network = "restricted"
	for _, a := range InitCommand(cfg, 1000, nil) {
		if strings.HasPrefix(a, "--allow-domain") {
			t.Errorf("restricted mode got %q", a)
		}
	}
}

func TestProxyEnv(t *testing.T) {
	want := []string{
		"HTTP_PROXY=http://127.0.0.1:3128", "HTTPS_PROXY=http://127.0.0.1:3128",
		"http_proxy=http://127.0.0.1:3128", "https_proxy=http://127.0.0.1:3128",
		"NO_PROXY=localhost,127.0.0.1", "no_proxy=localhost,127.0.0.1",
	}
	if diff := cmp.Diff(want, ProxyEnv("127.0.0.1:3128")); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestConfigHash(t *testing.T) {
	p, cfg, plan := goldenPlan(t)
	base := RunInput{
		Container: project.ContainerName(p.ID, "default"),
		Labels:    labels.Container(p, "default", "ro", "feedface", "beef"),
		Hostname:  "asb-proj",
		Resources: cfg.Resources,
		Mounts:    plan.Mounts,
		Image:     "img:1",
		Command:   InitCommand(cfg, 1000, nil),
	}
	h := ConfigHash(base)
	if got := RunArgs(base); !slices.Contains(got, labels.Config+"="+h) {
		t.Errorf("RunArgs lacks the %s label: %q", labels.Config, got)
	}
	same := map[string]func(*RunInput){
		"image":  func(in *RunInput) { in.Image = "img:2" },
		"labels": func(in *RunInput) { in.Labels = labels.Container(p, "default", "ro", "cafe", "f00d") },
		"staged binary path": func(in *RunInput) {
			in.Mounts = slices.Clone(in.Mounts)
			for i := range in.Mounts {
				if in.Mounts[i].Dst == mounts.BinaryPath {
					in.Mounts[i].Src = "/home/u/.local/share/agent-sandbox/bin/fedcba9876543210/agent-sandbox"
				}
			}
		},
	}
	for name, mod := range same {
		in := base
		mod(&in)
		if ConfigHash(in) != h {
			t.Errorf("%s changed the config hash; it is only stale", name)
		}
	}
	open, allowCIDR := cfg, cfg
	open.Network = "open"
	allowCIDR.AllowCIDRs = []string{"10.0.0.0/8"}
	differ := map[string]func(*RunInput){
		"network":    func(in *RunInput) { in.Command = InitCommand(open, 1000, nil) },
		"allow_cidr": func(in *RunInput) { in.Command = InitCommand(allowCIDR, 1000, nil) },
		"mount": func(in *RunInput) {
			in.Mounts = append(slices.Clone(in.Mounts), mounts.Mount{Src: "/home/u/.aws", Dst: "/x", RO: true})
		},
		"readonly":  func(in *RunInput) { in.Mounts = slices.Clone(in.Mounts[:len(in.Mounts)-1]) },
		"resources": func(in *RunInput) { in.Resources.Memory = "1g" },
		"env file":  func(in *RunInput) { in.EnvFile = "/s.env" },
	}
	for name, mod := range differ {
		in := base
		mod(&in)
		if ConfigHash(in) == h {
			t.Errorf("%s did not change the config hash", name)
		}
	}
}

func TestInitCommandHostAddrs(t *testing.T) {
	host := []netip.Prefix{netip.MustParsePrefix("198.51.100.7/24"), netip.MustParsePrefix("2001:db8::5/64")}
	cfg := config.Defaults()
	got := InitCommand(cfg, 1000, host)
	for _, want := range []string{"--host-addr=198.51.100.7/24", "--host-addr=2001:db8::5/64"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s missing: %q", want, got)
		}
	}
	cfg.Network = "open"
	for _, a := range InitCommand(cfg, 1000, host) {
		if strings.HasPrefix(a, "--host-addr=") {
			t.Errorf("open mode has no rules, but got %s", a)
		}
	}
	// Host addresses change all the time; they must not make a running
	// sandbox look misconfigured.
	in := RunInput{Container: "c", Image: "img", Command: InitCommand(config.Defaults(), 1000, host)}
	other := in
	other.Command = InitCommand(config.Defaults(), 1000, host[:1])
	if ConfigHash(in) != ConfigHash(other) {
		t.Error("host addresses changed the config hash")
	}
}

func TestGitConfigAdd(t *testing.T) {
	env := GitSessionEnv("wt", "", "")
	got := GitConfigAdd(env, "safe.directory", "*")
	if got[0] != "GIT_CONFIG_COUNT=5" {
		t.Errorf("count = %q", got[0])
	}
	if got[len(got)-2] != "GIT_CONFIG_KEY_4=safe.directory" || got[len(got)-1] != "GIT_CONFIG_VALUE_4=*" {
		t.Errorf("appended = %q", got[len(got)-2:])
	}
	if len(GitConfigAdd(nil, "a", "b")) != 3 {
		t.Error("empty env not handled")
	}
}

func TestInitCommand(t *testing.T) {
	cfg := config.Defaults()
	cfg.Network = "restricted"
	cfg.AllowCIDRs = []string{"10.0.0.1", "192.168.1.0/24"}
	want := []string{"/usr/local/bin/agent-sandbox", "_init", "--network=restricted", "--idle=10m0s", "--uid=1000",
		"--allow-cidr=10.0.0.1", "--allow-cidr=192.168.1.0/24"}
	if diff := cmp.Diff(want, InitCommand(cfg, 1000, nil)); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// The Apple sandbox's seccomp filter is podman's profile evaluated for the
// capabilities podman gives a Linux sandbox; they must stay the same.
func TestSeccompCapsMatchPodmanCaps(t *testing.T) {
	var caps []string
	for _, c := range seccomp.SandboxCaps {
		caps = append(caps, strings.TrimPrefix(c, "CAP_"))
	}
	want := "--cap-add=" + strings.Join(caps, ",")
	if args := runArgs(RunInput{}, nil); !slices.Contains(args, want) {
		t.Errorf("podman run lacks %s: %q", want, args)
	}
}

// Without other GIT_CONFIG entries (git = "ro" on Apple) the numbering starts
// at 0, and unrelated variables are left alone.
func TestGitConfigAddWithoutExistingEntries(t *testing.T) {
	got := GitConfigAdd([]string{"HOME=/Users/u", "A=b"}, "safe.directory", "*")
	want := []string{"HOME=/Users/u", "A=b", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=*"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
