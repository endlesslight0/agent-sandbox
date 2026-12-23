package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"k8c.io/agent-sandbox/internal/app"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/trust"

	"github.com/google/go-cmp/cmp"
)

type recorder struct {
	runs   []app.RunOptions
	builds []image.BuildOptions
	trusts int
	calls  []string // management commands, rendered
	code   int
	err    error
}

func (r *recorder) cmds() commands {
	return commands{
		run: r.run, build: r.build, trust: r.trust,
		status: func(_ context.Context, all bool, _ io.Writer) error {
			r.calls = append(r.calls, fmt.Sprintf("status all=%v", all))
			return r.err
		},
		stop: func(_ context.Context, name string, all bool, _ io.Writer) error {
			r.calls = append(r.calls, fmt.Sprintf("stop name=%s all=%v", name, all))
			return r.err
		},
		worktreeList: func(context.Context, io.Writer) error {
			r.calls = append(r.calls, "worktree list")
			return r.err
		},
		worktreeRm: func(_ context.Context, name string, force, del bool, _ io.Writer) error {
			r.calls = append(r.calls, fmt.Sprintf("worktree rm %s force=%v delete=%v", name, force, del))
			return r.err
		},
		prune: func(_ context.Context, o app.PruneOptions, _ io.Writer) error {
			r.calls = append(r.calls, fmt.Sprintf("prune %+v scope=%d base=%v force=%v dry=%v yes=%v", o.Kinds, o.Scope, o.Base, o.Force, o.DryRun, o.Yes))
			return r.err
		},
		login: func(_ context.Context, o app.LoginOptions, _ io.Writer) error {
			r.calls = append(r.calls, fmt.Sprintf("login name=%s preset=%s yes=%v", o.Name, o.Preset, o.Yes))
			return r.err
		},
		logout: func(_ context.Context, name string, _ io.Writer) error {
			r.calls = append(r.calls, "logout "+name)
			return r.err
		},
		profiles: func(context.Context, io.Writer) error {
			r.calls = append(r.calls, "profiles")
			return r.err
		},
		scaffold: func(_ context.Context, o app.InitOptions, _ io.Writer) error {
			r.calls = append(r.calls, fmt.Sprintf("init base=%s caches=%q detect=%v", o.Base, o.Caches, o.DetectCaches))
			return r.err
		},
	}
}

func (r *recorder) trust(context.Context) error {
	r.trusts++
	return r.err
}

func (r *recorder) run(_ context.Context, o app.RunOptions) (int, error) {
	r.runs = append(r.runs, o)
	return r.code, r.err
}

func (r *recorder) build(_ context.Context, o image.BuildOptions) error {
	r.builds = append(r.builds, o)
	return r.err
}

func TestArgs(t *testing.T) {
	tests := []struct {
		args []string
		want app.RunOptions
	}{
		{nil, app.RunOptions{Name: "default"}},
		{[]string{"--"}, app.RunOptions{Name: "default"}},
		{[]string{"--", "claude", "-p", "hi"}, app.RunOptions{Name: "default", Cmd: []string{"claude", "-p", "hi"}}},
		{[]string{"-n", "dev", "--", "ls"}, app.RunOptions{Name: "dev", Cmd: []string{"ls"}}},
		{[]string{"--name=dev", "--", "build"}, app.RunOptions{Name: "dev", Cmd: []string{"build"}}},
		{[]string{"--strict", "--", "ls"}, app.RunOptions{Name: "default", Cmd: []string{"ls"}, Strict: true}},
		{[]string{"--gc", "-n", "x"}, app.RunOptions{Name: "x", GC: true}},
		{[]string{"--replace"}, app.RunOptions{Name: "default", Replace: true}},
		{[]string{"-n", "wt", "--git", "worktree"}, app.RunOptions{Name: "wt", Git: "worktree"}},
		{[]string{"--git=ro", "--name=x"}, app.RunOptions{Name: "x", Git: "ro"}},
		{[]string{"--profile", "claude", "--", "claude"}, app.RunOptions{Name: "default", Cmd: []string{"claude"}, Profile: "claude", ProfileSet: true}},
		{[]string{"--profile="}, app.RunOptions{Name: "default", ProfileSet: true}},
	}
	for _, tt := range tests {
		r := &recorder{}
		var stderr bytes.Buffer
		if code := run(tt.args, &stderr, r.cmds()); code != 0 {
			t.Errorf("%q: exit %d: %s", tt.args, code, stderr.String())
			continue
		}
		if len(r.runs) != 1 || len(r.builds) != 0 {
			t.Errorf("%q: runs %v, builds %v", tt.args, r.runs, r.builds)
			continue
		}
		if diff := cmp.Diff(tt.want, r.runs[0]); diff != "" {
			t.Errorf("%q (-want +got):\n%s", tt.args, diff)
		}
	}
}

func TestGitRequiresName(t *testing.T) {
	r := &recorder{}
	var stderr bytes.Buffer
	if code := run([]string{"--git", "worktree"}, &stderr, r.cmds()); code == 0 || !strings.Contains(stderr.String(), "requires -n") {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
	if len(r.runs) != 0 {
		t.Errorf("ran without -n: %v", r.runs)
	}
}

func TestUnknownPositionalIsError(t *testing.T) {
	r := &recorder{}
	var stderr bytes.Buffer
	if code := run([]string{"claude"}, &stderr, r.cmds()); code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if len(r.runs) != 0 || !strings.Contains(stderr.String(), "put the command after --") {
		t.Errorf("runs %v, stderr %q", r.runs, stderr.String())
	}
}

func TestExitCodePassthrough(t *testing.T) {
	r := &recorder{code: 42}
	if code := run([]string{"--", "false"}, &bytes.Buffer{}, r.cmds()); code != 42 {
		t.Errorf("exit %d, want 42", code)
	}
	r = &recorder{err: errors.New("boom")}
	var stderr bytes.Buffer
	if code := run(nil, &stderr, r.cmds()); code != 1 || !strings.Contains(stderr.String(), "agent-sandbox: boom") {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
}

func TestBuild(t *testing.T) {
	r := &recorder{}
	if code := run([]string{"build", "--pull"}, &bytes.Buffer{}, r.cmds()); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if diff := cmp.Diff([]image.BuildOptions{{Pull: true}}, r.builds); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if code := run([]string{"build", "extra"}, &bytes.Buffer{}, r.cmds()); code != 1 {
		t.Errorf("build with args: exit %d, want 1", code)
	}
}

func TestTrust(t *testing.T) {
	r := &recorder{}
	if code := run([]string{"trust"}, &bytes.Buffer{}, r.cmds()); code != 0 || r.trusts != 1 || len(r.runs) != 0 {
		t.Errorf("exit %d, trusts %d, runs %d", code, r.trusts, len(r.runs))
	}
	if code := run([]string{"trust", "now"}, &bytes.Buffer{}, r.cmds()); code != 1 {
		t.Errorf("trust with args: exit %d", code)
	}
}

func TestManagementCommands(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string
		code int
	}{
		{[]string{"status"}, "status all=false", 0},
		{[]string{"status", "--all"}, "status all=true", 0},
		{[]string{"stop"}, "stop name=default all=false", 0},
		{[]string{"stop", "-n", "dev"}, "stop name=dev all=false", 0},
		{[]string{"stop", "--all"}, "stop name=default all=true", 0},
		{[]string{"stop", "-n", "dev", "--all"}, "", 1},
		{[]string{"worktree", "list"}, "worktree list", 0},
		{[]string{"worktree", "rm", "dev", "--force", "--delete-branch"}, "worktree rm dev force=true delete=true", 0},
		{[]string{"worktree", "rm"}, "", 1},
		{[]string{"init"}, `init base= caches=[] detect=true`, 0},
		{[]string{"init", "--base", "alpine:3"}, `init base=alpine:3 caches=[] detect=true`, 0},
		{[]string{"init", "--caches", "go,npm"}, `init base= caches=["go" "npm"] detect=false`, 0},
		{[]string{"init", "--caches=pip", "--caches", "go"}, `init base= caches=["pip" "go"] detect=false`, 0},
		{[]string{"init", "--caches="}, `init base= caches=[] detect=false`, 0},
		{[]string{"init", "x"}, "", 1},
		{[]string{"prune", "containers"}, "prune {Containers:true Volumes:false Images:false State:false} scope=0 base=false force=false dry=false yes=false", 0},
		{[]string{"prune", "volumes", "images", "--orphaned", "-y"}, "prune {Containers:false Volumes:true Images:true State:false} scope=1 base=false force=false dry=false yes=true", 0},
		{[]string{"prune", "all", "--all-projects", "--base", "--force", "--dry-run"}, "prune {Containers:true Volumes:true Images:true State:true} scope=2 base=true force=true dry=true yes=false", 0},
		{[]string{"prune", "state", "--yes"}, "prune {Containers:false Volumes:false Images:false State:true} scope=0 base=false force=false dry=false yes=true", 0},
		{[]string{"prune", "everything"}, "", 1},
		{[]string{"prune", "all", "--orphaned", "--all-projects"}, "", 1},
		{[]string{"login", "claude"}, "login name=claude preset= yes=false", 0},
		{[]string{"login", "--preset", "opencode"}, "login name= preset=opencode yes=false", 0},
		{[]string{"login", "work", "--preset=claude", "-y"}, "login name=work preset=claude yes=true", 0},
		{[]string{"login", "ci", "--yes"}, "login name=ci preset= yes=true", 0},
		{[]string{"login"}, "login name= preset= yes=false", 0},
		{[]string{"login", "a", "b"}, "", 1},
		{[]string{"logout", "claude"}, "logout claude", 0},
		{[]string{"logout"}, "", 1},
		{[]string{"profiles"}, "profiles", 0},
		{[]string{"profiles", "x"}, "", 1},
	} {
		r := &recorder{}
		var stderr bytes.Buffer
		code := run(tt.args, &stderr, r.cmds())
		got := strings.Join(r.calls, ";")
		if code != tt.code || got != tt.want || len(r.runs) != 0 {
			t.Errorf("%q: exit %d, calls %q, runs %d; want exit %d, %q (stderr %q)", tt.args, code, got, len(r.runs), tt.code, tt.want, stderr.String())
		}
	}
}

// The internal probes run inside the guest; users never see them, but the
// CLI registers the hidden subcommands the engines call.
func TestHiddenInternalCommands(t *testing.T) {
	code := 0
	root := newRootCmd(&code, (&recorder{}).cmds())
	for _, name := range []string{"_sessions", "_ready", "_session"} {
		cmd, _, err := root.Find([]string{name})
		if err != nil || cmd.Name() != name || !cmd.Hidden {
			t.Errorf("%s: cmd=%v err=%v hidden=%v", name, cmd, err, cmd != nil && cmd.Hidden)
		}
	}
}

func TestSessionFlagsParse(t *testing.T) {
	r := &recorder{}
	root := newRootCmd(new(int), r.cmds())
	root.SetArgs([]string{"_session", "--uid", "502", "--gid", "20", "--", "true"})
	cmd, _, err := root.Find([]string{"_session"})
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Flags().Lookup("uid") == nil || cmd.Flags().Lookup("gid") == nil {
		t.Errorf("_session lacks --uid/--gid flags: %v", cmd.Flags())
	}

	// Execute the command through the root and assert the parsed values,
	// command arguments and stderr are passed to the session hook.
	var gotUID, gotGID int
	var gotCmd []string
	cmds := r.cmds()
	cmds.session = func(uid, gid int, args []string, log io.Writer) int {
		gotUID, gotGID, gotCmd = uid, gid, append([]string{}, args...)
		_, _ = io.WriteString(log, "session stderr")
		return 7
	}
	var stderr bytes.Buffer
	if code := run([]string{"_session", "--uid", "502", "--gid", "20", "--", "true", "arg"}, &stderr, cmds); code != 7 {
		t.Errorf("session exit code = %d, want 7", code)
	}
	if gotUID != 502 || gotGID != 20 || !slices.Equal(gotCmd, []string{"true", "arg"}) {
		t.Errorf("session hook args: uid=%d gid=%d cmd=%q", gotUID, gotGID, gotCmd)
	}
	if !strings.Contains(stderr.String(), "session stderr") {
		t.Errorf("session stderr = %q", stderr.String())
	}
}

func TestSessionRequiresDash(t *testing.T) {
	var stderr bytes.Buffer
	code := run([]string{"_session", "echo"}, &stderr, (&recorder{}).cmds())
	if code == 0 || !strings.Contains(stderr.String(), "follow --") {
		t.Errorf("code %d, stderr %q", code, stderr.String())
	}
}

func TestPruneWithoutKindShowsHelp(t *testing.T) {
	r := &recorder{}
	code := 0
	root := newRootCmd(&code, r.cmds())
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"prune"})
	if err := root.ExecuteContext(context.Background()); err != nil || code != 0 {
		t.Fatalf("prune: %v, exit %d", err, code)
	}
	if len(r.calls) != 0 || !strings.Contains(out.String(), "Usage:") || !strings.Contains(out.String(), "--all-projects") {
		t.Errorf("calls %q, output:\n%s", r.calls, out.String())
	}
}

// The real CLI process handles SIGINT and SIGTERM through runWithSignals:
// an interrupted command sees its context cancelled and the wrapper exits 1
// with the cancellation error instead of being terminated by the signal's
// default disposition.
func TestSignalWiring(t *testing.T) {
	for name, sig := range map[string]os.Signal{"SIGINT": os.Interrupt, "SIGTERM": syscall.SIGTERM} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=TestSignalHelperProcess")
			cmd.Env = append(os.Environ(), "ASB_SIGNAL_HELPER=1")
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil || line != "ready\n" {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("helper did not become ready: %q, %v, stderr %q", line, err, stderr.String())
			}
			if err := cmd.Process.Signal(sig); err != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if ee, ok := errors.AsType[*exec.ExitError](err); !ok || ee.ExitCode() != 1 {
					t.Fatalf("exit = %v, want exit 1; stderr %q", err, stderr.String())
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatal("wrapper did not stop on signal")
			}
			if !strings.Contains(stderr.String(), "context canceled") {
				t.Errorf("stderr = %q, want context canceled", stderr.String())
			}
		})
	}
}

func TestSignalContextRouting(t *testing.T) {
	// Only the main run command translates SIGINT/SIGTERM into context
	// cancellation; subcommands and hidden internal commands keep the default
	// disposition so prompts and commands ignoring ctx still terminate.
	defaultSignals := [][]string{
		{"_init"},
		{"_init", "--network=open"},
		{"_proxy", "--listen=127.0.0.1:0"},
		{"_session", "--", "true"},
		{"_sessions"},
		{"_ready"},
		{"build"},
		{"trust"},
		{"status"},
		{"stop"},
		{"worktree", "list"},
		{"prune", "all"},
		{"-n", "dev", "trust"},
		{"login", "claude"},
		{"logout", "claude"},
		{"profiles"},
		{"--profile", "x", "profiles"},
	}
	for _, args := range defaultSignals {
		if usesSignalContext(args) {
			t.Errorf("command %q would get cancel-on-signal handling", args)
		}
	}
	mainRun := [][]string{
		nil,
		{"--", "true"},
		{"-n", "dev", "--", "claude"},
		{"--", "_proxy"},
		{"--strict", "-n", "x"},
		{"--profile", "login"},
		{"--profile", "claude", "--", "claude"},
	}
	for _, args := range mainRun {
		if !usesSignalContext(args) {
			t.Errorf("main run command %q would keep default signal handling", args)
		}
	}
}

// Every _init argument error is _init output: the Apple wrapper reads the
// exit status from the last log line, so an error before initd.Main still
// logs the error and, on the vmnet profile, ends with the marker, whatever the
// flag and wherever --net-profile appears.
func TestPID1ArgumentErrorsKeepExitMarker(t *testing.T) {
	for _, args := range [][]string{
		{"_init", "--net-profile=vmnet", "--ro-bind-from=/a:/x:/b"},
		{"_init", "--net-profile=vmnet", "--ro-bind-from=relative:/x"},
		{"_init", "--net-profile=vmnet", "--idle=bogus"},
		{"_init", "--idle=bogus", "--net-profile=vmnet"},
		{"_init", "--net-profile", "vmnet", "--uid", "x"},
		{"_init", "--bogus", "--net-profile=vmnet"},
		{"_init", "--net-profile=vmnet", "positional"},
	} {
		var stderr bytes.Buffer
		if code := run(args, &stderr, (&recorder{}).cmds()); code != 1 {
			t.Errorf("%q: exit %d, want 1; stderr %q", args, code, stderr.String())
		}
		if !strings.HasSuffix(stderr.String(), "\n"+initd.FormatExit(1)+"\n") {
			t.Errorf("%q: stderr %q does not end with the exit marker", args, stderr.String())
		}
		if !strings.HasPrefix(stderr.String(), "agent-sandbox _init: ") || strings.Contains(stderr.String(), "agent-sandbox: ") {
			t.Errorf("%q: stderr %q is not only _init's own error line", args, stderr.String())
		}
	}
	// Podman reports the exit code itself: no marker off the vmnet profile.
	for _, args := range [][]string{
		{"_init", "--idle=bogus"},
		{"_init", "--net-profile=pasta", "--ro-bind-from=/a:/x:/b"},
	} {
		var stderr bytes.Buffer
		if code := run(args, &stderr, (&recorder{}).cmds()); code != 1 {
			t.Errorf("%q: exit %d, want 1; stderr %q", args, code, stderr.String())
		}
		if strings.Contains(stderr.String(), initd.ExitMarker) || !strings.HasPrefix(stderr.String(), "agent-sandbox _init: ") {
			t.Errorf("%q: stderr %q, want only the error line", args, stderr.String())
		}
	}
}

// _proxy must terminate on SIGTERM via the default disposition, not swallow
// it through the CLI's signal handler; _init relies on the proxy's death to
// stop the sandbox.
func TestProxyTerminatesOnSIGTERM(t *testing.T) {
	if os.Getuid() == 0 {
		// _proxy refuses to run as root by design (it runs as the sandbox
		// user), and CI containers often run tests as root.
		t.Skip("_proxy refuses to run as root")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	cmd := exec.Command(os.Args[0], "-test.run=TestProxySIGTERMHelperProcess")
	cmd.Env = append(os.Environ(), "ASB_PROXY_HELPER=1", "ASB_PROXY_ADDR="+addr)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("proxy did not listen on %s; stderr %q", addr, stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("_proxy exit = %v, want termination by SIGTERM", err)
		}
		ws, ok := ee.Sys().(syscall.WaitStatus)
		if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
			t.Fatalf("_proxy wait status = %v (error %v), want SIGTERM", ws, err)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("_proxy swallowed SIGTERM; stderr %q", stderr.String())
	}
}

func TestProxySIGTERMHelperProcess(t *testing.T) {
	if os.Getenv("ASB_PROXY_HELPER") != "1" {
		return
	}
	addr := os.Getenv("ASB_PROXY_ADDR")
	os.Exit(runWithSignals([]string{"_proxy", "--listen=" + addr}, os.Stderr, commands{}))
}

// A blocking prompt in a subcommand (trust/prune) keeps the default signal
// disposition, so SIGINT/SIGTERM still terminates it instead of hanging.
func TestSignalTerminatesBlockingPromptSubcommand(t *testing.T) {
	for name, sig := range map[string]os.Signal{"SIGINT": os.Interrupt, "SIGTERM": syscall.SIGTERM} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=TestPromptSubcommandHelper")
			cmd.Env = append(os.Environ(), "ASB_PROMPT_SUB_HELPER=1")
			stdinR, stdinW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = stdinR.Close(); _ = stdinW.Close() }()
			cmd.Stdin = stdinR
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil || line != "ready\n" {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("helper did not become ready: %q, %v, stderr %q", line, err, stderr.String())
			}
			if err := cmd.Process.Signal(sig); err != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("blocking prompt command exited 0 after signal")
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("prompt command ignored %v; stderr %q", sig, stderr.String())
			}
		})
	}
}

// A second signal restores default handling and kills a command that ignores
// the cancelled context.
func TestSecondSignalTerminatesCommandIgnoringContext(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestIgnoreContextHelper")
	cmd.Env = append(os.Environ(), "ASB_IGNORE_HELPER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "ready\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("helper did not become ready: %q, %v", line, err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		_ = cmd.Process.Kill()
		t.Fatalf("helper exited after only one signal: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if _, ok := errors.AsType[*exec.ExitError](err); !ok {
			t.Fatalf("second signal exit = %v, want signal termination", err)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("second signal did not terminate a command ignoring ctx")
	}
}

// Once the session starts (RunOptions.OnSession), SIGINT/SIGTERM no longer
// cancel or kill the wrapper: the session handles them, and the wrapper
// always survives to run the post-session scan (spec 4.2, 7).
func TestSignalsDuringSessionReachPostScan(t *testing.T) {
	for name, sig := range map[string]os.Signal{"SIGINT": os.Interrupt, "SIGTERM": syscall.SIGTERM} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=TestSessionSignalsHelper")
			cmd.Env = append(os.Environ(), "ASB_SESSION_HELPER=1")
			stdinR, stdinW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = stdinR.Close(); _ = stdinW.Close() }()
			cmd.Stdin = stdinR
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			_ = stdinR.Close()
			out := bufio.NewReader(stdout)
			line, err := out.ReadString('\n')
			if err != nil || line != "session\n" {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("helper did not start its session: %q, %v, stderr %q", line, err, stderr.String())
			}
			for range 2 {
				if err := cmd.Process.Signal(sig); err != nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					t.Fatal(err)
				}
				time.Sleep(100 * time.Millisecond)
			}
			_ = stdinW.Close() // the session ends
			rest, _ := io.ReadAll(out)
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("exit = %v, want 0; stdout %q, stderr %q", err, rest, stderr.String())
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatal("wrapper did not finish after the session")
			}
			if string(rest) != "runctx=context canceled\n" {
				t.Errorf("stdout after the session = %q, want the session-time cancellation", rest)
			}
		})
	}
}

func helperPromptCheck(t *testing.T) (*trust.Check, string) {
	t.Helper()
	root, err := os.MkdirTemp("", "asb-prompt-")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, trust.DirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("network = \"open\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := trust.Evaluate(root, trust.NewStore(t.TempDir(), "p-1"))
	if err != nil {
		t.Fatal(err)
	}
	return c, root
}

func TestPromptSubcommandHelper(t *testing.T) {
	if os.Getenv("ASB_PROMPT_SUB_HELPER") != "1" {
		return
	}
	c, root := helperPromptCheck(t)
	cmds := commands{trust: func(_ context.Context) error {
		fmt.Fprintln(os.Stdout, "ready")
		_, err := trust.PromptContext(c, root, "", os.Stdin, os.Stderr)
		return err
	}}
	os.Exit(runWithSignals([]string{"trust"}, os.Stderr, cmds))
}

func TestIgnoreContextHelper(t *testing.T) {
	if os.Getenv("ASB_IGNORE_HELPER") != "1" {
		return
	}
	cmds := commands{run: func(context.Context, app.RunOptions) (int, error) {
		fmt.Fprintln(os.Stdout, "ready")
		select {}
	}}
	os.Exit(runWithSignals(nil, os.Stderr, cmds))
}

// TestSignalHelperProcess is the subprocess of TestSignalWiring; it calls the
// same runWithSignals entry point main uses.
func TestSignalHelperProcess(t *testing.T) {
	if os.Getenv("ASB_SIGNAL_HELPER") != "1" {
		return
	}
	cmds := commands{
		run: func(ctx context.Context, _ app.RunOptions) (int, error) {
			fmt.Fprintln(os.Stdout, "ready")
			<-ctx.Done()
			return 1, ctx.Err()
		},
	}
	os.Exit(runWithSignals([]string{"--", "wait"}, os.Stderr, cmds))
}

// After a session, the idle-race retry re-arms startup handling: a signal
// that arrived during the session must not make the next one terminate, so
// one more signal cancels and only a second terminates.
func TestRetryRearmsSignals(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestRetrySignalsHelper")
	cmd.Env = append(os.Environ(), "ASB_RETRY_HELPER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	out := bufio.NewReader(stdout)
	for _, want := range []string{"session\n", "retry\n"} {
		if want == "retry\n" {
			// The session-time signal is sent before the retry is armed.
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
		}
		line, err := out.ReadString('\n')
		if err != nil || line != want {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("helper line = %q, %v; want %q, stderr %q", line, err, want, stderr.String())
		}
		if want == "session\n" {
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
		}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	// One signal after the retry re-arm cancels, it does not terminate.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		_ = cmd.Process.Kill()
		t.Fatalf("one signal after the retry terminated the wrapper: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	// The second one terminates a command that ignores the context.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if _, ok := errors.AsType[*exec.ExitError](err); !ok {
			t.Fatalf("second signal exit = %v, want termination", err)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("second signal after the retry did not terminate a command ignoring ctx")
	}
}

func TestRetrySignalsHelper(t *testing.T) {
	if os.Getenv("ASB_RETRY_HELPER") != "1" {
		return
	}
	cmds := commands{run: func(_ context.Context, o app.RunOptions) (int, error) {
		if o.OnSession == nil || o.OnRetry == nil {
			return 1, errors.New("missing session hooks")
		}
		o.OnSession()
		fmt.Fprintln(os.Stdout, "session")
		time.Sleep(300 * time.Millisecond) // let the outer test send a session-time signal
		o.OnRetry()
		fmt.Fprintln(os.Stdout, "retry")
		time.Sleep(3 * time.Second) // ignores ctx, like the engine Stream
		fmt.Fprintln(os.Stdout, "done")
		return 0, nil
	}}
	os.Exit(runWithSignals(nil, os.Stderr, cmds))
}

// TestSessionSignalsHelper is the subprocess of
// TestSignalsDuringSessionReachPostScan: its "session" lasts until stdin
// closes, then it reports the post-scan and its context state.
func TestSessionSignalsHelper(t *testing.T) {
	if os.Getenv("ASB_SESSION_HELPER") != "1" {
		return
	}
	cmds := commands{run: func(ctx context.Context, o app.RunOptions) (int, error) {
		if o.OnSession == nil {
			return 1, errors.New("no OnSession callback")
		}
		o.OnSession()
		fmt.Fprintln(os.Stdout, "session")
		_, _ = io.Copy(io.Discard, os.Stdin)
		// The first session signal cancels the run context; only a retry's
		// startup observes it. The scan's own context is uncancellable,
		// covered by the runSession tests.
		fmt.Fprintf(os.Stdout, "runctx=%v\n", ctx.Err())
		return 0, nil
	}}
	os.Exit(runWithSignals(nil, os.Stderr, cmds))
}
