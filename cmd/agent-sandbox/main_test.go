package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/app"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/initd"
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

// Every _init argument error is _init output: the Apple wrapper will read the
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
