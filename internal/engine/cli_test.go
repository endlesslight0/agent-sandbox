package engine

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStreamEnvIsNotInArgv(t *testing.T) {
	var out bytes.Buffer
	code, err := (CLI{Bin: "/bin/sh"}).Stream(context.Background(),
		Stdio{Out: &out, Err: &out, Env: []string{"ASB_ENGINE_ENV=value-from-env"}},
		"-c", `printf %s "$ASB_ENGINE_ENV"`)
	if err != nil || code != 0 {
		t.Fatalf("code = %d, err = %v, out = %q", code, err, out.String())
	}
	if out.String() != "value-from-env" {
		t.Errorf("out = %q", out.String())
	}
}

func TestStreamEnvOverridesHostWithoutDuplicates(t *testing.T) {
	t.Setenv("ASB_ENGINE_ENV", "from-host")
	var out bytes.Buffer
	code, err := (CLI{Bin: "/bin/sh"}).Stream(context.Background(),
		Stdio{Out: &out, Err: &out, Env: []string{"ASB_ENGINE_ENV=from-session"}},
		"-c", `printf %s "$ASB_ENGINE_ENV"`)
	if err != nil || code != 0 || out.String() != "from-session" {
		t.Fatalf("Stream = %d, %v, %q", code, err, out.String())
	}
	merged := mergeEnv([]string{"A=1", "B=host", "C=3"}, []string{"B=session", "D=4"})
	if got, want := strings.Join(merged, "\n"), "A=1\nB=session\nC=3\nD=4"; got != want {
		t.Errorf("mergeEnv = %q, want %q", got, want)
	}
	var bCount int
	for _, kv := range merged {
		if strings.HasPrefix(kv, "B=") {
			bCount++
		}
	}
	if bCount != 1 {
		t.Errorf("duplicate B entries: %q", merged)
	}
}

func TestExitCode(t *testing.T) {
	ctx := context.Background()
	if code, err := ExitCode(ctx, nil); code != 0 || err != nil {
		t.Errorf("success = %d, %v", code, err)
	}
	if code, err := ExitCode(ctx, &ExitError{Code: 125}); code != 125 || err != nil {
		t.Errorf("exit 125 = %d, %v", code, err)
	}
	boom := errors.New("no such binary")
	if _, err := ExitCode(ctx, boom); !errors.Is(err, boom) {
		t.Errorf("start failure = %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	// The killed child's exit error must not be taken for a probe result.
	if _, err := ExitCode(cancelled, &ExitError{Code: -1}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled = %v", err)
	}
}

// TailBuffer keeps at most Max bytes, the end of what was written, starting
// at a line boundary once anything was dropped.
func TestTailBufferKeepsBoundedTail(t *testing.T) {
	tb := &TailBuffer{Max: 1024}
	line := []byte("agent-sandbox _proxy: denied attacker-chosen.example\n")
	for range 200000 { // ~10 MB
		if _, err := tb.Write(line); err != nil {
			t.Fatal(err)
		}
		if cap(tb.buf) > 2*tb.Max {
			t.Fatalf("buffer grew to %d bytes", cap(tb.buf))
		}
	}
	if _, err := tb.Write([]byte("agent-sandbox _init: exit status 7\n")); err != nil {
		t.Fatal(err)
	}
	got := tb.Bytes()
	if len(got) > tb.Max {
		t.Errorf("tail is %d bytes, want at most %d", len(got), tb.Max)
	}
	if !bytes.HasSuffix(got, []byte("agent-sandbox _init: exit status 7\n")) {
		t.Errorf("tail lacks the last line: %q", got[max(0, len(got)-80):])
	}
	if !bytes.HasPrefix(got, line) {
		t.Errorf("tail does not start at a line boundary: %q", got[:min(len(got), 80)])
	}
	small := &TailBuffer{Max: 1024}
	_, _ = small.Write([]byte("a\nb\n"))
	if string(small.Bytes()) != "a\nb\n" {
		t.Errorf("untruncated tail = %q", small.Bytes())
	}
}

// A process group that is already gone is not an error: exec.Cmd treats
// os.ErrProcessDone as "the process finished first", so the cancel race must
// not turn a successful command into a failure. A live child that is not a
// group leader passes the p.Signal(0) check while no group has its id, so
// the group kill fails with ESRCH, as in the window after the check.
func TestKillGroupMapsESRCH(t *testing.T) {
	cmd := exec.Command("sleep", "10")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if err := killGroup(cmd.Process); !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("killGroup(no such group) = %v, want os.ErrProcessDone", err)
	}
}

// A real process that exited and was waited is done for os.Process, so
// killGroup reports os.ErrProcessDone without signalling its old pid, which
// (and therefore its group id) may already belong to someone else.
func TestKillGroupWaitedProcessIsDone(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if err := killGroup(cmd.Process); !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("killGroup(waited) = %v, want os.ErrProcessDone", err)
	}
}

// OutputTail streams the command's stdout through a TailBuffer: a huge
// output costs O(max) memory and the last lines survive.
func TestOutputTailIsBounded(t *testing.T) {
	script := `i=0; while [ $i -lt 50000 ]; do echo "agent-sandbox _proxy: denied host-$i.example"; i=$((i+1)); done; echo "agent-sandbox _init: exit status 7"`
	out, err := (CLI{Bin: "/bin/sh"}).OutputTail(context.Background(), 4096, "-c", script)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) > 4096 {
		t.Errorf("OutputTail returned %d bytes, want at most 4096", len(out))
	}
	if !strings.HasSuffix(string(out), "agent-sandbox _init: exit status 7\n") {
		t.Errorf("tail lacks the last line: %q", out[max(0, len(out)-80):])
	}
	if !strings.HasPrefix(string(out), "agent-sandbox _proxy: denied host-") {
		t.Errorf("tail does not start at a line boundary: %q", out[:min(len(out), 80)])
	}
	// A failing command is an *ExitError carrying (bounded) stderr.
	_, err = (CLI{Bin: "/bin/sh"}).OutputTail(context.Background(), 4096, "-c", "echo boom >&2; exit 3")
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 3 || !strings.Contains(ee.Stderr, "boom") {
		t.Errorf("failing OutputTail = %v, want ExitError code 3 with stderr", err)
	}
	// The context still ends the command. The shell keeps a child around
	// (`sleep 10 & wait`), like an engine CLI that runs its work in a
	// child: killing only the shell must not leave Wait blocked on the
	// child's copy of stdout. The bound is below WaitDelay (1s), so only the
	// process-group kill can meet it, not WaitDelay giving up on the I/O.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (CLI{Bin: "/bin/sh"}).OutputTail(ctx, 4096, "-c", "sleep 10 & wait"); err == nil {
		t.Error("cancelled OutputTail succeeded")
	}
	if d := time.Since(start); d > 800*time.Millisecond {
		t.Errorf("cancelled OutputTail took %v, want well under WaitDelay: the process group was not killed", d)
	}
}

// Output stops at the context like OutputTail: the shell keeps a child
// holding stdout (`sleep 10 & wait`), so only killing the process group
// returns before WaitDelay (1s) instead of after the child's 10s.
func TestOutputStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (CLI{Bin: "/bin/sh"}).Output(ctx, "-c", "sleep 10 & wait"); err == nil {
		t.Error("cancelled Output succeeded")
	}
	if d := time.Since(start); d > 800*time.Millisecond {
		t.Errorf("cancelled Output took %v, want well under WaitDelay: the process group was not killed", d)
	}
}

// Stream honours ctx: a cancelled context stops the child instead of
// running it to completion (the log reads are bounded this way, and the
// session passes a context without cancellation).
func TestStreamStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	c := CLI{Bin: "sleep"}
	start := time.Now()
	if _, err := c.Stream(ctx, Stdio{}, "5"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Stream ran %v, want it stopped at the context", d)
	}
}
