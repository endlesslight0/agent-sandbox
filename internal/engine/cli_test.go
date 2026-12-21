package engine

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// A process group that is already gone is not an error: exec.Cmd treats
// os.ErrProcessDone as "the process finished first", so the cancel race must
// not turn a successful command into a failure. A live child that is not a
// group leader passes the p.Signal(0) check while no group has its id, so
// the group kill fails with ESRCH, as in the window after the check.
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
