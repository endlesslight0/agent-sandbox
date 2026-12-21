package engine

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

// CLI runs the engine binary.
type CLI struct {
	Bin string // default "podman"
}

func (c CLI) command() string {
	if c.Bin == "" {
		return "podman"
	}
	return c.Bin
}

func (c CLI) bin() string {
	if c.Bin == "" {
		return "podman"
	}
	return c.Bin
}

// Output implements Runner.
func (c CLI) Output(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.bin(), args...)
	killGroupOnCancel(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, &ExitError{Command: c.command(), Args: args, Code: ee.ExitCode(), Stderr: stderr.String()}
	}
	return out, err
}

// Stream implements Runner. It is meant for long-running interactive
// commands: SIGINT and SIGQUIT reach the engine directly through the
// terminal's process group, so the wrapper ignores them; SIGTERM and SIGHUP
// are forwarded. An engine killed by a signal reports 128+signal, like a
// shell.
func (c CLI) Stream(_ context.Context, s Stdio, args ...string) (int, error) {
	cmd := exec.Command(c.bin(), args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.In, s.Out, s.Err

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	defer func() {
		signal.Stop(sigs)
		close(sigs)
	}()

	if err := cmd.Start(); err != nil {
		return -1, err
	}
	go func() {
		for sig := range sigs {
			if sig == syscall.SIGTERM || sig == syscall.SIGHUP {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()
	err := cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return ee.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

// killGroupOnCancel makes a cancelled Output kill the CLI's whole process
// group: the engine CLI can run the real work in a child of its own (a shell
// wrapper), and exec kills only the direct child, while a grandchild holding
// stdout open would keep Wait blocked past the context. WaitDelay bounds the
// wait for I/O too, so an escaped process cannot block it forever. Not for
// Stream: an interactive session must stay in the terminal's foreground
// process group to receive Ctrl-C.
func killGroupOnCancel(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killGroup(cmd.Process) }
	cmd.WaitDelay = time.Second
}

// killGroup kills the process group led by p. exec.Cmd's default Cancel
// reports os.ErrProcessDone when the process already finished, and so does
// killGroup, to keep the cancel race from turning a successful command into
// an error. p.Signal(0) answers race-free for a waited process, and ESRCH
// from the group kill is mapped too: a reaped pid, and so group id, may have
// been reused between the check and the kill.
func killGroup(p *os.Process) error {
	if err := p.Signal(syscall.Signal(0)); errors.Is(err, os.ErrProcessDone) {
		return err
	}
	if err := syscall.Kill(-p.Pid, syscall.SIGKILL); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	return nil
}

// ExitCode turns the result of Runner.Output into a probe's exit code: 0 on
// success, the command's own code if it ran and failed. A cancelled context
// is returned as its error (the killed child's code would otherwise look
// like a probe failure), and so is any other failure to run the command.
func ExitCode(ctx context.Context, err error) (int, error) {
	if cerr := ctx.Err(); cerr != nil {
		return -1, cerr
	}
	if err == nil {
		return 0, nil
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code, nil
	}
	return -1, err
}
