package engine

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
)

// CLI runs an engine binary (podman or container) as a child process.
type CLI struct {
	Bin string // default "podman"
}

func (c CLI) bin() string {
	if c.Bin == "" {
		return "podman"
	}
	return c.Bin
}

func (c CLI) command() string {
	bin := c.bin()
	if b := filepath.Base(bin); b != "." && b != "/" {
		return b
	}
	return bin
}

// Output implements Runner.
func (c CLI) Output(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.bin(), args...)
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
// commands: SIGINT and SIGQUIT reach the child directly through the
// terminal's process group, so the wrapper ignores them; SIGTERM and SIGHUP
// are forwarded. A child killed by a signal reports 128+signal, like a shell.
func (c CLI) Stream(_ context.Context, s Stdio, args ...string) (int, error) {
	cmd := exec.Command(c.bin(), args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.In, s.Out, s.Err
	if len(s.Env) > 0 {
		cmd.Env = append(os.Environ(), s.Env...)
	}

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
