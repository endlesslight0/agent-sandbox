package engine

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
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
	KillGroupOnCancel(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, &ExitError{Command: c.command(), Args: args, Code: ee.ExitCode(), Stderr: stderr.String()}
	}
	return out, err
}

// OutputTail implements Runner. stdout and stderr stream through
// TailBuffers, so the memory used is bounded by max however much the
// command prints.
func (c CLI) OutputTail(ctx context.Context, max int, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.bin(), args...)
	KillGroupOnCancel(cmd)
	stdout, stderr := &TailBuffer{Max: max}, &TailBuffer{Max: max}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return stdout.Bytes(), &ExitError{Command: c.command(), Args: args, Code: ee.ExitCode(), Stderr: string(stderr.Bytes())}
	}
	if err != nil {
		return nil, err
	}
	return stdout.Bytes(), nil
}

// KillGroupOnCancel makes the context end cmd's whole process group. The
// engine CLI (and setup's host probes) can run the real work in a child of its own (a shell wrapper).
// exec kills only the direct child, and a grandchild holding stdout open
// would keep Wait blocked past the context: run the CLI in its own process
// group, kill the group, and bound the wait for I/O so an escaped process
// cannot block it forever either. Not for Stream: an interactive session
// must stay in the terminal's foreground process group to receive Ctrl-C.
func KillGroupOnCancel(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killGroup(cmd.Process) }
	cmd.WaitDelay = time.Second
}

// killGroup kills the process group led by p. exec.Cmd's default Cancel
// reports os.ErrProcessDone when the process already finished, and so does
// killGroup, to keep the cancel race from turning a successful command into
// an error.
//
// os.Process knows a waited process is done (and on Linux signals through a
// pidfd), so p.Signal(0) answers race-free; checking it first keeps the raw
// group kill from hitting a reaped pid, and therefore group id, that was
// reused. The window between that check and the kill remains, so ESRCH from
// the kill is mapped too: on darwin and Linux kill(-pgid) reports ESRCH for a
// group that is gone, and EPERM only for a reused group owned by another
// user, which a root caller never sees because root may signal any process.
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

// TailBuffer is an io.Writer that keeps only the last Max bytes written
// (Max must be positive) in a buffer of at most 2*Max bytes. Once anything
// was dropped, Bytes leaves out the first kept line, which may be partial,
// so a cut line is never mistaken for a whole one.
type TailBuffer struct {
	Max       int
	buf       []byte
	truncated bool
}

// Write implements io.Writer; it never fails.
func (t *TailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if t.buf == nil {
		t.buf = make([]byte, 0, 2*t.Max)
	}
	if len(p) >= t.Max {
		t.truncated = t.truncated || len(t.buf) > 0 || len(p) > t.Max
		t.buf = append(t.buf[:0], p[len(p)-t.Max:]...)
		return n, nil
	}
	if len(t.buf)+len(p) > 2*t.Max {
		// Keep the last Max bytes; then len(buf)+len(p) < 2*Max.
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.Max:]...)
		t.truncated = true
	}
	t.buf = append(t.buf, p...)
	return n, nil
}

// Bytes returns a copy of the kept tail: at most Max bytes, without the
// leading (possibly partial) line if anything was dropped.
func (t *TailBuffer) Bytes() []byte {
	b, truncated := t.buf, t.truncated
	if len(b) > t.Max {
		b, truncated = b[len(b)-t.Max:], true
	}
	if truncated {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			return nil
		}
		b = b[i+1:]
	}
	return bytes.Clone(b)
}

// Stream implements Runner. It is meant for long-running interactive
// commands: SIGINT and SIGQUIT reach the child directly through the
// terminal's process group, so the wrapper ignores them; SIGTERM and SIGHUP
// are forwarded. A child killed by a signal reports 128+signal, like a shell.
func (c CLI) Stream(ctx context.Context, s Stdio, args ...string) (int, error) {
	// Honour ctx: non-interactive callers (log reads) bound it, and the
	// session exec passes a context without cancellation, so an interactive
	// session is unaffected.
	cmd := exec.CommandContext(ctx, c.bin(), args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.In, s.Out, s.Err
	if len(s.Env) > 0 {
		cmd.Env = mergeEnv(os.Environ(), s.Env)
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

// mergeEnv returns base with entries from over replacing same-named entries
// instead of duplicating them, so a secret or wrapper value cannot be
// shadowed by a host environment entry with the same name.
func mergeEnv(base, over []string) []string {
	out := make([]string, 0, len(base)+len(over))
	index := make(map[string]int, len(base)+len(over))
	add := func(kv string) {
		key, _, _ := strings.Cut(kv, "=")
		if i, ok := index[key]; ok {
			out[i] = kv
			return
		}
		index[key] = len(out)
		out = append(out, kv)
	}
	for _, kv := range base {
		add(kv)
	}
	for _, kv := range over {
		add(kv)
	}
	return out
}

// ReadyUnsupported is ProbeReady's result when the sandbox's staged binary
// refused `_ready` as an unexpected positional argument: it was built before
// the probe existed, so only a stale sandbox can run it (spec 2.4).
const ReadyUnsupported = -2

// ReadyExitCode is ExitCode for the ready probe: an older binary's exit-1
// refusal of the `_ready` subcommand is ReadyUnsupported, not the probe's own
// "no file yet".
func ReadyExitCode(ctx context.Context, err error) (int, error) {
	code, cerr := ExitCode(ctx, err)
	var ee *ExitError
	if cerr == nil && code == 1 && errors.As(err, &ee) && strings.Contains(ee.Stderr, `unexpected argument "_ready"`) {
		return ReadyUnsupported, nil
	}
	return code, cerr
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
