package setup

import (
	"context"
	"io"
	"os/exec"
)

// Runner runs a host command with inherited stdio (D2).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) error
}

// ExecRunner is the real host-command runner.
type ExecRunner struct {
	In       io.Reader
	Out, Err io.Writer
}

func (r ExecRunner) Run(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = r.In, r.Out, r.Err
	return cmd.Run()
}
