package setup

import (
	"context"
	"os/exec"
)

// OutputRunner runs a host command and returns its stdout. It is for
// read-only probes such as `opencode debug paths` and sqlite3.
type OutputRunner interface {
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecOutput is the real OutputRunner.
type ExecOutput struct{}

func (ExecOutput) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}
