package setup

import (
	"context"
	"os"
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

// CombinedRunner runs a host command and returns stdout and stderr together.
// Env is added to the child process environment; it never enters argv.
type CombinedRunner interface {
	CombinedOutput(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
}

// ExecCombined is the real CombinedRunner.
type ExecCombined struct{}

func (ExecCombined) CombinedOutput(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	return cmd.CombinedOutput()
}
