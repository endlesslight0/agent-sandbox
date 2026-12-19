package setup

import (
	"context"
	"os"
	"os/exec"

	"k8c.io/agent-sandbox/internal/engine"
)

// OutputRunner runs a host command and returns its stdout. It is for
// read-only probes such as `opencode debug paths` and sqlite3.
type OutputRunner interface {
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecOutput is the real OutputRunner. It runs in neutralDir, never the
// process cwd.
type ExecOutput struct{}

func (ExecOutput) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = neutralDir
	// The context bounds the whole command: its process group is killed and
	// a leftover holder of its output cannot block the wait.
	engine.KillGroupOnCancel(cmd)
	return cmd.Output()
}

// CombinedRunner runs a host command and returns stdout and stderr together.
// Env is added to the child process environment; it never enters argv.
type CombinedRunner interface {
	CombinedOutput(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
}

// ExecCombined is the real CombinedRunner. It runs in neutralDir, never the
// process cwd.
type ExecCombined struct{}

func (ExecCombined) CombinedOutput(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = neutralDir
	engine.KillGroupOnCancel(cmd) // the 60 s verification timeout is a hard bound (spec 13.4)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	return cmd.CombinedOutput()
}
