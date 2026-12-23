//go:build !darwin

package app

import (
	"context"
	"path/filepath"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/podman"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/selfbin"

	"golang.org/x/sys/unix"
)

// newEngine picks podman on non-Apple hosts.
func newEngine() engine.Engine {
	return podman.Client{R: podman.CLI{}}
}

// hostProtectedPaths are the extra host paths protected only on this host.
func hostProtectedPaths() []string { return nil }

// volumesDir is empty on podman: volumes are runtime named volumes.
func (e *env) volumesDir(string) string { return "" }

// stageBinaryOptions needs no live hashes on Linux: a running sandbox's
// single-file bind mount keeps the old binary inode after unlink.
func (e *env) stageBinaryOptions(context.Context) []selfbin.StageOptions { return nil }

// lockBinStage is a no-op on Linux: a running sandbox's single-file bind
// mount keeps the old binary inode after the staged path is pruned.
func (e *env) lockBinStage(context.Context) (func(), error) { return func() {}, nil }

// buildRun builds the podman run and exec argv.
func (e *env) buildRun(rs *runState) error {
	runIn := sandbox.RunInput{
		Container: rs.container,
		Labels:    labels.Container(rs.proj, rs.o.Name, rs.cfg.Git, rs.im.imageID, rs.binHash),
		Hostname:  project.Hostname(rs.proj.Root),
		Resources: rs.cfg.Resources,
		Mounts:    rs.plan.Mounts,
		EnvFile:   rs.envFile,
		Image:     rs.im.tag,
		Command:   sandbox.InitCommand(rs.cfg, rs.uid, rs.hostAddrs),
	}
	rs.runArgv = sandbox.RunArgs(runIn)
	rs.cfgHash = sandbox.ConfigHash(runIn)
	return nil
}

// buildExecArgv builds the podman exec argv from the checked tree and plan.
func (e *env) buildExecArgv(rs *runState, plan mounts.Plan, tree string, gitEnv []string) []string {
	execIn := sandbox.ExecInput{
		Container: rs.container,
		UID:       rs.uid,
		GID:       rs.gid,
		Workdir:   workdir(e.cwd, rs.proj.Root, tree),
		TTY:       rs.tty,
		Env:       sandbox.SessionEnv(rs.cfg.Env, rs.profileKeys(), sessionEnv(rs.cfg, plan, gitEnv)),
		Cmd:       rs.command,
	}
	return sandbox.ExecArgs(execIn)
}

// ensureSandbox builds the podman argv and ensures the sandbox under its
// locks, with Replan re-checking the host files right before podman run.
func (e *env) ensureSandbox(ctx context.Context, rs *runState, replan func(context.Context) ([]string, string, error)) (*sandbox.Sandbox, error) {
	if err := e.buildRun(rs); err != nil {
		return nil, err
	}
	sb := e.newSandbox(rs)
	sb.ProjectLock = filepath.Join(e.paths.RuntimeDir, "project-"+rs.proj.ID+".lock")
	sb.Replan = replan
	if err := sb.Ensure(ctx); err != nil {
		return nil, err
	}
	return sb, nil
}

// The termios ioctl requests for login's hidden input (noEcho).
const (
	ioctlGetTermios = unix.TCGETS
	ioctlSetTermios = unix.TCSETS
)
