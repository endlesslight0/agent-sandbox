//go:build !darwin

package app

import (
	"context"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/podman"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/selfbin"
)

// newEngine picks podman on non-Apple hosts (spec 3.1).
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
	rs.execArgv = sandbox.ExecArgs(rs.execIn)
	return nil
}

// goDownloadBusy never defers the download here: the go-mod cache is a
// named volume, and the per-project lock serializes downloads (spec 4.5).
func (e *env) goDownloadBusy(context.Context) (string, error) { return "", nil }

// goDownloadArgs is the podman run of the Go module download.
func goDownloadArgs(in sandbox.GoDownload) ([]string, error) { return sandbox.GoDownloadArgs(in), nil }
