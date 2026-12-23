//go:build darwin

package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/selfbin"
	"k8c.io/agent-sandbox/internal/volstore"

	"golang.org/x/sys/unix"
)

// newEngine picks Apple container on macOS. There is no podman path on
// macOS.
func newEngine() engine.Engine {
	return applecontainer.Client{R: engine.CLI{Bin: "container"}}
}

// hostProtectedPaths includes $TMPDIR, which is protected on macOS even when
// XDG_RUNTIME_DIR points elsewhere.
func hostProtectedPaths() []string { return []string{os.TempDir()} }

// volumesDir is the per-project host-directory volume store on Apple
// container (spec 3.5).
func (e *env) volumesDir(dataDir string) string { return volstore.Root(dataDir) }

// stageBinaryOptions keeps staged binary directories referenced by existing
// containers: a running Apple sandbox shares its directory over virtiofs.
func (e *env) stageBinaryOptions(ctx context.Context) []selfbin.StageOptions {
	keep, ok := liveBinaryHashes(ctx, e.pm)
	return []selfbin.StageOptions{{Keep: keep, SkipPrune: !ok}}
}

// lockBinStage serializes selfbin staging/pruning with container creation on
// macOS so a concurrent start cannot prune a staged directory another
// invocation is about to reference in `container run`.
func (e *env) lockBinStage(ctx context.Context) (func(), error) {
	return flock.LockContext(ctx, filepath.Join(e.paths.DataDir, "bin-stage.lock"))
}

// buildRun builds the Apple container run argv and stage callback.
func (e *env) buildRun(rs *runState) error {
	// The sandbox's own network outlives its container (a replaced
	// container reuses it); stop and prune remove it. It is ensured before
	// lowering, so the gateway can enter the PID 1 command in the single
	// lowering pass. Run holds the sandbox lock from here through the
	// container start (withSandboxLock), which removes a network this start
	// created, or may have created (created is also set with an ambiguous
	// create error), if the start fails.
	gateway, created, err := e.pm.EnsureNetwork(rs.ctx, rs.container, labels.Network(rs.proj, rs.o.Name))
	// buildRun also runs again in Replan, where EnsureNetwork reports
	// created=false for the network this start's first pass created.
	rs.networkCreated = rs.networkCreated || created
	if err != nil {
		return err
	}
	hostname := project.Hostname(rs.proj.Root)
	checkShare := func(dir string) error {
		return config.CheckShare(dir, e.configEnv())
	}
	in := applecontainer.Input{
		Container:  rs.container,
		Labels:     labels.Container(rs.proj, rs.o.Name, rs.cfg.Git, rs.im.imageID, rs.binHash),
		Resources:  rs.cfg.Resources,
		Plan:       rs.plan,
		EnvFile:    rs.envFile,
		Image:      rs.im.tag,
		DataDir:    rs.dataDir,
		Stat:       statPath,
		Resolve:    filepath.EvalSymlinks,
		CheckShare: checkShare,
		CommandWithBinds: func(binds applecontainer.GuestBinds) []string {
			return applecontainer.InitCommand(rs.cfg, rs.uid, rs.hostAddrs, hostname, gateway, binds)
		},
	}
	lowered, binds, err := applecontainer.Lower(in)
	if err != nil {
		return err
	}
	rs.stage = func() error {
		if err := verifyAppleMountSources(lowered.Sources, checkShare); err != nil {
			return err
		}
		if err := verifyAppleMountTargets(rs.plan, lowered.Sources); err != nil {
			return err
		}
		if err := verifyAppleHostVolumeMarkers(rs.plan); err != nil {
			return err
		}
		if err := applecontainer.PrepareStaged(rs.dataDir, rs.container, lowered.Staged); err != nil {
			return fmt.Errorf("staging file mounts: %w", err)
		}
		return nil
	}
	rs.runArgv, rs.cfgHash = lowered.Args, lowered.Hash
	rs.guestOverlaid = slices.Clone(binds.ReadOnlyPaths)
	// Every mount destination counts, as podman lists them all on Linux.
	for _, b := range slices.Concat(binds.RoFrom, binds.RwFrom) {
		rs.guestOverlaid = append(rs.guestOverlaid, b.Dst)
	}
	return nil
}

// buildExecArgv builds the Apple container exec argv from the checked plan.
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
	// Apple container starts exec processes without a passwd entry for the
	// host uid, so HOME would be "/" (verified). The home volume is mounted
	// at the host user's home: say so explicitly.
	execIn.Env = append(execIn.Env, "HOME="+e.paths.Home)
	// Right after the sandbox starts, the roots of the virtiofs mounts (the
	// project, the main .git) show as owned by 0:0 in the guest; after about
	// a second they show as the session user's (verified). git refuses a
	// repository owned by another uid ("dubious ownership"), so an early
	// session, such as the first command of a fresh sandbox, fails in both
	// git modes. Inside the sandbox the host user owns everything the session
	// can see, so trust every directory.
	execIn.Env = sandbox.GitConfigAdd(execIn.Env, "safe.directory", "*")
	return applecontainer.ExecArgs(execIn)
}

// ensureSandbox holds the sandbox lock from the Apple network ensure through
// the container start, then removes a network this start created if it
// failed. The first buildRun gives EnsureHeld the current ConfigHash to
// compare with a running sandbox; Replan checks and prepares the host tree
// again right before the container starts, once no container of this sandbox
// is left, and its re-lowered staging callback replaces the first one.
func (e *env) ensureSandbox(ctx context.Context, rs *runState, replan func(context.Context) ([]string, string, error)) (*sandbox.Sandbox, error) {
	var sb *sandbox.Sandbox
	err := e.withSandboxLock(ctx, rs, func() error {
		if err := e.buildRun(rs); err != nil {
			return err
		}
		sb = e.newSandbox(rs)
		sb.Replan = func(ctx context.Context) ([]string, string, error) {
			argv, hash, err := replan(ctx)
			if err == nil {
				sb.Stage = rs.stage
			}
			return argv, hash, err
		}
		return sb.EnsureHeld(ctx)
	})
	if err != nil {
		return nil, err
	}
	return sb, nil
}

// The termios ioctl requests for login's hidden input (noEcho).
const (
	ioctlGetTermios = unix.TIOCGETA
	ioctlSetTermios = unix.TIOCSETA
)
