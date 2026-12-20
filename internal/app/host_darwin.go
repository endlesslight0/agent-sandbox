//go:build darwin

package app

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/selfbin"
	"k8c.io/agent-sandbox/internal/volstore"
)

// newEngine picks Apple container on macOS (spec 3.1). There is no podman
// path on macOS.
func newEngine() engine.Engine {
	return applecontainer.Client{R: engine.CLI{Bin: "container"}}
}

// hostProtectedPaths includes $TMPDIR, which is protected on macOS even when
// XDG_RUNTIME_DIR points elsewhere.
func hostProtectedPaths() []string { return []string{os.TempDir()} }

// volumesDir is the per-project host-directory volume store on Apple
// container (spec 3.5, 12.3).
func (e *env) volumesDir(dataDir string) string { return volstore.Root(dataDir) }

// stageBinaryOptions keeps staged binary directories referenced by existing
// containers: a running Apple sandbox shares its directory over virtiofs.
func (e *env) stageBinaryOptions(ctx context.Context) []selfbin.StageOptions {
	keep, ok := liveBinaryHashes(ctx, e.pm)
	return []selfbin.StageOptions{{Keep: keep, SkipPrune: !ok}}
}

// lockBinStage serializes selfbin staging/pruning with container creation on
// macOS so a concurrent start cannot prune a staged directory another
// invocation is about to reference in `container run` (spec 3.1, 12.3).
func (e *env) lockBinStage(ctx context.Context) (func(), error) {
	return flock.LockContext(ctx, filepath.Join(e.paths.DataDir, "bin-stage.lock"))
}

// buildRun builds the Apple container run and exec argv.
func (e *env) buildRun(rs *runState) error {
	// The _session shim refuses gid 0 (spec 4.3): fail before anything is
	// created rather than start a sandbox in which every session exits 126.
	if err := initd.CheckSessionGID(rs.execIn.GID); err != nil {
		return fmt.Errorf("%w: your primary group cannot be the session group on Apple container; run agent-sandbox with a non-zero primary gid", err)
	}

	// The sandbox's own network outlives its container (a replaced
	// container reuses it); stop and prune remove it. It is ensured before
	// lowering, as spec 12.5 describes, so the gateway can enter the PID 1
	// command in the single lowering pass. Run holds the sandbox lock from
	// here through the container start (withSandboxLock), which removes a
	// network this start created, or may have created (created is also set
	// with an ambiguous create error), if the start fails.
	nw, ok := e.pm.(engine.Networker)
	if !ok {
		return fmt.Errorf("%s has no sandbox networks; Apple container needs one per sandbox", e.pm.Name())
	}
	gateway, created, err := nw.EnsureNetwork(rs.ctx, rs.container, labels.Network(rs.proj, rs.o.Name))
	rs.networkCreated = created
	if err != nil {
		return err
	}
	hostname := project.Hostname(rs.proj.Root)
	// A gid _init refuses here but _session accepts (nobody's or the
	// proxy's) or a home with ':' still leaves a usable session: only the
	// passwd entry is skipped.
	su, err := sessionUser(hostUserName(), rs.execIn.GID, e.paths.Home)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: the session uid gets no passwd entry in the sandbox (HOME is still set): %v\n", err)
	}
	checkShare := func(dir string) error {
		return config.CheckShare(dir, e.configEnv())
	}
	in := applecontainer.Input{
		Container:  rs.container,
		Labels:     labels.Container(rs.proj, rs.o.Name, rs.cfg.Git, rs.im.imageID, rs.binHash),
		Resources:  rs.cfg.Resources,
		Plan:       rs.plan,
		Image:      rs.im.tag,
		DataDir:    rs.dataDir,
		Stat:       statPath,
		Resolve:    filepath.EvalSymlinks,
		CheckShare: checkShare,
		CommandWithBinds: func(binds applecontainer.GuestBinds) []string {
			return applecontainer.InitCommand(rs.cfg, rs.uid, rs.hostAddrs, hostname, gateway, binds, su)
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
		if err := applecontainer.PrepareStaged(rs.dataDir, rs.container, lowered.Staged); err != nil {
			return fmt.Errorf("staging file mounts: %w", err)
		}
		return nil
	}
	rs.runArgv, rs.cfgHash = lowered.Args, lowered.Hash
	rs.guestOverlaid = slices.Clone(binds.Ro)
	// Every mount destination counts, as podman lists them all on Linux.
	for _, b := range slices.Concat(binds.RoFrom, binds.RwFrom) {
		rs.guestOverlaid = append(rs.guestOverlaid, b.Dst)
	}
	// Apple container starts exec processes without a passwd entry for the
	// host uid, so HOME would be "/" (verified). The home volume is mounted
	// at the host user's home: say so explicitly.
	rs.execIn.Env = append(rs.execIn.Env, "HOME="+e.paths.Home)
	// Right after the sandbox starts, the roots of the virtiofs mounts (the
	// project, the main .git) show as owned by 0:0 in the guest; after about
	// a second they show as the session user's (verified). git refuses a
	// repository owned by another uid ("dubious ownership"), so an early
	// session, such as the first command of a fresh sandbox, fails in both
	// git modes. Inside the sandbox the host user owns everything the session
	// can see, so trust every directory.
	rs.execIn.Env = sandbox.GitConfigAdd(rs.execIn.Env, "safe.directory", "*")
	rs.execArgv = applecontainer.ExecArgs(rs.execIn)
	return nil
}

// hostUserName is the host user's short name ($USER when the user database
// has none).
func hostUserName() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

// sessionUser names the session uid in an Apple container guest (spec 12.3):
// the host user's short name, gid and home. A name the guest cannot use (a
// directory account such as first.last@corp, a space, more than 32 bytes) is
// made valid rather than dropped. When no entry can be built (a home with
// ':', a gid _init refuses) it returns an empty SessionUser and the reason,
// and the guest keeps an unnamed uid.
func sessionUser(name string, gid int, home string) (initd.SessionUser, error) {
	su := initd.SessionUser{Name: guestUserName(name), GID: gid, Home: home}
	if err := su.Validate(); err != nil {
		return initd.SessionUser{}, err
	}
	return su, nil
}

// guestUserName maps name onto initd's user name syntax: bytes outside
// [A-Za-z0-9_.-] become '_', a leading '.' or '-' too, and it is cut to 32
// bytes. An empty name becomes "user".
func guestUserName(name string) string {
	b := []byte(name)
	for i, c := range b {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' ||
			(i > 0 && (c == '.' || c == '-'))
		if !ok {
			b[i] = '_'
		}
	}
	if len(b) > 32 {
		b = b[:32]
	}
	if len(b) == 0 {
		return "user"
	}
	return string(b)
}

// goDownloadBusy says why the Go module download must not run now: the
// go-mod cache is a host directory shared by the project's sandboxes, so it
// is not written under a running session (spec 4.5).
func (e *env) goDownloadBusy(ctx context.Context) (string, error) {
	cs, err := e.pm.ListContainers(ctx, map[string]string{labels.ProjectID: e.proj.ID})
	if err != nil {
		return "", err
	}
	for _, c := range cs {
		if c.State == "running" {
			return "sandbox " + c.Labels[labels.Name] + " of this project is running and uses the module cache; stop it to download them", nil
		}
	}
	return "", nil
}

// goDownloadArgs is the Apple container run of the Go module download.
func goDownloadArgs(in sandbox.GoDownload) ([]string, error) {
	return applecontainer.GoDownloadArgs(in)
}
