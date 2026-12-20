package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
)

// errReusedGone reports that a reused running container stopped or vanished
// before its ready probe completed; ensure falls through to starting fresh.
var errReusedGone = errors.New("reused container stopped before ready")

// errReusedNoProbe reports that a reused stale container's binary predates
// the `_ready` probe, so its readiness cannot be proved.
var errReusedNoProbe = errors.New("reused container's binary has no ready probe")

// ErrSessionNotStarted reports that the session command never ran: the
// context was cancelled before its exec, the engine could not start it, or
// the idle-race restart failed. The caller can skip the post-session scan
// (nothing ran), while any other error still scans what the session changed.
var ErrSessionNotStarted = errors.New("session did not start")

// cleanupTimeout bounds best-effort cleanup steps (log reads and similar)
// that run on a non-cancelled context; a variable for tests.
var cleanupTimeout = 15 * time.Second

// Sandbox is one named sandbox of one project, fully resolved.
type Sandbox struct {
	Engine engine.Engine
	Stdio  engine.Stdio // the session's stdio
	Log    io.Writer    // wrapper messages and logs of failed containers

	Container string            // container name
	DataDir   string            // holds staged read-only file copies (Apple)
	Lookup    map[string]string // labels identifying this sandbox
	RunArgv   []string          // podman run argv (RunArgs)
	LockDir   string            // holds <container>.lock
	// PruneLock, if set, is held shared while the container is ensured, so
	// prune cannot remove a volume or image between its check and podman run.
	PruneLock string

	Volumes      []mounts.Volume
	VolumeLabels map[string]string
	VolumeImage  string // image for the one-shot volume init container
	UID, GID     int
	SeedDir      string // home seed; ignored if missing
	TmpDir       string // where the seed copy is staged

	ReadyTimeout time.Duration // default 10s
	ReadyPoll    time.Duration // default 100ms

	// ImageID and BinaryHash are what a new container would get; a running
	// container with other values is stale (spec 2.4 step 6).
	ImageID    string
	BinaryHash string
	// GitMode must match the running container's: its mounts differ.
	GitMode string
	// GitOverride means GitMode comes from --git, not the config. A running
	// container in another git mode is then refused even with Replace: a
	// one-off mode must not take over a sandbox (spec 2.4).
	GitOverride bool
	// ConfigHash (ConfigHash of the run input) must match the running
	// container's Config label: otherwise it enforces an older policy.
	ConfigHash string
	// Replace stops and removes a running container that does not match
	// (git mode, config, image or binary) instead of refusing or warning,
	// and starts a new one. Sessions still in the old one are killed.
	Replace bool

	// SessionEnv are secret K=V values for the exec CLI process environment
	// (Apple). They are read once per session start and reused on a retry;
	// only their names enter argv. Podman leaves this empty.
	SessionEnv []string

	// Stage, if set, prepares host files a new container mounts (Apple's
	// staged file mounts). It runs only when a container is about to start,
	// after any previous one and its staged files are gone, so a running
	// container's mounts never change under it.
	Stage func() error

	// OnSession is called just before the session's exec, and OnRetry just
	// before the idle-race retry's startup work. The CLI stops treating
	// signals as fatal for the session and re-arms that for the retry
	// (spec 4.2).
	OnSession func()
	OnRetry   func()

	ensured bool // Ensure ran; Exec does not repeat it
}

// Ensure makes sure the container runs. Exec does this itself; callers that
// hold locks while preparing images call Ensure first, so they can release
// them before the session, which may run for hours.
func (s *Sandbox) Ensure(ctx context.Context) error {
	if err := s.ensureLocked(ctx); err != nil {
		return err
	}
	s.ensured = true
	return nil
}

// EnsureHeld is Ensure for a caller that already holds the sandbox lock
// (<LockDir>/<Container>.lock) and, if PruneLock is set, the prune lock
// shared. It takes neither: Apple starts hold the sandbox lock from the
// network ensure through the container start, so a concurrent failed start's
// network cleanup cannot remove the network in between (spec 12.5).
func (s *Sandbox) EnsureHeld(ctx context.Context) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	s.ensured = true
	return nil
}

// Exec ensures the container runs and execs execArgv (ExecArgs) in it,
// returning the session's exit code. If the container vanished between the
// check and the exec (it went idle), it is started again and the exec
// retried exactly once (spec 2.4).
func (s *Sandbox) Exec(ctx context.Context, execArgv []string) (int, error) {
	if !s.ensured {
		if err := s.ensureLocked(ctx); err != nil {
			return 1, err
		}
	}
	execOnce := func() (int, error) {
		if s.OnSession != nil {
			s.OnSession()
		}
		// A signal between the caller's startup check and here still ends
		// the wait: never start a session on an already cancelled context.
		if err := ctx.Err(); err != nil {
			return 1, fmt.Errorf("%w: %w", ErrSessionNotStarted, err)
		}
		stdio := s.Stdio
		if len(s.SessionEnv) > 0 {
			stdio.Env = s.SessionEnv
		}
		// The session itself is not cancellable: a signal during it belongs
		// to the session, and the wrapper must survive to run the
		// post-session scan (spec 4.2, 7). Startup around it stays
		// cancellable.
		return s.Engine.Exec(context.WithoutCancel(ctx), stdio, engine.ExecSpec{Args: execArgv})
	}
	code, err := execOnce()
	if err != nil && code < 0 {
		// The engine CLI could not start: the command never ran.
		return code, fmt.Errorf("%w: %w", ErrSessionNotStarted, err)
	}
	// 125 is podman's own failure code. Retry only if the container is gone.
	// Other engines (Apple container) pass a command's own exit code through
	// unchanged, so a command exiting 125 must never be retried there. Apple's
	// CLI also never uses 125 for a stopped/missing container: exec exits 1
	// (verified on 1.7.1), which cannot be told from the command's own exit 1,
	// and retrying could run the command twice. A lost idle race surfaces as
	// the CLI's error and the user runs the command again (spec 2.4, 12.3).
	if err == nil && code == 125 && s.Engine.RetriesExecOn125() {
		running, rerr := s.running(ctx)
		if rerr == nil && !running {
			fmt.Fprintln(s.Log, "agent-sandbox: the sandbox stopped before the session started; starting it again")
			// The restart is startup again: re-arm signal handling.
			if s.OnRetry != nil {
				s.OnRetry()
			}
			if serr := s.ensureLocked(ctx); serr != nil {
				// The restart failed, so the session ends here: hand
				// signals back to the session mode that protects the
				// post-session scan.
				if s.OnSession != nil {
					s.OnSession()
				}
				code, err = 1, fmt.Errorf("%w: %w", ErrSessionNotStarted, serr)
			} else {
				code, err = execOnce()
			}
		}
	}
	return code, err
}

func (s *Sandbox) ensureLocked(ctx context.Context) error {
	if s.PruneLock != "" {
		unlockPrune, err := flock.LockShared(s.PruneLock)
		if err != nil {
			return err
		}
		defer unlockPrune()
	}
	unlock, err := flock.Lock(filepath.Join(s.LockDir, s.Container+".lock"))
	if err != nil {
		return err
	}
	defer unlock()
	return s.ensure(ctx)
}

// ensure makes sure the container is running. Must hold the lock.
func (s *Sandbox) ensure(ctx context.Context) error {
	cs, err := s.Engine.ListContainers(ctx, s.Lookup)
	if err != nil {
		return err
	}
reuse:
	for i, c := range cs {
		if c.State != "running" {
			continue
		}
		var reason string
		var warnStale bool
		switch mode := c.Labels[labels.GitMode]; {
		case s.GitMode != "" && mode != s.GitMode:
			if s.GitOverride {
				return fmt.Errorf("sandbox %s is running in git mode %q, not %q; use another -n NAME for --git %s", s.Container, mode, s.GitMode, s.GitMode)
			}
			if !s.Replace {
				return fmt.Errorf("the running sandbox uses git mode %q but the config now says %q; run 'agent-sandbox stop -n %s' first, or use --replace", mode, s.GitMode, c.Labels[labels.Name])
			}
			reason = "it uses another git mode"
		case s.ConfigHash != "" && c.Labels[labels.Config] != s.ConfigHash:
			if !s.Replace {
				return fmt.Errorf("the running sandbox was started with a different configuration (network, mounts, readonly, resources, ...) and would not enforce the current one; run 'agent-sandbox stop -n %s' first, or use --replace", c.Labels[labels.Name])
			}
			reason = "it was started with a different configuration"
		case s.stale(c):
			if s.Replace {
				reason = "it runs an older image or agent-sandbox binary"
			} else {
				// Used anyway: an older image or binary enforces the same policy.
				warnStale = true
			}
		}
		if warnStale {
			fmt.Fprintf(s.Log, "agent-sandbox: the sandbox runs an older image or agent-sandbox binary; 'agent-sandbox stop -n %s' or --replace to pick up the new one\n", c.Labels[labels.Name])
		}
		if reason == "" {
			// The container may still be starting: a previous invocation can
			// have been interrupted before _init finished its setup. Never
			// reuse it until the ready check proves setup completed.
			oldBinary := s.BinaryHash != "" && c.Labels[labels.Binary] != s.BinaryHash
			retry, err := s.waitReused(ctx, oldBinary)
			if errors.Is(err, errReusedNoProbe) {
				// Never removed: it may have sessions, and the older
				// binary that started it proved it ready back then.
				return fmt.Errorf("the running sandbox was started by an older agent-sandbox binary that cannot report whether it is ready; run 'agent-sandbox stop -n %s' first (its sessions end), or use --replace", c.Labels[labels.Name])
			}
			if err != nil {
				return err
			}
			if !retry {
				return nil
			}
			cs, err = s.Engine.ListContainers(ctx, s.Lookup)
			if err != nil {
				return err
			}
			break reuse
		}
		fmt.Fprintf(s.Log, "agent-sandbox: replacing the running sandbox (%s); its sessions end\n", reason)
		if err := s.Engine.Stop(ctx, c.ID, 10); err != nil {
			return fmt.Errorf("stopping the old sandbox: %w", err)
		}
		if err := s.Engine.Remove(ctx, c.ID); err != nil {
			s.removeStaged()
			return fmt.Errorf("removing the old sandbox: %w", err)
		}
		s.removeStaged()
		cs = slices.Delete(cs, i, i+1)
		break
	}
	for _, c := range cs {
		code := s.Engine.StoppedExitCode(ctx, c)
		if code == engine.ExitUnknown {
			fmt.Fprintf(s.Log, "agent-sandbox: the previous sandbox stopped without reporting an exit code; its logs:\n")
		} else if code != 0 {
			fmt.Fprintf(s.Log, "agent-sandbox: the previous sandbox exited with code %d; its logs:\n", code)
		}
		if code != 0 {
			if err := s.Engine.Logs(ctx, c.ID, s.Log); err != nil {
				fmt.Fprintf(s.Log, "agent-sandbox: reading logs: %v\n", err)
			}
		}
		if err := s.Engine.Remove(ctx, c.ID); err != nil {
			s.removeStaged()
			return err
		}
		s.removeStaged()
	}
	if err := s.ensureVolumes(ctx); err != nil {
		return err
	}
	if s.Stage != nil {
		if err := s.Stage(); err != nil {
			s.removeStaged()
			return err
		}
	}
	if err := s.Engine.Run(ctx, engine.RunSpec{Args: s.RunArgv}); err != nil {
		// Staged copies can hold config mounts (a kubeconfig); a failed start
		// must not leave them behind. If the context was cancelled (Ctrl-C),
		// also remove a container the runtime may already have created.
		if ctx.Err() != nil {
			s.removeCancelledStart(ctx)
		} else {
			s.removeStaged()
		}
		return fmt.Errorf("starting the sandbox: %w", err)
	}
	return s.waitReady(ctx, true, false)
}

// waitReused waits for a running container to be ready. It returns
// retry=true when the container stopped before ready, so ensure lists
// containers again and starts fresh; otherwise it returns the wait result.
func (s *Sandbox) waitReused(ctx context.Context, oldBinary bool) (retry bool, err error) {
	err = s.waitReady(ctx, false, oldBinary)
	if !errors.Is(err, errReusedGone) {
		return false, err
	}
	fmt.Fprintln(s.Log, "agent-sandbox: the reused sandbox stopped before it was ready; starting it again")
	return true, nil
}

// waitReady polls for _init's ready file. For a freshly started container,
// exit before ready or timeout prints the logs and removes the container: a
// sandbox whose setup failed is never used. For a reused running container,
// a stop before ready returns errReusedGone so ensure can start fresh, and a
// timeout keeps a sandbox with live sessions instead of killing them.
// oldBinary says a reused container runs another agent-sandbox binary: if
// that binary predates `_ready`, the wait returns errReusedNoProbe at once
// instead of polling an answer that never comes (spec 2.4).
func (s *Sandbox) waitReady(ctx context.Context, fresh, oldBinary bool) error {
	timeout, poll := s.ReadyTimeout, s.ReadyPoll
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	if poll == 0 {
		poll = 100 * time.Millisecond
	}
	// cancelCleanup ends a cancelled wait. A fresh start is removed and its
	// staged copies deleted; a reused running sandbox is left alone, since
	// its sessions and mounts may still need it.
	cancelCleanup := func() error {
		if fresh {
			s.removeCancelledStart(ctx)
		}
		return ctx.Err()
	}
	deadline := time.Now().Add(timeout)
	for {
		if ctx.Err() != nil {
			return cancelCleanup()
		}
		// Non-empty, not just present: _init creates it empty at the start of
		// setup and writes it after the privilege drop.
		code, err := s.Engine.ProbeReady(ctx, s.Container)
		if err != nil {
			if ctx.Err() != nil {
				return cancelCleanup()
			}
			if fresh {
				return s.failStart(ctx, "the ready check failed", err)
			}
			return err
		}
		if code == initd.ReadyOK {
			return nil
		}
		if code == engine.ReadyUnsupported {
			if !fresh && oldBinary {
				return errReusedNoProbe
			}
			// The current binary has `_ready`: this is not its answer.
			code = initd.ReadyNotYet
		}
		if code == initd.ReadyUncheckable {
			// The probe could not check the ready file (permission or a
			// non-regular file): retrying cannot help.
			if fresh {
				return s.failStart(ctx, "the ready check could not check the ready file", nil)
			}
			return fmt.Errorf("the ready check could not check the ready file in the running sandbox %s", s.Container)
		}
		if code != initd.ReadyNotYet { // not just "no file yet": is the container still there?
			running, err := s.running(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return cancelCleanup()
				}
				if fresh {
					return s.failStart(ctx, "checking whether the sandbox is still running", err)
				}
				return err
			}
			if !running {
				if !fresh {
					return errReusedGone
				}
				return s.failStart(ctx, "the sandbox exited during startup", nil)
			}
		}
		if time.Now().After(deadline) {
			if ctx.Err() != nil {
				return cancelCleanup()
			}
			if !fresh {
				n, err := s.Engine.SessionCount(ctx, s.Container)
				if err != nil {
					fmt.Fprintf(s.Log, "agent-sandbox: the running sandbox did not become ready within %v and its session count could not be read (%v); not removing it\n", timeout, err)
					return fmt.Errorf("the sandbox did not become ready within %v; cannot count sessions: %w", timeout, err)
				}
				if n > 0 {
					fmt.Fprintf(s.Log, "agent-sandbox: the running sandbox has %d active session(s) but did not become ready within %v; not removing it\n", n, timeout)
					return fmt.Errorf("the sandbox did not become ready within %v", timeout)
				}
			}
			return s.failStart(ctx, fmt.Sprintf("the sandbox did not become ready within %v", timeout), nil)
		}
		select {
		case <-ctx.Done():
			return cancelCleanup()
		case <-time.After(poll):
		}
	}
}

// removeForCleanup removes a container this start created, using a
// non-cancelled context, and then removes its staged copies. Staged copies
// are removed even when container removal fails: they can hold config mounts.
func (s *Sandbox) removeForCleanup(ctx context.Context, description string) {
	if err := s.Engine.Remove(context.WithoutCancel(ctx), s.Container); err != nil {
		fmt.Fprintf(s.Log, "agent-sandbox: %s: %v\n", description, err)
	}
	s.removeStaged()
}

func (s *Sandbox) removeCancelledStart(ctx context.Context) {
	s.removeForCleanup(ctx, "removing the cancelled start")
}

func (s *Sandbox) failStart(ctx context.Context, msg string, cause error) error {
	// A failed fresh start is cleaned up even if the wait context was
	// cancelled or nearly expired; never abandon the container or staged
	// copies because of a cancelled context.
	cleanupCtx := context.WithoutCancel(ctx)
	if cause != nil {
		fmt.Fprintf(s.Log, "agent-sandbox: %s: %v; its logs:\n", msg, cause)
	} else {
		fmt.Fprintf(s.Log, "agent-sandbox: %s; its logs:\n", msg)
	}
	// Bound the log read like the other cleanup paths: a wedged engine CLI
	// must not keep the wrapper here.
	logsCtx, cancel := context.WithTimeout(cleanupCtx, cleanupTimeout)
	defer cancel()
	if err := s.Engine.Logs(logsCtx, s.Container, s.Log); err != nil {
		fmt.Fprintf(s.Log, "agent-sandbox: reading logs: %v\n", err)
	}
	s.removeForCleanup(ctx, "removing the failed sandbox")
	if cause != nil {
		return fmt.Errorf("%s: %w", msg, cause)
	}
	return errors.New(msg)
}

// removeStaged deletes this sandbox's staged read-only file copies after
// its container is gone. They contain copies of config mounts (for example a
// kubeconfig) and must not outlive the container.
func (s *Sandbox) removeStaged() {
	if s.DataDir == "" {
		return
	}
	if err := engine.RemoveStaged(s.DataDir, s.Container); err != nil {
		fmt.Fprintf(s.Log, "agent-sandbox: removing staged files: %v\n", err)
	}
}

// stale reports whether the running sandbox was started from an older image
// or binary.
func (s *Sandbox) stale(c engine.Container) bool {
	return (s.ImageID != "" && c.Labels[labels.ImageID] != s.ImageID) ||
		(s.BinaryHash != "" && c.Labels[labels.Binary] != s.BinaryHash)
}

func (s *Sandbox) running(ctx context.Context) (bool, error) {
	cs, err := s.Engine.ListContainers(ctx, s.Lookup)
	if err != nil {
		return false, err
	}
	for _, c := range cs {
		if c.State == "running" {
			return true, nil
		}
	}
	return false, nil
}

// ensureVolumes creates missing volumes and makes sure every volume is
// initialized, recovering an interrupted earlier init (leftover one-shot
// init or migration helper, or an existing volume without the marker). A
// failed init removes only a volume created by this start, so it is retried
// next time; an existing volume is kept. A per-volume lock serializes
// sandboxes of one project, which share its volumes.
func (s *Sandbox) ensureVolumes(ctx context.Context) error {
	for _, v := range s.Volumes {
		if v.Dir != "" {
			if err := s.ensureHostVolume(ctx, v); err != nil {
				return err
			}
			continue
		}
		if err := s.ensureRuntimeVolume(ctx, v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Sandbox) ensureRuntimeVolume(ctx context.Context, v mounts.Volume) error {
	unlock, err := flock.Lock(filepath.Join(s.LockDir, "volume-"+v.Name+".lock"))
	if err != nil {
		return err
	}
	defer unlock()
	ok, err := s.Engine.VolumeExists(ctx, v.Name)
	if err != nil {
		return err
	}
	created := false
	if !ok {
		if err := s.Engine.VolumeCreate(ctx, v.Name, s.VolumeLabels); err != nil {
			return err
		}
		created = true
	}
	// Fast path: an initialized volume needs neither helper cleanup nor the
	// one-shot init. The marker is written last, so if it exists any helper
	// from an interrupted run is stale and `prune containers` removes it; do
	// not list containers on every start for that.
	if !created {
		if mc, ok := s.Engine.(volumeMarkerChecker); ok {
			initialized, err := mc.VolumeInitialized(ctx, v.Name)
			if err != nil {
				return err
			}
			if initialized {
				return nil
			}
		}
	}
	// A leftover one-shot helper (init or migration) from an interrupted
	// earlier start can still hold a volume, whether or not the volume was
	// just created.
	if err := s.removeVolumeHelpers(ctx, v.Name); err != nil {
		return s.failedVolumeInit(ctx, v.Name, created, err)
	}
	if err := s.initVolume(ctx, v, created); err != nil {
		return s.failedVolumeInit(ctx, v.Name, created, err)
	}
	return nil
}

// failedVolumeInit cleans up a failed initialization. Only a volume created
// by this invocation is removed, and without --force; a pre-existing volume
// is left intact so state (and other running sandboxes using it) survives.
func (s *Sandbox) failedVolumeInit(ctx context.Context, volume string, created bool, cause error) error {
	// Cleanup must run even when ctx was cancelled (Ctrl-C/SIGTERM during
	// first-time initialization); use a non-cancelled short-timeout context
	// like the other failed-start cleanup paths.
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	problems := []error{cause}
	if err := s.removeVolumeHelpers(cleanupCtx, volume); err != nil {
		problems = append(problems, err)
	}
	if created {
		if err := s.Engine.VolumeRemoveUnused(cleanupCtx, volume); err != nil {
			problems = append(problems, err)
		}
	}
	return fmt.Errorf("initializing volume %s: %w", volume, errors.Join(problems...))
}

// removeVolumeHelpers force-removes one-shot helper containers (init or
// migration) left behind by an interrupted initialization of volume. The
// caller holds the volume lock, so any such container is stale and may still
// be holding the volume.
func (s *Sandbox) removeVolumeHelpers(ctx context.Context, volume string) error {
	cs, err := s.Engine.ListContainers(ctx, labels.VolumeInit(volume, s.VolumeLabels))
	if err != nil {
		return err
	}
	for _, c := range cs {
		if err := s.Engine.Remove(ctx, c.ID); err != nil {
			return fmt.Errorf("removing leftover volume helper for %s: %w", volume, err)
		}
	}
	return nil
}

// volumeMarkerChecker is implemented by engines that can check the init
// marker host-side, so an initialized volume neither stages the seed nor
// starts a one-shot container.
type volumeMarkerChecker interface {
	VolumeInitialized(ctx context.Context, volume string) (bool, error)
}

// initVolume initializes one runtime volume. created reports whether this
// start created the volume: only a newly created home volume receives the
// home seed; an existing volume without its marker is repaired by restoring
// the marker alone, without copying the seed or recursively chowning its
// existing files. The engine's repair script removes or replaces any
// non-regular marker entry without following symlinks, including non-empty
// read-only marker directory trees (spec 3.5).
func (s *Sandbox) initVolume(ctx context.Context, v mounts.Volume, created bool) error {
	seed := ""
	if v.Home && created {
		dir, cleanup, err := stageSeed(s.SeedDir, s.TmpDir)
		if err != nil {
			return err
		}
		defer cleanup()
		seed = dir
	}
	vi, ok := s.Engine.(engine.VolumeInitializer)
	if !ok {
		// Apple container: every plan volume carries its host directory, so
		// this is unreachable there; refuse rather than skip the init.
		return fmt.Errorf("volume %s: %s has no runtime named volumes; home and cache state are host directories", v.Name, s.Engine.Name())
	}
	return vi.InitVolume(ctx, v.Name, s.UID, s.GID, s.VolumeImage, seed, labels.VolumeInit(v.Name, s.VolumeLabels), !created)
}

// stageSeed copies the home seed into a private temp dir, which the init
// container mounts with :Z. The real config dir is never relabeled. It
// returns "" if there is no seed.
func stageSeed(seedDir, tmpDir string) (string, func(), error) {
	noop := func() {}
	if seedDir == "" {
		return "", noop, nil
	}
	if _, err := os.Stat(seedDir); errors.Is(err, fs.ErrNotExist) {
		return "", noop, nil
	} else if err != nil {
		return "", noop, err
	}
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return "", noop, err
	}
	dir, err := os.MkdirTemp(tmpDir, "seed-")
	if err != nil {
		return "", noop, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	if err := os.CopyFS(dir, os.DirFS(seedDir)); err != nil {
		cleanup()
		return "", noop, fmt.Errorf("copying home seed %s: %w", seedDir, err)
	}
	return dir, cleanup, nil
}
