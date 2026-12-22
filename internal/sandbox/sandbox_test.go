package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/podman"
	"k8c.io/agent-sandbox/internal/podman/podmantest"
	"k8c.io/agent-sandbox/internal/project"
)

// world is a minimal stateful podman: one container, some volumes.
type world struct {
	mu              sync.Mutex
	state           string // "", "running", "exited"
	exitCode        int
	volumes         map[string]bool
	execCodes       []int // successive exec results
	vanish          bool  // the first exec finds the container gone
	initFails       bool
	inspectFails    bool
	removeFails     bool // container rm fails
	expireOnProbe   bool // the next ready probe finds the container exited
	sessions        int  // processes podman top reports besides PID 1/proxy
	runFails        bool // container run fails (e.g. invalid resources)
	readyAfter      int  // ready probes that fail before the ready file appears
	readyCode       int  // their exit code (default 1: no file yet)
	dieOnStart      bool // _init fails: the container exits before ready
	labels          map[string]string
	leftovers       []leftoverInit // leftover one-shot volume init containers
	volRoot         string         // host mountpoints of the fake volumes
	probeErr        error
	sessionCountErr error
	runningCheckErr bool
}

type leftoverInit struct {
	id     string
	labels map[string]string
}

func (w *world) mountDir(volume string) string {
	return filepath.Join(w.volRoot, volume)
}

func (w *world) marker(volume string) string {
	return filepath.Join(w.mountDir(volume), engine.VolumeMarker)
}

func (w *world) initDone(volume string) bool {
	_, err := os.Stat(w.marker(volume))
	return err == nil
}

func (w *world) markInitDone(volume string) {
	_ = os.MkdirAll(w.mountDir(volume), 0o700)
	_ = os.WriteFile(w.marker(volume), nil, 0o600)
}

func (w *world) handle(args []string) podmantest.Result {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case args[0] == "ps":
		if w.runningCheckErr && w.state == "running" && slices.Contains(args, "label="+labels.Name+"=default") {
			return podmantest.Result{Err: errors.New("list failed")}
		}
		for _, arg := range args {
			if rest, ok := strings.CutPrefix(arg, "label="+labels.VolumeName+"="); ok {
				var out []string
				for _, c := range w.leftovers {
					if c.labels[labels.VolumeName] == rest {
						l, _ := json.Marshal(c.labels)
						out = append(out, fmt.Sprintf(`{"Id":%q,"State":"running","ExitCode":0,"Labels":%s}`, c.id, l))
					}
				}
				return podmantest.Result{Out: "[" + strings.Join(out, ",") + "]"}
			}
		}
		if w.state == "" {
			return podmantest.Result{Out: "[]"}
		}
		l, err := json.Marshal(w.labels)
		if err != nil || w.labels == nil {
			l = []byte("{}")
		}
		return podmantest.Result{Out: fmt.Sprintf(`[{"Id":"c1","State":%q,"ExitCode":%d,"Labels":%s}]`, w.state, w.exitCode, l)}
	case args[0] == "volume" && args[1] == "exists":
		if w.volumes[args[2]] {
			return podmantest.Result{}
		}
		return podmantest.Result{Code: 1}
	case args[0] == "volume" && args[1] == "inspect":
		if w.inspectFails {
			return podmantest.Result{Err: errors.New("inspect failed")}
		}
		name := args[len(args)-1]
		if !w.volumes[name] {
			return podmantest.Result{Code: 1, Out: "no such volume"}
		}
		return podmantest.Result{Out: w.mountDir(name) + "\n"}
	case args[0] == "volume" && args[1] == "create":
		name := args[len(args)-1]
		w.volumes[name] = true
		_ = os.MkdirAll(w.mountDir(name), 0o700)
		return podmantest.Result{}
	case args[0] == "volume" && args[1] == "rm":
		name := args[len(args)-1]
		delete(w.volumes, name)
		_ = os.RemoveAll(w.mountDir(name))
		return podmantest.Result{}
	case args[0] == "run" && args[1] == "--rm":
		if w.initFails {
			return podmantest.Result{Code: 125, Out: "init failed"}
		}
		for _, a := range args {
			if vol, ok := strings.CutSuffix(a, ":/v:U"); ok {
				w.markInitDone(vol)
			} else if vol, ok := strings.CutSuffix(a, ":/v"); ok {
				w.markInitDone(vol)
			}
		}
		return podmantest.Result{}
	case args[0] == "run":
		if w.runFails {
			return podmantest.Result{Code: 125, Out: "invalid resources"}
		}
		w.state, w.exitCode = "running", 0
		return podmantest.Result{Out: "c2\n"}
	case args[0] == "rm":
		if w.removeFails {
			return podmantest.Result{Code: 125, Out: "rm failed"}
		}
		id := args[len(args)-1]
		for i, c := range w.leftovers {
			if c.id == id {
				w.leftovers = slices.Delete(w.leftovers, i, i+1)
				return podmantest.Result{}
			}
		}
		if id == "c1" {
			w.state = ""
		}
		return podmantest.Result{}
	case args[0] == "stop":
		if w.state == "running" {
			w.state = "exited"
		}
		return podmantest.Result{}
	case args[0] == "top":
		if w.sessionCountErr != nil {
			return podmantest.Result{Err: w.sessionCountErr}
		}
		var b strings.Builder
		b.WriteString("PID\tUSER\n1\tnobody\n")
		for i := range w.sessions {
			fmt.Fprintf(&b, "%d\tuser\n", 100+i)
		}
		return podmantest.Result{Out: b.String()}
	case args[0] == "logs":
		return podmantest.Result{Out: "nftables: operation not supported\n"}
	case slices.Equal(args, podman.ReadyArgs("asb-x-default")):
		if w.probeErr != nil {
			return podmantest.Result{Err: w.probeErr}
		}
		if w.expireOnProbe {
			w.expireOnProbe = false
			w.state, w.exitCode = "exited", 0
			return podmantest.Result{Code: 125}
		}
		if w.dieOnStart {
			w.state, w.exitCode = "exited", 1
			return podmantest.Result{Code: 125}
		}
		if w.readyAfter > 0 {
			w.readyAfter--
			if w.readyCode != 0 {
				return podmantest.Result{Code: w.readyCode}
			}
			return podmantest.Result{Code: 1}
		}
		return podmantest.Result{}
	case args[0] == "exec":
		if w.vanish {
			w.vanish, w.state = false, ""
			return podmantest.Result{Code: 125}
		}
		code := 0
		if len(w.execCodes) > 0 {
			code, w.execCodes = w.execCodes[0], w.execCodes[1:]
		}
		return podmantest.Result{Code: code}
	}
	return podmantest.Result{Err: fmt.Errorf("unexpected call %q", args)}
}

func newSandbox(t *testing.T, w *world) (*Sandbox, *podmantest.Fake, *bytes.Buffer) {
	t.Helper()
	if w.volumes == nil {
		w.volumes = map[string]bool{}
	}
	if w.volRoot == "" {
		w.volRoot = t.TempDir()
	}
	f := &podmantest.Fake{Handler: w.handle}
	log := &bytes.Buffer{}
	return &Sandbox{
		Engine:       podman.Client{R: f},
		Log:          log,
		Container:    "asb-x-default",
		Lookup:       labels.Lookup("x", "default"),
		RunArgv:      []string{"run", "-d", "--name", "asb-x-default", "img", "sleep", "infinity"},
		LockDir:      t.TempDir(),
		Volumes:      []mounts.Volume{{Name: "asb-x-home", Home: true}, {Name: "asb-x-go-mod"}},
		VolumeLabels: labels.Volume(project.Project{Root: "/src/x", ID: "x"}),
		VolumeImage:  "img",
		UID:          1000,
		GID:          1000,
		TmpDir:       t.TempDir(),
	}, f, log
}

var execArgv = []string{"exec", "-i", "asb-x-default", "true"}

// sessionExecs returns the exec calls that are sessions, not ready probes.
func sessionExecs(f *podmantest.Fake) [][]string {
	return f.CallsWith("exec", "-i")
}

func TestExecStartsMissingContainer(t *testing.T) {
	w := &world{execCodes: []int{7}}
	s, f, _ := newSandbox(t, w)
	code, err := s.Exec(context.Background(), execArgv)
	if err != nil || code != 7 {
		t.Fatalf("Exec = %d, %v; want 7", code, err)
	}
	if n := len(f.CallsWith("run", "-d")); n != 1 {
		t.Errorf("podman run calls = %d, want 1", n)
	}
	if n := len(f.CallsWith("volume", "create")); n != 2 {
		t.Errorf("volume creates = %d, want 2", n)
	}
	if n := len(f.CallsWith("run", "--rm")); n != 2 {
		t.Errorf("volume inits = %d, want 2", n)
	}
	if !w.volumes["asb-x-home"] || !w.volumes["asb-x-go-mod"] {
		t.Errorf("volumes = %v", w.volumes)
	}
}

func TestExecReusesRunningContainer(t *testing.T) {
	w := &world{state: "running", volumes: map[string]bool{}}
	s, f, _ := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if n := len(f.CallsWith("run")); n != 0 {
		t.Errorf("podman run called %d times for a running container", n)
	}
}

func TestExecReplacesExitedContainerAndPrintsLogs(t *testing.T) {
	w := &world{state: "exited", exitCode: 1}
	s, f, log := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "exited with code 1") || !strings.Contains(log.String(), "nftables") {
		t.Errorf("logs of the failed container not printed: %q", log.String())
	}
	if len(f.CallsWith("rm", "--force", "--time", "0", "--ignore", "c1")) != 1 || len(f.CallsWith("run", "-d")) != 1 {
		t.Errorf("exited container not replaced: %q", f.Calls())
	}
}

// An engine that cannot tell the exit code (Apple container, when _init was
// killed before reporting it) gets the logs too, not silence.
func TestExecUnknownExitPrintsLogs(t *testing.T) {
	w := &world{state: "exited", exitCode: engine.ExitUnknown}
	s, _, log := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "stopped without reporting an exit code") || !strings.Contains(log.String(), "nftables") {
		t.Errorf("logs of the stopped container not printed: %q", log.String())
	}
}

// Staging (Apple's file mounts) happens for the container about to start:
// after the previous one and its staged files are removed, and not at all
// for a running container, whose mounts must not change under it.
func TestStageRunsJustBeforeTheNewContainer(t *testing.T) {
	for _, state := range []string{"", "exited", "running"} {
		s, f, _ := newSandbox(t, &world{state: state})
		staged := -1 // number of engine calls made when Stage ran
		s.Stage = func() error {
			staged = len(f.Calls())
			return nil
		}
		if _, err := s.Exec(context.Background(), execArgv); err != nil {
			t.Fatal(err)
		}
		if state == "running" {
			if staged != -1 {
				t.Error("staged for a running container")
			}
			continue
		}
		if staged == -1 {
			t.Fatalf("state %q: not staged", state)
		}
		for i, c := range f.Calls() {
			switch {
			case c[0] == "rm" && i >= staged:
				t.Errorf("state %q: removed the old container after staging", state)
			case c[0] == "run" && c[1] == "-d" && i < staged:
				t.Errorf("state %q: started the container before staging", state)
			}
		}
	}
}

func TestFailedRunRemovesStagedFiles(t *testing.T) {
	s, _, _ := newSandbox(t, &world{runFails: true})
	s.DataDir = t.TempDir()
	s.Stage = func() error {
		dir := filepath.Join(engine.StagedDir(s.DataDir, s.Container), "0")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, "kind.yaml"), []byte("secret\n"), 0o600)
	}
	if _, err := s.Exec(context.Background(), execArgv); err == nil {
		t.Fatal("expected run failure")
	}
	if _, err := os.Stat(engine.StagedDir(s.DataDir, s.Container)); !os.IsNotExist(err) {
		t.Errorf("staged copy survived a failed run: %v", err)
	}
}

func TestStageFailureStopsTheStart(t *testing.T) {
	s, f, _ := newSandbox(t, &world{})
	s.DataDir = t.TempDir()
	s.Stage = func() error {
		dir := filepath.Join(engine.StagedDir(s.DataDir, s.Container), "0")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		return errors.New("other volume")
	}
	if _, err := s.Exec(context.Background(), execArgv); err == nil || !strings.Contains(err.Error(), "other volume") {
		t.Errorf("Exec = %v", err)
	}
	if n := len(f.CallsWith("run", "-d")); n != 0 {
		t.Error("started a container after staging failed")
	}
	if _, err := os.Stat(engine.StagedDir(s.DataDir, s.Container)); !os.IsNotExist(err) {
		t.Errorf("staged copy survived a failed Stage: %v", err)
	}
}

func TestExecCleanExitPrintsNoLogs(t *testing.T) {
	w := &world{state: "exited", exitCode: 0}
	s, f, log := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if len(f.CallsWith("logs")) != 0 || log.Len() != 0 {
		t.Errorf("idle-exited container must be replaced silently; log %q", log.String())
	}
}

func TestExecRetriesOnceWhenContainerVanished(t *testing.T) {
	w := &world{state: "running", vanish: true, execCodes: []int{3}}
	s, f, log := newSandbox(t, w)
	code, err := s.Exec(context.Background(), execArgv)
	if err != nil || code != 3 {
		t.Fatalf("Exec = %d, %v; want 3 from the retry", code, err)
	}
	if n := len(sessionExecs(f)); n != 2 {
		t.Errorf("exec calls = %d, want 2", n)
	}
	if !strings.Contains(log.String(), "starting it again") {
		t.Errorf("log = %q", log.String())
	}
}

func TestEnsureThenExecChecksOnce(t *testing.T) {
	w := &world{}
	s, f, _ := newSandbox(t, w)
	ctx := context.Background()
	if err := s.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(ctx, execArgv); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	for _, c := range f.CallsWith("ps") {
		if slices.Contains(c, "label="+labels.Name+"=default") {
			lookups++
		}
	}
	if lookups != 1 {
		t.Errorf("container lookups = %d, want 1: Exec must not ensure again after Ensure", lookups)
	}

	if n := len(f.CallsWith("run", "-d")); n != 1 {
		t.Errorf("podman run calls = %d, want 1", n)
	}
}

// EnsureHeld is Ensure for a caller that already holds the sandbox lock (and
// the prune lock shared): it must not take either again, which would
// deadlock on the sandbox lock, and Exec must not ensure again afterwards.
func TestEnsureHeldUsesTheCallersLock(t *testing.T) {
	w := &world{}
	s, f, _ := newSandbox(t, w)
	s.PruneLock = filepath.Join(t.TempDir(), "prune.lock")
	unlockSandbox, err := flock.Lock(filepath.Join(s.LockDir, s.Container+".lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlockSandbox()
	unlockPrune, err := flock.LockShared(s.PruneLock)
	if err != nil {
		t.Fatal(err)
	}
	defer unlockPrune()
	done := make(chan error, 1)
	go func() { done <- s.EnsureHeld(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("EnsureHeld blocked on a lock its caller holds")
	}
	if n := len(f.CallsWith("run", "-d")); n != 1 {
		t.Errorf("run calls = %d, want 1", n)
	}
	unlockSandbox()
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if n := len(f.CallsWith("run", "-d")); n != 1 {
		t.Errorf("Exec ensured again after EnsureHeld: run calls = %d", n)
	}
}

// Prune holds the prune lock exclusively; starting a sandbox waits for it.
func TestEnsureWaitsForPrune(t *testing.T) {
	w := &world{}
	s, f, _ := newSandbox(t, w)
	s.PruneLock = filepath.Join(t.TempDir(), "prune.lock")
	unlock, err := flock.Lock(s.PruneLock)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Ensure(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("Ensure returned while prune held the lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if n := len(f.Calls()); n != 0 {
		t.Errorf("podman called %d times while prune held the lock", n)
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Ensure did not proceed after prune released the lock")
	}
}

// Apple container passes a command's own exit code through unchanged, so a
// command exiting 125 must never trigger podman's idle-race retry there.
type appleLikeEngine struct{ podman.Client }

func (appleLikeEngine) Name() string           { return "container" }
func (appleLikeEngine) RetriesExecOn125() bool { return false }

func TestExecDoesNotRetry125OnNonPodmanEngine(t *testing.T) {
	w := &world{state: "running", vanish: true}
	s, f, _ := newSandbox(t, w)
	s.Engine = appleLikeEngine{R: f}
	code, err := s.Exec(context.Background(), execArgv)
	if err != nil || code != 125 {
		t.Fatalf("Exec = %d, %v; want 125", code, err)
	}
	if n := len(sessionExecs(f)); n != 1 {
		t.Errorf("session exec calls = %d, want 1 (no retry on non-podman engine)", n)
	}
	if n := len(f.CallsWith("run", "-d")); n != 0 {
		t.Errorf("restarted the sandbox after a non-podman exit 125: %d run calls", n)
	}
}

func TestExecNoRetryWhenContainerStillRuns(t *testing.T) {
	w := &world{state: "running", execCodes: []int{125}}
	s, f, _ := newSandbox(t, w)
	code, err := s.Exec(context.Background(), execArgv)
	if err != nil || code != 125 {
		t.Fatalf("Exec = %d, %v; want 125", code, err)
	}
	if n := len(sessionExecs(f)); n != 1 {
		t.Errorf("exec calls = %d, want 1", n)
	}
}

func TestVolumeInitFailureRemovesVolume(t *testing.T) {
	w := &world{initFails: true}
	s, f, _ := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err == nil {
		t.Fatal("expected error")
	}
	if w.volumes["asb-x-home"] {
		t.Error("half-initialized volume left behind")
	}
	if len(f.CallsWith("run", "-d")) != 0 {
		t.Error("container started despite volume init failure")
	}
}

// A plan can mix host-backed volumes (Apple) with runtime named volumes;
// ensureVolumes routes each to its own lifecycle.
func TestEnsureVolumesSelectsHostAndRuntimeVolumes(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	home, _ := hostVolumes(t, dataDir, p, true, true)
	w := &world{}
	s, f, _ := newSandbox(t, w)
	s.DataDir = dataDir
	s.VolumeLabels = labels.Volume(p)
	s.Volumes = []mounts.Volume{home, {Name: "asb-x-go-mod"}}
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home.Dir, engine.VolumeMarker)); err != nil {
		t.Errorf("host volume not prepared: %v", err)
	}
	if !w.volumes["asb-x-go-mod"] {
		t.Error("runtime volume not created")
	}
	creates := f.CallsWith("volume", "create")
	if len(creates) != 1 || !slices.Contains(creates[0], "asb-x-go-mod") {
		t.Errorf("runtime volume creates = %q, want only the runtime volume", creates)
	}
	for _, call := range f.CallsWith("run", "--rm") {
		if slices.Contains(call, home.Name) {
			t.Errorf("host-backed volume %s ran the runtime volume init: %q", home.Name, call)
		}
	}
}

// The one-shot volume init container carries the volume's project labels plus
// VolumeName naming the volume it initializes.
func TestVolumeInitContainerGetsLabels(t *testing.T) {
	w := &world{}
	s, f, _ := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	inits := f.CallsWith("run", "--rm")
	if len(inits) != 2 {
		t.Fatalf("volume inits = %d, want 2", len(inits))
	}
	for i, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		want := labels.VolumeInit(name, s.VolumeLabels)
		got := map[string]string{}
		for j := 0; j+1 < len(inits[i]); j++ {
			if inits[i][j] == "--label" {
				k, v, ok := strings.Cut(inits[i][j+1], "=")
				if ok {
					got[k] = v
				}
			}
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("init %s label %s = %q, want %q: %q", name, k, got[k], v, inits[i])
			}
		}
		if got[labels.VolumeName] != name {
			t.Errorf("init %s volume label = %q, want %q", name, got[labels.VolumeName], name)
		}
	}
}

// A volume can exist without having finished its one-shot initializer
// (interrupted after `volume create`, before the marker was written). It must
// not be treated as initialized.
func TestExistingUninitializedVolumeIsInitialized(t *testing.T) {
	w := &world{volumes: map[string]bool{"asb-x-home": true, "asb-x-go-mod": true}}
	root := t.TempDir()
	w.volRoot = root
	for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		if err := os.MkdirAll(w.mountDir(name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s, f, _ := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if n := len(f.CallsWith("run", "--rm")); n != 2 {
		t.Errorf("volume inits = %d, want 2", n)
	}
	for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		if !w.initDone(name) {
			t.Errorf("volume %s has no marker after init", name)
		}
	}
	// Once initialized, the next ensure does not run the initializer again.
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(f.CallsWith("run", "--rm")); n != 2 {
		t.Errorf("volume inits after re-ensure = %d, want 2", n)
	}
}

// Already-initialized volumes from earlier versions keep working and are
// left untouched (the seed is not copied over them).
func TestInitializedVolumeIsLeftAlone(t *testing.T) {
	w := &world{volumes: map[string]bool{"asb-x-home": true, "asb-x-go-mod": true}}
	w.volRoot = t.TempDir()
	for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		w.markInitDone(name)
	}
	s, f, _ := newSandbox(t, w)
	s.SeedDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(s.SeedDir, "seed.txt"), []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if n := len(f.CallsWith("run", "--rm")); n != 0 {
		t.Errorf("volume inits on initialized volumes = %d, want 0", n)
	}
}

// An initialized volume is left alone before any helper listing: no
// `podman ps` for leftover one-shot containers on every start.
func TestInitializedVolumeSkipsHelperListing(t *testing.T) {
	w := &world{volumes: map[string]bool{"asb-x-home": true, "asb-x-go-mod": true}}
	w.volRoot = t.TempDir()
	for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		w.markInitDone(name)
	}
	s, f, _ := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	for _, call := range f.Calls() {
		for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
			if slices.Contains(call, "label="+labels.VolumeName+"="+name) {
				t.Errorf("listed helpers for initialized volume %s: %q", name, call)
			}
		}
	}
}

// A leftover one-shot init container (for example from an interrupted
// first start) still holds the volume; the next run must find it by its
// label, remove it and retry initialization without manual cleanup.
func TestVolumeInitRecoveryRemovesLeftover(t *testing.T) {
	w := &world{volumes: map[string]bool{"asb-x-home": true, "asb-x-go-mod": true}}
	w.volRoot = t.TempDir()
	home := "asb-x-home"
	if err := os.MkdirAll(w.mountDir(home), 0o700); err != nil {
		t.Fatal(err)
	}
	initLabels := labels.VolumeInit(home, labels.Volume(project.Project{Root: "/src/x", ID: "x"}))
	w.leftovers = []leftoverInit{{id: "init-leftover", labels: initLabels}}
	s, f, _ := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if len(f.CallsWith("rm", "--force", "--time", "0", "--ignore", "init-leftover")) != 1 {
		t.Errorf("leftover init container not removed: %q", f.Calls())
	}
	if !w.initDone(home) {
		t.Error("volume not initialized after removing leftover")
	}
	if n := len(f.CallsWith("run", "--rm")); n != 2 {
		t.Errorf("volume inits = %d, want 2", n)
	}
}

// An initialized existing volume must not stage the home seed: a malformed
// (unreadable or non-directory) seed is irrelevant to state that already
// exists and must not fail the start.
func TestExistingInitializedVolumeIgnoresMalformedSeed(t *testing.T) {
	w := &world{volumes: map[string]bool{"asb-x-home": true, "asb-x-go-mod": true}}
	w.volRoot = t.TempDir()
	for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		w.markInitDone(name)
	}
	s, f, _ := newSandbox(t, w)
	badSeed := filepath.Join(t.TempDir(), "seed-file")
	if err := os.WriteFile(badSeed, []byte("not a directory\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.SeedDir = badSeed
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatalf("initialized volume failed on malformed seed: %v", err)
	}
	if n := len(f.CallsWith("run", "--rm")); n != 0 {
		t.Errorf("volume inits on initialized volumes = %d, want 0", n)
	}
}

// A pre-existing (uninitialized) home volume ignores the seed entirely: a
// malformed seed neither fails the start nor gets copied, and the marker is
// restored without recursively chowning existing user files.
func TestExistingUninitializedVolumeRestoresMarkerWithoutSeed(t *testing.T) {
	w := &world{volumes: map[string]bool{"asb-x-home": true, "asb-x-go-mod": true}}
	w.volRoot = t.TempDir()
	for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		if err := os.MkdirAll(w.mountDir(name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	userFile := filepath.Join(w.mountDir("asb-x-home"), "user-file")
	if err := os.WriteFile(userFile, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badSeed := filepath.Join(t.TempDir(), "seed-file")
	if err := os.WriteFile(badSeed, []byte("not a directory\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, f, _ := newSandbox(t, w)
	s.SeedDir = badSeed
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatalf("existing uninitialized volume failed on malformed seed: %v", err)
	}
	for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		if !w.initDone(name) {
			t.Errorf("volume %s has no marker after init", name)
		}
	}
	if b, err := os.ReadFile(userFile); err != nil || string(b) != "keep\n" {
		t.Errorf("user file changed: %q, %v", b, err)
	}
	if len(f.CallsWith("volume", "rm")) != 0 {
		t.Errorf("removed a pre-existing volume: %q", f.CallsWith("volume", "rm"))
	}
	inits := f.CallsWith("run", "--rm")
	if len(inits) != 2 {
		t.Fatalf("volume inits = %d, want 2", len(inits))
	}
	for _, initArgv := range inits {
		for _, a := range initArgv {
			if strings.Contains(a, ":/seed") {
				t.Errorf("existing volume got the home seed: %q", initArgv)
			}
			if strings.HasSuffix(a, ":/v:U") {
				t.Errorf("existing volume recursively chowned via :U: %q", initArgv)
			}
		}
		if !slices.Contains(initArgv, "asb-x-home:/v") && !slices.Contains(initArgv, "asb-x-go-mod:/v") {
			t.Errorf("existing volume init lacks a no-chown /v mount: %q", initArgv)
		}
	}
}

// A newly created home volume does receive the seed, staged privately.
func TestNewHomeVolumeStillGetsSeed(t *testing.T) {
	w := &world{}
	s, f, _ := newSandbox(t, w)
	s.SeedDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(s.SeedDir, "seed.txt"), []byte("seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	inits := f.CallsWith("run", "--rm")
	if len(inits) != 2 {
		t.Fatalf("volume inits = %d, want 2", len(inits))
	}
	var found bool
	for _, a := range inits[0] {
		if strings.HasSuffix(a, ":/seed:ro,Z") {
			found = true
		}
	}
	if !found || !slices.Contains(inits[0], "asb-x-home:/v:U") {
		t.Errorf("new home volume init = %q, want seed mount and :U", inits[0])
	}
}

// A failed initialization of an existing volume keeps the volume (and any
// other sandbox using it); only a volume created by this call is removed.
func TestExistingVolumeInitFailureKeepsVolume(t *testing.T) {
	w := &world{
		volumes:   map[string]bool{"asb-x-home": true, "asb-x-go-mod": true},
		initFails: true,
	}
	w.volRoot = t.TempDir()
	for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		if err := os.MkdirAll(w.mountDir(name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s, f, _ := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err == nil {
		t.Fatal("expected an init error")
	}
	for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		if !w.volumes[name] {
			t.Errorf("pre-existing volume %s was removed", name)
		}
	}
	if len(f.CallsWith("volume", "rm")) != 0 {
		t.Errorf("removed a pre-existing volume: %q", f.CallsWith("volume", "rm"))
	}
}

func TestExistingInitializedVolumeInspectFailureKeepsVolume(t *testing.T) {
	w := &world{
		volumes:      map[string]bool{"asb-x-home": true, "asb-x-go-mod": true},
		inspectFails: true,
	}
	w.volRoot = t.TempDir()
	for _, name := range []string{"asb-x-home", "asb-x-go-mod"} {
		w.markInitDone(name)
	}
	s, f, _ := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err == nil {
		t.Fatal("expected an inspect error")
	}
	if !w.volumes["asb-x-home"] || !w.volumes["asb-x-go-mod"] {
		t.Error("a volume was removed after an inspect failure")
	}
	if len(f.CallsWith("volume", "rm")) != 0 {
		t.Errorf("removed a volume after an inspect failure: %q", f.CallsWith("volume", "rm"))
	}
}

// Stale labelled helpers are removed before init even when the volume itself
// does not exist (for example a helper from an interrupted start whose
// volume was already deleted).
func TestNewVolumeRemovesStaleHelperBeforeInit(t *testing.T) {
	w := &world{}
	home := "asb-x-home"
	w.leftovers = []leftoverInit{{
		id:     "stale-helper",
		labels: labels.VolumeInit(home, labels.Volume(project.Project{Root: "/src/x", ID: "x"})),
	}}
	s, f, _ := newSandbox(t, w)
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if len(f.CallsWith("rm", "--force", "--time", "0", "--ignore", "stale-helper")) != 1 {
		t.Errorf("stale helper not removed: %q", f.Calls())
	}
	calls := f.Calls()
	rmAt, initAt := -1, -1
	for i, c := range calls {
		if c[0] == "rm" && c[len(c)-1] == "stale-helper" {
			rmAt = i
		}
		if c[0] == "run" && len(c) > 1 && c[1] == "--rm" && slices.Contains(c, home+":/v:U") {
			initAt = i
		}
	}
	if rmAt < 0 || initAt < 0 || rmAt > initAt {
		t.Errorf("stale helper not removed before init (rm at %d, init at %d): %q", rmAt, initAt, calls)
	}
	if !w.initDone(home) {
		t.Error("home volume not initialized")
	}
}

func TestHomeSeedIsStagedAndCleanedUp(t *testing.T) {
	w := &world{}
	s, f, _ := newSandbox(t, w)
	s.SeedDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(s.SeedDir, ".claude.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	inits := f.CallsWith("run", "--rm")
	if len(inits) != 2 {
		t.Fatalf("volume inits = %d", len(inits))
	}
	var seedArg string
	for _, a := range inits[0] {
		if strings.HasSuffix(a, ":/seed:ro,Z") {
			seedArg = a
		}
	}
	if seedArg == "" || !slices.Contains(inits[0], "asb-x-home:/v:U") {
		t.Fatalf("home init without seed: %q", inits[0])
	}
	staged := strings.TrimSuffix(seedArg, ":/seed:ro,Z")
	if !strings.HasPrefix(staged, s.TmpDir) {
		t.Errorf("seed staged outside TmpDir: %s", staged)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Error("staged seed copy not removed")
	}
	for _, a := range inits[1] {
		if strings.Contains(a, "/seed") {
			t.Errorf("cache volume got the home seed: %q", inits[1])
		}
	}
}

func TestReadyWaitPolls(t *testing.T) {
	w := &world{readyAfter: 3}
	s, f, _ := newSandbox(t, w)
	s.ReadyPoll = time.Millisecond
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if n := len(f.CallsWith(podman.ReadyArgs("asb-x-default")...)); n != 4 {
		t.Errorf("ready probes = %d, want 4", n)
	}
}

// An engine failure code while the container still runs is not fatal: the
// probe goes on until the file appears.
func TestReadyWaitSurvivesEngineFailureWhileRunning(t *testing.T) {
	w := &world{readyAfter: 2, readyCode: 125}
	s, f, _ := newSandbox(t, w)
	s.ReadyPoll = time.Millisecond
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if n := len(f.CallsWith(podman.ReadyArgs("asb-x-default")...)); n != 3 {
		t.Errorf("ready probes = %d, want 3", n)
	}
}

// hangingProbe blocks the ready probe like a slow `container exec` until its
// context ends, then fails as a killed child does.
type hangingProbe struct {
	*podmantest.Fake
	started chan struct{}
}

func (h hangingProbe) Output(ctx context.Context, args ...string) ([]byte, error) {
	if slices.Equal(args, podman.ReadyArgs("asb-x-default")) {
		h.started <- struct{}{}
		<-ctx.Done()
		return nil, &engine.ExitError{Command: "podman", Args: args, Code: -1}
	}
	return h.Fake.Output(ctx, args...)
}

// Ctrl-C during startup must end the wait: a cancelled context is the
// error, not "not ready yet" and not "the sandbox exited". The container
// started by this invocation is removed and its staged copies deleted.
func TestReadyWaitStopsWithContext(t *testing.T) {
	w := &world{}
	s, f, log := newSandbox(t, w)
	s.DataDir = t.TempDir()
	staged := stageMarker(t, s)
	h := hangingProbe{Fake: f, started: make(chan struct{}, 1)}
	s.Engine = podman.Client{R: h}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 16)
	go func() { _, err := s.Exec(ctx, execArgv); done <- err }()
	<-h.started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waitReady did not stop with its context")
	}
	if strings.Contains(log.String(), "exited during startup") {
		t.Error("a cancelled start was reported as an exited sandbox")
	}
	if len(f.CallsWith("rm")) != 1 {
		t.Errorf("cancelled fresh container not removed: %q", f.Calls())
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Errorf("staged files survived a cancelled start: %v", err)
	}
}

// A running container may still be starting (_init has not finished its
// setup). Reusing it must not exec before the ready probe succeeds.
func TestRunningContainerWaitsUntilReady(t *testing.T) {
	w := &world{state: "running", readyAfter: 3}
	s, f, _ := newSandbox(t, w)
	s.ReadyPoll = time.Millisecond
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	probes := len(f.CallsWith(podman.ReadyArgs("asb-x-default")...))
	if probes != 4 {
		t.Errorf("ready probes = %d, want 4", probes)
	}
	if n := len(sessionExecs(f)); n != 1 {
		t.Errorf("session execs = %d, want 1", n)
	}
	if n := len(f.CallsWith("run", "-d")); n != 0 {
		t.Errorf("started a container instead of reusing the running one: %d", n)
	}
}

func TestStaleRunningContainerStillWaitsUntilReady(t *testing.T) {
	w := &world{state: "running", readyAfter: 2, labels: map[string]string{labels.Binary: "old"}}
	s, f, log := newSandbox(t, w)
	s.BinaryHash = "new"
	s.ReadyPoll = time.Millisecond
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "older image") {
		t.Errorf("stale warning missing: %q", log.String())
	}
	if probes := len(f.CallsWith(podman.ReadyArgs("asb-x-default")...)); probes != 3 {
		t.Errorf("ready probes = %d, want 3", probes)
	}
	if n := len(f.CallsWith("run", "-d")); n != 0 {
		t.Errorf("replaced a stale sandbox without --replace: %d", n)
	}
}

func TestRunningContainerNeverReadyFails(t *testing.T) {
	w := &world{state: "running", readyAfter: 1 << 30}
	s, f, log := newSandbox(t, w)
	s.ReadyTimeout, s.ReadyPoll = 30*time.Millisecond, time.Millisecond
	_, err := s.Exec(context.Background(), execArgv)
	if err == nil || !strings.Contains(err.Error(), "did not become ready") {
		t.Fatalf("err = %v, want not ready", err)
	}
	if !strings.Contains(log.String(), "nftables") || !strings.Contains(log.String(), "did not become ready") {
		t.Errorf("logs of the unready container not printed: %q", log.String())
	}
	if len(f.CallsWith("rm")) != 1 {
		t.Errorf("unready container not removed: %q", f.Calls())
	}
	if len(sessionExecs(f)) != 0 {
		t.Errorf("exec'd into an unready container: %q", sessionExecs(f))
	}
}

func TestRunningContainerReadyWaitStopsWithContext(t *testing.T) {
	w := &world{state: "running"}
	s, f, _ := newSandbox(t, w)
	h := hangingProbe{Fake: f, started: make(chan struct{}, 1)}
	s.Engine = podman.Client{R: h}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := s.Exec(ctx, execArgv); done <- err }()
	select {
	case <-h.started:
	case <-time.After(5 * time.Second):
		t.Fatal("ready probe never started")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reuse did not stop with its context")
	}
	if len(sessionExecs(f)) != 0 {
		t.Error("exec'd despite cancelled context")
	}
	if len(f.CallsWith("rm")) != 0 {
		t.Error("a cancelled reuse removed the container")
	}
}

func TestStartupFailurePrintsLogsAndRemoves(t *testing.T) {
	w := &world{dieOnStart: true}
	s, f, log := newSandbox(t, w)
	_, err := s.Exec(context.Background(), execArgv)
	if err == nil || !strings.Contains(err.Error(), "exited during startup") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(log.String(), "nftables") {
		t.Errorf("logs not printed: %q", log.String())
	}
	if len(f.CallsWith("rm")) != 1 {
		t.Error("failed container not removed")
	}
	if len(sessionExecs(f)) != 0 {
		t.Error("session started in a container whose setup failed")
	}
}

func TestReadyTimeout(t *testing.T) {
	w := &world{readyAfter: 1 << 30}
	s, f, _ := newSandbox(t, w)
	s.ReadyTimeout, s.ReadyPoll = 30*time.Millisecond, time.Millisecond
	_, err := s.Exec(context.Background(), execArgv)
	if err == nil || !strings.Contains(err.Error(), "did not become ready") {
		t.Fatalf("err = %v", err)
	}
	if len(f.CallsWith("rm")) != 1 || len(sessionExecs(f)) != 0 {
		t.Errorf("calls = %q", f.Calls())
	}
}

func TestStaleWarning(t *testing.T) {
	for name, tt := range map[string]struct {
		labels map[string]string
		stale  bool
	}{
		"current":    {map[string]string{labels.ImageID: "img1", labels.Binary: "bin1"}, false},
		"old image":  {map[string]string{labels.ImageID: "img0", labels.Binary: "bin1"}, true},
		"old binary": {map[string]string{labels.ImageID: "img1", labels.Binary: "bin0"}, true},
		"no labels":  {nil, true},
	} {
		w := &world{state: "running", labels: tt.labels}
		s, f, log := newSandbox(t, w)
		s.ImageID, s.BinaryHash = "img1", "bin1"
		if _, err := s.Exec(context.Background(), execArgv); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(log.String(), "older image"); got != tt.stale {
			t.Errorf("%s: warned=%v, want %v (log %q)", name, got, tt.stale, log.String())
		}
		if len(f.CallsWith("run")) != 0 {
			t.Errorf("%s: a stale sandbox must still be used, not replaced", name)
		}
	}
}

func TestGitModeMismatchRefused(t *testing.T) {
	w := &world{state: "running", labels: map[string]string{labels.GitMode: "ro"}}
	s, f, _ := newSandbox(t, w)
	s.GitMode = "worktree"
	if _, err := s.Exec(context.Background(), execArgv); err == nil || !strings.Contains(err.Error(), "git mode") {
		t.Errorf("err = %v", err)
	}
	if len(sessionExecs(f)) != 0 {
		t.Error("exec'd into a sandbox with the wrong git mode")
	}
}

func TestGitOverrideNeverReplaces(t *testing.T) {
	w := &world{state: "running", labels: map[string]string{labels.GitMode: "ro"}}
	s, f, _ := newSandbox(t, w)
	s.GitMode, s.GitOverride, s.Replace = "worktree", true, true
	if _, err := s.Exec(context.Background(), execArgv); err == nil || !strings.Contains(err.Error(), "another -n NAME") {
		t.Errorf("err = %v", err)
	}
	if len(f.CallsWith("stop")) != 0 || len(sessionExecs(f)) != 0 {
		t.Error("a --git override replaced or used a sandbox in another git mode")
	}
}

func TestConfigMismatchRefused(t *testing.T) {
	for name, tt := range map[string]struct {
		labels map[string]string
		ok     bool
	}{
		"same config":      {map[string]string{labels.Config: "h1"}, true},
		"different config": {map[string]string{labels.Config: "h0"}, false},
		"no label":         {nil, false},
	} {
		w := &world{state: "running", labels: tt.labels}
		s, f, _ := newSandbox(t, w)
		s.ConfigHash = "h1"
		_, err := s.Exec(context.Background(), execArgv)
		if tt.ok != (err == nil) {
			t.Errorf("%s: err = %v", name, err)
		}
		if !tt.ok {
			if err != nil && !strings.Contains(err.Error(), "different configuration") {
				t.Errorf("%s: err = %v", name, err)
			}
			if len(sessionExecs(f)) != 0 || len(f.CallsWith("run")) != 0 {
				t.Errorf("%s: used or replaced a sandbox with another config: %q", name, f.Calls())
			}
		}
	}
}

func TestReplaceMismatch(t *testing.T) {
	for name, tt := range map[string]struct {
		labels  map[string]string
		replace bool
	}{
		"current":          {map[string]string{labels.Config: "h1", labels.GitMode: "ro", labels.ImageID: "img1", labels.Binary: "bin1"}, false},
		"different config": {map[string]string{labels.Config: "h0", labels.GitMode: "ro", labels.ImageID: "img1", labels.Binary: "bin1"}, true},
		"no config label":  {map[string]string{labels.GitMode: "ro", labels.ImageID: "img1", labels.Binary: "bin1"}, true},
		"other git mode":   {map[string]string{labels.Config: "h1", labels.GitMode: "worktree", labels.ImageID: "img1", labels.Binary: "bin1"}, true},
		"old image":        {map[string]string{labels.Config: "h1", labels.GitMode: "ro", labels.ImageID: "img0", labels.Binary: "bin1"}, true},
		"old binary":       {map[string]string{labels.Config: "h1", labels.GitMode: "ro", labels.ImageID: "img1", labels.Binary: "bin0"}, true},
	} {
		w := &world{state: "running", labels: tt.labels}
		s, f, log := newSandbox(t, w)
		s.ConfigHash, s.GitMode, s.ImageID, s.BinaryHash = "h1", "ro", "img1", "bin1"
		s.Replace = true
		if _, err := s.Exec(context.Background(), execArgv); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		replaced := len(f.CallsWith("stop")) == 1 && len(f.CallsWith("rm")) == 1 && len(f.CallsWith("run", "-d")) == 1
		if replaced != tt.replace {
			t.Errorf("%s: replaced=%v, want %v: %q", name, replaced, tt.replace, f.Calls())
		}
		if !tt.replace && (len(f.CallsWith("stop")) != 0 || len(f.CallsWith("rm")) != 0 || len(f.CallsWith("run")) != 0) {
			t.Errorf("%s: touched a matching sandbox: %q", name, f.Calls())
		}
		if got := strings.Contains(log.String(), "replacing"); got != tt.replace {
			t.Errorf("%s: log %q", name, log.String())
		}
		if len(sessionExecs(f)) != 1 {
			t.Errorf("%s: sessions = %q", name, sessionExecs(f))
		}
	}
}

func TestRemoveStaged(t *testing.T) {
	s := &Sandbox{DataDir: t.TempDir(), Container: "asb-p-default", Log: io.Discard}
	dir := engine.StagedDir(s.DataDir, s.Container)
	if err := os.MkdirAll(filepath.Join(dir, "0"), 0o700); err != nil {
		t.Fatal(err)
	}
	s.removeStaged()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("staged dir survived")
	}
}

func stageMarker(t *testing.T, s *Sandbox) string {
	t.Helper()
	s.DataDir = t.TempDir()
	dir := engine.StagedDir(s.DataDir, s.Container)
	if err := os.MkdirAll(filepath.Join(dir, "0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "0", "config"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A replacement whose removal fails still drops the old container's staged
// secret copies.
func TestReplaceRemoveFailureRemovesStaged(t *testing.T) {
	w := &world{
		state:       "running",
		labels:      map[string]string{labels.Config: "old", labels.GitMode: "ro"},
		removeFails: true,
	}
	s, _, _ := newSandbox(t, w)
	s.ConfigHash, s.GitMode, s.Replace = "new", "ro", true
	staged := stageMarker(t, s)
	if _, err := s.Exec(context.Background(), execArgv); err == nil {
		t.Fatal("expected remove failure")
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Errorf("staged files survived failed replacement removal: %v", err)
	}
}

// An exited container whose removal fails also drops its staged copies.
func TestExitedCleanupRemoveFailureRemovesStaged(t *testing.T) {
	w := &world{state: "exited", removeFails: true}
	s, _, _ := newSandbox(t, w)
	staged := stageMarker(t, s)
	if _, err := s.Exec(context.Background(), execArgv); err == nil {
		t.Fatal("expected remove failure")
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Errorf("staged files survived failed exited-container cleanup: %v", err)
	}
}

// A reused running container that stops before its ready probe completes
// (an idle-timeout or stop race) is not a failed start: its exited container
// is cleaned up normally and a fresh one is started.
func TestReusedContainerExitingBeforeReadyStartsFresh(t *testing.T) {
	w := &world{state: "running", expireOnProbe: true, execCodes: []int{3}}
	s, f, log := newSandbox(t, w)
	code, err := s.Exec(context.Background(), execArgv)
	if err != nil || code != 3 {
		t.Fatalf("Exec = %d, %v; want 3 from the fresh container", code, err)
	}
	if n := len(f.CallsWith("run", "-d")); n != 1 {
		t.Errorf("fresh containers started = %d, want 1", n)
	}
	if n := len(sessionExecs(f)); n != 1 {
		t.Errorf("session execs = %d, want 1", n)
	}
	if !strings.Contains(log.String(), "starting it again") {
		t.Errorf("log = %q, want restart notice", log.String())
	}
}

// A reused running sandbox whose probe times out but that has active
// sessions is not force-removed (that would kill the sessions).
func TestReusedUnreadyContainerWithSessionsIsKept(t *testing.T) {
	w := &world{state: "running", readyAfter: 1 << 30, sessions: 2}
	s, f, log := newSandbox(t, w)
	s.ReadyTimeout, s.ReadyPoll = 30*time.Millisecond, time.Millisecond
	_, err := s.Exec(context.Background(), execArgv)
	if err == nil || !strings.Contains(err.Error(), "did not become ready") {
		t.Fatalf("err = %v, want not ready", err)
	}
	if len(f.CallsWith("rm")) != 0 {
		t.Errorf("removed a running sandbox with sessions: %q", f.CallsWith("rm"))
	}
	if !strings.Contains(log.String(), "active session(s)") || !strings.Contains(log.String(), "not removing it") {
		t.Errorf("log = %q, want session-preservation notice", log.String())
	}
	if len(sessionExecs(f)) != 0 {
		t.Error("exec'd into an unready container")
	}
}

func TestFreshReadyCheckErrorCleansUpContainerAndStaged(t *testing.T) {
	for name, setup := range map[string]func(*world){
		"probe error": func(w *world) { w.probeErr = errors.New("probe failed") },
		"running error": func(w *world) {
			// Code != 1 triggers the running check; fail that listing.
			w.readyAfter = 1
			w.readyCode = 125
			w.runningCheckErr = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := &world{}
			setup(w)
			s, f, log := newSandbox(t, w)
			s.DataDir = t.TempDir()
			staged := stageMarker(t, s)
			_, err := s.Exec(context.Background(), execArgv)
			if err == nil {
				t.Fatal("expected a readiness error")
			}
			if len(f.CallsWith("rm")) != 1 {
				t.Errorf("fresh failed container not removed: %q (log %q)", f.Calls(), log.String())
			}
			if _, serr := os.Stat(staged); !os.IsNotExist(serr) {
				t.Errorf("staged files survived failed ready check: %v", serr)
			}
		})
	}
}

func TestReusedUnreadyContainerKeepsContainerWhenSessionCountFails(t *testing.T) {
	w := &world{state: "running", readyAfter: 1 << 30, sessionCountErr: errors.New("top failed")}
	s, f, log := newSandbox(t, w)
	s.ReadyTimeout, s.ReadyPoll = 30*time.Millisecond, time.Millisecond
	_, err := s.Exec(context.Background(), execArgv)
	if err == nil || !strings.Contains(err.Error(), "did not become ready") {
		t.Fatalf("err = %v, want not ready", err)
	}
	if len(f.CallsWith("rm")) != 0 {
		t.Errorf("removed a reused container when session count failed: %q", f.CallsWith("rm"))
	}
	if !strings.Contains(log.String(), "not removing it") {
		t.Errorf("log = %q, want preservation notice", log.String())
	}
	if len(sessionExecs(f)) != 0 {
		t.Error("exec'd into an unready container")
	}
}

// Cleanup of a cancelled first-time volume initialization must not use the
// cancelled context, or the created volume and its helper would be left
// behind.
type cancelInitEngine struct {
	engine.Engine
	cancel       context.CancelFunc
	created      bool
	removed      bool
	cleanupCalls int
	cancelledOps int
}

func (e *cancelInitEngine) VolumeExists(ctx context.Context, name string) (bool, error) {
	if ctx.Err() != nil {
		e.cancelledOps++
	}
	return false, nil
}
func (e *cancelInitEngine) VolumeCreate(ctx context.Context, name string, l map[string]string) error {
	e.created = true
	return nil
}
func (e *cancelInitEngine) ListContainers(ctx context.Context, want map[string]string) ([]engine.Container, error) {
	if want[labels.VolumeName] != "" {
		if ctx.Err() != nil {
			e.cancelledOps++
			return nil, ctx.Err()
		}
		e.cleanupCalls++
	}
	return nil, nil
}
func (e *cancelInitEngine) InitVolume(ctx context.Context, volume string, uid, gid int, image, seedDir string, l map[string]string, existing bool) error {
	e.cancel()
	return context.Canceled
}
func (e *cancelInitEngine) VolumeRemoveUnused(ctx context.Context, name string) error {
	if ctx.Err() != nil {
		e.cancelledOps++
		return ctx.Err()
	}
	e.removed = true
	return nil
}

func TestCancelledVolumeInitCleanupUsesLiveContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	e := &cancelInitEngine{cancel: cancel}
	s := &Sandbox{
		Engine:       e,
		Log:          io.Discard,
		LockDir:      t.TempDir(),
		VolumeLabels: labels.Volume(project.Project{Root: "/src/x", ID: "x"}),
		VolumeImage:  "img",
		UID:          1000,
		GID:          1000,
		TmpDir:       t.TempDir(),
	}
	err := s.ensureRuntimeVolume(ctx, mounts.Volume{Name: "asb-x-home", Home: true})
	if err == nil {
		t.Fatal("cancelled init did not fail")
	}
	if !e.created || !e.removed {
		t.Errorf("created=%v removed=%v; want the created volume removed", e.created, e.removed)
	}
	if e.cleanupCalls == 0 {
		t.Error("helper cleanup was not attempted")
	}
	if e.cancelledOps != 0 {
		t.Errorf("%d cleanup operations ran with the cancelled context", e.cancelledOps)
	}
}

// _ready's exit 2 (the ready file cannot be checked) is not transient like a
// missing file: a fresh start fails at once and is removed, while a reused
// running sandbox is kept.
func TestReadyProbeCannotCheckIsFinal(t *testing.T) {
	t.Run("fresh", func(t *testing.T) {
		w := &world{readyAfter: 1 << 30, readyCode: 2}
		s, f, _ := newSandbox(t, w)
		_, err := s.Exec(context.Background(), execArgv)
		if err == nil || !strings.Contains(err.Error(), "could not check") {
			t.Fatalf("err = %v, want the probe failure", err)
		}
		if len(f.CallsWith("rm")) != 1 {
			t.Errorf("failed fresh container not removed: %q", f.CallsWith("rm"))
		}
	})
	t.Run("reused", func(t *testing.T) {
		w := &world{state: "running", readyAfter: 1 << 30, readyCode: 2}
		s, f, _ := newSandbox(t, w)
		_, err := s.Exec(context.Background(), execArgv)
		if err == nil || !strings.Contains(err.Error(), "could not check") {
			t.Fatalf("err = %v, want the probe failure", err)
		}
		if len(f.CallsWith("rm")) != 0 {
			t.Errorf("removed a reused container: %q", f.CallsWith("rm"))
		}
	})
}

// The CLI hooks bracket the session exec: OnSession fires just before each
// real exec, and OnRetry before the idle-race restart's startup work, so
// startup stays cancellable (spec 4.2, 7).
func TestExecCallsSessionHooksAroundRetry(t *testing.T) {
	w := &world{execCodes: []int{125}, vanish: true}
	s, f, _ := newSandbox(t, w)
	s.ensured = true
	var events []string
	s.OnSession = func() { events = append(events, "exec@"+strconv.Itoa(len(f.Calls()))) }
	s.OnRetry = func() { events = append(events, "startup@"+strconv.Itoa(len(f.Calls()))) }
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || !strings.HasPrefix(events[0], "exec@") || !strings.HasPrefix(events[1], "startup@") || !strings.HasPrefix(events[2], "exec@") {
		t.Fatalf("hook events = %q, want exec, startup, exec", events)
	}
	at := func(ev string) int {
		n, _ := strconv.Atoi(strings.TrimPrefix(ev, ev[:strings.Index(ev, "@")+1]))
		return n
	}
	e0, st, e1 := at(events[0]), at(events[1]), at(events[2])
	if e0 >= st || st >= e1 {
		t.Errorf("hook positions %d, %d, %d; want the startup hook between the two execs", e0, st, e1)
	}
	restart := -1
	for i, c := range f.Calls() {
		if len(c) > 1 && c[0] == "run" && c[1] == "-d" {
			restart = i
			break
		}
	}
	if restart < 0 || st > restart || restart >= e1 {
		t.Errorf("restart call at %d, startup hook at %d, second exec at %d; want startup before the restart", restart, st, e1)
	}
}

// recordingExecEngine records the context the session's exec receives.
type recordingExecEngine struct {
	engine.Engine
	cancellable bool
}

func (e *recordingExecEngine) Exec(ctx context.Context, _ engine.Stdio, _ engine.ExecSpec) (int, error) {
	e.cancellable = ctx.Done() != nil
	return 0, nil
}

// The session's own exec gets a context without cancellation, so a signal
// cannot stop it; the caller's context is still cancellable.
func TestExecPassesUncancellableContextToSession(t *testing.T) {
	e := &recordingExecEngine{}
	s := &Sandbox{Engine: e, Log: io.Discard, ensured: true}
	ctx := t.Context()
	if code, err := s.Exec(ctx, nil); err != nil || code != 0 {
		t.Fatalf("Exec = %d, %v", code, err)
	}
	if e.cancellable {
		t.Error("the session's exec got a cancellable context")
	}
}

// A failed idle-race restart re-disarms signal handling: the post-session
// scan must not be killable because the retry re-armed startup mode.
func TestExecRearmsSessionWhenRetryFails(t *testing.T) {
	w := &world{execCodes: []int{125}, vanish: true, runFails: true}
	s, _, _ := newSandbox(t, w)
	s.ensured = true
	var events []string
	s.OnSession = func() { events = append(events, "session") }
	s.OnRetry = func() { events = append(events, "retry") }
	if _, err := s.Exec(context.Background(), execArgv); err == nil || !errors.Is(err, ErrSessionNotStarted) {
		t.Fatalf("Exec = %v, want the failed restart marked as no session", err)
	}
	if want := []string{"session", "retry", "session"}; !slices.Equal(events, want) {
		t.Errorf("hook events = %q, want %q", events, want)
	}
}

// A signal between the caller's startup check and the exec is not lost: the
// exec re-checks the context after the session hook and never starts.
func TestExecStopsWhenContextCancelledInSessionHook(t *testing.T) {
	s, f, _ := newSandbox(t, &world{})
	s.ensured = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.OnSession = func() { cancel() }
	code, err := s.Exec(ctx, execArgv)
	if code != 1 || !errors.Is(err, context.Canceled) || !errors.Is(err, ErrSessionNotStarted) {
		t.Errorf("Exec = %d, %v; want the cancellation marked as no session", code, err)
	}
	if n := len(sessionExecs(f)); n != 0 {
		t.Errorf("executed %d times on a cancelled context", n)
	}
}

// blockingLogsEngine blocks in Logs until its context ends.
type blockingLogsEngine struct{ engine.Engine }

func (blockingLogsEngine) Logs(ctx context.Context, _ string, _ io.Writer) error {
	<-ctx.Done()
	return ctx.Err()
}
func (blockingLogsEngine) Remove(ctx context.Context, _ string) error {
	<-ctx.Done()
	return ctx.Err()
}

// A wedged engine log read or remove does not keep the wrapper inside failStart.
func TestFailStartBoundsLogRead(t *testing.T) {
	s := &Sandbox{
		Engine:         blockingLogsEngine{},
		Log:            io.Discard,
		DataDir:        t.TempDir(),
		cleanupTimeout: 50 * time.Millisecond,
	}
	done := make(chan error, 1)
	go func() { done <- s.failStart(context.Background(), "boom", nil) }()
	select {
	case err := <-done:
		if err == nil || err.Error() != "boom" {
			t.Errorf("failStart = %v, want boom", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("failStart did not finish: cleanup was not bounded")
	}
}

// Ensure waits for the project start lock, so no sandbox of the project can
// start while another invocation is checking and running git gc.
func TestEnsureWaitsForProjectLock(t *testing.T) {
	w := &world{}
	s, f, _ := newSandbox(t, w)
	s.ProjectLock = filepath.Join(t.TempDir(), "project.lock")
	unlock, err := flock.Lock(s.ProjectLock)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Ensure(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("Ensure did not wait for ProjectLock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if len(f.CallsWith("run", "-d")) != 0 {
		t.Errorf("started the container while ProjectLock was held: %q", f.Calls())
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Ensure did not proceed after ProjectLock was released")
	}
}

// A new container is started from Replan's argv, computed once no container
// of the sandbox runs: after a replaced one is stopped and removed.
func TestReplanRunsAfterReplacedContainerIsGone(t *testing.T) {
	w := &world{state: "running", labels: map[string]string{labels.Config: "h0", labels.GitMode: "ro", labels.ImageID: "img1", labels.Binary: "bin1"}}
	s, f, _ := newSandbox(t, w)
	s.ConfigHash, s.GitMode, s.ImageID, s.BinaryHash = "h1", "ro", "img1", "bin1"
	s.Replace = true
	replanned := []string{"run", "-d", "--name", "asb-x-default", "img", "replanned"}
	var callsBefore [][]string
	s.Replan = func(context.Context) ([]string, string, error) {
		callsBefore = f.Calls()
		return replanned, "h2", nil
	}
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
	if len(f.CallsWith("stop")) != 1 || len(f.CallsWith("rm")) != 1 {
		t.Fatalf("not replaced: %q", f.Calls())
	}
	if !slices.ContainsFunc(callsBefore, func(c []string) bool { return c[0] == "rm" }) {
		t.Errorf("Replan ran before the old container was removed: %q", callsBefore)
	}
	runs := f.CallsWith("run", "-d")
	if len(runs) != 1 || !slices.Equal(runs[0], replanned) {
		t.Errorf("run = %q, want the replanned argv", runs)
	}
	if s.ConfigHash != "h2" {
		t.Errorf("ConfigHash = %q, want the replanned hash", s.ConfigHash)
	}
}

func TestReplanErrorStartsNothing(t *testing.T) {
	w := &world{}
	s, f, _ := newSandbox(t, w)
	s.Replan = func(context.Context) ([]string, string, error) {
		return nil, "", errors.New("symlinked deny entry")
	}
	if _, err := s.Exec(context.Background(), execArgv); err == nil || !strings.Contains(err.Error(), "symlinked") {
		t.Fatalf("err = %v", err)
	}
	if len(f.CallsWith("run", "-d")) != 0 || len(sessionExecs(f)) != 0 {
		t.Errorf("started anyway: %q", f.Calls())
	}
}

// A running sandbox that matches is used as is: no Replan, no new mounts.
func TestReplanNotCalledForRunningSandbox(t *testing.T) {
	w := &world{state: "running", labels: map[string]string{labels.Config: "h1", labels.GitMode: "ro", labels.ImageID: "img1", labels.Binary: "bin1"}}
	s, _, _ := newSandbox(t, w)
	s.ConfigHash, s.GitMode, s.ImageID, s.BinaryHash = "h1", "ro", "img1", "bin1"
	s.Replan = func(context.Context) ([]string, string, error) {
		t.Error("Replan called for a running sandbox")
		return nil, "", nil
	}
	if _, err := s.Exec(context.Background(), execArgv); err != nil {
		t.Fatal(err)
	}
}
