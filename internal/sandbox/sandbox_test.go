package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	mu         sync.Mutex
	state      string // "", "running", "exited"
	exitCode   int
	volumes    map[string]bool
	execCodes  []int // successive exec results
	vanish     bool  // the first exec finds the container gone
	initFails  bool
	readyAfter int  // ready probes that fail before the ready file appears
	dieOnStart bool // _init fails: the container exits before ready
	labels     map[string]string
}

func (w *world) handle(args []string) podmantest.Result {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case args[0] == "ps":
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
	case args[0] == "volume" && args[1] == "create":
		w.volumes[args[len(args)-1]] = true
		return podmantest.Result{}
	case args[0] == "volume" && args[1] == "rm":
		delete(w.volumes, args[len(args)-1])
		return podmantest.Result{}
	case args[0] == "volume" && args[1] == "inspect":
		// The init marker is checked on this host mountpoint.
		return podmantest.Result{Out: "/nonexistent-asb-volume-mountpoint\n"}
	case args[0] == "run" && args[1] == "--rm":
		if w.initFails {
			return podmantest.Result{Code: 125, Out: "init failed"}
		}
		return podmantest.Result{}
	case args[0] == "run":
		w.state, w.exitCode = "running", 0
		return podmantest.Result{Out: "c2\n"}
	case args[0] == "rm":
		w.state = ""
		return podmantest.Result{}
	case args[0] == "stop":
		if w.state == "running" {
			w.state = "exited"
		}
		return podmantest.Result{}
	case args[0] == "logs":
		return podmantest.Result{Out: "nftables: operation not supported\n"}
	case args[0] == "exec" && len(args) > 2 && args[2] == "test":
		if w.dieOnStart {
			w.state, w.exitCode = "exited", 1
			return podmantest.Result{Code: 125}
		}
		if w.readyAfter > 0 {
			w.readyAfter--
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
	if n := len(f.CallsWith("ps")); n != 1 {
		t.Errorf("ps calls = %d, want 1: Exec must not ensure again after Ensure", n)
	}
	if n := len(f.CallsWith("run", "-d")); n != 1 {
		t.Errorf("podman run calls = %d, want 1", n)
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
	if n := len(f.CallsWith("exec", "asb-x-default", "test", "-s", "/run/asb/ready")); n != 4 {
		t.Errorf("ready probes = %d, want 4", n)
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
		return nil, "", fmt.Errorf("symlinked deny entry")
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
