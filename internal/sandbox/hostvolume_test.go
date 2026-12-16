package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/volstore"
)

// hostEngine fakes the parts of engine.Engine used by host-directory-backed
// volumes: old named volume migration, leftover helper cleanup and removal.
type hostEngine struct {
	engine.Engine // embedded nil: unused methods would panic loudly

	mu                   sync.Mutex
	oldVolumes           map[string]bool
	oldLabels            map[string]map[string]string
	initialized          map[string]bool
	oldData              map[string]string
	copyFails            bool
	copyCalls            int
	removedOld           []string
	removeCalls          int
	removeOldFail        bool
	leftovers            []engine.Container
	projectContainers    []engine.Container
	lateProjectContainer []engine.Container
}

func newHostEngine() *hostEngine {
	return &hostEngine{
		oldVolumes:  map[string]bool{},
		oldLabels:   map[string]map[string]string{},
		initialized: map[string]bool{},
		oldData:     map[string]string{},
	}
}

func (h *hostEngine) ListContainers(_ context.Context, want map[string]string) ([]engine.Container, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if want[labels.VolumeName] != "" {
		var out []engine.Container
		for _, c := range h.leftovers {
			if c.Labels[labels.VolumeName] == want[labels.VolumeName] {
				out = append(out, c)
			}
		}
		return out, nil
	}
	if want[labels.ProjectID] != "" {
		return h.projectContainers, nil
	}
	return nil, nil
}

func (h *hostEngine) Remove(_ context.Context, id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, c := range h.leftovers {
		if c.ID == id {
			h.leftovers = append(h.leftovers[:i], h.leftovers[i+1:]...)
			return nil
		}
	}
	return nil
}

func (h *hostEngine) VolumeExists(_ context.Context, name string) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.oldVolumes[name], nil
}

func (h *hostEngine) ListVolumes(_ context.Context, want map[string]string) ([]engine.Volume, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []engine.Volume
	for name := range h.oldVolumes {
		l := h.oldLabels[name]
		ok := true
		for k, v := range want {
			if l[k] != v {
				ok = false
			}
		}
		if ok {
			out = append(out, engine.Volume{Name: name, Labels: l})
		}
	}
	return out, nil
}

func (h *hostEngine) CopyVolumeToDir(_ context.Context, volume, dir, _ string, _ map[string]string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.copyCalls++
	if h.copyFails {
		// Simulate a partial copy left in staging, including a read-only
		// directory; the caller must discard all of it.
		_ = os.WriteFile(filepath.Join(dir, "partial"), []byte("partial"), 0o600)
		ro := filepath.Join(dir, "ro")
		_ = os.MkdirAll(ro, 0o700)
		_ = os.WriteFile(filepath.Join(ro, "file"), []byte("x"), 0o600)
		_ = os.Chmod(ro, 0o555)
		return errors.New("copy interrupted")
	}
	if !h.initialized[volume] {
		return nil
	}
	if data, ok := h.oldData[volume]; ok {
		if err := os.WriteFile(filepath.Join(dir, "old-state"), []byte(data), 0o600); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, engine.VolumeMarker), nil, 0o600); err != nil {
		return err
	}
	return nil
}

func (h *hostEngine) VolumeRemoveUnused(_ context.Context, name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.removeCalls++
	if h.removeOldFail {
		if len(h.lateProjectContainer) > 0 {
			h.projectContainers = append(h.projectContainers, h.lateProjectContainer...)
			h.lateProjectContainer = nil
		}
		return fmt.Errorf("volume %s is in use", name)
	}
	if h.oldVolumes[name] {
		delete(h.oldVolumes, name)
		h.removedOld = append(h.removedOld, name)
	}
	return nil
}

func newHostSandbox(t *testing.T, e engine.Engine, dataDir, lockDir string, p project.Project, vols ...mounts.Volume) *Sandbox {
	t.Helper()
	return &Sandbox{
		Engine:       e,
		Log:          &testLog{t: t},
		Container:    project.ContainerName(p.ID, "default"),
		Lookup:       labels.Lookup(p.ID, "default"),
		DataDir:      dataDir,
		LockDir:      lockDir,
		Volumes:      vols,
		VolumeLabels: labels.Volume(p),
		VolumeImage:  "img",
		UID:          1000,
		GID:          1000,
		TmpDir:       t.TempDir(),
	}
}

type testLog struct{ t *testing.T }

func (l *testLog) Write(b []byte) (int, error) {
	l.t.Logf("sandbox log: %s", b)
	return len(b), nil
}

func hostVolumes(t *testing.T, dataDir string, p project.Project, home, goMod bool) (mounts.Volume, mounts.Volume) {
	t.Helper()
	root := volstore.Root(dataDir)
	homeDir, err := volstore.VolumeDir(root, p.ID, "home")
	if err != nil {
		t.Fatal(err)
	}
	modDir, err := volstore.VolumeDir(root, p.ID, "go-mod")
	if err != nil {
		t.Fatal(err)
	}
	return mounts.Volume{Name: mounts.VolumeName(p.ID, "home"), Home: true, Dir: homeDir},
		mounts.Volume{Name: mounts.VolumeName(p.ID, "go-mod"), Dir: modDir}
}

func hostTempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func hostProject(t *testing.T) project.Project {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "proj")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return project.Project{Root: root, ID: project.ComputeID(root)}
}

func TestHostVolumeFreshSeedAndStateKept(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	seed := t.TempDir()
	old := time.Unix(1700000000, 0)
	if err := os.WriteFile(filepath.Join(seed, "seed.txt"), []byte("seeded\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(seed, "seed.txt"), old, old); err != nil {
		t.Fatal(err)
	}
	home, mod := hostVolumes(t, dataDir, p, true, true)
	s := newHostSandbox(t, newHostEngine(), dataDir, t.TempDir(), p, home, mod)
	s.SeedDir = seed
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(home.Dir, "seed.txt")); err != nil || string(b) != "seeded\n" {
		t.Fatalf("seed not copied: %q, %v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(home.Dir, "seed.txt")); err != nil || fi.Mode().Perm() != 0o640 || !fi.ModTime().Equal(old) {
		t.Errorf("seed mode/mtime = %v, %v; want 0640 %v", fi, err, old)
	}
	for _, dir := range []string{home.Dir, mod.Dir} {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			t.Errorf("volume dir %s = %v, %v", dir, fi, err)
		}
		if _, err := os.Stat(filepath.Join(dir, engine.VolumeMarker)); err != nil {
			t.Errorf("volume dir %s lacks marker: %v", dir, err)
		}
	}
	projectDir := filepath.Dir(home.Dir)
	for _, suffix := range []string{"home", "go-mod"} {
		if ok, err := volstore.Complete(projectDir, suffix); err != nil || !ok {
			t.Errorf("Complete(%s) = %v, %v", suffix, ok, err)
		}
	}
	// Existing state is kept, and later seed changes are not copied over it.
	if err := os.WriteFile(filepath.Join(home.Dir, "user-state"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, "seed.txt"), []byte("changed\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, "new.txt"), []byte("new\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(home.Dir, "user-state")); string(b) != "keep\n" {
		t.Errorf("existing state changed: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(home.Dir, "seed.txt")); string(b) != "seeded\n" {
		t.Errorf("later seed change reached existing home: %q", b)
	}
	if _, err := os.Stat(filepath.Join(home.Dir, "new.txt")); !os.IsNotExist(err) {
		t.Error("new seed file reached existing home")
	}
}

func TestHostVolumeConcurrentStarts(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	lockDir := t.TempDir()
	seed := t.TempDir()
	if err := os.WriteFile(filepath.Join(seed, "seed.txt"), []byte("once\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	home, mod := hostVolumes(t, dataDir, p, true, true)
	e := newHostEngine()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		s := newHostSandbox(t, e, dataDir, lockDir, p, home, mod)
		s.SeedDir = seed
		s.Container = project.ContainerName(p.ID, fmt.Sprintf("s%d", i))
		wg.Go(func() {
			if err := s.ensureVolumes(context.Background()); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ensureVolumes: %v", err)
	}
	projectDir := filepath.Dir(home.Dir)
	for _, suffix := range []string{"home", "go-mod"} {
		if ok, err := volstore.Complete(projectDir, suffix); err != nil || !ok {
			t.Errorf("Complete(%s) after concurrent starts = %v, %v", suffix, ok, err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(home.Dir, "seed.txt")); err != nil || string(b) != "once\n" {
		t.Errorf("home seed after concurrent starts = %q, %v", b, err)
	}
	ents, err := volstore.List(volstore.Root(dataDir))
	if err != nil || len(ents) != 2 {
		t.Errorf("List after concurrent starts = %+v, %v", ents, err)
	}
}

func TestHostVolumeMigratesOldNamedVolume(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	home, mod := hostVolumes(t, dataDir, p, true, true)
	e := newHostEngine()
	e.oldVolumes[home.Name] = true
	e.oldLabels[home.Name] = labels.Volume(p)
	e.initialized[home.Name] = true
	e.oldData[home.Name] = "from-old-volume"
	seed := t.TempDir()
	if err := os.WriteFile(filepath.Join(seed, "seed.txt"), []byte("seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newHostSandbox(t, e, dataDir, t.TempDir(), p, home, mod)
	s.SeedDir = seed
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(home.Dir, "old-state")); err != nil || string(b) != "from-old-volume" {
		t.Errorf("old volume data not migrated: %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(home.Dir, "seed.txt")); !os.IsNotExist(err) {
		t.Error("seed was copied over a migrated home")
	}
	if e.oldVolumes[home.Name] {
		t.Error("old named volume not removed after migration")
	}
	if len(e.removedOld) != 1 || e.removedOld[0] != home.Name {
		t.Errorf("removed old volumes = %q", e.removedOld)
	}
	if ok, err := volstore.Complete(filepath.Dir(home.Dir), "home"); err != nil || !ok {
		t.Errorf("migrated home not complete: %v, %v", ok, err)
	}
	// A later start sees the complete directory and does not copy again.
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.copyCalls != 1 {
		t.Errorf("migration ran %d times, want 1", e.copyCalls)
	}
}

func TestHostVolumeMigrationFailureRetries(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	home, mod := hostVolumes(t, dataDir, p, true, true)
	e := newHostEngine()
	e.oldVolumes[home.Name] = true
	e.oldLabels[home.Name] = labels.Volume(p)
	e.initialized[home.Name] = true
	e.oldData[home.Name] = "important"
	e.copyFails = true
	initLabels := labels.VolumeInit(home.Name, labels.Volume(p))
	e.leftovers = []engine.Container{{ID: "old-helper", State: "running", Labels: initLabels}}
	s := newHostSandbox(t, e, dataDir, t.TempDir(), p, home, mod)

	if err := s.ensureVolumes(context.Background()); err == nil {
		t.Fatal("migration failure was not reported")
	}
	if !e.oldVolumes[home.Name] {
		t.Error("old volume removed despite failed migration")
	}
	if len(e.removedOld) != 0 {
		t.Errorf("removed old volumes on failure: %q", e.removedOld)
	}
	if ok, err := volstore.Complete(filepath.Dir(home.Dir), "home"); err != nil || ok {
		t.Errorf("failed migration left a complete home: %v, %v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(home.Dir, "old-state")); !os.IsNotExist(err) {
		t.Error("partial migration visible as final state")
	}
	if len(e.leftovers) != 0 {
		t.Error("leftover migration helper not removed")
	}
	projectDir := filepath.Dir(home.Dir)
	ents, err := os.ReadDir(projectDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		if strings.HasPrefix(ent.Name(), ".home.tmp-") {
			t.Errorf("failed migration left staging entry %s", ent.Name())
		}
	}

	// Simulate an interrupted run's stale staging directory; retry cleans it.
	stale := filepath.Join(projectDir, ".home.tmp-stale")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "junk"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.copyFails = false
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("stale staging directory survived retry")
	}
	if b, err := os.ReadFile(filepath.Join(home.Dir, "old-state")); err != nil || string(b) != "important" {
		t.Errorf("retried migration data = %q, %v", b, err)
	}
	if e.oldVolumes[home.Name] {
		t.Error("old volume not removed after successful retry")
	}
	if e.copyCalls != 2 {
		t.Errorf("copy calls = %d, want 2", e.copyCalls)
	}
}

// An old sandbox still running on the old named volume must not have its
// state copied out from under it and then diverged; fail closed until it is
// stopped, with the old volume untouched.
func TestHostVolumeMigrationRefusesWhileOldSandboxRuns(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	home, mod := hostVolumes(t, dataDir, p, true, true)
	e := newHostEngine()
	e.oldVolumes[home.Name] = true
	e.oldLabels[home.Name] = labels.Volume(p)
	e.initialized[home.Name] = true
	e.oldData[home.Name] = "live"
	e.projectContainers = []engine.Container{{
		ID: "old-sandbox", State: "running", Labels: labels.Container(p, "default", "ro", "img", ""),
	}}
	s := newHostSandbox(t, e, dataDir, t.TempDir(), p, home, mod)
	if err := s.ensureVolumes(context.Background()); err == nil {
		t.Fatal("migration started while an old sandbox was running")
	}
	if !e.oldVolumes[home.Name] || e.copyCalls != 0 {
		t.Errorf("old volume touched: exists=%v copies=%d", e.oldVolumes[home.Name], e.copyCalls)
	}
	if ok, err := volstore.Complete(filepath.Dir(home.Dir), "home"); err != nil || ok {
		t.Errorf("failed migration left complete home: %v, %v", ok, err)
	}
	e.projectContainers = nil
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatalf("retry after old sandbox stopped failed: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(home.Dir, "old-state")); err != nil || string(b) != "live" {
		t.Errorf("migrated data = %q, %v", b, err)
	}
}

// A stopped old sandbox may still reference the old named volume, and Apple
// refuses to delete a volume a container (in any state) uses. Migration must
// not publish the host directory and then fail removing the old volume on
// every start: it refuses up front, naming the sandbox, until it is removed.
func TestHostVolumeMigrationRefusesWhileOldSandboxExists(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	home, mod := hostVolumes(t, dataDir, p, true, true)
	e := newHostEngine()
	e.oldVolumes[home.Name] = true
	e.oldLabels[home.Name] = labels.Volume(p)
	e.initialized[home.Name] = true
	e.oldData[home.Name] = "kept"
	e.projectContainers = []engine.Container{
		{ID: "helper", State: "stopped", Labels: labels.VolumeInit(home.Name, labels.Volume(p))},
		{ID: "asb-old-a", State: "stopped", Labels: labels.Container(p, "a", "ro", "img", "")},
	}
	s := newHostSandbox(t, e, dataDir, t.TempDir(), p, home, mod)
	err := s.ensureVolumes(context.Background())
	if err == nil {
		t.Fatal("migration started while a stopped old sandbox exists")
	}
	for _, want := range []string{"asb-old-a", "stop -n a", "prune containers"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if !e.oldVolumes[home.Name] || e.copyCalls != 0 || e.removeCalls != 0 {
		t.Errorf("old volume touched: exists=%v copies=%d removals=%d", e.oldVolumes[home.Name], e.copyCalls, e.removeCalls)
	}
	if ok, err := volstore.Complete(filepath.Dir(home.Dir), "home"); err != nil || ok {
		t.Errorf("refused migration published home: %v, %v", ok, err)
	}
	e.projectContainers = nil
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatalf("migration after the old sandbox was removed: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(home.Dir, "old-state")); err != nil || string(b) != "kept" {
		t.Errorf("migrated data = %q, %v", b, err)
	}
	if e.oldVolumes[home.Name] {
		t.Error("old volume not removed after migration")
	}
}

// A host volume completed by an earlier migration whose old-volume removal
// failed keeps retrying the removal; when it fails again, the error names the
// sandboxes of the project that may still use the old volume.
func TestHostVolumeCompleteRemovalFailureNamesRemainingSandboxes(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	home, mod := hostVolumes(t, dataDir, p, true, true)
	e := newHostEngine()
	e.oldVolumes[home.Name] = true
	e.oldLabels[home.Name] = labels.Volume(p)
	e.initialized[home.Name] = true
	s := newHostSandbox(t, e, dataDir, t.TempDir(), p, home, mod)
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Simulate an old volume that survived the migration (removal failed).
	e.oldVolumes[home.Name] = true
	e.removeOldFail = true
	e.projectContainers = []engine.Container{{ID: "asb-old-b", State: "stopped", Labels: labels.Container(p, "b", "ro", "img", "")}}
	err := s.ensureVolumes(context.Background())
	if err == nil {
		t.Fatal("old-volume removal failure ignored")
	}
	for _, want := range []string{"asb-old-b", "stop -n b"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	e.removeOldFail = false
	e.projectContainers = nil
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if e.oldVolumes[home.Name] {
		t.Error("old volume not removed on retry")
	}
}

// The first migration's post-publish old-volume removal failure also names
// the sandboxes that may still hold the old volume, like the complete-volume
// retry branch.
func TestHostVolumeMigratedRemovalFailureNamesSandboxes(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	home, mod := hostVolumes(t, dataDir, p, true, true)
	e := newHostEngine()
	e.oldVolumes[home.Name] = true
	e.oldLabels[home.Name] = labels.Volume(p)
	e.initialized[home.Name] = true
	e.oldData[home.Name] = "kept"
	e.removeOldFail = true
	e.lateProjectContainer = []engine.Container{
		{ID: "asb-old-c", State: "stopped", Labels: labels.Container(p, "c", "ro", "img", "")},
	}
	s := newHostSandbox(t, e, dataDir, t.TempDir(), p, home, mod)
	err := s.ensureVolumes(context.Background())
	if err == nil {
		t.Fatal("old-volume removal failure ignored")
	}
	for _, want := range []string{"removing migrated volume", "asb-old-c", "stop -n c", "prune containers"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if ok, cerr := volstore.Complete(filepath.Dir(home.Dir), "home"); cerr != nil || !ok {
		t.Errorf("migrated home not complete after failed old-volume removal: %v, %v", ok, cerr)
	}
	e.removeOldFail = false
	e.projectContainers = nil
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatalf("retry after old sandbox removed: %v", err)
	}
	if e.oldVolumes[home.Name] {
		t.Error("old volume not removed on retry")
	}
}

func TestHostVolumeConcurrentMigration(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	lockDir := t.TempDir()
	home, mod := hostVolumes(t, dataDir, p, true, true)
	e := newHostEngine()
	e.oldVolumes[home.Name] = true
	e.oldLabels[home.Name] = labels.Volume(p)
	e.initialized[home.Name] = true
	e.oldData[home.Name] = "shared-migration"
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := range 4 {
		s := newHostSandbox(t, e, dataDir, lockDir, p, home, mod)
		s.Container = project.ContainerName(p.ID, fmt.Sprintf("m%d", i))
		wg.Go(func() {
			if err := s.ensureVolumes(context.Background()); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent migration: %v", err)
	}
	if e.copyCalls != 1 {
		t.Errorf("migration ran %d times, want 1", e.copyCalls)
	}
	if e.oldVolumes[home.Name] {
		t.Error("old volume remains after concurrent migration")
	}
	if b, err := os.ReadFile(filepath.Join(home.Dir, "old-state")); err != nil || string(b) != "shared-migration" {
		t.Errorf("migrated data = %q, %v", b, err)
	}
}

func TestHostVolumeSkipsUninitializedOldVolume(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	home, mod := hostVolumes(t, dataDir, p, true, true)
	e := newHostEngine()
	e.oldVolumes[home.Name] = true
	e.oldLabels[home.Name] = labels.Volume(p)
	e.initialized[home.Name] = false
	seed := t.TempDir()
	if err := os.WriteFile(filepath.Join(seed, "seed.txt"), []byte("fresh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newHostSandbox(t, e, dataDir, t.TempDir(), p, home, mod)
	s.SeedDir = seed
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home.Dir, "old-state")); !os.IsNotExist(err) {
		t.Error("uninitialized old volume contents were migrated")
	}
	if b, err := os.ReadFile(filepath.Join(home.Dir, "seed.txt")); err != nil || string(b) != "fresh\n" {
		t.Errorf("fresh home not seeded: %q, %v", b, err)
	}
	if e.oldVolumes[home.Name] {
		t.Error("uninitialized old volume not removed")
	}
}

func TestHostVolumeMigrationRemovalFailureIsRetried(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	home, mod := hostVolumes(t, dataDir, p, true, true)
	e := newHostEngine()
	e.oldVolumes[home.Name] = true
	e.oldLabels[home.Name] = labels.Volume(p)
	e.initialized[home.Name] = true
	e.oldData[home.Name] = "data"
	e.removeOldFail = true
	s := newHostSandbox(t, e, dataDir, t.TempDir(), p, home, mod)
	if err := s.ensureVolumes(context.Background()); err == nil {
		t.Fatal("old-volume removal failure was ignored")
	}
	if !e.oldVolumes[home.Name] {
		t.Error("old volume vanished despite failure")
	}
	e.removeOldFail = false
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.oldVolumes[home.Name] {
		t.Error("old volume not removed on retry")
	}
	if e.copyCalls != 1 {
		t.Errorf("copy calls = %d, want 1 (already migrated)", e.copyCalls)
	}
}

// A same-named volume that is not labelled as this project's agent-sandbox
// volume is a user collision: never migrate, copy or remove it.
func TestHostVolumeRefusesUnlabelledOldVolume(t *testing.T) {
	for _, withComplete := range []bool{false, true} {
		p := hostProject(t)
		dataDir := hostTempDir(t)
		home, mod := hostVolumes(t, dataDir, p, true, true)
		if withComplete {
			projectDir, err := volstore.EnsureProject(volstore.Root(dataDir), p.ID, p.Root)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(home.Dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home.Dir, "keep"), []byte("mine"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := volstore.MarkReady(projectDir, "home"); err != nil {
				t.Fatal(err)
			}
		}
		e := newHostEngine()
		e.oldVolumes[home.Name] = true
		if withComplete {
			e.oldLabels[home.Name] = map[string]string{"user": "volume"}
		} else {
			e.oldLabels[home.Name] = nil // unlabelled
		}
		e.initialized[home.Name] = true
		s := newHostSandbox(t, e, dataDir, t.TempDir(), p, home, mod)
		if err := s.ensureVolumes(context.Background()); err == nil || !strings.Contains(err.Error(), "not an agent-sandbox volume") {
			t.Fatalf("complete=%v: err = %v, want a collision refusal", withComplete, err)
		}
		if e.copyCalls != 0 {
			t.Errorf("complete=%v: copied from an unlabelled volume", withComplete)
		}
		if !e.oldVolumes[home.Name] || len(e.removedOld) != 0 {
			t.Errorf("complete=%v: unlabelled volume was removed: %q", withComplete, e.removedOld)
		}
		if withComplete {
			if b, err := os.ReadFile(filepath.Join(home.Dir, "keep")); err != nil || string(b) != "mine" {
				t.Errorf("complete host dir changed: %q, %v", b, err)
			}
		} else if _, err := os.Stat(home.Dir); !os.IsNotExist(err) {
			t.Errorf("collision published a host volume dir: %v", err)
		}
	}
}

// A symlink at an expected host-volume path or ready marker is an incomplete
// state: the next start unlinks the symlink itself (never its target) and
// reinitializes the volume instead of failing forever.
func TestHostVolumeRecoversSymlinkVolumeAndMarker(t *testing.T) {
	p := hostProject(t)
	dataDir := hostTempDir(t)
	home, mod := hostVolumes(t, dataDir, p, true, true)
	projectDir, err := volstore.EnsureProject(volstore.Root(dataDir), p.ID, p.Root)
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, home.Dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "keep"), volstore.ReadyPath(projectDir, "home")); err != nil {
		t.Fatal(err)
	}
	s := newHostSandbox(t, newHostEngine(), dataDir, t.TempDir(), p, home, mod)
	if err := s.ensureVolumes(context.Background()); err != nil {
		t.Fatalf("ensureVolumes with symlinks: %v", err)
	}
	fi, err := os.Lstat(home.Dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		t.Errorf("home dir after recovery = %v, %v; want real directory", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(outside, "keep")); err != nil || string(b) != "keep\n" {
		t.Errorf("symlink target changed or removed: %q, %v", b, err)
	}
	if ok, err := volstore.Complete(projectDir, "home"); err != nil || !ok {
		t.Errorf("home not complete after recovery: %v, %v", ok, err)
	}
}

// A symlink swapped in for the marker is never followed: the target is not
// truncated, and the marker becomes a regular file.
func TestOpenMarkerNeverFollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, engine.VolumeMarker)
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	f, err := openMarker(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "keep\n" {
		t.Errorf("victim = %q, %v; want it untouched", b, err)
	}
	if fi, err := os.Lstat(link); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("marker = %v, %v; want a regular file", fi, err)
	}
}
