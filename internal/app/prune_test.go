package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/applecontainer/applecontainertest"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/podman"
	"k8c.io/agent-sandbox/internal/podman/podmantest"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/prune"
	"k8c.io/agent-sandbox/internal/scan"
	"k8c.io/agent-sandbox/internal/trust"
	"k8c.io/agent-sandbox/internal/volstore"
	"k8c.io/agent-sandbox/internal/worktree"
)

// pruneWorld is one project with an exited sandbox, its home volume and
// project image, plus data-dir state. States are what successive ps calls
// report for the sandbox.
type pruneWorld struct {
	e      *env
	fake   *podmantest.Fake
	states []string
}

func newPruneWorld(t *testing.T, states ...string) *pruneWorld {
	t.Helper()
	root := "/src/p"
	id := project.ComputeID(root)
	data := t.TempDir()
	w := &pruneWorld{
		e: &env{
			paths: paths.Paths{DataDir: data, RuntimeDir: t.TempDir()},
			proj:  project.Project{Root: root, ID: id},
		},
		states: states,
	}
	for _, f := range []string{
		filepath.Join(trust.NewStore(data, id).Dir(), "hash"),
		scan.StatePath(data, id),
		filepath.Join(filepath.Join(worktree.ProjectsDir(data), id, "dev"), "file"),
	} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := json.Marshal(labels.Container(project.Project{Root: root, ID: id}, "default", "ro", "img1", ""))
	if err != nil {
		t.Fatal(err)
	}
	w.fake = &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		switch args[0] {
		case "ps":
			state := w.states[0]
			if len(w.states) > 1 {
				w.states = w.states[1:]
			}
			return podmantest.Result{Out: fmt.Sprintf(`[{"Id":"c1","Names":["asb-%s-default"],"State":%q,"Labels":%s}]`, id, state, l)}
		case "volume":
			if args[1] == "ls" {
				return podmantest.Result{Out: fmt.Sprintf(`[{"Name":"asb-%s-home","Labels":%s}]`, id, l)}
			}
		case "images":
			return podmantest.Result{Out: fmt.Sprintf(`[{"Id":"img1","RepoTags":["localhost/asb-%s:abc"],"Containers":1},
				{"Id":"img2","RepoTags":["docker.io/library/alpine:3"],"Containers":0}]`, id)}
		}
		return podmantest.Result{}
	}}
	w.e.pm = podman.Client{R: w.fake}
	return w
}

var pruneAll = PruneOptions{Kinds: prune.Kinds{Containers: true, Volumes: true, Images: true, State: true}}

func (w *pruneWorld) removals() [][]string {
	var out [][]string
	for _, c := range w.fake.Calls() {
		switch {
		case c[0] == "rm", c[0] == "stop", c[0] == "rmi", c[0] == "volume" && c[1] == "rm":
			out = append(out, c)
		}
	}
	return out
}

func TestPruneRemovesAfterConfirmation(t *testing.T) {
	w := newPruneWorld(t, "exited")
	var out, log bytes.Buffer
	asked := 0
	err := w.e.prune(context.Background(), pruneAll, &out, &log, func(n int) (bool, error) {
		asked = n
		return true, nil
	})
	if err != nil {
		t.Fatalf("prune: %v\n%s", err, log.String())
	}
	if asked != 5 {
		t.Errorf("confirmation asked for %d items, want 5\n%s", asked, out.String())
	}
	id := w.e.proj.ID
	want := [][]string{
		{"rm", "--force", "--time", "0", "--ignore", "c1"},
		{"volume", "rm", "asb-" + id + "-home"}, // never --force: that would remove containers using it
		{"rmi", "localhost/asb-" + id + ":abc"},
	}
	if diff := cmp.Diff(want, w.removals()); diff != "" {
		t.Errorf("removals (-want +got):\n%s", diff)
	}
	data := w.e.paths.DataDir
	if _, err := os.Stat(trust.NewStore(data, id).Dir()); !os.IsNotExist(err) {
		t.Errorf("trust record still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(scan.StatePath(data, id))); !os.IsNotExist(err) {
		t.Errorf("findings still exist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(worktree.ProjectsDir(data), id, "dev")); err != nil {
		t.Errorf("worktree removed: %v", err)
	}
	for _, s := range []string{"agent state and history", "worktrees are never pruned", "removed volume asb-" + id + "-home"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("output lacks %q:\n%s", s, out.String())
		}
	}
	if strings.Contains(out.String(), "alpine") {
		t.Errorf("a foreign image was listed:\n%s", out.String())
	}
}

func TestPruneDryRunAndDecline(t *testing.T) {
	for _, tt := range []struct {
		name    string
		opts    PruneOptions
		answer  bool
		wantErr bool
	}{
		{"dry run", PruneOptions{Kinds: pruneAll.Kinds, DryRun: true}, true, false},
		{"declined", pruneAll, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newPruneWorld(t, "exited")
			var out bytes.Buffer
			err := w.e.prune(context.Background(), tt.opts, &out, &out, func(int) (bool, error) {
				if tt.opts.DryRun {
					t.Error("dry run asked for confirmation")
				}
				return tt.answer, nil
			})
			if (err != nil) != tt.wantErr {
				t.Errorf("err = %v", err)
			}
			if r := w.removals(); len(r) != 0 {
				t.Errorf("removed %q", r)
			}
			if _, err := os.Stat(trust.NewStore(w.e.paths.DataDir, w.e.proj.ID).Dir()); err != nil {
				t.Errorf("trust record removed: %v", err)
			}
		})
	}
}

// A sandbox that starts while the user reads the list keeps its container
// and what it uses; the rest of the confirmed list is still removed.
func TestPruneReplansAfterConfirmation(t *testing.T) {
	w := newPruneWorld(t, "exited", "running")
	var out, log bytes.Buffer
	err := w.e.prune(context.Background(), pruneAll, &out, &log, func(int) (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	if r := w.removals(); len(r) != 0 {
		t.Errorf("removed from a running sandbox: %q", r)
	}
	for _, s := range []string{"kept container", "kept volume", "kept image"} {
		if !strings.Contains(log.String(), s) {
			t.Errorf("log lacks %q:\n%s", s, log.String())
		}
	}
	if _, err := os.Stat(trust.NewStore(w.e.paths.DataDir, w.e.proj.ID).Dir()); !os.IsNotExist(err) {
		t.Errorf("trust record not removed: %v", err)
	}
}

func TestPruneForceStopsRunning(t *testing.T) {
	w := newPruneWorld(t, "running")
	o := PruneOptions{Kinds: prune.Kinds{Containers: true}, Force: true}
	if err := w.e.prune(context.Background(), o, &bytes.Buffer{}, &bytes.Buffer{}, func(int) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"stop", "--ignore", "--time", "10", "c1"}, {"rm", "--force", "--time", "0", "--ignore", "c1"}}
	if diff := cmp.Diff(want, w.removals()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestPruneDirs(t *testing.T) {
	data := t.TempDir()
	for _, d := range []string{trust.NewStore(data, "a-1").Dir(), filepath.Dir(scan.StatePath(data, "b-2")), filepath.Join(worktree.ProjectsDir(data), "c-3")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got, err := pruneDirs(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []prune.Dir{
		{Kind: prune.Trust, ProjectID: "a-1", Path: trust.NewStore(data, "a-1").Dir()},
		{Kind: prune.Findings, ProjectID: "b-2", Path: filepath.Dir(scan.StatePath(data, "b-2"))},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("an empty worktree dir is not listed (-want +got):\n%s", diff)
	}
}

func TestAskYesNo(t *testing.T) {
	for in, want := range map[string]bool{"y\n": true, "YES\n": true, "n\n": false, "\n": false, "": false} {
		var out bytes.Buffer
		if got, err := askYesNo(strings.NewReader(in), &out, "ok? "); got != want || err != nil || out.String() != "ok? " {
			t.Errorf("askYesNo(%q) = %v, %v", in, got, err)
		}
	}
}

func TestPruneBaseNeedsImages(t *testing.T) {
	err := Prune(context.Background(), PruneOptions{Kinds: prune.Kinds{Volumes: true}, Base: true}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "--base") {
		t.Errorf("err = %v", err)
	}
}

func newHostPruneEnv(t *testing.T, root string, containers []string) *env {
	t.Helper()
	data := t.TempDir()
	p := project.Project{Root: root, ID: project.ComputeID(root)}
	e := &env{
		paths: paths.Paths{DataDir: data, RuntimeDir: t.TempDir()},
		proj:  p,
	}
	states := append([]string{}, containers...)
	e.pm = podman.Client{R: &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		switch args[0] {
		case "ps":
			var out []string
			for i, st := range states {
				l, _ := json.Marshal(labels.Container(p, "n"+string(rune('a'+i)), "ro", "img", ""))
				out = append(out, fmt.Sprintf(`{"Id":"c%d","Names":["asb-%s-%d"],"State":%q,"Labels":%s}`, i, p.ID, i, st, l))
			}
			return podmantest.Result{Out: "[" + strings.Join(out, ",") + "]"}
		case "images":
			return podmantest.Result{Out: "[]"}
		case "volume":
			if args[1] == "ls" {
				return podmantest.Result{Out: "[]"}
			}
		}
		return podmantest.Result{}
	}}}
	return e
}

func TestPruneHostVolumeDirs(t *testing.T) {
	const root = "/src/hosted"
	// No sandbox: prune volumes removes the host dirs and project metadata,
	// but never an unknown directory under volumes/.
	e := newHostPruneEnv(t, root, nil)
	for _, suffix := range []string{"home", "go-mod"} {
		if _, err := makeHostVolumeIn(t, e.paths.DataDir, root, suffix); err != nil {
			t.Fatal(err)
		}
	}
	unknown := filepath.Join(volstore.Root(e.paths.DataDir), "unknown")
	if err := os.MkdirAll(unknown, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unknown, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, log bytes.Buffer
	if err := e.prune(context.Background(), PruneOptions{Kinds: prune.Kinds{Volumes: true}}, &out, &log, func(int) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	ents, err := volstore.List(volstore.Root(e.paths.DataDir))
	if err != nil || len(ents) != 0 {
		t.Errorf("host volumes after prune = %+v, %v", ents, err)
	}
	if _, err := os.Stat(filepath.Join(volstore.Root(e.paths.DataDir), "unknown", "keep")); err != nil {
		t.Errorf("prune removed an unknown directory: %v", err)
	}
	for _, name := range []string{mounts.VolumeName(e.proj.ID, "home"), mounts.VolumeName(e.proj.ID, "go-mod")} {
		if !strings.Contains(out.String(), "removed volume "+name) {
			t.Errorf("output lacks removed %s:\n%s", name, out.String())
		}
	}
	if !strings.Contains(out.String(), "agent state and history") {
		t.Errorf("home-state warning missing:\n%s", out.String())
	}

	// A remaining sandbox keeps the host dirs; prune containers --force
	// removes them in the same run.
	e = newHostPruneEnv(t, root, []string{"running"})
	if _, err := makeHostVolumeIn(t, e.paths.DataDir, root, "home"); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := e.prune(context.Background(), PruneOptions{Kinds: prune.Kinds{Volumes: true}}, &out, &log, func(int) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	if ents, _ := volstore.List(volstore.Root(e.paths.DataDir)); len(ents) != 1 {
		t.Errorf("prune volumes removed state of a running sandbox: %+v", ents)
	}
	if err := e.prune(context.Background(), PruneOptions{Kinds: prune.Kinds{Containers: true, Volumes: true}, Force: true, Yes: true}, &out, &log, func(int) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	if ents, _ := volstore.List(volstore.Root(e.paths.DataDir)); len(ents) != 0 {
		t.Errorf("prune containers --force left host volumes: %+v", ents)
	}
}

// makeHostVolumeIn is the data-dir-taking form of makeHostVolume.
func makeHostVolumeIn(t *testing.T, dataDir, root, suffix string) (volstore.Entry, error) {
	t.Helper()
	p := project.Project{Root: root, ID: project.ComputeID(root)}
	volRoot := volstore.Root(dataDir)
	projectDir, err := volstore.EnsureProject(volRoot, p.ID, p.Root)
	if err != nil {
		return volstore.Entry{}, err
	}
	dir, err := volstore.VolumeDir(volRoot, p.ID, suffix)
	if err != nil {
		return volstore.Entry{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return volstore.Entry{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, "data"), []byte("state"), 0o600); err != nil {
		return volstore.Entry{}, err
	}
	if err := volstore.MarkReady(projectDir, suffix); err != nil {
		return volstore.Entry{}, err
	}
	return volstore.Entry{ProjectID: p.ID, Project: p.Root, Suffix: suffix, Path: dir, Home: suffix == "home"}, nil
}

func TestPruneOrphanedHostVolumeDirs(t *testing.T) {
	const root = "/deleted/project"
	data := t.TempDir()
	entry, err := makeHostVolumeIn(t, data, root, "home")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{
		paths: paths.Paths{DataDir: data, RuntimeDir: t.TempDir()},
		proj:  project.Project{ID: entry.ProjectID},
		pm: podman.Client{R: &podmantest.Fake{Handler: func(args []string) podmantest.Result {
			switch args[0] {
			case "ps", "images":
				return podmantest.Result{Out: "[]"}
			case "volume":
				if args[1] == "ls" {
					return podmantest.Result{Out: "[]"}
				}
			}
			return podmantest.Result{}
		}}},
	}
	var out bytes.Buffer
	if err := e.prune(context.Background(), PruneOptions{
		Kinds: prune.Kinds{Volumes: true}, Scope: prune.ScopeOrphaned, Yes: true,
	}, &out, &bytes.Buffer{}, func(int) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(entry.Path); !os.IsNotExist(err) {
		t.Errorf("orphaned host volume survived: %v", err)
	}
	if !strings.Contains(out.String(), "removed volume "+mounts.VolumeName(entry.ProjectID, "home")) {
		t.Errorf("orphaned output = %s", out.String())
	}
}

func TestStatusVolumeNamesIncludeHostDirs(t *testing.T) {
	const root = "/src/hosted"
	e := newHostPruneEnv(t, root, nil)
	if _, err := makeHostVolumeIn(t, e.paths.DataDir, root, "home"); err != nil {
		t.Fatal(err)
	}
	if _, err := makeHostVolumeIn(t, e.paths.DataDir, root, "go-mod"); err != nil {
		t.Fatal(err)
	}
	got, err := e.volumeNames(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{mounts.VolumeName(e.proj.ID, "go-mod"), mounts.VolumeName(e.proj.ID, "home")}
	names := got[e.proj.ID]
	slices.Sort(names)
	if diff := cmp.Diff(want, names); diff != "" {
		t.Errorf("volumeNames (-want +got):\n%s", diff)
	}
}

func TestPruneContainerRemovesStagedFiles(t *testing.T) {
	w := newPruneWorld(t, "exited")
	name := "asb-" + w.e.proj.ID + "-default"
	staged := engine.StagedDir(w.e.paths.DataDir, name)
	if err := os.MkdirAll(filepath.Join(staged, "0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := w.e.pruneItem(context.Background(), prune.Item{Kind: prune.Container, Ref: "c1", Name: name}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Error("staged files survived container removal")
	}
}

func TestPruneKeepsHostVolumeAndRemovesStagedOnContainerFailure(t *testing.T) {
	const root = "/src/prune-fail"
	data := t.TempDir()
	p := project.Project{Root: root, ID: project.ComputeID(root)}
	e := &env{
		paths: paths.Paths{DataDir: data, RuntimeDir: t.TempDir()},
		proj:  p,
	}
	if _, err := makeHostVolumeIn(t, data, root, "home"); err != nil {
		t.Fatal(err)
	}
	name := project.ContainerName(p.ID, "default")
	staged := engine.StagedDir(data, name)
	if err := os.MkdirAll(filepath.Join(staged, "0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, "0", "config"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, _ := json.Marshal(labels.Container(p, "default", "ro", "img", ""))
	e.pm = podman.Client{R: &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		switch args[0] {
		case "ps":
			return podmantest.Result{Out: fmt.Sprintf(`[{"Id":"c1","Names":["%s"],"State":"running","Labels":%s}]`, name, l)}
		case "rm":
			return podmantest.Result{Code: 125, Out: "remove failed"}
		case "stop":
			return podmantest.Result{}
		case "images":
			return podmantest.Result{Out: "[]"}
		case "volume":
			if len(args) > 1 && args[1] == "ls" {
				return podmantest.Result{Out: "[]"}
			}
		}
		return podmantest.Result{}
	}}}
	var out, log bytes.Buffer
	err := e.prune(context.Background(), PruneOptions{
		Kinds: prune.Kinds{Containers: true, Volumes: true}, Force: true,
	}, &out, &log, func(int) (bool, error) { return true, nil })
	if err == nil {
		t.Fatalf("prune succeeded despite container removal failure\n%s", log.String())
	}
	if ents, err := volstore.List(volstore.Root(data)); err != nil || len(ents) != 1 {
		t.Errorf("host volume after failed container removal = %+v, %v; want kept", ents, err)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Errorf("staged files survived failed container removal: %v", err)
	}
	if !strings.Contains(log.String(), "kept volume") {
		t.Errorf("log does not mention kept volume:\n%s", log.String())
	}
}

func TestPruneAppleKeepsHostVolumeAndNetworkOnContainerFailure(t *testing.T) {
	const root = "/src/apple-prune"
	data := t.TempDir()
	p := project.Project{Root: root, ID: project.ComputeID(root)}
	name := project.ContainerName(p.ID, "default")
	entry, err := makeHostVolumeIn(t, data, root, "home")
	if err != nil {
		t.Fatal(err)
	}
	labelsJSON, _ := json.Marshal(labels.Container(p, "default", "ro", "img", ""))
	networkLabels, _ := json.Marshal(labels.Network(p, "default"))
	netDelete := 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "stop":
			return applecontainertest.Result{}
		case args[0] == "delete":
			return applecontainertest.Result{Code: 1, Out: "Error: delete failed"}
		case args[0] == "list":
			return applecontainertest.Result{Out: fmt.Sprintf(
				`[{"id":%q,"configuration":{"labels":%s},"status":{"state":"running"}}]`, name, labelsJSON)}
		case args[0] == "volume" && args[1] == "list":
			return applecontainertest.Result{Out: "[]"}
		case args[0] == "network" && args[1] == "list":
			return applecontainertest.Result{Out: fmt.Sprintf(
				`[{"id":%q,"configuration":{"name":%q,"labels":%s},"status":{"ipv4Gateway":"192.168.65.1","ipv4Subnet":"192.168.65.0/24"}}]`, name, name, networkLabels)}
		case args[0] == "network" && args[1] == "delete":
			netDelete++
			return applecontainertest.Result{}
		case args[0] == "image" && args[1] == "list":
			return applecontainertest.Result{Out: "[]"}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: data, RuntimeDir: t.TempDir()},
		proj:  p,
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	var out, log bytes.Buffer
	err = e.prune(context.Background(), PruneOptions{
		Kinds: prune.Kinds{Containers: true, Volumes: true}, Force: true,
	}, &out, &log, func(int) (bool, error) { return true, nil })
	if err == nil {
		t.Fatalf("prune succeeded despite container removal failure\n%s", log.String())
	}
	if _, err := os.Stat(entry.Path); err != nil {
		t.Errorf("host volume removed although container removal failed: %v", err)
	}
	if netDelete != 0 {
		t.Errorf("network delete called %d times while container remained", netDelete)
	}
	if strings.Contains(out.String(), "removed network") || strings.Contains(out.String(), "removed volume") {
		t.Errorf("prune reported removals it did not do:\n%s", out.String())
	}
	if !strings.Contains(log.String(), "kept volume") || !strings.Contains(log.String(), "kept network") {
		t.Errorf("log lacking kept volume/network:\n%s", log.String())
	}
}

func TestPruneStaleHostVolumeState(t *testing.T) {
	const root = "/src/stale"
	e := newHostPruneEnv(t, root, nil)
	volRoot := volstore.Root(e.paths.DataDir)
	projectDir, err := volstore.EnsureProject(volRoot, e.proj.ID, root)
	if err != nil {
		t.Fatal(err)
	}
	staleDir := filepath.Join(projectDir, ".home.tmp-leftover")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	incomplete := filepath.Join(projectDir, "npm")
	if err := os.MkdirAll(incomplete, 0o700); err != nil {
		t.Fatal(err)
	}
	readyTemp := filepath.Join(projectDir, ".home.ready-leftover")
	if err := os.WriteFile(readyTemp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(projectDir, "mystery")
	if err := os.MkdirAll(unknown, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unknown, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Dry run lists the stale entries and removes nothing.
	var out, log bytes.Buffer
	asked := false
	err = e.prune(context.Background(), PruneOptions{
		Kinds: prune.Kinds{Volumes: true}, DryRun: true,
	}, &out, &log, func(int) (bool, error) { asked = true; return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	if asked {
		t.Error("dry run asked for confirmation")
	}
	for _, name := range []string{".home.tmp-leftover", "npm", ".home.ready-leftover"} {
		if !strings.Contains(out.String(), e.proj.ID+"/"+name) {
			t.Errorf("dry-run output lacks stale %s:\n%s", name, out.String())
		}
	}
	for _, p := range []string{staleDir, incomplete, readyTemp} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("dry run removed %s: %v", p, err)
		}
	}

	out.Reset()
	if err := e.prune(context.Background(), PruneOptions{
		Kinds: prune.Kinds{Volumes: true},
	}, &out, &log, func(int) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{staleDir, incomplete, readyTemp} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("stale %s survived prune: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(unknown, "keep")); err != nil {
		t.Errorf("prune removed an unknown directory: %v", err)
	}
}
