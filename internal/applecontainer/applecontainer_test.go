package applecontainer_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/applecontainer/applecontainertest"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/prune"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/volstore"
)

func client(f *applecontainertest.Fake) applecontainer.Client {
	return applecontainer.Client{
		R:           f,
		HostOS:      "darwin",
		HostArch:    "arm64",
		HostVersion: "26.7.3",
	}
}

func TestCheck(t *testing.T) {
	const (
		okVersion  = `[{"appName":"container","buildType":"release","version":"1.7.1"}]`
		okStatus   = `{"status":"running","host":{"operatingSystem":"Version 26.7.3 (Build 25G342)","architecture":"arm64"}}`
		stoppedJSN = `{"status":"unregistered"}`
	)
	run := func(version, status string, statusCode int) error {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			switch {
			case args[0] == "system" && args[1] == "version":
				return applecontainertest.Result{Out: version}
			case args[0] == "system" && args[1] == "status":
				return applecontainertest.Result{Out: status, Code: statusCode}
			}
			return applecontainertest.Result{}
		}}
		return client(f).Check(context.Background())
	}

	if err := run(okVersion, okStatus, 0); err != nil {
		t.Errorf("Check: %v", err)
	}
	if err := run(`[{"appName":"container","version":"1.6.2"}]`, okStatus, 0); err == nil || !strings.Contains(err.Error(), "1.7.0") {
		t.Errorf("old version: %v", err)
	}
	if err := run(okVersion, stoppedJSN, 1); err == nil || !strings.Contains(err.Error(), "container system start") {
		t.Errorf("stopped service: %v", err)
	}
	if err := run(`[]`, okStatus, 0); err == nil {
		t.Error("missing version accepted")
	}

	c := client(&applecontainertest.Fake{})
	c.HostVersion = "15.7"
	if err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "macOS 26") {
		t.Errorf("old macOS: %v", err)
	}
	c = client(&applecontainertest.Fake{})
	c.HostOS = "linux"
	if err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "requires macOS") {
		t.Errorf("linux: %v", err)
	}
	c = client(&applecontainertest.Fake{})
	c.HostArch = "amd64"
	if err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "Apple silicon") {
		t.Errorf("amd64: %v", err)
	}
}

func fixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "containers.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestListContainersFiltersLabels(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Out: fixture(t)}
	}}
	ctx := context.Background()

	cs, err := client(f).ListContainers(ctx, map[string]string{labels.Managed: labels.ManagedValue, labels.ProjectID: "proj-12345678"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 {
		t.Fatalf("got %d containers, want 1: %+v", len(cs), cs)
	}
	c := cs[0]
	if c.ID != "asb-fixture-1" || c.State != "running" || c.Labels["agent-sandbox.name"] != "default" {
		t.Errorf("container = %+v", c)
	}
	if c.StartedAt == 0 {
		t.Error("StartedAt not parsed")
	}
	// Apple's list has no --filter: the client filters, so the argv must not
	// grow one and nothing from another project may leak through.
	if diff := cmp.Diff([]string{"list", "--all", "--format", "json"}, f.Calls()[0]); diff != "" {
		t.Errorf("argv (-want +got):\n%s", diff)
	}

	all, err := client(f).ListContainers(ctx, nil)
	if err != nil || len(all) != 2 {
		t.Errorf("unfiltered = %d, %v; want 2", len(all), err)
	}
}

// Apple's list has no exit code for a stopped container. _init reports it as
// its last log line; without that line the code is unknown, never 0.
func TestListContainersReadsExitFromInitLogs(t *testing.T) {
	list := `[{"id":"done","configuration":{"labels":{"k":"v"}},"status":{"state":"stopped"}},
		{"id":"killed","configuration":{"labels":{"k":"v"}},"status":{"state":"stopped"}},
		{"id":"live","configuration":{"labels":{"k":"v"}},"status":{"state":"running"}}]`
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "list":
			return applecontainertest.Result{Out: list}
		case args[0] == "logs" && args[len(args)-1] == "done":
			return applecontainertest.Result{Out: "agent-sandbox _init: network rules:\n" + initd.FormatExit(3) + "\n"}
		case args[0] == "logs":
			return applecontainertest.Result{Out: "agent-sandbox _init: network rules:\n"}
		}
		return applecontainertest.Result{Code: 1}
	}}
	cs, err := client(f).ListContainers(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, c := range cs {
		got[c.ID] = c.ExitCode
	}
	want := map[string]int{"done": 3, "killed": engine.ExitUnknown, "live": 0}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("exit codes (-want +got):\n%s", diff)
	}
	if n := len(f.CallsWith("logs", "live")); n != 0 {
		t.Errorf("logs read for a running container")
	}
}

func TestBuildArgs(t *testing.T) {
	f := &applecontainertest.Fake{}
	spec := engine.BuildSpec{
		Tag:        "localhost/agent-sandbox-base:abc",
		ContextDir: "/ctx",
		File:       "/ctx/Containerfile",
		Labels:     map[string]string{"b": "2", "a": "1"},
		BuildArgs:  []string{"BASE_IMAGE=localhost/agent-sandbox-base:def"},
		Memory:     "4g",
	}
	if err := client(f).Build(context.Background(), engine.Stdio{}, spec); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"build", "--tag", "localhost/agent-sandbox-base:abc", "--file", "/ctx/Containerfile",
		"--label", "a=1", "--label", "b=2", "--build-arg", "BASE_IMAGE=localhost/agent-sandbox-base:def",
		"--memory", "4g", "/ctx",
	}
	if diff := cmp.Diff(want, f.Calls()[0]); diff != "" {
		t.Errorf("build argv (-want +got):\n%s", diff)
	}

	f = &applecontainertest.Fake{}
	if err := client(f).Build(context.Background(), engine.Stdio{}, engine.BuildSpec{
		Tag: "t", ContextDir: "/c", File: "/c/Containerfile", Pull: true,
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.Calls()[0]; got[len(got)-3] != "--pull" || got[len(got)-2] != "--no-cache" || got[len(got)-1] != "/c" {
		t.Errorf("pull argv = %q", got)
	}
}

// A wedged Apple builder hangs the build; the user interrupts it (exit 130)
// or it fails. Either way the error names the recovery, since agent-sandbox
// does not delete the builder itself.
func TestBuildFailureNamesBuilderRecovery(t *testing.T) {
	for _, code := range []int{1, 130} {
		f := &applecontainertest.Fake{Handler: func([]string) applecontainertest.Result {
			return applecontainertest.Result{Code: code}
		}}
		err := client(f).Build(context.Background(), engine.Stdio{}, engine.BuildSpec{Tag: "t", ContextDir: "/c"})
		if err == nil {
			t.Fatalf("exit %d: no error", code)
		}
		for _, want := range []string{"exit " + strconv.Itoa(code), "container builder delete", "reset healthcheck failure"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("exit %d: error %q lacks %q", code, err, want)
			}
		}
	}
}

func TestRunExecStopRemove(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[0] {
		case "exec":
			return applecontainertest.Result{Out: "hi", Code: 7}
		case "delete":
			if args[1] == "gone" {
				return applecontainertest.Result{Code: 1, Out: "Error: container gone not found"}
			}
		}
		return applecontainertest.Result{}
	}}
	c := client(f)
	ctx := context.Background()

	if err := c.Run(ctx, engine.RunSpec{Args: []string{"run", "-d", "--name", "c1", "img"}}); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	code, err := c.Exec(ctx, engine.Stdio{Out: &out}, engine.ExecSpec{Args: []string{"exec", "c1", "sh"}})
	if err != nil || code != 7 || out.String() != "hi" {
		t.Errorf("Exec = %d, %v, %q", code, err, out.String())
	}
	if err := c.Stop(ctx, "c1", 10); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(ctx, "c1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(ctx, "gone"); err != nil {
		t.Errorf("removing a missing container: %v", err)
	}
	f.Handler = func(args []string) applecontainertest.Result {
		if args[0] == "delete" {
			return applecontainertest.Result{Code: 2, Out: "boom"}
		}
		return applecontainertest.Result{}
	}
	if err := c.Remove(ctx, "c1"); err == nil {
		t.Error("delete failure ignored")
	}

	wantCalls := [][]string{
		{"run", "-d", "--name", "c1", "img"},
		{"exec", "c1", "sh"},
		{"stop", "--time", "10", "c1"},
		{"delete", "--force", "c1"},
		{"delete", "--force", "gone"},
		{"delete", "--force", "c1"},
	}
	if diff := cmp.Diff(wantCalls, f.Calls()); diff != "" {
		t.Errorf("calls (-want +got):\n%s", diff)
	}
}

func TestSessionCount(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Out: "3\n"}
	}}
	n, err := client(f).SessionCount(context.Background(), "c1")
	if err != nil || n != 3 {
		t.Errorf("SessionCount = %d, %v", n, err)
	}
	want := []string{"exec", "c1", "/opt/agent-sandbox/bin/agent-sandbox", "_sessions"}
	if diff := cmp.Diff(want, f.Calls()[0]); diff != "" {
		t.Errorf("argv (-want +got):\n%s", diff)
	}

	f.Handler = func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Out: "not a number"}
	}
	if _, err := client(f).SessionCount(context.Background(), "c1"); err == nil {
		t.Error("bad output accepted")
	}
}

const imageJSON = `[
  {
    "id": "aaa",
    "configuration": {"name": "localhost/asb-p-1:one"},
    "variants": [{"config": {"config": {"Labels": {"agent-sandbox": "1", "agent-sandbox.kind": "project"}}}}]
  },
  {
    "id": "aaa",
    "configuration": {"name": "localhost/asb-p-1:two"},
    "variants": [{"config": {"config": {"Labels": {"agent-sandbox": "1", "agent-sandbox.kind": "project"}}}}]
  },
  {
    "id": "bbb",
    "configuration": {"name": "docker.io/library/python:3.12-slim"},
    "variants": [{"config": {"config": {"Labels": {}}}}]
  }
]`

const containerListJSON = `[
  {"id": "c1", "configuration": {"labels": {"agent-sandbox": "1"}, "image": {"reference": "localhost/asb-p-1:one"}}, "status": {"state": "running"}},
  {"id": "c2", "configuration": {"labels": {"agent-sandbox": "1"}, "image": {"reference": "localhost/asb-p-1:two"}}, "status": {"state": "stopped"}}
]`

// Exit 1 from inspect is "missing" only when the CLI says not found; other
// failures must surface as errors, not be mistaken for a missing object.
func TestInspectErrorsAreNotMissing(t *testing.T) {
	for _, out := range []string{"Error: permission denied", "Error: service unavailable"} {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			if args[0] == "image" || args[0] == "volume" {
				return applecontainertest.Result{Code: 1, Out: out}
			}
			return applecontainertest.Result{}
		}}
		c := client(f)
		if ok, err := c.ImageExists(context.Background(), "img"); ok || err == nil {
			t.Errorf("ImageExists(%q) = %v, %v; want an error", out, ok, err)
		}
		if ok, err := c.VolumeExists(context.Background(), "vol"); ok || err == nil {
			t.Errorf("VolumeExists(%q) = %v, %v; want an error", out, ok, err)
		}
	}
	missing := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Code: 1, Out: "Error: " + args[0] + " not found"}
	}}
	if ok, err := client(missing).ImageExists(context.Background(), "img"); ok || err != nil {
		t.Errorf("missing image = %v, %v", ok, err)
	}
	if ok, err := client(missing).VolumeExists(context.Background(), "vol"); ok || err != nil {
		t.Errorf("missing volume = %v, %v", ok, err)
	}
}

// Only exit 1 with a diagnostic naming the requested object kind counts as
// missing; another exit code or an unrelated "not found" is an error.
func TestNotFoundRequiresExitOneAndTargetKind(t *testing.T) {
	for _, tc := range []struct {
		code int
		out  string
	}{
		{2, "Error: image not found"},
		{125, "Error: volume not found"},
		{1, "Error: config file not found"},
		{1, "Error: helper not found"},
	} {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			if args[0] == "image" || args[0] == "volume" {
				return applecontainertest.Result{Code: tc.code, Out: tc.out}
			}
			return applecontainertest.Result{Code: tc.code, Out: tc.out}
		}}
		c := client(f)
		if ok, err := c.ImageExists(context.Background(), "img"); ok || err == nil {
			t.Errorf("code %d %q: ImageExists = %v, %v; want error", tc.code, tc.out, ok, err)
		}
		if ok, err := c.VolumeExists(context.Background(), "vol"); ok || err == nil {
			t.Errorf("code %d %q: VolumeExists = %v, %v; want error", tc.code, tc.out, ok, err)
		}
		if err := c.Stop(context.Background(), "c", 10); err == nil {
			t.Errorf("code %d %q: Stop treated as missing", tc.code, tc.out)
		}
		if err := c.Remove(context.Background(), "c"); err == nil {
			t.Errorf("code %d %q: Remove treated as missing", tc.code, tc.out)
		}
		if err := c.NetworkRemove(context.Background(), "net"); err == nil {
			t.Errorf("code %d %q: NetworkRemove treated as missing", tc.code, tc.out)
		}
	}
	// Exit 1 with the target's diagnostic is missing/successful cleanup.
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Code: 1, Out: "Error: container c not found"}
	}}
	c := client(f)
	if err := c.Remove(context.Background(), "c"); err != nil {
		t.Errorf("missing container remove: %v", err)
	}
	if err := c.Stop(context.Background(), "c", 10); err != nil {
		t.Errorf("missing container stop: %v", err)
	}
}

func TestImages(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "image" && args[1] == "inspect":
			if args[len(args)-1] == "missing" {
				return applecontainertest.Result{Code: 1, Out: "Error: image not found"}
			}
			return applecontainertest.Result{Out: imageJSON}
		case args[0] == "image" && args[1] == "list":
			return applecontainertest.Result{Out: imageJSON}
		case args[0] == "list":
			return applecontainertest.Result{Out: containerListJSON}
		}
		return applecontainertest.Result{}
	}}
	c := client(f)
	ctx := context.Background()

	if ok, err := c.ImageExists(ctx, "localhost/asb-p-1:one"); !ok || err != nil {
		t.Errorf("ImageExists = %v, %v", ok, err)
	}
	if ok, err := c.ImageExists(ctx, "missing"); ok || err != nil {
		t.Errorf("ImageExists(missing) = %v, %v", ok, err)
	}
	if id, err := c.ImageID(ctx, "localhost/asb-p-1:one"); id != "aaa" || err != nil {
		t.Errorf("ImageID = %q, %v", id, err)
	}
	tags, err := c.ImageTags(ctx, "aaa")
	if err != nil || !slices.Equal(tags, []string{"localhost/asb-p-1:one", "localhost/asb-p-1:two"}) {
		t.Errorf("ImageTags = %q, %v", tags, err)
	}
	is, err := c.ListImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(is) != 3 {
		t.Fatalf("ListImages = %d entries", len(is))
	}
	if is[0].ID != "aaa" || is[0].RepoTags[0] != "localhost/asb-p-1:one" || is[0].Labels[labels.Kind] != "project" {
		t.Errorf("image[0] = %+v", is[0])
	}
	// c1 references :one and c2 references :two, both tags of image aaa:
	// each tag entry counts both containers of the image.
	if is[0].Containers != 2 || is[1].Containers != 2 || is[2].Containers != 0 {
		t.Errorf("container counts = %d, %d, %d", is[0].Containers, is[1].Containers, is[2].Containers)
	}
}

func TestVolumesAndMounts(t *testing.T) {
	const volumes = `[
	  {"id":"v1","configuration":{"name":"asb-p-1-home","labels":{"agent-sandbox":"1","agent-sandbox.project-id":"p-1"}}},
	  {"id":"v2","configuration":{"name":"other","labels":{}}}
	]`
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "volume" && args[1] == "list":
			return applecontainertest.Result{Out: volumes}
		case args[0] == "volume" && args[1] == "inspect":
			if args[2] == "missing" {
				return applecontainertest.Result{Code: 1, Out: "Error: volume not found"}
			}
		case args[0] == "inspect":
			return applecontainertest.Result{Out: `[{"id":"c1","configuration":{"mounts":[{"destination":"/p"},{"destination":"/p/.git"}]}}]`}
		}
		return applecontainertest.Result{}
	}}
	c := client(f)
	ctx := context.Background()

	vs, err := c.ListVolumes(ctx, map[string]string{labels.Managed: labels.ManagedValue})
	if err != nil || len(vs) != 1 || vs[0].Name != "asb-p-1-home" {
		t.Errorf("ListVolumes = %+v, %v", vs, err)
	}
	if ok, err := c.VolumeExists(ctx, "missing"); ok || err != nil {
		t.Errorf("VolumeExists(missing) = %v, %v", ok, err)
	}
	if err := c.VolumeCreate(ctx, "v3", map[string]string{"b": "2", "a": "1"}); err != nil {
		t.Fatal(err)
	}
	dsts, err := c.MountDestinations(ctx, "c1")
	if err != nil || !slices.Equal(dsts, []string{"/p", "/p/.git"}) {
		t.Errorf("MountDestinations = %q, %v", dsts, err)
	}
	if diff := cmp.Diff([]string{"volume", "create", "--label", "a=1", "--label", "b=2", "v3"}, f.CallsWith("volume", "create")[0]); diff != "" {
		t.Errorf("volume create argv (-want +got):\n%s", diff)
	}
}

// A leftover one-shot migration helper from an interrupted first start is
// found by its label, removed, the old named volume is migrated into the
// host directory, and the old volume is removed afterwards (spec 3.5, 12.3).
func TestAppleSandboxRecoversLeftoverVolumeInit(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	projRoot := filepath.Join(base, "src", "x")
	if err := os.MkdirAll(projRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	proj := project.Project{Root: projRoot, ID: project.ComputeID(projRoot)}
	dataDir := t.TempDir()
	vol := mounts.VolumeName(proj.ID, "home")
	homeDir, err := volstore.VolumeDir(volstore.Root(dataDir), proj.ID, "home")
	if err != nil {
		t.Fatal(err)
	}
	helperLabels := labels.VolumeInit(vol, labels.Volume(proj))
	leftover := true
	oldVolume := true
	copies := 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "volume" && args[1] == "list":
			if oldVolume {
				l, _ := json.Marshal(labels.Volume(proj))
				return applecontainertest.Result{Out: fmt.Sprintf(
					`[{"id":%q,"configuration":{"name":%q,"labels":%s}}]`, vol, vol, l)}
			}
			return applecontainertest.Result{Out: "[]"}
		case args[0] == "volume" && args[1] == "inspect":
			if oldVolume {
				return applecontainertest.Result{Out: "[]"}
			}
			return applecontainertest.Result{Code: 1, Out: "Error: volume not found: " + args[2]}
		case args[0] == "volume" && args[1] == "delete":
			if args[len(args)-1] == vol {
				oldVolume = false
			}
			return applecontainertest.Result{}
		case args[0] == "list":
			if leftover {
				l, _ := json.Marshal(helperLabels)
				return applecontainertest.Result{Out: fmt.Sprintf(
					`[{"id":"init-old","configuration":{"labels":%s},"status":{"state":"running","exitCode":0}}]`, l)}
			}
			return applecontainertest.Result{Out: "[]"}
		case args[0] == "delete":
			if args[len(args)-1] == "init-old" {
				leftover = false
			}
			return applecontainertest.Result{}
		case args[0] == "run" && len(args) > 1 && args[1] == "--rm":
			copies++
			for _, a := range args {
				if src, ok := strings.CutPrefix(a, "type=bind,source="); ok {
					src, _, _ = strings.Cut(src, ",target=/to")
					if err := os.WriteFile(filepath.Join(src, "old-state"), []byte("old\n"), 0o600); err != nil {
						return applecontainertest.Result{Err: err}
					}
					if err := os.WriteFile(filepath.Join(src, engine.VolumeMarker), nil, 0o600); err != nil {
						return applecontainertest.Result{Err: err}
					}
				}
			}
			return applecontainertest.Result{}
		}
		return applecontainertest.Result{}
	}}
	s := &sandbox.Sandbox{
		Engine:       client(f),
		Log:          io.Discard,
		Container:    project.ContainerName(proj.ID, "default"),
		Lookup:       labels.Lookup(proj.ID, "default"),
		DataDir:      dataDir,
		LockDir:      t.TempDir(),
		Volumes:      []mounts.Volume{{Name: vol, Home: true, Dir: homeDir}},
		VolumeLabels: labels.Volume(proj),
		VolumeImage:  "img",
		RunArgv:      []string{"run", "-d", "--name", project.ContainerName(proj.ID, "default"), "img"},
		UID:          1000,
		GID:          1000,
		TmpDir:       t.TempDir(),
	}
	if err := s.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if leftover {
		t.Error("leftover Apple migration helper not removed")
	}
	if len(f.CallsWith("delete", "--force", "init-old")) != 1 {
		t.Errorf("delete calls = %q", f.CallsWith("delete"))
	}
	if copies != 1 {
		t.Errorf("migration runs = %d, want 1", copies)
	}
	if oldVolume {
		t.Error("old named volume not removed after migration")
	}
	if b, err := os.ReadFile(filepath.Join(homeDir, "old-state")); err != nil || string(b) != "old\n" {
		t.Errorf("migrated home data = %q, %v", b, err)
	}
	if ok, err := volstore.Complete(filepath.Dir(homeDir), "home"); err != nil || !ok {
		t.Errorf("migrated home not complete: %v, %v", ok, err)
	}
	copyArgs := f.CallsWith("run", "--rm")
	if len(copyArgs) != 1 || !slices.Contains(copyArgs[0], labels.VolumeName+"="+vol) {
		t.Errorf("migration argv lacks volume label: %q", copyArgs)
	}
}

func TestCopyVolumeToDir(t *testing.T) {
	f := &applecontainertest.Fake{}
	err := client(f).CopyVolumeToDir(context.Background(), "asb-p-1-home", "/tmp/staging", "img", labels.VolumeInit("asb-p-1-home", labels.Volume(project.Project{Root: "/src/p", ID: "p-1"})))
	if err != nil {
		t.Fatal(err)
	}
	calls := f.CallsWith("run", "--rm")
	if len(calls) != 1 || !slices.Contains(calls[0], labels.VolumeName+"=asb-p-1-home") {
		t.Errorf("CopyVolumeToDir argv = %q", calls)
	}
}

// A prune plan built from the real listing: Apple's labels and IDs are what
// prune's container removal names.
func TestPrunePlanFromAppleListing(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Out: fixture(t)}
	}}
	cs, err := client(f).ListContainers(context.Background(), map[string]string{labels.Managed: labels.ManagedValue})
	if err != nil {
		t.Fatal(err)
	}
	plan := prune.Make(prune.Inventory{Containers: cs}, prune.Options{
		Kinds:     prune.Kinds{Containers: true},
		Scope:     prune.ScopeProject,
		ProjectID: "proj-12345678",
		Force:     true,
	})
	if len(plan.Remove) != 1 || plan.Remove[0].Ref != "asb-fixture-1" || plan.Remove[0].Kind != prune.Container {
		t.Errorf("plan = %+v", plan)
	}
	if len(plan.Keep) != 0 {
		t.Errorf("keep = %+v", plan.Keep)
	}
}

func networkJSON(name, subnet, gw string, labels string) string {
	return `{"id":"` + name + `","configuration":{"name":"` + name + `","mode":"nat","labels":` + labels +
		`},"status":{"ipv4Gateway":"` + gw + `","ipv4Subnet":"` + subnet + `"}}`
}

// Each sandbox gets its own network (as each Linux sandbox gets its own
// pasta namespace). EnsureNetwork creates it once, with labels, and returns
// its gateway for --vmnet-gateway.
func TestEnsureNetworkCreatesOnceAndReturnsGateway(t *testing.T) {
	created := false
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "network" && args[1] == "inspect":
			if !created {
				return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
			}
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", `{"k":"v"}`) + "]"}
		case args[0] == "network" && args[1] == "list":
			return applecontainertest.Result{Out: "[" + networkJSON("default", "192.168.64.0/24", "192.168.64.1", `{}`) + "]"}
		case args[0] == "network" && args[1] == "create":
			created = true
			return applecontainertest.Result{}
		}
		return applecontainertest.Result{Code: 1}
	}}
	ctx := context.Background()
	for range 2 {
		gw, err := client(f).EnsureNetwork(ctx, "asb-p-default", map[string]string{"k": "v", "a": "b"})
		if err != nil || gw != "192.168.65.1" {
			t.Fatalf("EnsureNetwork = %q, %v", gw, err)
		}
	}
	creates := f.CallsWith("network", "create")
	if len(creates) != 1 {
		t.Fatalf("network create called %d times", len(creates))
	}
	want := []string{"network", "create", "--label", "a=b", "--label", "k=v", "asb-p-default"}
	if diff := cmp.Diff(want, creates[0]); diff != "" {
		t.Errorf("create argv (-want +got):\n%s", diff)
	}
}

// vmnet's automatic pool (192.168.64.0/18) holds 64 /24s, default included.
// A 65th network does not fail: Apple's helper hangs. Refuse before that.
func TestEnsureNetworkRefusesWhenPoolIsFull(t *testing.T) {
	var nets []string
	for i := range 64 {
		n := strconv.Itoa(64 + i)
		nets = append(nets, networkJSON("n"+n, "192.168."+n+".0/24", "192.168."+n+".1", `{}`))
	}
	nets = append(nets, networkJSON("explicit", "10.250.1.0/24", "10.250.1.1", `{}`))
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[1] {
		case "inspect":
			return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
		case "list":
			return applecontainertest.Result{Out: "[" + strings.Join(nets, ",") + "]"}
		}
		return applecontainertest.Result{}
	}}
	_, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", nil)
	if err == nil || !strings.Contains(err.Error(), "agent-sandbox prune") {
		t.Errorf("full pool: err = %v", err)
	}
	if len(f.CallsWith("network", "create")) != 0 {
		t.Error("created a network with the pool full")
	}
}

func TestNetworkRemoveAndList(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[1] == "inspect" && args[2] == "gone":
			return applecontainertest.Result{Code: 1, Out: "Error: network not found: gone"}
		case args[1] == "inspect":
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", `{}`) + "]"}
		case args[1] == "list":
			return applecontainertest.Result{Out: "[" + networkJSON("default", "192.168.64.0/24", "192.168.64.1", `{}`) + "," +
				networkJSON("asb-p-default", "192.168.65.0/24", "192.168.65.1", `{"agent-sandbox":"1","p":"x"}`) + "]"}
		}
		return applecontainertest.Result{}
	}}
	ctx := context.Background()
	if err := client(f).NetworkRemove(ctx, "gone"); err != nil {
		t.Errorf("removing a missing network: %v", err)
	}
	if err := client(f).NetworkRemove(ctx, "asb-p-default"); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([][]string{{"network", "delete", "asb-p-default"}}, f.CallsWith("network", "delete")); diff != "" {
		t.Errorf("delete calls (-want +got):\n%s", diff)
	}
	ns, err := client(f).ListNetworks(ctx, map[string]string{"p": "x"})
	if err != nil || len(ns) != 1 || ns[0].Name != "asb-p-default" || ns[0].Labels["agent-sandbox"] != "1" {
		t.Errorf("ListNetworks = %+v, %v", ns, err)
	}
}

// Two invocations starting the same sandbox may both create its network;
// the one that loses the race uses the winner's.
func TestEnsureNetworkToleratesAParallelCreate(t *testing.T) {
	inspects := 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[1] {
		case "inspect":
			inspects++
			if inspects == 1 {
				return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
			}
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", `{}`) + "]"}
		case "list":
			return applecontainertest.Result{Out: "[]"}
		case "create":
			return applecontainertest.Result{Code: 1, Out: "Error: network already exists"}
		}
		return applecontainertest.Result{Code: 1}
	}}
	gw, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", nil)
	if err != nil || gw != "192.168.65.1" {
		t.Errorf("EnsureNetwork = %q, %v", gw, err)
	}
}

// A parallel create still in flight makes Apple refuse ours with "pending
// operation" while inspect still says "not found" (measured: ~250 ms).
func TestEnsureNetworkWaitsForAPendingParallelCreate(t *testing.T) {
	defer applecontainer.SetNetworkPacing(time.Millisecond, time.Second)()
	inspects := 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[1] {
		case "inspect":
			inspects++
			if inspects <= 3 {
				return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
			}
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", `{}`) + "]"}
		case "list":
			return applecontainertest.Result{Out: "[]"}
		case "create":
			return applecontainertest.Result{Code: 1, Out: "Error: network " + args[len(args)-1] + " has a pending operation"}
		}
		return applecontainertest.Result{Code: 1}
	}}
	gw, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", nil)
	if err != nil || gw != "192.168.65.1" {
		t.Errorf("EnsureNetwork = %q, %v", gw, err)
	}
}

// A pending operation that never settles is an error, not a hang.
func TestEnsureNetworkGivesUpOnAStuckPendingCreate(t *testing.T) {
	defer applecontainer.SetNetworkPacing(time.Millisecond, 20*time.Millisecond)()
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[1] {
		case "inspect":
			return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
		case "list":
			return applecontainertest.Result{Out: "[]"}
		case "create":
			return applecontainertest.Result{Code: 1, Out: "Error: network " + args[len(args)-1] + " has a pending operation"}
		}
		return applecontainertest.Result{Code: 1}
	}}
	if _, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", nil); err == nil || !strings.Contains(err.Error(), "pending operation") {
		t.Errorf("EnsureNetwork error = %v, want the pending operation", err)
	}
}

// Package config cannot import this package, so it keeps its own list of the
// guest paths Apple sandboxes use. A mount on, under or above any of them
// must be refused.
func TestGuestPathsAreReservedInConfig(t *testing.T) {
	reserved := config.AppleReservedDsts()
	for _, p := range []string{
		filepath.Dir(applecontainer.BinaryPath),
		"/run/asb-files/0",
		initd.SharesDir + "/0",
	} {
		if !slices.ContainsFunc(reserved, func(r string) bool { return fspath.Overlap(p, r) }) {
			t.Errorf("%s is not covered by config.AppleReservedDsts() = %q", p, reserved)
		}
	}
}

// The wedged-helper hint names the sandbox's network; `network list` has
// none, so it must not invent one from its last argument.
func TestNetworkTimeoutHint(t *testing.T) {
	del := applecontainer.NetworkTimeoutError([]string{"delete", "asb-p-default"}).Error()
	if !strings.Contains(del, "container-network-vmnet.asb-p-default`") {
		t.Errorf("delete hint = %q", del)
	}
	list := applecontainer.NetworkTimeoutError([]string{"list", "--format", "json"}).Error()
	if strings.Contains(list, "vmnet.json") || strings.Contains(list, "launchctl bootout") {
		t.Errorf("list hint names a network: %q", list)
	}
	if !strings.Contains(list, "container network list") {
		t.Errorf("list hint = %q", list)
	}
}

// One check decides "not found" for networks and for cleanup.
func TestNotFoundIsCaseInsensitiveForNetworkInspect(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Code: 1, Out: "Error: Network Not Found: gone"}
	}}
	if err := client(f).NetworkRemove(context.Background(), "gone"); err != nil {
		t.Errorf("a missing network was an error: %v", err)
	}
}

// `container image delete` removes an image a container uses (verified on
// 1.7.1), so ImageRemove must refuse itself.
func TestImageRemoveRefusesImagesInUse(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "image" && args[1] == "list":
			return applecontainertest.Result{Out: imageJSON}
		case args[0] == "list":
			return applecontainertest.Result{Out: containerListJSON}
		}
		return applecontainertest.Result{}
	}}
	c := client(f)
	ctx := context.Background()
	// c1 runs :one and c2 (stopped) uses :two; any state counts.
	for _, ref := range []string{"localhost/asb-p-1:one", "localhost/asb-p-1:two", "aaa"} {
		if err := c.ImageRemove(ctx, ref); err == nil || !strings.Contains(err.Error(), "in use") {
			t.Errorf("ImageRemove(%s) = %v, want an in-use refusal", ref, err)
		}
	}
	if n := len(f.CallsWith("image", "delete")); n != 0 {
		t.Errorf("%d delete calls for images in use", n)
	}
	if err := c.ImageRemove(ctx, "docker.io/library/python:3.12-slim"); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([][]string{{"image", "delete", "docker.io/library/python:3.12-slim"}}, f.CallsWith("image", "delete")); diff != "" {
		t.Errorf("delete calls (-want +got):\n%s", diff)
	}
	// An unknown reference is passed on: the CLI reports it.
	if err := c.ImageRemove(ctx, "nope"); err != nil {
		t.Errorf("unknown ref: %v", err)
	}
}

// `container exec` on a container that is not running exits 1, like the
// probe's own "no file yet" (verified on 1.7.1). Only the first is mapped to
// the engine failure code, which makes waitReady check the container.
func TestProbeReadyTellsAGoneContainerFromAMissingFile(t *testing.T) {
	for out, want := range map[string]int{
		"":                                  1,
		"Error: container c is not running": 125,
		"Error: get failed: container c not found": 125,
		"Error: config file not found":             1,
	} {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			if out == "" {
				return applecontainertest.Result{Code: 1}
			}
			return applecontainertest.Result{Code: 1, Out: out}
		}}
		if got, err := client(f).ProbeReady(context.Background(), "c"); err != nil || got != want {
			t.Errorf("stderr %q: code %d, %v; want %d", out, got, err, want)
		}
	}
	ok := &applecontainertest.Fake{}
	if got, err := client(ok).ProbeReady(context.Background(), "c"); err != nil || got != 0 {
		t.Errorf("ready: %d, %v", got, err)
	}
}

// A container without agent-sandbox labels using another tag of the same
// image ID still makes ImageRemove refuse any tag of that image.
func TestImageRemoveRefusesForeignContainerAnotherTag(t *testing.T) {
	const foreign = `[
	  {"id":"c1","configuration":{"labels":{},"image":{"reference":"localhost/asb-p-1:two"}},"status":{"state":"running"}}
	]`
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "image" && args[1] == "list":
			return applecontainertest.Result{Out: imageJSON}
		case args[0] == "list":
			return applecontainertest.Result{Out: foreign}
		}
		return applecontainertest.Result{}
	}}
	c := client(f)
	if err := c.ImageRemove(context.Background(), "localhost/asb-p-1:one"); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("ImageRemove(:one) = %v, want in-use refusal for container on :two", err)
	}
	if n := len(f.CallsWith("image", "delete")); n != 0 {
		t.Errorf("delete called %d times for an image in use", n)
	}
}
