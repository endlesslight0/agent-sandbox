package applecontainer_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/applecontainer/applecontainertest"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/prune"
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
	if c.ID != "asb-fixture-1" || c.State != "running" || c.Labels[labels.Name] != "default" {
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
	// Apple's list has no exit code for a stopped container: without one,
	// report it as unknown rather than a successful exit.
	for _, c := range all {
		switch c.ID {
		case "asb-fixture-1":
			if c.ExitCode != 0 {
				t.Errorf("running ExitCode = %d, want 0", c.ExitCode)
			}
		case "asb-fixture-2":
			if c.ExitCode != engine.ExitUnknown {
				t.Errorf("stopped ExitCode = %d, want ExitUnknown", c.ExitCode)
			}
		}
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
			if args[2] == "gone" {
				return applecontainertest.Result{Code: 1, Out: "Error: container gone not found"}
			}
		case "logs":
			return applecontainertest.Result{Out: "line\n"}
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
	var logs strings.Builder
	if err := c.Logs(ctx, "c1", &logs); err != nil || logs.String() != "line\n" {
		t.Errorf("Logs = %q, %v", logs.String(), err)
	}
	f.Handler = func(args []string) applecontainertest.Result {
		switch args[0] {
		case "logs":
			return applecontainertest.Result{Code: 3}
		case "delete":
			return applecontainertest.Result{Code: 2, Out: "boom"}
		}
		return applecontainertest.Result{}
	}
	if err := c.Remove(ctx, "c1"); err == nil {
		t.Error("delete failure ignored")
	}
	if err := c.Logs(ctx, "c1", &logs); err == nil {
		t.Error("logs failure ignored")
	}

	wantCalls := [][]string{
		{"run", "-d", "--name", "c1", "img"},
		{"exec", "c1", "sh"},
		{"stop", "--time", "10", "c1"},
		{"delete", "--force", "c1"},
		{"delete", "--force", "gone"},
		{"logs", "c1"},
		{"delete", "--force", "c1"},
		{"logs", "c1"},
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
	want := []string{"exec", "--uid", "65534", "--gid", "65534", "--workdir", "/", "c1", applecontainer.BinaryPath, "_sessions"}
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

func labelsJSON(m map[string]string) string {
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(b)
}

var imageJSON = fmt.Sprintf(`[
  {
    "id": "aaa",
    "configuration": {"name": "localhost/asb-p-1:one"},
    "variants": [{"config": {"config": {"Labels": %s}}}]
  },
  {
    "id": "aaa",
    "configuration": {"name": "localhost/asb-p-1:two"},
    "variants": [{"config": {"config": {"Labels": %s}}}]
  },
  {
    "id": "bbb",
    "configuration": {"name": "docker.io/library/python:3.12-slim"},
    "variants": [{"config": {"config": {"Labels": {}}}}]
  }
]`,
	labelsJSON(map[string]string{labels.Managed: labels.ManagedValue, labels.Kind: labels.KindProject}),
	labelsJSON(map[string]string{labels.Managed: labels.ManagedValue, labels.Kind: labels.KindProject}),
)

var containerListJSON = fmt.Sprintf(`[
  {"id": "c1", "configuration": {"labels": %s, "image": {"reference": "localhost/asb-p-1:one"}}, "status": {"state": "running"}},
  {"id": "c2", "configuration": {"labels": %s, "image": {"reference": "localhost/asb-p-1:two"}}, "status": {"state": "stopped"}}
]`,
	labelsJSON(map[string]string{labels.Managed: labels.ManagedValue}),
	labelsJSON(map[string]string{labels.Managed: labels.ManagedValue}),
)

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
		{1, "Error: image config file not found"},
		{1, "Error: container config file not found"},
		{1, "Error: helper not found"},
		{1, "Error: image helper not found"},
		{1, "Error: volume helper not found"},
		{1, "Error: container helper not found"},
	} {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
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
			switch args[len(args)-1] {
			case "missing":
				return applecontainertest.Result{Code: 1, Out: "Error: image not found"}
			case "empty":
				return applecontainertest.Result{Out: "[]"}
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
	if _, err := c.ImageID(ctx, "empty"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("ImageID(empty list) = %v, want not found", err)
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
	if is[0].Containers != 2 || is[1].Containers != 2 || is[2].Containers != 0 {
		t.Errorf("container counts = %d, %d, %d", is[0].Containers, is[1].Containers, is[2].Containers)
	}
}

func TestVolumesAndMounts(t *testing.T) {
	var volumes = fmt.Sprintf(`[
	  {"id":"v1","configuration":{"name":"asb-p-1-home","labels":%s}},
	  {"id":"v2","configuration":{"name":"other","labels":{}}}
	]`, labelsJSON(map[string]string{labels.Managed: labels.ManagedValue, labels.ProjectID: "p-1"}))
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "volume" && args[1] == "list":
			return applecontainertest.Result{Out: volumes}
		case args[0] == "volume" && args[1] == "inspect":
			if args[2] == "missing" {
				return applecontainertest.Result{Code: 1, Out: "Error: volume not found"}
			}
		case args[0] == "volume" && args[1] == "delete":
			if args[len(args)-1] == "missing" {
				return applecontainertest.Result{Code: 1, Out: "Error: volume missing not found"}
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
	if err := c.VolumeRemove(ctx, "missing"); err != nil {
		t.Errorf("missing volume remove: %v", err)
	}
	if err := c.VolumeRemove(ctx, "v1"); err != nil {
		t.Errorf("volume remove: %v", err)
	}
	if err := c.VolumeRemoveUnused(ctx, "missing"); err == nil {
		t.Error("volume remove unused failure ignored")
	}
	dsts, err := c.MountDestinations(ctx, "c1")
	if err != nil || !slices.Equal(dsts, []string{"/p", "/p/.git"}) {
		t.Errorf("MountDestinations = %q, %v", dsts, err)
	}
	if diff := cmp.Diff([]string{"volume", "create", "--label", "a=1", "--label", "b=2", "v3"}, f.CallsWith("volume", "create")[0]); diff != "" {
		t.Errorf("volume create argv (-want +got):\n%s", diff)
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

// ImageTags treats untagged/placeholder names as no tags, so a sandbox
// running an image whose tag moved is stale.
func TestImageTagsSkipsUntaggedNames(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Out: `[
			{"id":"aaa","configuration":{"name":""}},
			{"id":"aaa","configuration":{"name":"<none>"}},
			{"id":"aaa","configuration":{"name":"repo:<none>"}}
		]`}
	}}
	tags, err := client(f).ImageTags(context.Background(), "aaa")
	if err != nil || len(tags) != 0 {
		t.Errorf("ImageTags untagged = %q, %v; want none", tags, err)
	}
}

// ImageTags and ListImages share one placeholder tag predicate (empty,
// <none>, repo:<none>, case-insensitively).
func TestImageTagsAndListImagesSharePlaceholderFilter(t *testing.T) {
	const imgs = `[
		{"id":"aaa","configuration":{"name":""}},
		{"id":"aaa","configuration":{"name":"<none>"}},
		{"id":"aaa","configuration":{"name":"<NONE>"}},
		{"id":"aaa","configuration":{"name":"repo:<none>"}},
		{"id":"aaa","configuration":{"name":"repo:<None>"}},
		{"id":"aaa","configuration":{"name":"localhost/repo:tag"}}
	]`
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "image" && args[1] == "list":
			return applecontainertest.Result{Out: imgs}
		case args[0] == "list":
			return applecontainertest.Result{Out: "[]"}
		}
		return applecontainertest.Result{}
	}}
	c := client(f)
	tags, err := c.ImageTags(context.Background(), "aaa")
	if err != nil || len(tags) != 1 || tags[0] != "localhost/repo:tag" {
		t.Errorf("ImageTags = %q, %v; want only the real tag", tags, err)
	}
	is, err := c.ListImages(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(is) != 6 || !slices.Equal(is[5].RepoTags, []string{"localhost/repo:tag"}) {
		t.Errorf("ListImages tags = %+v; want only the real tag", is)
	}
	for _, im := range is[:5] {
		if len(im.RepoTags) != 0 {
			t.Errorf("ListImages placeholder image has tags %q", im.RepoTags)
		}
	}
}

// Placeholder container image references must not match placeholder-tagged
// images in the fallback map; digest and real tagged references still count.
func TestListImagesIgnoresPlaceholderReferenceFallback(t *testing.T) {
	const imgs = `[
		{"id":"sha256:aaa","configuration":{"name":"<none>"}},
		{"id":"sha256:bbb","configuration":{"name":"repo:<none>"}},
		{"id":"sha256:ccc","configuration":{"name":"<none>"}},
		{"id":"sha256:ddd","configuration":{"name":"localhost/asb-p-1:one"}}
	]`
	const containers = `[
		{"id":"c-placeholder","configuration":{"labels":{},"image":{"reference":"<none>"}},"status":{"state":"running"}},
		{"id":"c-placeholder2","configuration":{"labels":{},"image":{"reference":"repo:<none>"}},"status":{"state":"exited"}},
		{"id":"c-tag","configuration":{"labels":{},"image":{"reference":"localhost/asb-p-1:one"}},"status":{"state":"running"}},
		{"id":"c-digest","configuration":{"labels":{},"image":{"reference":"<none>","descriptor":{"digest":"sha256:bbb"}}},"status":{"state":"exited"}}
	]`
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "image" && args[1] == "list":
			return applecontainertest.Result{Out: imgs}
		case args[0] == "list":
			return applecontainertest.Result{Out: containers}
		}
		return applecontainertest.Result{}
	}}
	is, err := client(f).ListImages(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, im := range is {
		got[normalizeIDForTest(im.ID)] = im.Containers
	}
	want := map[string]int{"aaa": 0, "bbb": 1, "ccc": 0, "ddd": 1}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("container counts (-want +got):\n%s", diff)
	}
}

func normalizeIDForTest(id string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(id)), "sha256:")
}

// A container's descriptor digest identifies the image it actually runs,
// even after its tag moved to a newer image ID. The old image is still in
// use and must not be removed.
func TestListImagesCountsMovedTagByDigest(t *testing.T) {
	const moved = `[
	  {"id":"aaa","configuration":{"name":""}},
	  {"id":"sha256:bbb","configuration":{"name":"localhost/asb-p-1:one"}}
	]`
	const containers = `[
	  {"id":"c1","configuration":{"labels":{},"image":{"reference":"localhost/asb-p-1:one","descriptor":{"digest":"sha256:aaa"}}},"status":{"state":"running"}}
	]`
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "image" && args[1] == "list":
			return applecontainertest.Result{Out: moved}
		case args[0] == "list":
			return applecontainertest.Result{Out: containers}
		}
		return applecontainertest.Result{}
	}}
	c := client(f)
	ctx := context.Background()
	is, err := c.ListImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(is) != 2 || is[0].ID != "aaa" || is[0].Containers != 1 || is[1].ID != "sha256:bbb" || is[1].Containers != 0 {
		t.Fatalf("ListImages after tag move = %+v", is)
	}
	if err := c.ImageRemove(ctx, "aaa"); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("ImageRemove(old image ID) = %v, want in-use refusal", err)
	}
	if n := len(f.CallsWith("image", "delete")); n != 0 {
		t.Errorf("deleted an in-use image: %d", n)
	}
	if err := c.ImageRemove(ctx, "bbb"); err != nil {
		t.Errorf("ImageRemove(new image ID): %v", err)
	}
	if diff := cmp.Diff([][]string{{"image", "delete", "bbb"}}, f.CallsWith("image", "delete")); diff != "" {
		t.Errorf("delete calls (-want +got):\n%s", diff)
	}
}

// `container exec` on a container that is not running exits 1, like the
// probe's own "no file yet" (verified on 1.7.1). Only the first is mapped to
// the engine failure code, which makes waitReady check the container.
func TestProbeReadyTellsAGoneContainerFromAMissingFile(t *testing.T) {
	for out, want := range map[string]int{
		"":                                  1,
		"Error: container c is not running": 125,
		"Error: get failed: container c not found":              125,
		"Error: container asb-p-1-my-helper not found":          125,
		"Error: container asb-p-1-helper is not running":        125,
		"Error: get failed: container asb-p-1-helper not found": 125,
		"Error: container helper not found":                     1,
		"Error: container helper is not running":                1,
		"Error: config file not found":                          1,
		"Error: container config file not found":                1,
	} {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			if out == "" {
				return applecontainertest.Result{Code: 1}
			}
			return applecontainertest.Result{Code: 1, Out: out}
		}}
		if got, err := client(f).ProbeReady(context.Background(), "asb-p-1-my-helper"); err != nil || got != want {
			t.Errorf("stderr %q: code %d, %v; want %d", out, got, err, want)
		}
	}
	ok := &applecontainertest.Fake{}
	if got, err := client(ok).ProbeReady(context.Background(), "c"); err != nil || got != 0 {
		t.Errorf("ready: %d, %v", got, err)
	}
	// Never a PATH-resolved `test` as the guest's capability-holding root:
	// the staged binary by absolute path, as nobody, in /.
	want := [][]string{{"exec", "--uid", "65534", "--gid", "65534", "--workdir", "/", "c", applecontainer.BinaryPath, "_ready"}}
	if diff := cmp.Diff(want, ok.Calls()); diff != "" {
		t.Errorf("probe argv (-want +got):\n%s", diff)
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

// Runtime named volumes are never used on Apple container (home and cache
// state are host directories), so InitVolume refuses instead of lowering a
// dead path.
func TestInitVolumeRefuses(t *testing.T) {
	c := applecontainer.Client{}
	err := c.InitVolume(context.Background(), "vol", 502, 20, "img", "", nil, false)
	if err == nil || !strings.Contains(err.Error(), "host directories") {
		t.Errorf("InitVolume = %v, want the host-directory refusal", err)
	}
}
