package applecontainer_test

import (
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
	"testing"
	"time"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/applecontainer/applecontainertest"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/prune"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/volstore"

	"github.com/google/go-cmp/cmp"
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
		okVersion  = `[{"appName":"container","buildType":"release","version":"1.8.0"}]`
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
	if err := run(`[{"appName":"container","version":"1.7.1"}]`, okStatus, 0); err == nil || !strings.Contains(err.Error(), "1.8.0") {
		t.Errorf("old 1.7.1 version: %v", err)
	}
	if err := run(`[{"appName":"container","version":"1.7.0"}]`, okStatus, 0); err == nil || !strings.Contains(err.Error(), "1.8.0") {
		t.Errorf("old 1.7.0 version: %v", err)
	}
	if err := run(`[{"appName":"container","version":"1.6.2"}]`, okStatus, 0); err == nil || !strings.Contains(err.Error(), "1.8.0") {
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

// The fake has no native label filtering: apply the --label key=value args
// to the fixture the way the real 1.8.0 CLI does, so the test verifies the
// client passes the native filter and trusts its result.
func filteredFixture(t *testing.T, args []string) string {
	t.Helper()
	var objs []json.RawMessage
	if err := json.Unmarshal([]byte(fixture(t)), &objs); err != nil {
		t.Fatal(err)
	}
	var out []json.RawMessage
	for _, raw := range objs {
		var meta struct {
			Configuration struct {
				Labels map[string]string `json:"labels"`
			} `json:"configuration"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			t.Fatal(err)
		}
		match := true
		for i := 0; i < len(args); i++ {
			if args[i] != "--label" || i+1 >= len(args) {
				continue
			}
			k, v, ok := strings.Cut(args[i+1], "=")
			if !ok || meta.Configuration.Labels[k] != v {
				match = false
				break
			}
			i++
		}
		if match {
			out = append(out, raw)
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestListContainersFiltersLabels(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Out: filteredFixture(t, args)}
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
	// The 1.8.0 CLI filters natively: repeated --label key=value flags are
	// passed in sorted key order and no client-side label filter remains.
	wantArgs := []string{
		"list", "--all", "--format", "json",
		"--label", "agent-sandbox=1",
		"--label", "agent-sandbox.project-id=proj-12345678",
	}
	if diff := cmp.Diff(wantArgs, f.Calls()[0]); diff != "" {
		t.Errorf("argv (-want +got):\n%s", diff)
	}

	all, err := client(f).ListContainers(ctx, nil)
	if err != nil || len(all) != 2 {
		t.Errorf("unfiltered = %d, %v; want 2", len(all), err)
	}
	if diff := cmp.Diff([]string{"list", "--all", "--format", "json"}, f.Calls()[1]); diff != "" {
		t.Errorf("unfiltered argv (-want +got):\n%s", diff)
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
		{1, "Error: network helper not found"},
		{1, "Error: network config file not found"},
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
		if err := c.NetworkRemove(context.Background(), "net", labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")); err == nil {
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

// 1.8.0 reports missing containers from stop/delete as
// `Error: notFound: "container with ID <name> not found"`. Only that exact
// container diagnostic counts as missing; a wrapped diagnostic for another
// kind, another exit code or a malformed wrapper is still an error.
func TestStopRemoveMissingContainer18Diagnostic(t *testing.T) {
	const missing = `Error: notFound: "container with ID c not found"`
	ctx := context.Background()
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Code: 1, Out: missing}
	}}
	c := client(f)
	if err := c.Stop(ctx, "c", 10); err != nil {
		t.Errorf("Stop(missing) = %v, want nil", err)
	}
	if err := c.Remove(ctx, "c"); err != nil {
		t.Errorf("Remove(missing) = %v, want nil", err)
	}
	// The same diagnostic with another exit code is not missing.
	f.Handler = func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Code: 2, Out: missing}
	}
	if err := c.Stop(ctx, "c", 10); err == nil {
		t.Error("Stop ignored a non-exit-1 notFound diagnostic")
	}
	if err := c.Remove(ctx, "c"); err == nil {
		t.Error("Remove ignored a non-exit-1 notFound diagnostic")
	}
	// A wrapped container diagnostic must not make an image or volume inspect
	// look missing.
	f.Handler = func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Code: 1, Out: missing}
	}
	if ok, err := c.ImageExists(ctx, "img"); ok || err == nil {
		t.Errorf("ImageExists(container notFound) = %v, %v; want error", ok, err)
	}
	if ok, err := c.VolumeExists(ctx, "vol"); ok || err == nil {
		t.Errorf("VolumeExists(container notFound) = %v, %v; want error", ok, err)
	}
	for _, out := range []string{
		`Error: notFound: "container with ID c"`,
		`Error: notFound: "container c not found"`,
		`Error: notFound: "config file not found"`,
		`Error: notFound: "image with ID img not found"`,
	} {
		f.Handler = func(args []string) applecontainertest.Result {
			return applecontainertest.Result{Code: 1, Out: out}
		}
		if err := c.Remove(ctx, "c"); err == nil {
			t.Errorf("Remove accepted unrelated diagnostic %q", out)
		}
	}
}

// 1.8.0 volume delete reports a missing volume as the generic "failed to
// delete one or more volumes" diagnostic. VolumeRemove confirms with inspect
// before ignoring it, so an in-use volume or a real delete failure is still
// an error.
func TestVolumeRemove18Diagnostics(t *testing.T) {
	ctx := context.Background()
	const missing = `Error: failed to delete one or more volumes: ["v"]`
	t.Run("missing is idempotent", func(t *testing.T) {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			switch {
			case args[0] == "volume" && args[1] == "delete":
				return applecontainertest.Result{Code: 1, Out: missing}
			case args[0] == "volume" && args[1] == "inspect":
				return applecontainertest.Result{Code: 1, Out: "Error: volume not found: v"}
			}
			return applecontainertest.Result{}
		}}
		if err := client(f).VolumeRemove(ctx, "v"); err != nil {
			t.Errorf("VolumeRemove(missing) = %v, want nil", err)
		}
		if n := len(f.CallsWith("volume", "inspect", "v")); n != 1 {
			t.Errorf("post-delete inspect calls = %d, want 1", n)
		}
	})
	t.Run("in-use is an error", func(t *testing.T) {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			switch {
			case args[0] == "volume" && args[1] == "delete":
				return applecontainertest.Result{Code: 1, Out: `Error: delete failed for one or more volumes: ["v"]`}
			case args[0] == "volume" && args[1] == "inspect":
				return applecontainertest.Result{Out: `[{"id":"v","configuration":{"name":"v"}}]`}
			}
			return applecontainertest.Result{}
		}}
		if err := client(f).VolumeRemove(ctx, "v"); err == nil || !strings.Contains(err.Error(), "delete failed") {
			t.Errorf("VolumeRemove(in-use) = %v, want the delete error", err)
		}
	})
	t.Run("ambiguous failure with existing volume is an error", func(t *testing.T) {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			switch {
			case args[0] == "volume" && args[1] == "delete":
				return applecontainertest.Result{Code: 1, Out: missing}
			case args[0] == "volume" && args[1] == "inspect":
				return applecontainertest.Result{Out: `[{"id":"v","configuration":{"name":"v"}}]`}
			}
			return applecontainertest.Result{}
		}}
		if err := client(f).VolumeRemove(ctx, "v"); err == nil {
			t.Error("VolumeRemove ignored an ambiguous failure while the volume still exists")
		}
	})
	t.Run("inspect failure keeps the delete error", func(t *testing.T) {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			switch {
			case args[0] == "volume" && args[1] == "delete":
				return applecontainertest.Result{Code: 1, Out: missing}
			case args[0] == "volume" && args[1] == "inspect":
				return applecontainertest.Result{Code: 1, Out: "Error: permission denied"}
			}
			return applecontainertest.Result{}
		}}
		if err := client(f).VolumeRemove(ctx, "v"); err == nil {
			t.Error("VolumeRemove ignored a delete failure whose inspect failed")
		}
	})
}

// 1.8.0 network delete reports a network that vanished between inspect and
// delete as the generic "failed to delete one or more networks" diagnostic.
// NetworkRemove confirms with a post-delete inspect, so an in-use network is
// still an error.
func TestNetworkRemove18Diagnostics(t *testing.T) {
	want := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
	ctx := context.Background()
	network := func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", want) + "]"}
	}
	t.Run("vanished before delete is idempotent", func(t *testing.T) {
		inspects := 0
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			switch {
			case args[0] == "network" && args[1] == "inspect":
				inspects++
				if inspects == 1 {
					return network(args)
				}
				return applecontainertest.Result{Code: 1, Out: "Error: network not found: asb-p-default"}
			case args[0] == "network" && args[1] == "delete":
				return applecontainertest.Result{Code: 1, Out: `Error: failed to delete one or more networks: ["asb-p-default"]`}
			}
			return applecontainertest.Result{}
		}}
		if err := client(f).NetworkRemove(ctx, "asb-p-default", want); err != nil {
			t.Errorf("NetworkRemove(vanished) = %v, want nil", err)
		}
		if inspects != 2 {
			t.Errorf("inspect calls = %d, want 2 (pre- and post-delete)", inspects)
		}
	})
	t.Run("in-use is an error", func(t *testing.T) {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			switch {
			case args[0] == "network" && args[1] == "inspect":
				return network(args)
			case args[0] == "network" && args[1] == "delete":
				return applecontainertest.Result{Code: 1, Out: `Error: delete failed for one or more networks: ["asb-p-default"]`}
			}
			return applecontainertest.Result{}
		}}
		if err := client(f).NetworkRemove(ctx, "asb-p-default", want); err == nil || !strings.Contains(err.Error(), "delete failed") {
			t.Errorf("NetworkRemove(in-use) = %v, want the delete error", err)
		}
	})
	t.Run("ambiguous failure with existing network is an error", func(t *testing.T) {
		f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
			switch {
			case args[0] == "network" && args[1] == "inspect":
				return network(args)
			case args[0] == "network" && args[1] == "delete":
				return applecontainertest.Result{Code: 1, Out: `Error: failed to delete one or more networks: ["asb-p-default"]`}
			}
			return applecontainertest.Result{}
		}}
		if err := client(f).NetworkRemove(ctx, "asb-p-default", want); err == nil {
			t.Error("NetworkRemove ignored an ambiguous failure while the network still exists")
		}
	})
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
// 1.7.1; 1.8.0 still does not check container use), so ImageRemove must
// refuse itself. `--force` only ignores not-found images.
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
	if diff := cmp.Diff([][]string{{"image", "delete", "--force", "docker.io/library/python:3.12-slim"}}, f.CallsWith("image", "delete")); diff != "" {
		t.Errorf("delete calls (-want +got):\n%s", diff)
	}
	// An unknown reference is passed on with --force: the CLI treats a
	// missing image as already gone (exit 0).
	if err := c.ImageRemove(ctx, "nope"); err != nil {
		t.Errorf("unknown ref: %v", err)
	}
}

// `image delete --force` ignores only not-found images; a real delete
// failure is still returned, and the manual in-use guard still runs first.
func TestImageRemoveForceIgnoresOnlyNotFound(t *testing.T) {
	ctx := context.Background()
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "image" && args[1] == "list":
			return applecontainertest.Result{Out: imageJSON}
		case args[0] == "list":
			return applecontainertest.Result{Out: containerListJSON}
		case args[0] == "image" && args[1] == "delete":
			return applecontainertest.Result{Code: 1, Out: `Error: failed to delete one or more images: ["docker.io/library/python:3.12-slim"]`}
		}
		return applecontainertest.Result{}
	}}
	c := client(f)
	if err := c.ImageRemove(ctx, "docker.io/library/python:3.12-slim"); err == nil {
		t.Error("ImageRemove swallowed a real image delete failure")
	}
	if diff := cmp.Diff([][]string{{"image", "delete", "--force", "docker.io/library/python:3.12-slim"}}, f.CallsWith("image", "delete")); diff != "" {
		t.Errorf("delete calls (-want +got):\n%s", diff)
	}
	// A missing image makes --force exit 0 (real 1.8.0 behavior).
	f.Handler = func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "image" && args[1] == "list":
			return applecontainertest.Result{Out: imageJSON}
		case args[0] == "list":
			return applecontainertest.Result{Out: containerListJSON}
		}
		return applecontainertest.Result{}
	}
	if err := c.ImageRemove(ctx, "missing"); err != nil {
		t.Errorf("ImageRemove(missing) = %v, want nil", err)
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
	if diff := cmp.Diff([][]string{{"image", "delete", "--force", "bbb"}}, f.CallsWith("image", "delete")); diff != "" {
		t.Errorf("delete calls (-want +got):\n%s", diff)
	}
}

// `container exec` on a container that is not running exits 1, like the
// probe's own "no file yet" (verified on 1.7.1 and 1.8.0). Only the first is
// mapped to the engine failure code, which makes waitReady check the container.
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
func networkJSON(name, subnet, gw string, l map[string]string) string {
	return `{"id":"` + name + `","configuration":{"name":"` + name + `","mode":"nat","labels":` + labelsJSON(l) +
		`},"status":{"ipv4Gateway":"` + gw + `","ipv4Subnet":"` + subnet + `"}}`
}

// Each sandbox gets its own network (as each Linux sandbox gets its own
// pasta namespace). EnsureNetwork creates it once, with labels, and returns
// its gateway for --vmnet-gateway.
func TestEnsureNetworkCreatesOnceAndReturnsGateway(t *testing.T) {
	netLabels := map[string]string{
		labels.Managed: labels.ManagedValue, labels.Project: "/src/p", labels.ProjectID: "p-1", labels.Name: "default",
	}
	created := false
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "network" && args[1] == "inspect":
			if !created {
				return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
			}
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", netLabels) + "]"}
		case args[0] == "network" && args[1] == "list":
			return applecontainertest.Result{Out: "[" + networkJSON("default", "192.168.64.0/24", "192.168.64.1", nil) + "]"}
		case args[0] == "network" && args[1] == "create":
			created = true
			return applecontainertest.Result{}
		}
		return applecontainertest.Result{Code: 1}
	}}
	ctx := context.Background()
	for range 2 {
		gw, _, err := client(f).EnsureNetwork(ctx, "asb-p-default", netLabels)
		if err != nil || gw != "192.168.65.1" {
			t.Fatalf("EnsureNetwork = %q, %v", gw, err)
		}
	}
	creates := f.CallsWith("network", "create")
	if len(creates) != 1 {
		t.Fatalf("network create called %d times", len(creates))
	}
	want := append([]string{"network", "create"}, labels.Args(netLabels)...)
	want = append(want, "asb-p-default")
	if diff := cmp.Diff(want, creates[0]); diff != "" {
		t.Errorf("create argv (-want +got):\n%s", diff)
	}
}

// vmnet's automatic pool (192.168.64.0/18) holds 64 /24s, default included.
// A 65th network does not fail: Apple's helper hangs. Refuse before that.
func TestEnsureNetworkRefusesWhenPoolIsFull(t *testing.T) {
	netLabels := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
	var nets []string
	for i := range 64 {
		n := strconv.Itoa(64 + i)
		nets = append(nets, networkJSON("n"+n, "192.168."+n+".0/24", "192.168."+n+".1", nil))
	}
	nets = append(nets, networkJSON("explicit", "10.250.1.0/24", "10.250.1.1", nil))
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[1] {
		case "inspect":
			return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
		case "list":
			return applecontainertest.Result{Out: "[" + strings.Join(nets, ",") + "]"}
		}
		return applecontainertest.Result{}
	}}
	_, _, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", netLabels)
	if err == nil || !strings.Contains(err.Error(), "agent-sandbox prune") {
		t.Errorf("full pool: err = %v", err)
	}
	if len(f.CallsWith("network", "create")) != 0 {
		t.Error("created a network with the pool full")
	}
}

// An unparseable or missing subnet in the listing must count toward the pool
// so the guard fails closed instead of creating a 65th network.
func TestEnsureNetworkRefusesWhenPoolHasUnparseableSubnet(t *testing.T) {
	netLabels := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
	var nets []string
	for i := range 63 {
		n := strconv.Itoa(64 + i)
		nets = append(nets, networkJSON("n"+n, "192.168."+n+".0/24", "192.168."+n+".1", nil))
	}
	nets = append(nets, networkJSON("weird", "not-a-subnet", "192.168.99.1", nil))
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[1] {
		case "inspect":
			return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
		case "list":
			return applecontainertest.Result{Out: "[" + strings.Join(nets, ",") + "]"}
		}
		return applecontainertest.Result{}
	}}
	_, _, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", netLabels)
	if err == nil || !strings.Contains(err.Error(), "agent-sandbox prune") {
		t.Errorf("unparseable-subnet pool: err = %v", err)
	}
	if len(f.CallsWith("network", "create")) != 0 {
		t.Error("created a network with an unparseable-subnet pool entry")
	}
}

func TestNetworkRemoveAndList(t *testing.T) {
	proj := project.Project{Root: "/src/p", ID: "p-1"}
	want := labels.Network(proj, "default")
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[1] == "inspect" && args[2] == "gone":
			return applecontainertest.Result{Code: 1, Out: "Error: network not found: gone"}
		case args[1] == "inspect":
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", want) + "]"}
		case args[1] == "list":
			return applecontainertest.Result{Out: "[" + networkJSON("default", "192.168.64.0/24", "192.168.64.1", nil) + "," +
				networkJSON("asb-p-default", "192.168.65.0/24", "192.168.65.1", want) + "]"}
		}
		return applecontainertest.Result{}
	}}
	ctx := context.Background()
	if err := client(f).NetworkRemove(ctx, "gone", want); err != nil {
		t.Errorf("removing a missing network: %v", err)
	}
	if err := client(f).NetworkRemove(ctx, "asb-p-default", want); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([][]string{{"network", "delete", "asb-p-default"}}, f.CallsWith("network", "delete")); diff != "" {
		t.Errorf("delete calls (-want +got):\n%s", diff)
	}
	ns, err := client(f).ListNetworks(ctx, map[string]string{labels.Managed: labels.ManagedValue, labels.ProjectID: "p-1"})
	if err != nil || len(ns) != 1 || ns[0].Name != "asb-p-default" || ns[0].Labels[labels.Name] != "default" {
		t.Errorf("ListNetworks = %+v, %v", ns, err)
	}
}

// A same-named network without agent-sandbox labels (or with another
// sandbox's labels) is never joined or deleted.
func TestNetworksRefuseForeignOrUnlabelled(t *testing.T) {
	want := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
	for name, gotLabels := range map[string]map[string]string{
		"unlabelled": nil,
		"other project": {
			labels.Managed: labels.ManagedValue, labels.ProjectID: "other-99999999", labels.Name: "default",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
				if args[0] == "network" && args[1] == "inspect" {
					return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", gotLabels) + "]"}
				}
				return applecontainertest.Result{}
			}}
			c := client(f)
			if _, _, err := c.EnsureNetwork(context.Background(), "asb-p-default", want); err == nil {
				t.Error("EnsureNetwork adopted a foreign network")
			}
			if n := len(f.CallsWith("network", "create")); n != 0 {
				t.Errorf("created a network: %d", n)
			}
			if n := len(f.CallsWith("network", "delete")); n != 0 {
				t.Errorf("deleted a network on mismatch: %d", n)
			}
			if err := c.NetworkRemove(context.Background(), "asb-p-default", want); err == nil {
				t.Errorf("NetworkRemove deleted a %s network", name)
			}
			if n := len(f.CallsWith("network", "delete")); n != 0 {
				t.Errorf("deleted a %s network: %d", name, n)
			}
		})
	}
}

// NetworkRemove refuses to delete a matching network when the caller cannot
// supply the complete expected labels.Network set (for example an unknown
// project root from prune), even if only the managed label matches.
func TestNetworkRemoveRequiresCompleteExpectedLabels(t *testing.T) {
	proj := project.Project{Root: "/src/p", ID: "p-1"}
	want := labels.Network(proj, "default")
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		if args[0] == "network" && args[1] == "inspect" {
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", want) + "]"}
		}
		return applecontainertest.Result{}
	}}
	c := client(f)
	for name, incomplete := range map[string]map[string]string{
		"nil":        nil,
		"owned only": {labels.Managed: labels.ManagedValue},
		"no root": {
			labels.Managed: labels.ManagedValue, labels.ProjectID: "p-1", labels.Name: "default",
		},
		"no project ID": {
			labels.Managed: labels.ManagedValue, labels.Project: "/src/p", labels.Name: "default",
		},
		"no name": {
			labels.Managed: labels.ManagedValue, labels.Project: "/src/p", labels.ProjectID: "p-1",
		},
	} {
		if err := c.NetworkRemove(context.Background(), "asb-p-default", incomplete); err == nil || !strings.Contains(err.Error(), "incomplete") {
			t.Errorf("%s expected labels: NetworkRemove = %v, want incomplete refusal", name, err)
		}
		if _, _, err := c.EnsureNetwork(context.Background(), "asb-p-default", incomplete); err == nil || !strings.Contains(err.Error(), "incomplete") {
			t.Errorf("%s expected labels: EnsureNetwork = %v, want incomplete refusal", name, err)
		}
	}
	if n := len(f.CallsWith("network", "delete")); n != 0 {
		t.Errorf("deleted a network with incomplete expected labels: %d", n)
	}
	if n := len(f.CallsWith("network", "inspect")); n != 0 {
		t.Errorf("inspected with incomplete expected labels: %d", n)
	}
	// The same refusal happens before inspect for an absent network too.
	absent := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
	}}
	if err := client(absent).NetworkRemove(context.Background(), "asb-p-default", map[string]string{labels.Managed: labels.ManagedValue}); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Errorf("absent network with incomplete expectations = %v, want refusal", err)
	}
	if len(absent.Calls()) != 0 {
		t.Errorf("absent network check called the CLI with incomplete expectations: %q", absent.Calls())
	}
}

// A network created by this call is removed again when a post-create step
// (inspect, label/gateway validation or cancellation) fails.
func TestEnsureNetworkCleansUpAfterCreateFailure(t *testing.T) {
	want := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
	for name, tc := range map[string]struct {
		afterCreate func(args []string, inspect int) applecontainertest.Result
	}{
		"inspect error": {
			afterCreate: func(args []string, inspect int) applecontainertest.Result {
				if inspect == 1 {
					return applecontainertest.Result{Code: 1, Out: "Error: permission denied"}
				}
				return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", want) + "]"}
			},
		},
		"missing gateway": {
			afterCreate: func(args []string, inspect int) applecontainertest.Result {
				return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "", want) + "]"}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			created := false
			inspects := 0
			f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
				switch {
				case args[0] == "network" && args[1] == "inspect":
					if !created {
						return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
					}
					inspects++
					return tc.afterCreate(args, inspects)
				case args[0] == "network" && args[1] == "list":
					return applecontainertest.Result{Out: "[]"}
				case args[0] == "network" && args[1] == "create":
					created = true
					return applecontainertest.Result{}
				case args[0] == "network" && args[1] == "delete":
					created = false
					return applecontainertest.Result{}
				}
				return applecontainertest.Result{}
			}}
			if _, _, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", want); err == nil {
				t.Fatal("EnsureNetwork succeeded despite post-create failure")
			}
			if n := len(f.CallsWith("network", "delete", "asb-p-default")); n != 1 {
				t.Errorf("created network cleanup calls = %d, want 1: %q", n, f.Calls())
			}
		})
	}
}

// cleanupCreatedNetwork re-inspects and re-validates labels before deleting,
// so a network swapped to foreign ownership between create and cleanup is
// refused and left untouched.
func TestEnsureNetworkCleanupRefusesSwappedForeignNetwork(t *testing.T) {
	want := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
	foreign := map[string]string{
		labels.Managed: labels.ManagedValue, labels.Project: "/src/other",
		labels.ProjectID: "p-1", labels.Name: "default",
	}
	created := false
	inspects := 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "network" && args[1] == "inspect":
			if !created {
				return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
			}
			inspects++
			if inspects == 1 {
				return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "", want) + "]"}
			}
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", foreign) + "]"}
		case args[0] == "network" && args[1] == "list":
			return applecontainertest.Result{Out: "[]"}
		case args[0] == "network" && args[1] == "create":
			created = true
			return applecontainertest.Result{}
		}
		return applecontainertest.Result{}
	}}
	_, _, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", want)
	if err == nil || !strings.Contains(err.Error(), "labels") {
		t.Errorf("EnsureNetwork = %v, want cleanup ownership refusal", err)
	}
	if n := len(f.CallsWith("network", "delete")); n != 0 {
		t.Errorf("swapped foreign network deleted %d times", n)
	}
}

// A create error that may have committed is probed with a non-cancelled
// context. EnsureNetwork never deletes on that path: an existing network
// carrying our complete labels is reported as possibly created by this call
// (created=true) with the original error, so the caller removes it under the
// sandbox lock only when no container of the sandbox remains; no network
// means created=false; a foreign or unlabelled one is refused.
func TestEnsureNetworkHandlesAmbiguousCreateError(t *testing.T) {
	want := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
	for name, tc := range map[string]struct {
		committed   bool
		foreign     map[string]string
		wantDelete  int
		wantCreated bool
		wantErrSub  string
	}{
		"committed is left to the caller": {
			committed:   true,
			wantDelete:  0,
			wantCreated: true,
		},
		"not created does not delete": {
			committed:  false,
			wantDelete: 0,
		},
		"foreign network refused": {
			committed: true,
			foreign: map[string]string{
				labels.Managed: labels.ManagedValue, labels.Project: "/src/other",
				labels.ProjectID: "p-1", labels.Name: "default",
			},
			wantDelete: 0,
			wantErrSub: "labels",
		},
		"unlabelled network refused": {
			committed:  true,
			foreign:    map[string]string{"x": "y"},
			wantDelete: 0,
			wantErrSub: "not an agent-sandbox network",
		},
	} {
		t.Run(name, func(t *testing.T) {
			created := false
			deleted := false
			f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
				switch {
				case args[0] == "network" && args[1] == "inspect":
					if !created || deleted {
						return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
					}
					labelsFor := want
					if tc.foreign != nil {
						labelsFor = tc.foreign
					}
					return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", labelsFor) + "]"}
				case args[0] == "network" && args[1] == "list":
					return applecontainertest.Result{Out: "[]"}
				case args[0] == "network" && args[1] == "create":
					created = tc.committed
					return applecontainertest.Result{Code: 1, Out: "Error: network helper failed"}
				case args[0] == "network" && args[1] == "delete":
					deleted = true
					return applecontainertest.Result{}
				}
				return applecontainertest.Result{}
			}}
			_, created, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", want)
			if err == nil || !strings.Contains(err.Error(), "creating network") && !strings.Contains(err.Error(), "network helper failed") {
				t.Fatalf("EnsureNetwork = %v, want the original create error", err)
			}
			if created != tc.wantCreated {
				t.Errorf("created = %v, want %v", created, tc.wantCreated)
			}
			if tc.wantErrSub != "" && !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Errorf("error %q lacks %q", err, tc.wantErrSub)
			}
			n := len(f.CallsWith("network", "delete"))
			if n != tc.wantDelete {
				t.Errorf("network deletes = %d, want %d: %q", n, tc.wantDelete, f.Calls())
			}
		})
	}
}

// Cancellation while create is in flight still probes, with a non-cancelled
// context, for a network the create committed and reports it as possibly
// created, so the caller's locked cleanup removes it.
func TestEnsureNetworkReportsCanceledCommittedCreate(t *testing.T) {
	want := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
	ctx, cancel := context.WithCancel(context.Background())
	created := false
	deleted := false
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "network" && args[1] == "inspect":
			if !created || deleted {
				return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
			}
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", want) + "]"}
		case args[0] == "network" && args[1] == "list":
			return applecontainertest.Result{Out: "[]"}
		case args[0] == "network" && args[1] == "create":
			created = true
			cancel()
			return applecontainertest.Result{Err: context.Canceled}
		case args[0] == "network" && args[1] == "delete":
			deleted = true
			return applecontainertest.Result{}
		}
		return applecontainertest.Result{}
	}}
	_, created, err := client(f).EnsureNetwork(ctx, "asb-p-default", want)
	if err == nil {
		t.Fatal("EnsureNetwork succeeded after cancelled create error")
	}
	if !created {
		t.Error("committed canceled create not reported as created")
	}
	if n := len(f.CallsWith("network", "delete")); n != 0 {
		t.Errorf("EnsureNetwork deleted without the sandbox lock and container check: %q", f.Calls())
	}
}

// Two invocations starting the same sandbox may both create its network;
// the one that loses the race uses the winner's.
func TestEnsureNetworkToleratesAParallelCreate(t *testing.T) {
	want := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
	inspects := 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[1] {
		case "inspect":
			inspects++
			if inspects == 1 {
				return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
			}
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", want) + "]"}
		case "list":
			return applecontainertest.Result{Out: "[]"}
		case "create":
			return applecontainertest.Result{Code: 1, Out: "Error: network already exists"}
		}
		return applecontainertest.Result{Code: 1}
	}}
	gw, _, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", want)
	if err != nil || gw != "192.168.65.1" {
		t.Errorf("EnsureNetwork = %q, %v", gw, err)
	}
	if n := len(f.CallsWith("network", "delete")); n != 0 {
		t.Errorf("deleted the winner's network: %q", f.Calls())
	}
}

// A parallel create still in flight makes Apple refuse ours with "pending
// operation" while inspect still says "not found" (measured: ~250 ms).
func TestEnsureNetworkWaitsForAPendingParallelCreate(t *testing.T) {
	defer applecontainer.SetNetworkPacing(time.Millisecond, time.Second)()
	want := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
	inspects := 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[1] {
		case "inspect":
			inspects++
			if inspects <= 3 {
				return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
			}
			return applecontainertest.Result{Out: "[" + networkJSON(args[2], "192.168.65.0/24", "192.168.65.1", want) + "]"}
		case "list":
			return applecontainertest.Result{Out: "[]"}
		case "create":
			return applecontainertest.Result{Code: 1, Out: "Error: network " + args[len(args)-1] + " has a pending operation"}
		}
		return applecontainertest.Result{Code: 1}
	}}
	gw, _, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", want)
	if err != nil || gw != "192.168.65.1" {
		t.Errorf("EnsureNetwork = %q, %v", gw, err)
	}
}

// A pending operation that never settles is an error, not a hang.
func TestEnsureNetworkGivesUpOnAStuckPendingCreate(t *testing.T) {
	defer applecontainer.SetNetworkPacing(time.Millisecond, 20*time.Millisecond)()
	want := labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")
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
	if _, _, err := client(f).EnsureNetwork(context.Background(), "asb-p-default", want); err == nil || !strings.Contains(err.Error(), "pending operation") {
		t.Errorf("EnsureNetwork error = %v, want the pending operation", err)
	}
}

// The wedged-helper hint names the sandbox's network; `network list` has
// none, so it must not invent one from its last argument. Both lead with the
// supported `container system stop`/`start` recovery and keep launchctl as
// the targeted fallback.
func TestNetworkTimeoutHint(t *testing.T) {
	del := applecontainer.NetworkTimeoutError([]string{"delete", "asb-p-default"}).Error()
	if !strings.Contains(del, "container-network-vmnet.asb-p-default`") {
		t.Errorf("delete hint = %q", del)
	}
	list := applecontainer.NetworkTimeoutError([]string{"list", "--format", "json"}).Error()
	if strings.Contains(list, "vmnet.json") {
		t.Errorf("list hint names a network: %q", list)
	}
	if !strings.Contains(list, "container network list") {
		t.Errorf("list hint lacks the command: %q", list)
	}
	for name, hint := range map[string]string{"delete": del, "list": list} {
		for _, want := range []string{"container system stop", "container system start", "launchctl bootout"} {
			if !strings.Contains(hint, want) {
				t.Errorf("%s hint lacks %q: %q", name, want, hint)
			}
		}
	}
}

type ctxErrorRunner struct{}

func (ctxErrorRunner) Output(ctx context.Context, _ ...string) ([]byte, error) {
	return nil, ctx.Err()
}

func (ctxErrorRunner) OutputTail(ctx context.Context, _ int, _ ...string) ([]byte, error) {
	return nil, ctx.Err()
}

func (ctxErrorRunner) Stream(context.Context, engine.Stdio, ...string) (int, error) {
	return 0, nil
}

// A caller's own expired deadline is not a wedged Apple network helper.
func TestNetworkDeadlineDoesNotBlameHelper(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	c := applecontainer.Client{R: ctxErrorRunner{}}
	_, err := c.ListNetworks(ctx, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ListNetworks = %v, want context deadline exceeded", err)
	}
	if strings.Contains(err.Error(), "launchctl bootout") {
		t.Errorf("caller deadline blamed the helper: %v", err)
	}
}

// One check decides "not found" for networks and for cleanup.
func TestNotFoundIsCaseInsensitiveForNetworkInspect(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Code: 1, Out: "Error: Network Not Found: gone"}
	}}
	if err := client(f).NetworkRemove(context.Background(), "gone", labels.Network(project.Project{Root: "/src/p", ID: "p-1"}, "default")); err != nil {
		t.Errorf("a missing network was an error: %v", err)
	}
}

// `container image delete` removes an image a container uses (verified on
// 1.7.1; 1.8.0 still does not check container use), so ImageRemove must
// refuse itself.

func TestListContainersReadsExitFromInitLogs(t *testing.T) {
	list := `[{"id":"done","configuration":{"labels":{"agent-sandbox":"1"}},"status":{"state":"stopped"}},
		{"id":"killed","configuration":{"labels":{"agent-sandbox":"1"}},"status":{"state":"stopped"}},
		{"id":"foreign","configuration":{"labels":{}},"status":{"state":"stopped"}},
		{"id":"live","configuration":{"labels":{"agent-sandbox":"1"}},"status":{"state":"running"}}]`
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
	want := map[string]int{"done": 3, "killed": engine.ExitUnknown, "foreign": engine.ExitUnknown, "live": 0}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("exit codes (-want +got):\n%s", diff)
	}
	if n := len(f.CallsWith("logs", "live")); n != 0 {
		t.Errorf("logs read for a running container")
	}
	// A foreign stopped container has no _init marker: never read its log.
	if n := len(f.CallsWith("logs", "foreign")); n != 0 {
		t.Errorf("logs read for a foreign container")
	}
	// Only the last lines are requested: the marker is last, and a flooded
	// log must not be streamed on every listing (the Apple CLI supports -n,
	// checked on a real Mac).
	wantLogs := [][]string{{"logs", "-n", "5", "done"}, {"logs", "-n", "5", "killed"}}
	if diff := cmp.Diff(wantLogs, f.CallsWith("logs")); diff != "" {
		t.Errorf("logs calls (-want +got):\n%s", diff)
	}
}

// A sandbox controls how much its PID 1 log grows (proxy denial lines in
// allowlist mode). Reading the exit code keeps only a bounded tail of the
// log in host memory, which still holds _init's last line.

func TestListContainersReadsBoundedLogTail(t *testing.T) {
	list := `[{"id":"flooded","configuration":{"labels":{"agent-sandbox":"1"}},"status":{"state":"stopped"}}]`
	flood := strings.Repeat("agent-sandbox _proxy: denied attacker-chosen.example\n", 200000) // ~10 MB
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[0] {
		case "list":
			return applecontainertest.Result{Out: list}
		case "logs":
			return applecontainertest.Result{Out: flood + initd.FormatExit(5) + "\n"}
		}
		return applecontainertest.Result{Code: 1}
	}}
	cs, err := client(f).ListContainers(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 || cs[0].ExitCode != 5 {
		t.Errorf("containers = %+v, want exit code 5 from the log tail", cs)
	}
	limits := f.TailLimits()
	if len(limits) != 1 || limits[0] <= 0 || limits[0] > 1<<20 {
		t.Errorf("logs read with tail limits %v, want one bounded read", limits)
	}
}

// hasLabelArg reports whether args carries a native --label key=value flag
// for key, mirroring the real CLI's filtering for fake handlers.
func hasLabelArg(args []string, key string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--label" && strings.HasPrefix(args[i+1], key+"=") {
			return true
		}
	}
	return false
}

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
	dataDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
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
			if leftover && hasLabelArg(args, labels.VolumeName) {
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

func TestAppleEngineNeverRetriesExecOn125(t *testing.T) {
	if client(&applecontainertest.Fake{}).RetriesExecOn125() {
		t.Error("Apple container RetriesExecOn125 = true, want false")
	}
	if !client(&applecontainertest.Fake{}).ContainerIDsAreNames() {
		t.Error("Apple container ContainerIDsAreNames = false, want true")
	}
}

// A container's descriptor digest identifies the image it actually runs,
// even after its tag moved to a newer image ID. The old image is still in
// use and must not be removed.
