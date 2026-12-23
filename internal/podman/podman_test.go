package podman_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/podman"
	"k8c.io/agent-sandbox/internal/podman/podmantest"

	"github.com/google/go-cmp/cmp"
)

func fakeBin(t *testing.T, script string) podman.CLI {
	t.Helper()
	p := filepath.Join(t.TempDir(), "podman")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return podman.CLI{Bin: p}
}

func TestCLIOutput(t *testing.T) {
	out, err := fakeBin(t, `echo "out:$*"; echo noise >&2`).Output(context.Background(), "a", "b")
	if err != nil || string(out) != "out:a b\n" {
		t.Errorf("Output = %q, %v", out, err)
	}
}

func TestCLIOutputExitError(t *testing.T) {
	_, err := fakeBin(t, `echo boom >&2; exit 3`).Output(context.Background(), "x")
	var ee *podman.ExitError
	if !errors.As(err, &ee) || ee.Code != 3 || ee.Stderr != "boom\n" {
		t.Fatalf("want ExitError code 3 with stderr, got %#v", err)
	}
	if !strings.Contains(ee.Error(), "podman x: exit 3: boom") {
		t.Errorf("Error() = %q", ee.Error())
	}
}

func TestCLIStream(t *testing.T) {
	var out bytes.Buffer
	code, err := fakeBin(t, `cat; exit 7`).Stream(context.Background(),
		podman.Stdio{In: strings.NewReader("hi"), Out: &out, Err: &out})
	if err != nil || code != 7 || out.String() != "hi" {
		t.Errorf("Stream = %d, %v, %q", code, err, out.String())
	}
}

func TestCLIStreamSignal(t *testing.T) {
	code, err := fakeBin(t, `kill -TERM $$`).Stream(context.Background(), podman.Stdio{})
	if err != nil || code != 128+15 {
		t.Errorf("Stream = %d, %v; want 143", code, err)
	}
}

func TestCLIMissingBinary(t *testing.T) {
	cli := podman.CLI{Bin: filepath.Join(t.TempDir(), "nope")}
	if _, err := cli.Stream(context.Background(), podman.Stdio{}); err == nil {
		t.Error("expected error for missing binary")
	}
}

func TestCheckVersion(t *testing.T) {
	for v, ok := range map[string]bool{"5.0.0": true, "6.1.3": true, "4.9.4": false, "garbage": false, "": false} {
		if err := podman.CheckVersion(v); (err == nil) != ok {
			t.Errorf("CheckVersion(%q) = %v", v, err)
		}
	}
}

func TestClientExists(t *testing.T) {
	codes := map[string]int{"yes": 0, "no": 1, "broken": 125}
	f := &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		return podmantest.Result{Code: codes[args[2]]}
	}}
	c := podman.Client{R: f}
	ctx := context.Background()
	if ok, err := c.ImageExists(ctx, "yes"); !ok || err != nil {
		t.Errorf("yes: %v, %v", ok, err)
	}
	if ok, err := c.VolumeExists(ctx, "no"); ok || err != nil {
		t.Errorf("no: %v, %v", ok, err)
	}
	if _, err := c.ImageExists(ctx, "broken"); err == nil {
		t.Error("broken: expected error")
	}
}

func TestClientCommands(t *testing.T) {
	f := &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		switch args[0] {
		case "version":
			return podmantest.Result{Out: "6.1.3\n"}
		case "ps":
			return podmantest.Result{Out: `[{"Id":"abc","Names":["asb-x-default"],"State":"exited","ExitCode":2,"Labels":{"k":"v"}}]`}
		case "image":
			return podmantest.Result{Out: "feedface\n"}
		}
		return podmantest.Result{}
	}}
	c := podman.Client{R: f}
	ctx := context.Background()

	if v, err := c.Version(ctx); v != "6.1.3" || err != nil {
		t.Errorf("Version = %q, %v", v, err)
	}
	if id, err := c.ImageID(ctx, "img"); id != "feedface" || err != nil {
		t.Errorf("ImageID = %q, %v", id, err)
	}
	cs, err := c.ListContainers(ctx, map[string]string{"b": "2", "a": "1"})
	if err != nil {
		t.Fatal(err)
	}
	want := []podman.Container{{ID: "abc", Names: []string{"asb-x-default"}, State: "exited", ExitCode: 2, Labels: map[string]string{"k": "v"}}}
	if diff := cmp.Diff(want, cs); diff != "" {
		t.Errorf("ListContainers (-want +got):\n%s", diff)
	}
	if err := c.VolumeCreate(ctx, "vol", map[string]string{"z": "1", "a": "2"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(ctx, "abc"); err != nil {
		t.Fatal(err)
	}

	wantCalls := [][]string{
		{"version", "--format", "{{.Client.Version}}"},
		{"image", "inspect", "--format", "{{.Id}}", "img"},
		{"ps", "--all", "--format", "json", "--filter", "label=a=1", "--filter", "label=b=2"},
		{"volume", "create", "--label", "a=2", "--label", "z=1", "vol"},
		{"rm", "--force", "--time", "0", "--ignore", "abc"},
	}
	if diff := cmp.Diff(wantCalls, f.Calls()); diff != "" {
		t.Errorf("calls (-want +got):\n%s", diff)
	}
}

func TestPodmanProbeReadyUsesStagedBinaryAsNobody(t *testing.T) {
	f := &podmantest.Fake{Handler: func([]string) podmantest.Result {
		return podmantest.Result{Code: 125}
	}}
	code, err := (podman.Client{R: f}).ProbeReady(context.Background(), "c")
	if err != nil || code != 125 {
		t.Errorf("ProbeReady = %d, %v; want 125", code, err)
	}
	want := []string{"exec", "--user", "65534:65534", "--workdir", "/", "c", mounts.BinaryPath, "_ready"}
	if diff := cmp.Diff(want, f.Calls()[0]); diff != "" {
		t.Errorf("probe argv (-want +got):\n%s", diff)
	}
	if !(podman.Client{}).RetriesExecOn125() {
		t.Error("podman must retry exec exit 125")
	}
}

func TestFakeOutputTailBoundsAndRecordsLimit(t *testing.T) {
	f := &podmantest.Fake{Handler: func([]string) podmantest.Result {
		return podmantest.Result{Out: "noise\n" + strings.Repeat("x", 4096) + "\ntail\n"}
	}}
	out, err := f.OutputTail(context.Background(), 64, "logs")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "tail\n" {
		t.Errorf("OutputTail = %q, want only the last line", out)
	}
	if !slices.Equal(f.TailLimits(), []int{64}) {
		t.Errorf("TailLimits = %v, want [64]", f.TailLimits())
	}
}

func TestMountDestinations(t *testing.T) {
	f := &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		return podmantest.Result{Out: "/p\n/p/.git\n/home/u\n"}
	}}
	got, err := podman.Client{R: f}.MountDestinations(context.Background(), "c")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"/p", "/p/.git", "/home/u"}, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"container", "inspect", "--format", "{{range .Mounts}}{{.Destination}}{{\"\\n\"}}{{end}}", "c"}, f.Calls()[0]); diff != "" {
		t.Errorf("argv (-want +got):\n%s", diff)
	}
}

func TestManagementCommands(t *testing.T) {
	f := &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		switch args[0] {
		case "top":
			return podmantest.Result{Out: "PID         USER\n1           nobody\n7           65533\n12          kron\n"}
		case "volume":
			return podmantest.Result{Out: `[{"Name":"asb-p-1-home","Labels":{"id":"p-1"}}]`}
		case "image":
			return podmantest.Result{Out: "localhost/asb-p-1:abc localhost/x:y \n"}
		}
		return podmantest.Result{}
	}}
	c := podman.Client{R: f}
	ctx := context.Background()
	ps, err := c.Top(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]podman.Process{{PID: "1", User: "nobody"}, {PID: "7", User: "65533"}, {PID: "12", User: "kron"}}, ps); diff != "" {
		t.Errorf("Top (-want +got):\n%s", diff)
	}
	if n, err := c.SessionCount(ctx, "c"); err != nil || n != 1 {
		t.Errorf("SessionCount = %d, %v; want 1 (PID 1 and the proxy are not sessions)", n, err)
	}
	vs, err := c.ListVolumes(ctx, map[string]string{"k": "v"})
	if err != nil || len(vs) != 1 || vs[0].Labels["id"] != "p-1" {
		t.Errorf("ListVolumes = %+v, %v", vs, err)
	}
	tags, err := c.ImageTags(ctx, "abc")
	if err != nil || len(tags) != 2 {
		t.Errorf("ImageTags = %q, %v", tags, err)
	}
	if err := c.Stop(ctx, "c", 10); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"stop", "--ignore", "--time", "10", "c"}, f.CallsWith("stop")[0]); diff != "" {
		t.Errorf("stop argv (-want +got):\n%s", diff)
	}
}

func TestPruneCommands(t *testing.T) {
	f := &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		if args[0] == "images" {
			return podmantest.Result{Out: `[{"Id":"abc","RepoTags":["localhost/asb-p-1:x"],"Labels":{"k":"v"},"Containers":2,"Size":5},
				{"Id":"def","RepoTags":null,"Dangling":true},
				{"Id":"ghi","RepoTags":null,"Names":["localhost/asb-p-2:y","docker.io/library/alpine@sha256:00"]}]`}
		}
		return podmantest.Result{}
	}}
	c := podman.Client{R: f}
	ctx := context.Background()
	is, err := c.ListImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []podman.Image{
		{ID: "abc", RepoTags: []string{"localhost/asb-p-1:x"}, Labels: map[string]string{"k": "v"}, Containers: 2},
		{ID: "def", Dangling: true},
		{ID: "ghi", RepoTags: []string{"localhost/asb-p-2:y"}},
	}
	if diff := cmp.Diff(want, is); diff != "" {
		t.Errorf("ListImages (-want +got):\n%s", diff)
	}
	if err := c.ImageRemove(ctx, "abc"); err != nil {
		t.Fatal(err)
	}
	if err := c.VolumeRemoveUnused(ctx, "vol"); err != nil {
		t.Fatal(err)
	}
	wantCalls := [][]string{
		{"images", "--format", "json"},
		{"rmi", "abc"},          // no --force: refused while a container uses it
		{"volume", "rm", "vol"}, // no --force: that removes the containers using it
	}
	if diff := cmp.Diff(wantCalls, f.Calls()); diff != "" {
		t.Errorf("calls (-want +got):\n%s", diff)
	}
}

func TestVolumeInitArgs(t *testing.T) {
	base := []string{"run", "--rm", "--userns=keep-id", "--user", "1000:1001", "--network", "none",
		"--cap-drop=all", "--security-opt", "no-new-privileges"}
	checkScript := func(t *testing.T, script string, wantSeed bool) {
		t.Helper()
		if !strings.HasPrefix(script, "set -e\n") {
			t.Errorf("marker script lacks set -e: %q", script)
		}
		if got := strings.Contains(script, "cp -R --preserve=mode,timestamps /seed/. /v/\n"); got != wantSeed {
			t.Errorf("marker script seed copy = %v, want %v: %q", got, wantSeed, script)
		}
		for _, want := range []string{"repair_tree()", "chmod u+rwx \"$1\"", "remove_marker()", "[ -L \"$1\" ]"} {
			if !strings.Contains(script, want) {
				t.Errorf("marker script lacks %q: %q", want, script)
			}
		}
		if !strings.HasSuffix(script, "touch /v/.agent-sandbox-volume\n") {
			t.Errorf("marker is not written last: %q", script)
		}
		if seedIdx, touchIdx := strings.Index(script, "cp -R"), strings.Index(script, "touch /v/.agent-sandbox-volume"); wantSeed && (seedIdx < 0 || seedIdx > touchIdx) {
			t.Errorf("seed copy not before marker: %q", script)
		}
	}
	checkArgv := func(t *testing.T, got, wantPrefix []string, wantSeed bool) {
		t.Helper()
		if len(got) != len(wantPrefix)+1 {
			t.Fatalf("argv length = %d, want %d: %q", len(got), len(wantPrefix)+1, got)
		}
		if diff := cmp.Diff(wantPrefix, got[:len(got)-1]); diff != "" {
			t.Errorf("argv prefix (-want +got):\n%s", diff)
		}
		checkScript(t, got[len(got)-1], wantSeed)
	}
	noSeedPrefix := append(slices.Clone(base), "-v", "vol:/v:U", "img", "sh", "-c")
	checkArgv(t, podman.VolumeInitArgs("vol", 1000, 1001, "img", "", false), noSeedPrefix, false)
	seedPrefix := append(slices.Clone(base), "-v", "vol:/v:U", "-v", "/run/seed-1:/seed:ro,Z", "img", "sh", "-c")
	checkArgv(t, podman.VolumeInitArgs("vol", 1000, 1001, "img", "/run/seed-1", false), seedPrefix, true)
	// An existing volume gets no :U recursive chown and no seed copy, even if
	// a seed argument is passed.
	existingPrefix := append(slices.Clone(base), "-v", "vol:/v", "img", "sh", "-c")
	checkArgv(t, podman.VolumeInitArgs("vol", 1000, 1001, "img", "/run/seed-1", true), existingPrefix, false)
}

// Host-directory volumes are Apple container's; podman keeps named volumes.
func TestCopyVolumeToDirRefuses(t *testing.T) {
	err := (podman.Client{}).CopyVolumeToDir(context.Background(), "vol", "/tmp/staging", "img", nil)
	if err == nil || !strings.Contains(err.Error(), "named volumes") {
		t.Errorf("CopyVolumeToDir = %v, want the named-volume refusal", err)
	}
}

func TestCountSessions(t *testing.T) {
	ps := []podman.Process{{PID: "1", User: "nobody"}, {PID: "7", User: "65533"}, {PID: "12", User: "kron"}, {PID: "13", User: "kron"}, {PID: "20", User: "root"}}
	if n := podman.CountSessions(ps); n != 3 {
		t.Errorf("CountSessions = %d, want 3", n)
	}
}
