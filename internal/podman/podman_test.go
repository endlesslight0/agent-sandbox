package podman_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/podman"
	"k8c.io/agent-sandbox/internal/podman/podmantest"
)

func fakeBin(t *testing.T, script string) podman.CLI {
	t.Helper()
	p := filepath.Join(t.TempDir(), "podman")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return podman.CLI{Bin: p}
}

// Podman reserves exit 125 for its own failures, so the sandbox may retry a
// vanished container once.
func TestPodmanRetriesExecOn125(t *testing.T) {
	if !(podman.Client{}).RetriesExecOn125() {
		t.Error("podman Client.RetriesExecOn125 = false, want true")
	}
	if (podman.Client{}).ContainerIDsAreNames() {
		t.Error("podman Client.ContainerIDsAreNames = true, want false")
	}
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

func TestBuildArgs(t *testing.T) {
	f := &podmantest.Fake{}
	c := podman.Client{R: f}
	ctx := context.Background()
	spec := engine.BuildSpec{
		Tag:        "localhost/agent-sandbox-base:abc",
		ContextDir: "/ctx",
		File:       "/ctx/Containerfile",
		Labels:     map[string]string{"agent-sandbox": "1", "agent-sandbox.kind": "base"},
		BuildArgs:  []string{"BASE_IMAGE=localhost/agent-sandbox-base:def"},
	}
	if err := c.Build(ctx, engine.Stdio{}, spec); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"build", "--tag", "localhost/agent-sandbox-base:abc", "--file", "/ctx/Containerfile",
		"--build-arg", "BASE_IMAGE=localhost/agent-sandbox-base:def",
		"--label", "agent-sandbox=1", "--label", "agent-sandbox.kind=base",
		"/ctx",
	}
	if diff := cmp.Diff(want, f.CallsWith("build")[0]); diff != "" {
		t.Errorf("build argv (-want +got):\n%s", diff)
	}
	if err := c.Build(ctx, engine.Stdio{}, engine.BuildSpec{Tag: "t", ContextDir: "/c", File: "/c/Containerfile", Pull: true}); err != nil {
		t.Fatal(err)
	}
	got := f.CallsWith("build")[1]
	if got[len(got)-3] != "--pull=always" || got[len(got)-2] != "--no-cache" {
		t.Errorf("pull argv = %q", got)
	}
}

func TestSessionCount(t *testing.T) {
	f := &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		return podmantest.Result{Out: "PID         USER\n1           nobody\n7           65533\n12          kron\n13          1000\n"}
	}}
	n, err := (podman.Client{R: f}).SessionCount(context.Background(), "c")
	if err != nil || n != 2 {
		t.Errorf("SessionCount = %d, %v; want 2", n, err)
	}
}

func TestEngineNameAndCheck(t *testing.T) {
	f := &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		return podmantest.Result{Out: "6.1.3\n"}
	}}
	c := podman.Client{R: f}
	if c.Name() != "podman" {
		t.Errorf("Name = %q", c.Name())
	}
	if err := c.Check(context.Background()); err != nil {
		t.Errorf("Check: %v", err)
	}
	f.Handler = func(args []string) podmantest.Result {
		return podmantest.Result{Out: "4.9.0\n"}
	}
	if err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Errorf("old Check = %v", err)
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
			// podman images --format json has no RepoTags; the tags are in
			// Names (null for a dangling image), as in podman 5 and 6.
			return podmantest.Result{Out: `[{"Id":"abc","Names":["localhost/asb-p-1:x"],"Labels":{"k":"v"},"Containers":2,"Size":5},
				{"Id":"def","Names":null,"Dangling":true}]`}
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

func TestVolumeInitArgsLabels(t *testing.T) {
	got := podman.VolumeInitArgs("vol", 1000, 1001, "img", "", false, labels.VolumeInit("vol", map[string]string{
		labels.Managed: labels.ManagedValue,
	}))
	wantPrefix := []string{"run", "--rm",
		"--label", labels.Managed + "=" + labels.ManagedValue,
		"--label", labels.VolumeName + "=vol",
		"--userns=keep-id", "--user", "1000:1001", "--network", "none",
		"--cap-drop=all", "--security-opt", "no-new-privileges", "-v", "vol:/v:U", "img",
		"sh", "-c"}
	if len(got) != len(wantPrefix)+1 {
		t.Fatalf("argv length = %d, want %d: %q", len(got), len(wantPrefix)+1, got)
	}
	if diff := cmp.Diff(wantPrefix, got[:len(got)-1]); diff != "" {
		t.Errorf("argv prefix (-want +got):\n%s", diff)
	}
	if script := got[len(got)-1]; !strings.HasSuffix(script, "touch /v/.agent-sandbox-volume\n") {
		t.Errorf("marker script does not write marker last: %q", script)
	}
}

// Both the seed and no-seed init scripts replace a directory or symlink
// marker with a regular file without following symlinks, including non-empty
// read-only marker trees, and an existing volume's user files stay untouched.
func TestVolumeInitScriptRecoversMarkers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing bool
		seed     bool
	}{
		{name: "new no seed"},
		{name: "new seed", seed: true},
		{name: "existing", existing: true, seed: true},
	} {
		for _, markerKind := range []string{
			"directory",
			"directory 0555",
			"directory 0000",
			"nested read-only 0555",
			"nested read-only 0000",
			"symlink",
		} {
			t.Run(tc.name+"/"+markerKind, func(t *testing.T) {
				base := t.TempDir()
				volDir := filepath.Join(base, "v")
				if err := os.MkdirAll(volDir, 0o755); err != nil {
					t.Fatal(err)
				}
				keep := filepath.Join(volDir, "keep")
				if err := os.WriteFile(keep, []byte("mine\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				marker := filepath.Join(volDir, engine.VolumeMarker)
				target := filepath.Join(base, "target")
				if err := os.WriteFile(target, []byte("secret\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				var readOnlyDirs []string
				outsideDir := filepath.Join(base, "outside-dir")
				if err := os.MkdirAll(outsideDir, 0o755); err != nil {
					t.Fatal(err)
				}
				outsideKeep := filepath.Join(outsideDir, "keep")
				if err := os.WriteFile(outsideKeep, []byte("outside\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if markerKind == "symlink" {
					if err := os.Symlink(target, marker); err != nil {
						t.Fatal(err)
					}
				} else {
					deep := "sub"
					if strings.HasPrefix(markerKind, "nested") {
						deep = filepath.Join("sub", "deep")
					}
					contentDir := filepath.Join(marker, deep)
					if err := os.MkdirAll(contentDir, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(contentDir, "f"), []byte("x"), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(target, filepath.Join(marker, "link-out")); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(outsideDir, filepath.Join(marker, "link-dir")); err != nil {
						t.Fatal(err)
					}
					readOnlyDirs = []string{marker, contentDir}
					if strings.HasPrefix(markerKind, "nested") {
						readOnlyDirs = []string{marker, filepath.Join(marker, "sub"), contentDir}
					}
					t.Cleanup(func() {
						// Restore top-down: a 0000 parent blocks path lookup
						// into its children.
						for _, d := range readOnlyDirs {
							_ = os.Chmod(d, 0o700)
						}
					})
					switch markerKind {
					case "directory 0555":
						for i := len(readOnlyDirs) - 1; i >= 0; i-- {
							if err := os.Chmod(readOnlyDirs[i], 0o555); err != nil {
								t.Fatal(err)
							}
						}
					case "directory 0000":
						for i := len(readOnlyDirs) - 1; i >= 0; i-- {
							if err := os.Chmod(readOnlyDirs[i], 0o000); err != nil {
								t.Fatal(err)
							}
						}
					case "nested read-only 0555":
						for i := len(readOnlyDirs) - 1; i >= 1; i-- {
							if err := os.Chmod(readOnlyDirs[i], 0o555); err != nil {
								t.Fatal(err)
							}
						}
					case "nested read-only 0000":
						for i := len(readOnlyDirs) - 1; i >= 0; i-- {
							if err := os.Chmod(readOnlyDirs[i], 0o000); err != nil {
								t.Fatal(err)
							}
						}
					}
				}
				seedArg := ""
				seedDir := ""
				if tc.seed {
					seedDir = filepath.Join(base, "seed")
					if err := os.MkdirAll(seedDir, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(seedDir, "seeded"), []byte("seed\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					seedArg = seedDir
				}
				args := podman.VolumeInitArgs("vol", 1000, 1001, "img", seedArg, tc.existing)
				script := args[len(args)-1]
				// Replace the script's mount tokens before inserting real
				// paths: on macOS both temp paths contain "/var", whose "/v"
				// must not be rewritten again.
				script = strings.ReplaceAll(script, "/seed", "@@SEED@@")
				script = strings.ReplaceAll(script, "/v", "@@VOL@@")
				script = strings.ReplaceAll(script, "@@SEED@@", seedDir)
				script = strings.ReplaceAll(script, "@@VOL@@", volDir)
				if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
					t.Fatalf("init script failed: %v\n%s\nscript: %s", err, out, script)
				}
				fi, err := os.Lstat(marker)
				if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
					t.Errorf("marker after recovery = %v, %v; want regular non-symlink file", fi, err)
				}
				if b, err := os.ReadFile(keep); err != nil || string(b) != "mine\n" {
					t.Errorf("user file changed: %q, %v", b, err)
				}
				if b, err := os.ReadFile(target); err != nil || string(b) != "secret\n" {
					t.Errorf("symlink target changed: %q, %v", b, err)
				}
				if b, err := os.ReadFile(outsideKeep); err != nil || string(b) != "outside\n" {
					t.Errorf("symlinked directory target changed or removed: %q, %v", b, err)
				}
				_, seedErr := os.Lstat(filepath.Join(volDir, "seeded"))
				wantSeed := tc.seed && !tc.existing
				if (seedErr == nil) != wantSeed {
					t.Errorf("seeded file exists = %v, want %v (err %v)", seedErr == nil, wantSeed, seedErr)
				}
			})
		}
	}
}

// InitVolume checks the marker on the volume's host mountpoint: an existing
// uninitialized volume gets initialized; an initialized one gets no container.
func TestInitVolumeChecksMarker(t *testing.T) {
	dir := t.TempDir()
	run := 0
	f := &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		switch args[0] {
		case "volume":
			return podmantest.Result{Out: dir + "\n"}
		case "run":
			run++
			if err := os.WriteFile(filepath.Join(dir, engine.VolumeMarker), nil, 0o600); err != nil {
				return podmantest.Result{Err: err}
			}
		}
		return podmantest.Result{}
	}}
	c := podman.Client{R: f}
	ctx := context.Background()
	l := labels.VolumeInit("vol", nil)
	if err := c.InitVolume(ctx, "vol", 1000, 1001, "img", "", l, false); err != nil {
		t.Fatal(err)
	}
	if run != 1 {
		t.Fatalf("init runs = %d, want 1", run)
	}
	inits := f.CallsWith("run", "--rm")
	if len(inits) != 1 || !slices.Contains(inits[0], labels.VolumeName+"=vol") {
		t.Errorf("init argv lacks labels: %q", inits)
	}
	if err := c.InitVolume(ctx, "vol", 1000, 1001, "img", "", l, false); err != nil {
		t.Fatal(err)
	}
	if run != 1 {
		t.Errorf("init ran again on an initialized volume")
	}
}

// A marker that is a directory or a symlink does not prove initialization.
func TestVolumeInitializedRequiresRegularNonSymlinkMarker(t *testing.T) {
	dir := t.TempDir()
	f := &podmantest.Fake{Handler: func(args []string) podmantest.Result {
		return podmantest.Result{Out: dir + "\n"}
	}}
	c := podman.Client{R: f}
	ctx := context.Background()
	marker := filepath.Join(dir, engine.VolumeMarker)
	if ok, err := c.VolumeInitialized(ctx, "vol"); ok || err != nil {
		t.Errorf("missing marker = %v, %v", ok, err)
	}
	if err := os.Mkdir(marker, 0o700); err != nil {
		t.Fatal(err)
	}
	if ok, err := c.VolumeInitialized(ctx, "vol"); ok || err != nil {
		t.Errorf("marker directory = %v, %v; want uninitialized", ok, err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, marker); err != nil {
		t.Fatal(err)
	}
	if ok, err := c.VolumeInitialized(ctx, "vol"); ok || err != nil {
		t.Errorf("marker symlink = %v, %v; want uninitialized", ok, err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := c.VolumeInitialized(ctx, "vol"); !ok || err != nil {
		t.Errorf("regular marker = %v, %v; want initialized", ok, err)
	}
}

// A sandbox started by a binary from before `_ready` refuses the subcommand
// with its root command's positional-argument error and exit 1; that is not
// the probe's "no file yet" (spec 2.4).
func TestProbeReadyReportsABinaryWithoutTheProbe(t *testing.T) {
	for out, want := range map[string]int{
		"": 1,
		`agent-sandbox: unexpected argument "_ready"; put the command after --` + "\n": engine.ReadyUnsupported,
	} {
		f := &podmantest.Fake{Handler: func([]string) podmantest.Result { return podmantest.Result{Code: 1, Out: out} }}
		if code, err := (podman.Client{R: f}).ProbeReady(context.Background(), "c"); err != nil || code != want {
			t.Errorf("stderr %q: ProbeReady = %d, %v; want %d", out, code, err, want)
		}
	}
}

// The readiness probe runs the staged binary by absolute path as nobody, in
// /: never a PATH-resolved `test` as the container's root (spec 4.2).
func TestProbeReadyIsUnprivilegedAbsolute(t *testing.T) {
	f := &podmantest.Fake{}
	if code, err := (podman.Client{R: f}).ProbeReady(context.Background(), "c"); err != nil || code != 0 {
		t.Fatalf("ProbeReady = %d, %v", code, err)
	}
	want := [][]string{{"exec", "--user", "65534:65534", "--workdir", "/", "c", "/usr/local/bin/agent-sandbox", "_ready"}}
	if diff := cmp.Diff(want, f.Calls()); diff != "" {
		t.Errorf("probe argv (-want +got):\n%s", diff)
	}
}
