package applecontainer_test

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name string, args []string) {
	t.Helper()
	got := strings.Join(args, "\n") + "\n"
	path := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("%s mismatch (-want +got):\n%s", path, diff)
	}
}

// macOS paths: $HOME is /Users/u and the session uid is the Mac user's.
const (
	home    = "/Users/u"
	dataDir = "/Users/u/.local/share/agent-sandbox"
)

func lowerFixture(t *testing.T, deny []string, cfg config.Config) (project.Project, applecontainer.Input) {
	t.Helper()
	p := project.Project{Root: "/Users/u/src/proj", HasGit: true, ID: "proj-1a2b3c4d"}
	plan, err := mounts.Build(mounts.Input{
		Root:   p.Root,
		Deny:   deny,
		ID:     p.ID,
		Home:   home,
		Binary: dataDir + "/bin/0123456789abcdef/agent-sandbox",
		Config: cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{
		p.Root:                            true, // dir
		p.Root + "/.git":                  true,
		p.Root + "/.agent-sandbox":        true,
		p.Root + "/.envrc":                false,
		"/Users/u/.kube/kind.yaml":        false,
		dataDir + "/bin/0123456789abcdef": true,
	}
	return p, applecontainer.Input{
		Container: project.ContainerName(p.ID, "default"),
		Labels:    labels.Container(p, "default", "ro", "feedface", "beef"),
		Resources: cfg.Resources,
		Plan:      plan,
		EnvFile:   "/Users/u/.config/agent-sandbox/secrets.env",
		Image:     "localhost/agent-sandbox-base:0123456789abcdef",
		Command: sandbox.InitCommandAt(applecontainer.BinaryPath, cfg, 502,
			nil),
		DataDir: dataDir,
		Stat: func(path string) (bool, error) {
			isDir, ok := kinds[path]
			if !ok {
				t.Fatalf("unexpected Stat(%q)", path)
			}
			return isDir, nil
		},
	}
}

func TestLowerGoldenRO(t *testing.T) {
	cfg := config.Defaults()
	cfg.Caches = []string{"go"}
	p, in := lowerFixture(t, []string{".git", ".agent-sandbox"}, cfg)
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(binds.Ro) != 0 || len(binds.RoFrom) != 0 || len(args.Staged) != 0 {
		t.Errorf("unexpected binds/staged: %+v %+v", binds, args.Staged)
	}
	if args.Args[3] != project.ContainerName(p.ID, "default") {
		t.Errorf("name = %q", args.Args[3])
	}
	golden(t, "run-ro", args.Args)
}

func TestLowerFileOverlays(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{{Src: "/Users/u/.kube/kind.yaml", Dst: "/Users/u/.kube/config", RO: true}}
	_, in := lowerFixture(t, []string{".git", ".envrc"}, cfg)
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	// A deny-list file inside the project is bound read-only inside the
	// guest; Apple cannot mount single files from the host.
	if diff := cmp.Diff([]string{"/Users/u/src/proj/.envrc"}, binds.Ro); diff != "" {
		t.Errorf("Ro binds (-want +got):\n%s", diff)
	}
	for _, a := range args.Args {
		if strings.Contains(a, ".envrc") {
			t.Errorf("project file overlay mounted from the host: %q", a)
		}
	}
	// A read-only file mount outside the project is staged as a directory
	// under /run/asb-files and bound over its destination by _init.
	staging := dataDir + "/staged/asb-proj-1a2b3c4d-default/0"
	if diff := cmp.Diff([]applecontainer.Staged{{Src: "/Users/u/.kube/kind.yaml", Path: staging + "/kind.yaml"}}, args.Staged); diff != "" {
		t.Errorf("Staged (-want +got):\n%s", diff)
	}
	wantArgs := []string{"--mount", "type=bind,source=" + staging + ",target=/run/asb-files/0,readonly"}
	if !containsSeq(args.Args, wantArgs) {
		t.Errorf("run argv lacks %q:\n%q", wantArgs, args.Args)
	}
	if diff := cmp.Diff([]string{staging + "/kind.yaml:/Users/u/.kube/config"}, binds.RoFrom); diff != "" {
		t.Errorf("RoFrom (-want +got):\n%s", diff)
	}
}

func TestLowerRejectsRWFileMount(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{{Src: "/Users/u/.kube/kind.yaml", Dst: "/Users/u/.kube/config"}}
	_, in := lowerFixture(t, []string{".git"}, cfg)
	if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), "single-file read-write") {
		t.Errorf("rw file mount: %v", err)
	}
}

func containsSeq(haystack, needle []string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if slices.Equal(haystack[i:i+len(needle)], needle) {
			return true
		}
	}
	return false
}

func TestExecArgsGolden(t *testing.T) {
	golden(t, "exec-tty", applecontainer.ExecArgs(sandbox.ExecInput{
		Container: "asb-proj-1a2b3c4d-default",
		UID:       502,
		GID:       20,
		Workdir:   "/Users/u/src/proj/pkg",
		TTY:       true,
		Env:       []string{"A=b", "FOO=bar", "GOMODCACHE=/cache/go-mod", "GOCACHE=/cache/go-build"},
		Cmd:       []string{"claude", "--help"},
	}))
}
