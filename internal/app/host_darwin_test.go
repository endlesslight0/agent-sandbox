//go:build darwin

package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/applecontainer/applecontainertest"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/project"
)

func TestAppleEngineSelectedOnDarwin(t *testing.T) {
	if got := newEngine().Name(); got != "container" {
		t.Errorf("newEngine().Name() = %q, want container", got)
	}
}

func TestCheckGitModeSupportedRefusesWorktree(t *testing.T) {
	if err := checkGitModeSupported("ro"); err != nil {
		t.Errorf("ro refused: %v", err)
	}
	if err := checkGitModeSupported("worktree"); err == nil || !strings.Contains(err.Error(), "not supported on macOS") {
		t.Errorf("worktree = %v, want a fail-closed refusal", err)
	}
}

// Apple exec processes get an explicit HOME (there is no passwd entry for
// the host uid) and safe.directory so an early session does not fail git's
// dubious-ownership check, all wrapped in the _session shim.
func TestBuildExecArgvSetsAppleSessionEnv(t *testing.T) {
	e := &env{paths: paths.Paths{Home: "/Users/u", DataDir: t.TempDir()}}
	rs := &runState{
		cfg: config.Defaults(), proj: project.Project{Root: "/Users/u/src/proj", ID: "p-1"},
		container: "asb-p-1-default", uid: 502, gid: 20, tty: true,
		command: []string{"true"},
	}
	args := e.buildExecArgv(rs, mounts.Plan{}, rs.proj.Root, nil)
	for _, want := range []string{"HOME=/Users/u", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=*"} {
		if !slices.Contains(args, want) {
			t.Errorf("exec argv lacks %q: %q", want, args)
		}
	}
	if !slices.Contains(args, "_session") || args[len(args)-1] != "true" {
		t.Errorf("exec argv does not wrap the command in _session: %q", args)
	}
}

// ensureSandbox runs Replan once no container of the sandbox is left, before
// the container starts, and Stage uses the re-lowered plan (here: a staged
// read-only file mount added by Replan is copied before `container run`).
func TestEnsureSandboxReplansBeforeStart(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	projRoot := filepath.Join(base, "proj")
	if err := os.MkdirAll(projRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "config")
	if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	proj := project.Project{Root: projRoot, ID: "p-1"}
	const container = "asb-p-1-default"
	stagedPath := filepath.Join(base, "data", "staged", container, "0", "config")
	var created bool
	var stagedBeforeRun bool
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "network" && args[1] == "inspect":
			if !created {
				return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
			}
			l, _ := json.Marshal(labels.Network(proj, "default"))
			return applecontainertest.Result{Out: `[{"id":"` + args[2] + `","configuration":{"name":"` + args[2] + `","labels":` + string(l) + `},"status":{"ipv4Gateway":"192.168.65.1","ipv4Subnet":"192.168.65.0/24"}}]`}
		case args[0] == "network" && args[1] == "list":
			return applecontainertest.Result{Out: "[]"}
		case args[0] == "network" && args[1] == "create":
			created = true
			return applecontainertest.Result{}
		case args[0] == "list":
			return applecontainertest.Result{Out: "[]"}
		case args[0] == "run":
			_, statErr := os.Stat(stagedPath)
			stagedBeforeRun = statErr == nil
			return applecontainertest.Result{}
		case args[0] == "exec":
			return applecontainertest.Result{}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: filepath.Join(base, "data"), RuntimeDir: filepath.Join(base, "rt")},
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	rs := &runState{
		ctx:       context.Background(),
		o:         RunOptions{Name: "default"},
		cfg:       config.Defaults(),
		plan:      mounts.Plan{Mounts: []mounts.Mount{{Src: projRoot, Dst: projRoot}}},
		proj:      proj,
		im:        images{base: "img", tag: "img", imageID: "img"},
		container: container,
		dataDir:   filepath.Join(base, "data"),
		uid:       502, gid: 20,
		command: []string{"true"},
	}
	replans := 0
	replan := func(context.Context) ([]string, string, error) {
		replans++
		rs.plan.Mounts = append(rs.plan.Mounts, mounts.Mount{Src: file, Dst: "/mnt/config", RO: true})
		if err := e.buildRun(rs); err != nil {
			return nil, "", err
		}
		return rs.runArgv, rs.cfgHash, nil
	}
	if _, err := e.ensureSandbox(context.Background(), rs, replan); err != nil {
		t.Fatalf("ensureSandbox: %v", err)
	}
	if replans != 1 {
		t.Errorf("Replan calls = %d, want 1", replans)
	}
	if !stagedBeforeRun {
		t.Error("container run did not see the file staged by the re-lowered Stage")
	}
	if creates := f.CallsWith("network", "create"); len(creates) != 1 {
		t.Errorf("network create calls = %q, want one", creates)
	}
	if !rs.networkCreated {
		t.Error("Replan's EnsureNetwork cleared the network this start created")
	}
}
