//go:build integration && darwin

// Integration tests against real Apple container (macOS 26, Apple silicon).
package test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/project"
)

type appleEnv struct {
	t        *testing.T
	root     string
	cfgHome  string
	dataHome string
	id       string
}

func newAppleProject(t *testing.T) *appleEnv {
	t.Helper()
	// The project must not live under $TMPDIR: on macOS that is also the
	// runtime dir, and CheckRoot refuses projects overlapping it.
	root, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-it-")
	if err != nil {
		t.Fatal(err)
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if out, err := exec.Command("git", "init", "-q", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	cfgHome := t.TempDir()
	cfgDir := filepath.Join(cfgHome, "agent-sandbox")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "network = \"open\"\nresources = { memory = \"4g\", cpus = 2, pids = 512 }\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &appleEnv{t: t, root: root, cfgHome: cfgHome, dataHome: t.TempDir(), id: project.ComputeID(root)}
	t.Cleanup(e.cleanup)
	return e
}

func (e *appleEnv) cleanup() {
	var cs []struct {
		ID            string `json:"id"`
		Configuration struct {
			Labels map[string]string `json:"labels"`
		} `json:"configuration"`
	}
	out, _ := exec.Command("container", "list", "--all", "--format", "json").Output()
	_ = json.Unmarshal(out, &cs)
	for _, c := range cs {
		if c.Configuration.Labels["agent-sandbox.project-id"] == e.id {
			_ = exec.Command("container", "delete", "--force", c.ID).Run()
		}
	}
	var vs []struct {
		Configuration struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		} `json:"configuration"`
	}
	out, _ = exec.Command("container", "volume", "list", "--format", "json").Output()
	_ = json.Unmarshal(out, &vs)
	for _, v := range vs {
		if v.Configuration.Labels["agent-sandbox.project-id"] == e.id {
			_ = exec.Command("container", "volume", "delete", v.Configuration.Name).Run()
		}
	}
	var is []struct {
		Configuration struct {
			Name string `json:"name"`
		} `json:"configuration"`
	}
	out, _ = exec.Command("container", "image", "list", "--format", "json").Output()
	_ = json.Unmarshal(out, &is)
	prefix := "localhost/asb-" + e.id + ":"
	for _, im := range is {
		if strings.HasPrefix(im.Configuration.Name, prefix) {
			_ = exec.Command("container", "image", "delete", im.Configuration.Name).Run()
		}
	}
}

func (e *appleEnv) run(dir, stdin string, args ...string) result {
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"AGENT_SANDBOX_CONFIG_DIR="+filepath.Join(e.cfgHome, "agent-sandbox"),
		"AGENT_SANDBOX_DATA_DIR="+e.dataHome)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	r := result{stdout: out.String(), stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		r.code = ee.ExitCode()
	case err != nil:
		r.code, r.stderr = -1, err.Error()
	}
	return r
}

func (e *appleEnv) mustRun(dir, stdin string, args ...string) string {
	e.t.Helper()
	r := e.run(dir, stdin, args...)
	if r.code != 0 {
		e.t.Fatalf("agent-sandbox %q: exit %d\nstdout: %s\nstderr: %s", args, r.code, r.stdout, r.stderr)
	}
	return r.stdout
}

func TestAppleFirstSession(t *testing.T) {
	e := newAppleProject(t)
	got := e.mustRun(e.root, "", "--", "sh", "-c",
		"id -u; grep NoNewPrivs /proc/self/status; pwd; echo hello > file.txt")
	want := fmt.Sprintf("%d\nNoNewPrivs:\t1\n%s\n", os.Getuid(), e.root)
	if got != want {
		t.Errorf("session output = %q, want %q", got, want)
	}
	if b, err := os.ReadFile(filepath.Join(e.root, "file.txt")); err != nil || string(b) != "hello\n" {
		t.Errorf("project write not visible on the host: %q, %v", b, err)
	}
}

func TestAppleExitCodePassthrough(t *testing.T) {
	e := newAppleProject(t)
	if r := e.run(e.root, "", "--", "sh", "-c", "exit 7"); r.code != 7 {
		t.Errorf("exit %d, want 7; stderr %s", r.code, r.stderr)
	}
}

func TestAppleNoPrivilegeEscalation(t *testing.T) {
	e := newAppleProject(t)
	for _, cmd := range []string{
		"su -s /bin/sh -c 'id -u' root",
		"mount -t tmpfs tmpfs /mnt",
		"kill 1",
	} {
		r := e.run(e.root, "", "--", "sh", "-c", cmd)
		if r.code == 0 {
			t.Errorf("%q succeeded inside the sandbox; stdout %q stderr %q", cmd, r.stdout, r.stderr)
		}
	}
}

func TestAppleNftablesIsImmutable(t *testing.T) {
	e := newAppleProject(t)
	data, err := os.ReadFile(nftflushBin)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(e.root, "nftflush")
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatal(err)
	}
	r := e.run(e.root, "", "--", "./nftflush")
	if r.code == 0 || strings.Contains(r.stdout, "flushed") {
		t.Errorf("nft flush succeeded; exit %d, stdout %q", r.code, r.stdout)
	}
}

func TestAppleHomeVolumeIsWritable(t *testing.T) {
	e := newAppleProject(t)
	e.mustRun(e.root, "", "--", "sh", "-c", "echo a > ~/marker && cat ~/marker")
	if r := e.run(e.root, "", "--", "sh", "-c", "test -e ~/marker"); r.code != 0 {
		t.Errorf("home volume lost its file: %s", r.stderr)
	}
}
