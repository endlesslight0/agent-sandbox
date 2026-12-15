package app

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/applecontainer/applecontainertest"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/paths"
)

func TestFormatUptime(t *testing.T) {
	for d, want := range map[time.Duration]string{
		42*time.Second + 300*time.Millisecond:       "42s",
		12*time.Minute + 5*time.Second:              "12m0s",
		3*time.Hour + 4*time.Minute + 5*time.Second: "3h4m",
	} {
		if got := formatUptime(d); got != want {
			t.Errorf("formatUptime(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestTemplates(t *testing.T) {
	var m map[string]any
	if _, err := toml.Decode(configTemplate, &m); err != nil || len(m) != 0 {
		t.Errorf("config template must parse to nothing (all commented): %v, %v", m, err)
	}
	if scaffoldConfig("", nil) != configTemplate {
		t.Error("config scaffold without --base must be the template")
	}
	for _, base := range append([]string{""}, config.Bases...) {
		cf := scaffoldContainerfile(base)
		if err := image.CheckProjectContainerfile([]byte(cf)); err != nil {
			t.Errorf("Containerfile template for %q: %v", base, err)
		}
		if strings.Contains(cf, "%!") {
			t.Errorf("Containerfile template for %q is misformatted:\n%s", base, cf)
		}
		if base == "" {
			continue
		}
		var got map[string]any
		if _, err := toml.Decode(scaffoldConfig(base, nil), &got); err != nil || len(got) != 1 || got["base"] != base {
			t.Errorf("config scaffold for %q = %v, %v; want only base set", base, got, err)
		}
	}
	// Every config key is documented in the scaffold (AGENTS.md).
	for _, k := range config.Keys() {
		if !strings.Contains(configTemplate, "\n# "+k+" ") {
			t.Errorf("config template does not mention %q", k)
		}
	}
}

func TestScaffoldConfigCaches(t *testing.T) {
	for _, caches := range [][]string{{"go"}, {"npm", "pip"}, {"go", "npm", "pip"}} {
		var got struct {
			Base   string
			Caches []string
		}
		cfg := scaffoldConfig("alpine:3", caches)
		if _, err := toml.Decode(cfg, &got); err != nil || got.Base != "alpine:3" || !slices.Equal(got.Caches, caches) {
			t.Errorf("config scaffold for caches %q = %+v, %v", caches, got, err)
		}
	}
	if !strings.Contains(scaffoldConfig("", []string{"go", "npm"}), "\ncaches        = [\"go\", \"npm\"]       # go | npm | pip\n") {
		t.Errorf("caches line misaligned:\n%s", scaffoldConfig("", []string{"go", "npm"}))
	}
}

func TestDetectCaches(t *testing.T) {
	tests := []struct {
		files []string
		want  []string
	}{
		{nil, nil},
		{[]string{"go.mod"}, []string{"go"}},
		{[]string{"package.json", "go.mod"}, []string{"go", "npm"}},
		{[]string{"pyproject.toml", "requirements.txt"}, []string{"pip"}},
		{[]string{"go.work", "package.json", "setup.py"}, []string{"go", "npm", "pip"}},
		{[]string{"sub/go.mod", "README.md"}, nil},
	}
	for _, tt := range tests {
		root := t.TempDir()
		for _, f := range tt.files {
			p := filepath.Join(root, f)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got := detectCaches(root); !slices.Equal(got, tt.want) {
			t.Errorf("detectCaches(%q) = %q, want %q", tt.files, got, tt.want)
		}
	}
	// A directory named like a marker is not one.
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "package.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detectCaches(root); got != nil {
		t.Errorf("detectCaches(dir package.json) = %q", got)
	}
}

func TestCaseDirs(t *testing.T) {
	cfg := config.Config{Mounts: []config.Mount{
		{Src: "/ro", Dst: "/ro", RO: true},
		{Src: "/rw", Dst: "/rw"},
	}}
	got := caseDirs(cfg, []string{"/project"})
	if want := []string{"/project", "/rw"}; !slices.Equal(got, want) {
		t.Errorf("caseDirs = %q, want %q", got, want)
	}
}

// A network that cannot be removed must not leave the staged copies (for
// example a kubeconfig) behind, and the error still surfaces.
func TestStopContainerRemovesStagedFilesWhenNetworkRemovalFails(t *testing.T) {
	data := t.TempDir()
	const name = "asb-p-default"
	staged := engine.StagedDir(data, name)
	if err := os.MkdirAll(filepath.Join(staged, "0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, "0", "config"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "network" && args[1] == "inspect":
			return applecontainertest.Result{Out: `[{"id":"` + name + `","configuration":{"name":"` + name + `","labels":{}},"status":{"ipv4Gateway":"192.168.65.1","ipv4Subnet":"192.168.65.0/24"}}]`}
		case args[0] == "network" && args[1] == "delete":
			return applecontainertest.Result{Code: 1, Out: "Error: network is in use"}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: data},
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	err := e.stopContainer(context.Background(), engine.Container{ID: name, Names: []string{name}})
	if err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("err = %v, want the network error", err)
	}
	if _, serr := os.Stat(staged); !os.IsNotExist(serr) {
		t.Errorf("staged files survived a failed network removal: %v", serr)
	}
}

// A failed container removal still removes staged copies but must not try
// to delete the network while the container remains.
func TestStopContainerFailureCleansStagedAndKeepsNetwork(t *testing.T) {
	data := t.TempDir()
	const name = "asb-p-default"
	staged := engine.StagedDir(data, name)
	if err := os.MkdirAll(filepath.Join(staged, "0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, "0", "config"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[0] {
		case "stop":
			return applecontainertest.Result{}
		case "delete":
			return applecontainertest.Result{Code: 1, Out: "Error: delete failed"}
		case "list":
			return applecontainertest.Result{Out: `[{"id":"` + name + `","configuration":{"labels":{"agent-sandbox":"1"}},"status":{"state":"stopped"}}]`}
		case "network":
			return applecontainertest.Result{Code: 1, Out: "network should not be touched"}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: data},
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	err := e.stopContainer(context.Background(), engine.Container{
		ID: name, Names: []string{name}, State: "running",
	})
	if err == nil || !strings.Contains(err.Error(), "delete failed") {
		t.Errorf("err = %v, want the delete error", err)
	}
	if len(f.CallsWith("delete")) != 1 {
		t.Errorf("remove calls = %q", f.CallsWith("delete"))
	}
	if len(f.CallsWith("network")) != 0 {
		t.Errorf("network touched while container remained: %q", f.CallsWith("network"))
	}
	if _, serr := os.Stat(staged); !os.IsNotExist(serr) {
		t.Errorf("staged files survived failed removal: %v", serr)
	}
}

// Stopping an already-stopped container must not call engine Stop (which
// can fail on some CLIs); cleanup still removes it, staged copies and its
// network.
func TestStopContainerSkipsStopForStoppedContainer(t *testing.T) {
	data := t.TempDir()
	const name = "asb-p-default"
	staged := engine.StagedDir(data, name)
	if err := os.MkdirAll(filepath.Join(staged, "0"), 0o700); err != nil {
		t.Fatal(err)
	}
	stopCalls := 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "stop":
			stopCalls++
			return applecontainertest.Result{Code: 1, Out: "container is not running"}
		case args[0] == "delete":
			return applecontainertest.Result{}
		case args[0] == "network" && args[1] == "inspect":
			return applecontainertest.Result{Code: 1, Out: "Error: network not found: " + args[2]}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: data},
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	if err := e.stopContainer(context.Background(), engine.Container{
		ID: name, Names: []string{name}, State: "stopped",
	}); err != nil {
		t.Fatalf("stopContainer on stopped container: %v", err)
	}
	if stopCalls != 0 {
		t.Errorf("stop called %d times for an already-stopped container", stopCalls)
	}
	if len(f.CallsWith("delete")) != 1 {
		t.Errorf("remove calls = %q", f.CallsWith("delete"))
	}
	if _, serr := os.Stat(staged); !os.IsNotExist(serr) {
		t.Errorf("staged files survived stop: %v", serr)
	}
}
