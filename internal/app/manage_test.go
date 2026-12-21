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
	"time"

	"github.com/BurntSushi/toml"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/applecontainer/applecontainertest"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/project"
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

// Status prints full container IDs for name-based engines (Apple container),
// so two sandboxes of one project have distinct CONTAINER values.
func TestStatusShowsFullAppleContainerIDs(t *testing.T) {
	proj := project.Project{Root: "/src/p", ID: "p-12345678"}
	var rows []string
	for _, name := range []string{"default", "dev"} {
		id := project.ContainerName(proj.ID, name)
		lb, _ := json.Marshal(labels.Container(proj, name, "ro", "img", ""))
		rows = append(rows, fmt.Sprintf(
			`{"id":%q,"configuration":{"labels":%s},"status":{"state":"stopped"}}`, id, lb))
	}
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "list":
			return applecontainertest.Result{Out: "[" + strings.Join(rows, ",") + "]"}
		case args[0] == "image" && args[1] == "list":
			return applecontainertest.Result{Out: "[]"}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: t.TempDir()},
		proj:  proj,
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	var out bytes.Buffer
	if err := e.status(context.Background(), false, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("status output = %q, want header and two rows", out.String())
	}
	seen := map[string]bool{}
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) != 8 {
			t.Fatalf("status row = %q, want 8 columns", line)
		}
		name, id := fields[0], fields[1]
		if want := project.ContainerName(proj.ID, name); id != want {
			t.Errorf("status %s CONTAINER = %q, want full %q", name, id, want)
		}
		if seen[id] {
			t.Errorf("duplicate CONTAINER value %q", id)
		}
		seen[id] = true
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

func containerListJSON(cs ...engine.Container) string {
	rows := make([]map[string]any, 0, len(cs))
	for _, c := range cs {
		rows = append(rows, map[string]any{
			"id":            c.ID,
			"configuration": map[string]any{"labels": c.Labels},
			"status":        map[string]any{"state": c.State},
		})
	}
	b, _ := json.Marshal(rows)
	return string(b)
}

// Stopping an Apple container sandbox removes its own network with the full
// labels.Network expectation derived from the container labels.
func TestStopContainerRemovesNetwork(t *testing.T) {
	const name = "asb-p-default"
	proj := project.Project{Root: "/src/p", ID: "p-1"}
	netLabels, _ := json.Marshal(labels.Network(proj, "default"))
	c := engine.Container{
		ID: name, Names: []string{name}, State: "running",
		Labels: labels.Container(proj, "default", "ro", "img", ""),
	}
	deleteCalls := 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "list":
			return applecontainertest.Result{Out: containerListJSON(c)}
		case args[0] == "stop", args[0] == "delete":
			return applecontainertest.Result{}
		case args[0] == "network" && args[1] == "inspect":
			return applecontainertest.Result{Out: `[{"id":"` + name + `","configuration":{"name":"` + name + `","labels":` + string(netLabels) + `},"status":{"ipv4Gateway":"192.168.65.1","ipv4Subnet":"192.168.65.0/24"}}]`}
		case args[0] == "network" && args[1] == "delete":
			deleteCalls++
			return applecontainertest.Result{}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: t.TempDir(), RuntimeDir: t.TempDir()},
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	if err := e.stopContainer(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if deleteCalls != 1 {
		t.Errorf("network delete calls = %d, want 1", deleteCalls)
	}
}

// A failed container removal must not touch the network while the container
// may still exist.
func TestStopContainerKeepsNetworkWhenRemoveFails(t *testing.T) {
	const name = "asb-p-default"
	proj := project.Project{Root: "/src/p", ID: "p-1"}
	c := engine.Container{
		ID: name, Names: []string{name}, State: "running",
		Labels: labels.Container(proj, "default", "ro", "img", ""),
	}
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch args[0] {
		case "list":
			return applecontainertest.Result{Out: containerListJSON(c)}
		case "stop":
			return applecontainertest.Result{}
		case "delete":
			return applecontainertest.Result{Code: 1, Out: "Error: delete failed"}
		case "network":
			return applecontainertest.Result{Code: 1, Out: "network should not be touched"}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: t.TempDir(), RuntimeDir: t.TempDir()},
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	err := e.stopContainer(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "delete failed") {
		t.Errorf("err = %v, want the delete error", err)
	}
	if calls := f.CallsWith("network"); len(calls) != 0 {
		t.Errorf("network touched while container remained: %q", calls)
	}
}

// Stopping removes a sandbox's network only when the network carries the
// container's complete labels.Network expectation.
func TestStopContainerRefusesForeignOrIncompleteNetworkLabels(t *testing.T) {
	const name = "asb-p-default"
	proj := project.Project{Root: "/src/p", ID: "p-1"}
	foreign := labels.Network(project.Project{Root: "/src/other", ID: "other-99999999"}, "default")
	foreignJSON, _ := json.Marshal(foreign)
	for caseName, tc := range map[string]struct {
		networkJSON string
		container   engine.Container
	}{
		"foreign network": {
			networkJSON: `[{"id":"` + name + `","configuration":{"name":"` + name + `","labels":` + string(foreignJSON) + `},"status":{"ipv4Gateway":"192.168.65.1","ipv4Subnet":"192.168.65.0/24"}}]`,
			container: engine.Container{
				ID: name, Names: []string{name}, State: "running",
				Labels: labels.Container(proj, "default", "ro", "img", ""),
			},
		},
		"incomplete container labels": {
			container: engine.Container{
				ID: name, Names: []string{name}, State: "running",
				Labels: map[string]string{labels.Managed: labels.ManagedValue},
			},
		},
	} {
		t.Run(caseName, func(t *testing.T) {
			deleteCalls := 0
			f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
				switch {
				case args[0] == "list":
					return applecontainertest.Result{Out: containerListJSON(tc.container)}
				case args[0] == "stop", args[0] == "delete":
					return applecontainertest.Result{}
				case args[0] == "network" && args[1] == "inspect":
					return applecontainertest.Result{Out: tc.networkJSON}
				case args[0] == "network" && args[1] == "delete":
					deleteCalls++
					return applecontainertest.Result{}
				}
				return applecontainertest.Result{}
			}}
			e := &env{
				paths: paths.Paths{DataDir: t.TempDir(), RuntimeDir: t.TempDir()},
				pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
			}
			err := e.stopContainer(context.Background(), tc.container)
			if err == nil || !strings.Contains(err.Error(), "labels") {
				t.Errorf("err = %v, want labels refusal", err)
			}
			if deleteCalls != 0 {
				t.Errorf("network deleted %d times", deleteCalls)
			}
		})
	}
}

// A container without a name cannot identify its network; stop refuses
// rather than silently leaking it.
func TestStopContainerRefusesNamelessContainer(t *testing.T) {
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		return applecontainertest.Result{Code: 1, Out: "should not be called"}
	}}
	e := &env{
		paths: paths.Paths{DataDir: t.TempDir(), RuntimeDir: t.TempDir()},
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	err := e.stopContainer(context.Background(), engine.Container{ID: "c1"})
	if err == nil || !strings.Contains(err.Error(), "no name") {
		t.Errorf("err = %v, want nameless refusal", err)
	}
	if calls := f.Calls(); len(calls) != 0 {
		t.Errorf("engine called for nameless container: %q", calls)
	}
}

// An already-stopped container is removed without calling Stop, and its
// network goes with it.
func TestStopContainerSkipsStopForStoppedContainer(t *testing.T) {
	const name = "asb-p-default"
	proj := project.Project{Root: "/src/p", ID: "p-1"}
	c := engine.Container{
		ID: name, Names: []string{name}, State: "stopped",
		Labels: labels.Container(proj, "default", "ro", "img", ""),
	}
	netLabels, _ := json.Marshal(labels.Network(proj, "default"))
	stopCalls, deleteCalls, netDeletes := 0, 0, 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "list":
			return applecontainertest.Result{Out: containerListJSON(c)}
		case args[0] == "stop":
			stopCalls++
			return applecontainertest.Result{}
		case args[0] == "delete":
			deleteCalls++
			return applecontainertest.Result{}
		case args[0] == "network" && args[1] == "inspect":
			return applecontainertest.Result{Out: `[{"id":"` + name + `","configuration":{"name":"` + name + `","labels":` + string(netLabels) + `},"status":{"ipv4Gateway":"192.168.65.1","ipv4Subnet":"192.168.65.0/24"}}]`}
		case args[0] == "network" && args[1] == "delete":
			netDeletes++
			return applecontainertest.Result{}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: t.TempDir(), RuntimeDir: t.TempDir()},
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	if err := e.stopContainer(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if stopCalls != 0 || deleteCalls != 1 || netDeletes != 1 {
		t.Errorf("calls: stop=%d delete=%d network delete=%d; want 0, 1, 1", stopCalls, deleteCalls, netDeletes)
	}
}

// If the container disappeared before the lock was taken, stop removes its
// network without touching a container that no longer exists.
func TestStopContainerRemovesNetworkWhenContainerGone(t *testing.T) {
	const name = "asb-p-default"
	proj := project.Project{Root: "/src/p", ID: "p-1"}
	c := engine.Container{
		ID: name, Names: []string{name}, State: "running",
		Labels: labels.Container(proj, "default", "ro", "img", ""),
	}
	netLabels, _ := json.Marshal(labels.Network(proj, "default"))
	netDeletes := 0
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		switch {
		case args[0] == "list":
			return applecontainertest.Result{Out: "[]"}
		case args[0] == "network" && args[1] == "inspect":
			return applecontainertest.Result{Out: `[{"id":"` + name + `","configuration":{"name":"` + name + `","labels":` + string(netLabels) + `},"status":{"ipv4Gateway":"192.168.65.1","ipv4Subnet":"192.168.65.0/24"}}]`}
		case args[0] == "network" && args[1] == "delete":
			netDeletes++
			return applecontainertest.Result{}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: t.TempDir(), RuntimeDir: t.TempDir()},
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	if err := e.stopContainer(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if calls := f.CallsWith("stop"); len(calls) != 0 {
		t.Errorf("stop called for gone container: %q", calls)
	}
	if calls := f.CallsWith("delete"); len(calls) != 0 {
		t.Errorf("delete called for gone container: %q", calls)
	}
	if netDeletes != 1 {
		t.Errorf("network delete calls = %d, want 1", netDeletes)
	}
}
