package applecontainer_test

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/volstore"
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
		HostVolumeDir: func(projectID, suffix string) (string, error) {
			return volstore.VolumeDir(dataDir+"/volumes", projectID, suffix)
		},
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
		"/Users/u/.kube/other.yaml":       false,
		dataDir + "/bin/0123456789abcdef": true,
	}
	return p, applecontainer.Input{
		Container: project.ContainerName(p.ID, "default"),
		Labels:    labels.Container(p, "default", "ro", "feedface", "beef"),
		Resources: cfg.Resources,
		Plan:      plan,
		EnvFile:   "/Users/u/.config/agent-sandbox/secrets.env",
		Image:     "localhost/agent-sandbox-base:0123456789abcdef",
		CommandWithBinds: func(b applecontainer.GuestBinds) []string {
			return applecontainer.InitCommand(cfg, 502, nil, "asb-proj", "192.168.65.1", b)
		},
		DataDir: dataDir,
		Stat: func(path string) (bool, error) {
			isDir, ok := kinds[path]
			if !ok {
				t.Fatalf("unexpected Stat(%q)", path)
			}
			return isDir, nil
		},
		Resolve:    func(p string) (string, error) { return p, nil },
		CheckShare: func(string) error { return nil },
	}
}

// withExtraCommand wraps a fixture's production CommandWithBinds builder with
// extra PID 1 arguments, preserving the lowered binds.
func withExtraCommand(in applecontainer.Input, extra ...string) applecontainer.Input {
	base := in.CommandWithBinds
	in.Command = nil
	in.CommandWithBinds = func(b applecontainer.GuestBinds) []string {
		return append(slices.Clone(base(b)), extra...)
	}
	return in
}

// Upgrading agent-sandbox changes the content-addressed staged binary path,
// which is only stale, not a configuration change. The hash still covers
// every real policy field (resources, mounts, init flags, and so on).
func TestConfigHashIgnoresStagedBinaryPath(t *testing.T) {
	cfg := config.Defaults()
	p, in := lowerFixture(t, []string{".git", ".agent-sandbox"}, cfg)
	h, err := applecontainer.ConfigHash(in)
	if err != nil {
		t.Fatal(err)
	}
	otherBinary := in
	otherBinary.Plan.Mounts = slices.Clone(in.Plan.Mounts)
	for i := range otherBinary.Plan.Mounts {
		if otherBinary.Plan.Mounts[i].Dst == mounts.BinaryPath {
			otherBinary.Plan.Mounts[i].Src = dataDir + "/bin/fedcba9876543210/agent-sandbox"
		}
	}
	if got, err := applecontainer.ConfigHash(otherBinary); err != nil || got != h {
		t.Errorf("staged binary path changed the hash: %q, %v; want %q", got, err, h)
	}

	same := map[string]func(*applecontainer.Input){
		"image":  func(i *applecontainer.Input) { i.Image = "localhost/asb-p:other" },
		"labels": func(i *applecontainer.Input) { i.Labels = labels.Container(p, "default", "ro", "cafe", "f00d") },
	}
	for name, mod := range same {
		cp := in
		mod(&cp)
		if got, err := applecontainer.ConfigHash(cp); err != nil || got != h {
			t.Errorf("%s changed the config hash: %q, %v", name, got, err)
		}
	}
	differEnv := in
	differEnv.EnvFile = "/Users/u/.config/agent-sandbox/other.env"
	if got, err := applecontainer.ConfigHash(differEnv); err != nil || got == h {
		t.Errorf("env file did not change the config hash: %q, %v", got, err)
	}
	otherCmd := withExtraCommand(in, "--host-addr=192.0.2.1/24")
	if got, err := applecontainer.ConfigHash(otherCmd); err != nil || got != h {
		t.Errorf("host address changed the config hash: %q, %v", got, err)
	}
	emptyToken := withExtraCommand(in, "")
	if got, err := applecontainer.ConfigHash(emptyToken); err != nil || got == h {
		t.Errorf("empty argv token did not change the config hash: %q, %v; want different from %q", got, err, h)
	}

	differ := map[string]func(*applecontainer.Input){
		"resources": func(i *applecontainer.Input) { i.Resources.Memory = "1g" },
		"init flags": func(i *applecontainer.Input) {
			*i = withExtraCommand(*i, "--allow-cidr=10.0.0.0/8")
		},
		"mounts": func(i *applecontainer.Input) {
			i.Plan.Mounts = slices.Clone(in.Plan.Mounts)
			for j := range i.Plan.Mounts {
				if i.Plan.Mounts[j].Dst == p.Root+"/.git" {
					i.Plan.Mounts[j].RO = false
				}
			}
		},
		"volume dir": func(i *applecontainer.Input) {
			i.Plan.Mounts = slices.Clone(in.Plan.Mounts)
			for j := range i.Plan.Mounts {
				if i.Plan.Mounts[j].HostVolume {
					i.Plan.Mounts[j].Src += "-other"
					break
				}
			}
		},
	}
	for name, mod := range differ {
		cp := in
		mod(&cp)
		if got, err := applecontainer.ConfigHash(cp); err != nil || got == h {
			t.Errorf("%s did not change the config hash: %q, %v", name, got, err)
		}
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
	if len(binds.ReadOnlyPaths) != 0 || len(binds.RoFrom) != 0 || len(args.Staged) != 0 {
		t.Errorf("unexpected binds/staged: %+v %+v", binds, args.Staged)
	}
	wantRoRuntime := []string{
		p.Root + "/.git",
		p.Root + "/.agent-sandbox",
		"/opt/agent-sandbox/bin",
	}
	if diff := cmp.Diff(wantRoRuntime, binds.RoRuntime); diff != "" {
		t.Errorf("RoRuntime (-want +got):\n%s", diff)
	}
	for _, target := range []string{p.Root + "/.git", p.Root + "/.agent-sandbox", "/opt/agent-sandbox/bin"} {
		if !slices.Contains(args.Args, "--ro-runtime="+target) {
			t.Errorf("PID 1 argv lacks --ro-runtime=%s: %q", target, args.Args)
		}
	}
	for _, target := range []string{home, "/cache/go-mod", "/cache/go-build"} {
		if !containsSeq(args.Args, []string{"--masked-path", target + "/.agent-sandbox-volume"}) {
			t.Errorf("run argv lacks --masked-path for %s marker: %q", target, args.Args)
		}
	}
	if args.Args[3] != project.ContainerName(p.ID, "default") {
		t.Errorf("name = %q", args.Args[3])
	}
	golden(t, "run-ro", args.Args)
}

// Lower evaluates Stat once per mount, so the returned argv, binds, staged
// copies and policy hash cannot describe different filesystems. A path that
// flips between directory and file on successive calls must not drop its
// read-only overlay or hash a different argv.
func TestLowerEvaluatesStatOncePerMount(t *testing.T) {
	root := "/Users/u/src/proj"
	envrc := root + "/.envrc"
	_, in := lowerFixture(t, nil, config.Defaults())
	in.Plan = mounts.Plan{Mounts: []mounts.Mount{
		{Src: root, Dst: root},
		{Src: envrc, Dst: envrc, RO: true},
	}}
	calls := map[string]int{}
	in.Stat = func(p string) (bool, error) {
		calls[p]++
		if p == envrc && calls[p] == 1 {
			return true, nil // first evaluation sees a directory
		}
		if p == envrc {
			return false, nil // later evaluations see a file
		}
		return true, nil
	}
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if calls[root] != 1 || calls[envrc] != 1 {
		t.Errorf("Stat calls = %v, want one per mount", calls)
	}
	// The first (and only) evaluation said directory: the argv must carry
	// the read-only directory bind, not a guest bind from a second pass.
	wantMount := []string{"--mount", "type=bind,source=" + envrc + ",target=" + envrc + ",readonly"}
	if !containsSeq(args.Args, wantMount) {
		t.Errorf("argv lacks the read-only overlay decided by the single Stat: %q", args.Args)
	}
	if len(binds.ReadOnlyPaths) != 0 {
		t.Errorf("binds.ReadOnlyPaths = %q, want none for a directory", binds.ReadOnlyPaths)
	}
	stable := in
	stable.Stat = func(p string) (bool, error) { return true, nil }
	if h, err := applecontainer.ConfigHash(stable); err != nil || h != args.Hash {
		t.Errorf("ConfigHash = %q, %v; Lower.Hash = %q", h, err, args.Hash)
	}
}

// CommandWithBinds builds PID 1 from the lowered binds in the same lowering
// pass, and the policy hash covers the command that is returned.
func TestLowerCommandWithBindsUsesOnePass(t *testing.T) {
	root := "/Users/u/src/proj"
	envrc := root + "/.envrc"
	_, in := lowerFixture(t, nil, config.Defaults())
	in.Plan = mounts.Plan{Mounts: []mounts.Mount{
		{Src: root, Dst: root},
		{Src: envrc, Dst: envrc, RO: true},
	}}
	in.Stat = func(p string) (bool, error) { return p == root, nil }
	in.Command = nil
	calls := 0
	in.CommandWithBinds = func(b applecontainer.GuestBinds) []string {
		calls++
		return []string{"_init", "--hostname=test"}
	}
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("CommandWithBinds called %d times, want 1", calls)
	}
	if diff := cmp.Diff([]string{envrc}, binds.ReadOnlyPaths); diff != "" {
		t.Errorf("ReadOnlyPaths (-want +got):\n%s", diff)
	}
	if !slices.Contains(binds.RoRuntime, envrc) {
		t.Errorf("RoRuntime = %q, want native read-only path %s", binds.RoRuntime, envrc)
	}
	if !containsSeq(args.Args, []string{"--read-only-path", envrc}) {
		t.Errorf("run argv lacks --read-only-path %s: %q", envrc, args.Args)
	}
	if got := args.Args[len(args.Args)-2:]; !slices.Equal(got, []string{"_init", "--hostname=test"}) {
		t.Errorf("PID 1 command = %q", got)
	}
	// Changing the command changes the hash, since it is part of the argv.
	in2 := in
	in2.CommandWithBinds = func(applecontainer.GuestBinds) []string { return []string{"_init", "--other"} }
	args2, _, err := applecontainer.Lower(in2)
	if err != nil {
		t.Fatal(err)
	}
	if args2.Hash == args.Hash {
		t.Error("different PID 1 flags produced the same policy hash")
	}
}

func TestLowerFileOverlays(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{{Src: "/Users/u/.kube/kind.yaml", Dst: "/Users/u/.kube/config", RO: true}}
	_, in := lowerFixture(t, []string{".git", ".envrc"}, cfg)
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	// A deny-list file inside the project is marked read-only by the native
	// runtime flag; Apple cannot mount single files from the host.
	if diff := cmp.Diff([]string{"/Users/u/src/proj/.envrc"}, binds.ReadOnlyPaths); diff != "" {
		t.Errorf("ReadOnlyPaths (-want +got):\n%s", diff)
	}
	if !containsSeq(args.Args, []string{"--read-only-path", "/Users/u/src/proj/.envrc"}) {
		t.Errorf("run argv lacks native read-only path for .envrc: %q", args.Args)
	}
	if !slices.Contains(binds.RoRuntime, "/Users/u/src/proj/.envrc") {
		t.Errorf("RoRuntime lacks .envrc verification target: %q", binds.RoRuntime)
	}
	for _, a := range args.Args {
		if strings.HasPrefix(a, "type=bind,source=") && strings.Contains(a, ".envrc") {
			t.Errorf("project file overlay mounted from the host: %q", a)
		}
		if strings.Contains(a, "--ro-bind=") {
			t.Errorf("run argv still carries removed _init --ro-bind flag: %q", a)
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
	if diff := cmp.Diff([]initd.Bind{{Src: "/run/asb-files/0/kind.yaml", Dst: "/Users/u/.kube/config"}}, binds.RoFrom); diff != "" {
		t.Errorf("RoFrom (-want +got):\n%s", diff)
	}
	// The staged directory is a read-only runtime directory mount: _init
	// verifies it is still mounted read-only.
	if !slices.Contains(binds.RoRuntime, "/run/asb-files/0") {
		t.Errorf("RoRuntime lacks the staged directory /run/asb-files/0: %q", binds.RoRuntime)
	}
	cmd := applecontainer.InitCommand(cfg, 502, nil, "asb-proj", "192.168.65.1", binds)
	for _, a := range []string{"--ro-runtime=/run/asb-files/0", "--ro-runtime=/Users/u/src/proj/.envrc"} {
		if !slices.Contains(cmd, a) {
			t.Errorf("init command lacks %s: %q", a, cmd)
		}
	}
}

// Lower records each mount's expected host source type (including the staged
// binary's parent directory and host-volume directories) so the caller can
// refuse directory/file swaps before container run.
func TestLowerRecordsExpectedSourceTypes(t *testing.T) {
	root := "/Users/u/src/proj"
	dirMount := "/Users/u/data"
	stagedFile := "/Users/u/.kube/kind.yaml"
	rwFile := "/Users/u/notes/settings.json"
	binDir := dataDir + "/bin/0123456789abcdef"
	homeDir := dataDir + "/volumes/p-home"
	_, in := lowerFixture(t, nil, config.Defaults())
	in.Plan = mounts.Plan{Mounts: []mounts.Mount{
		{Src: root, Dst: root},
		{Src: dirMount, Dst: "/data"},
		{Src: stagedFile, Dst: "/Users/u/.kube/config", RO: true},
		{Src: rwFile, Dst: "/Users/u/.tool/settings.json"},
		{Src: binDir + "/agent-sandbox", Dst: mounts.BinaryPath, RO: true},
		{Src: homeDir, Dst: "/Users/u", HostVolume: true},
	}}
	in.Stat = func(p string) (bool, error) {
		switch p {
		case root, dirMount, binDir, homeDir:
			return true, nil
		case stagedFile, rwFile:
			return false, nil
		}
		t.Fatalf("unexpected Stat(%q)", p)
		return false, nil
	}
	args, _, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []applecontainer.SourceCheck{
		{Mount: 0, Path: root, Type: applecontainer.SourceDirectory},
		{Mount: 1, Path: dirMount, Type: applecontainer.SourceDirectory},
		{Mount: 2, Path: stagedFile, Type: applecontainer.SourceFile},
		{Mount: 3, Path: rwFile, Type: applecontainer.SourceFile},
		// The read-write file's shared parent directory is a directory bind
		// source too: Stage revalidates it and re-runs CheckShare.
		{Mount: 3, Path: "/Users/u/notes", Type: applecontainer.SourceDirectory, Share: true},
		{Mount: 4, Path: binDir, Type: applecontainer.SourceDirectory},
		{Mount: 5, Path: homeDir, Type: applecontainer.SourceDirectory},
	}
	if diff := cmp.Diff(want, args.Sources); diff != "" {
		t.Errorf("Sources (-want +got):\n%s", diff)
	}
}

// A source that now resolves to another path (a symlink swapped in after
// config validation) is refused instead of followed or re-resolved.
func TestLowerRefusesReResolvedOrSymlinkedSource(t *testing.T) {
	root := "/Users/u/src/proj"
	cases := []struct {
		name      string
		mount     mounts.Mount
		resolveAs string
	}{
		{"directory swapped to symlink", mounts.Mount{Src: root + "/notes", Dst: root + "/notes"}, "/Users/u/.ssh"},
		{"rw file swapped to symlink", mounts.Mount{Src: "/Users/u/notes/settings.json", Dst: "/Users/u/.tool/settings.json"}, "/Users/u/.ssh/id_rsa"},
		{"staged file swapped to symlink", mounts.Mount{Src: "/Users/u/notes/kind.yaml", Dst: "/Users/u/.kube/config", RO: true}, "/Users/u/.ssh/id_rsa"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, in := lowerFixture(t, nil, config.Defaults())
			in.Plan = mounts.Plan{Mounts: []mounts.Mount{{Src: root, Dst: root}, tc.mount}}
			in.Stat = func(p string) (bool, error) { return p == root, nil }
			in.Resolve = func(p string) (string, error) {
				if p == tc.mount.Src {
					return tc.resolveAs, nil
				}
				return p, nil
			}
			if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), "resolves to") {
				t.Fatalf("Lower = %v, want a symlink/resolve refusal", err)
			}
		})
	}
}

// Changing only a staged read-only file's host source (same basename and
// destination) must change the policy hash.
func TestConfigHashCoversStagedFileSource(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{{Src: "/Users/u/a/kind.yaml", Dst: "/Users/u/.kube/config", RO: true}}
	_, in := lowerFixture(t, []string{".git"}, cfg)
	statKinds := map[string]bool{
		"/Users/u/src/proj":               true,
		"/Users/u/src/proj/.git":          true,
		"/Users/u/a/kind.yaml":            false,
		"/Users/u/b/kind.yaml":            false,
		dataDir + "/bin/0123456789abcdef": true,
	}
	in.Stat = func(p string) (bool, error) {
		isDir, ok := statKinds[p]
		if !ok {
			t.Fatalf("unexpected Stat(%q)", p)
		}
		return isDir, nil
	}
	h, err := applecontainer.ConfigHash(in)
	if err != nil {
		t.Fatal(err)
	}
	other := in
	other.Plan.Mounts = slices.Clone(in.Plan.Mounts)
	for i := range other.Plan.Mounts {
		if other.Plan.Mounts[i].Src == "/Users/u/a/kind.yaml" {
			other.Plan.Mounts[i].Src = "/Users/u/b/kind.yaml"
		}
	}
	if got, err := applecontainer.ConfigHash(other); err != nil || got == h {
		t.Errorf("staged source change hash = %q, %v; want different from %q", got, err, h)
	}
	// Swapping two staged sources with the same basename and destinations
	// changes which source is mounted where, and must change the hash too.
	cfg2 := config.Defaults()
	cfg2.Mounts = []config.Mount{
		{Src: "/Users/u/a/kind.yaml", Dst: "/Users/u/.kube/config", RO: true},
		{Src: "/Users/u/b/kind.yaml", Dst: "/Users/u/.kube/other", RO: true},
	}
	_, in2 := lowerFixture(t, []string{".git"}, cfg2)
	kindMap := map[string]bool{
		"/Users/u/src/proj": true, "/Users/u/src/proj/.git": true,
		"/Users/u/a/kind.yaml": false, "/Users/u/b/kind.yaml": false,
		dataDir + "/bin/0123456789abcdef": true,
	}
	in2.Stat = func(p string) (bool, error) {
		isDir, ok := kindMap[p]
		if !ok {
			t.Fatalf("unexpected Stat(%q)", p)
		}
		return isDir, nil
	}
	h2, err := applecontainer.ConfigHash(in2)
	if err != nil {
		t.Fatal(err)
	}
	swapped := in2
	swapped.Plan.Mounts = slices.Clone(in2.Plan.Mounts)
	for i := range swapped.Plan.Mounts {
		switch swapped.Plan.Mounts[i].Src {
		case "/Users/u/a/kind.yaml":
			swapped.Plan.Mounts[i].Src = "/Users/u/b/kind.yaml"
		case "/Users/u/b/kind.yaml":
			swapped.Plan.Mounts[i].Src = "/Users/u/a/kind.yaml"
		}
	}
	if got, err := applecontainer.ConfigHash(swapped); err != nil || got == h2 {
		t.Errorf("swapped staged source order hash = %q, %v; want different from %q", got, err, h2)
	}
}

// The basename of a staged read-only file is part of the guest bind source
// path, so characters that Apple's --mount syntax or _init's SRC:DST split
// cannot express must be refused during lowering, not left for _init.
func TestLowerRefusesUnrepresentableStagedFileName(t *testing.T) {
	root := "/Users/u/src/proj"
	for _, tc := range []struct {
		name string
		base string
	}{
		{"colon", "a:b.txt"},
		{"comma", "a,b.txt"},
		{"equals", "a=b.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "/Users/u/notes/" + tc.base
			_, in := lowerFixture(t, nil, config.Defaults())
			in.Plan = mounts.Plan{Mounts: []mounts.Mount{
				{Src: root, Dst: root},
				{Src: src, Dst: "/Users/u/.kube/config", RO: true},
			}}
			in.Stat = func(p string) (bool, error) {
				if p == root {
					return true, nil
				}
				if p == src {
					return false, nil
				}
				t.Fatalf("unexpected Stat(%q)", p)
				return false, nil
			}
			if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), "cannot express") {
				t.Fatalf("Lower with staged basename %q = %v, want early refusal", tc.base, err)
			}
		})
	}
}

// A read-write file mount's basename and destination go into the guest bind
// (--bind-from) and its folder into --mount: ',', '=' and ':' cannot be
// expressed there, so a plan that bypassed config validation fails closed.
func TestLowerRefusesUnrepresentableRWFile(t *testing.T) {
	root := "/Users/u/src/proj"
	for _, tc := range []struct {
		name, src, dst string
	}{
		{"comma basename", "/Users/u/notes/a,b.json", "/Users/u/.tool/settings.json"},
		{"equals basename", "/Users/u/notes/a=b.json", "/Users/u/.tool/settings.json"},
		{"colon basename", "/Users/u/notes/a:b.json", "/Users/u/.tool/settings.json"},
		{"comma destination", "/Users/u/notes/settings.json", "/Users/u/.tool/a,b.json"},
		{"equals destination", "/Users/u/notes/settings.json", "/Users/u/.tool/a=b.json"},
		{"colon destination", "/Users/u/notes/settings.json", "/Users/u/.tool/a:b.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, in := lowerFixture(t, nil, config.Defaults())
			in.Plan = mounts.Plan{Mounts: []mounts.Mount{
				{Src: root, Dst: root},
				{Src: tc.src, Dst: tc.dst},
			}}
			in.Stat = func(p string) (bool, error) { return p == root, nil }
			if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), "cannot express") {
				t.Fatalf("Lower(rw file %s -> %s) = %v, want early refusal", tc.src, tc.dst, err)
			}
		})
	}
}

// The shared parent directory of a read-write file is a --mount source: a ':'
// in it is refused before the share is planned.
func TestLowerRefusesUnrepresentableShareParent(t *testing.T) {
	root := "/Users/u/src/proj"
	src := "/Users/u/notes:x/settings.json"
	_, in := lowerFixture(t, nil, config.Defaults())
	in.Plan = mounts.Plan{Mounts: []mounts.Mount{
		{Src: root, Dst: root},
		{Src: src, Dst: "/Users/u/.tool/settings.json"},
	}}
	in.Stat = func(p string) (bool, error) { return p == root, nil }
	if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), "cannot express") {
		t.Fatalf("Lower(shared parent with colon) = %v, want early refusal", err)
	}
}

// Directory mount sources and destinations are --mount paths: ',' and '='
// break --mount, and ':' is refused there too because lowering deliberately
// mirrors config/project path validation for every Apple mount path
// (defense-in-depth; only the guest SRC:DST encoding needs ':' itself).
func TestLowerRefusesUnrepresentableDirectoryMountPaths(t *testing.T) {
	root := "/Users/u/src/proj"
	for _, tc := range []struct{ name, src, dst string }{
		{"colon source", "/Users/u/data:x", "/Users/u/data"},
		{"colon destination", "/Users/u/data", "/Users/u/data:x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, in := lowerFixture(t, nil, config.Defaults())
			in.Plan = mounts.Plan{Mounts: []mounts.Mount{
				{Src: root, Dst: root},
				{Src: tc.src, Dst: tc.dst},
			}}
			in.Stat = func(p string) (bool, error) {
				if p == root || p == tc.src {
					return true, nil
				}
				t.Fatalf("unexpected Stat(%q)", p)
				return false, nil
			}
			if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), "cannot express") {
				t.Fatalf("Lower(%s -> %s) = %v, want early refusal", tc.src, tc.dst, err)
			}
		})
	}
}

// Host volume directories may not exist yet, so Lower validates the expected
// volume-store path lexically (clean absolute path inside <data>/volumes)
// without following or resolving runtime symlinks.
func TestLowerValidatesHostVolumeSourceLexically(t *testing.T) {
	_, base := lowerFixture(t, nil, config.Defaults())
	for _, tc := range []struct {
		name string
		src  string
		want string
	}{
		{"outside volume store", "/Users/u/elsewhere/home", "volume store"},
		{"unclean path", dataDir + "/volumes/../elsewhere", "clean absolute"},
		{"relative path", "volumes/p/home", "clean absolute"},
		{"volume store root", dataDir + "/volumes", "volume store"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := base
			in.Plan = mounts.Plan{Mounts: []mounts.Mount{
				{Src: "/Users/u/src/proj", Dst: "/Users/u/src/proj"},
				{Src: tc.src, Dst: "/Users/u", HostVolume: true},
			}}
			if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Lower host volume %q = %v, want error containing %q", tc.src, err, tc.want)
			}
		})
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

// Home and cache volumes are host-directory binds on Apple container, not
// named volumes attached to one VM.
func TestLowerHostVolumeDirs(t *testing.T) {
	cfg := config.Defaults()
	cfg.Caches = []string{"go"}
	_, in := lowerFixture(t, []string{".git"}, cfg)
	args, _, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	volRoot := dataDir + "/volumes/proj-1a2b3c4d"
	wants := [][]string{
		{"--mount", "type=bind,source=" + volRoot + "/home,target=" + home},
		{"--mount", "type=bind,source=" + volRoot + "/go-mod,target=/cache/go-mod"},
		{"--mount", "type=bind,source=" + volRoot + "/go-build,target=/cache/go-build"},
	}
	for _, want := range wants {
		if !containsSeq(args.Args, want) {
			t.Errorf("run argv lacks %q:\n%q", want, args.Args)
		}
	}
	if slices.Contains(args.Args, "-v") {
		t.Errorf("host volume lowered to -v named volume: %q", args.Args)
	}
	if strings.Contains(strings.Join(args.Args, " "), volRoot+"/home,target="+home+",readonly") {
		t.Errorf("home host volume is read-only: %q", args.Args)
	}
	for _, target := range []string{home, "/cache/go-mod", "/cache/go-build"} {
		if !containsSeq(args.Args, []string{"--masked-path", target + "/.agent-sandbox-volume"}) {
			t.Errorf("run argv lacks --masked-path for %s marker: %q", target, args.Args)
		}
	}
}

// Read-only overlays below a host bind get ancestor lock directories in
// GuestBinds.Lock (and not as extra host directory mounts); _init makes them
// recursive self-bind mountpoints before applying the read-only binds.
func TestLowerLocksOverlayAncestorsInGuest(t *testing.T) {
	cfg := config.Defaults()
	root := "/Users/u/src/proj"
	claude := root + "/.claude"
	settings := claude + "/settings.json"
	hooks := claude + "/hooks"
	_, in := lowerFixture(t, nil, cfg)
	in.Plan = mounts.Plan{Mounts: []mounts.Mount{
		{Src: root, Dst: root},
		{Src: settings, Dst: settings, RO: true},
		{Src: hooks, Dst: hooks, RO: true},
	}}
	kinds := map[string]bool{root: true, settings: false, hooks: true}
	in.Stat = func(p string) (bool, error) {
		isDir, ok := kinds[p]
		if !ok {
			t.Fatalf("unexpected Stat(%q)", p)
		}
		return isDir, nil
	}
	in.CommandWithBinds = func(b applecontainer.GuestBinds) []string {
		return applecontainer.InitCommand(cfg, 502, nil, "asb-proj", "192.168.65.1", b)
	}
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(binds.Lock, []string{claude}) {
		t.Errorf("Lock = %q, want [%s]", binds.Lock, claude)
	}
	if !slices.Equal(binds.ReadOnlyPaths, []string{settings}) {
		t.Errorf("ReadOnlyPaths = %q, want [%s]", binds.ReadOnlyPaths, settings)
	}
	// The lock ancestor is a guest self-bind, not a host bind.
	for _, a := range args.Args {
		if strings.Contains(a, "source="+claude+",target="+claude) {
			t.Errorf("lock ancestor emitted as a host bind: %q", args.Args)
		}
	}
	if !containsSeq(args.Args, []string{"--mount", "type=bind,source=" + hooks + ",target=" + hooks + ",readonly"}) {
		t.Errorf("read-only directory overlay missing: %q", args.Args)
	}
	if !containsSeq(args.Args, []string{"--read-only-path", settings}) {
		t.Errorf("run argv lacks native read-only path for the file overlay: %q", args.Args)
	}
	if !slices.Contains(args.Args, "--lock-ancestor="+claude) {
		t.Errorf("PID 1 argv lacks lock ancestor: %q", args.Args)
	}
	if !slices.Equal(binds.RoRuntime, []string{settings, hooks}) {
		t.Errorf("RoRuntime = %q, want [%s %s]", binds.RoRuntime, settings, hooks)
	}
	for _, target := range []string{settings, hooks} {
		if !slices.Contains(args.Args, "--ro-runtime="+target) {
			t.Errorf("PID 1 argv lacks runtime read-only target %s: %q", target, args.Args)
		}
	}
}

// A config read-only file nested inside an external read-write directory
// mount also gets its ancestor lock path.
func TestLowerLocksConfigOverlayAncestor(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{
		{Src: "/host/data", Dst: "/mnt/data"},
		{Src: "/host/data/sub/config", Dst: "/mnt/data/sub/config", RO: true},
	}
	_, in := lowerFixture(t, nil, cfg)
	in.Stat = func(p string) (bool, error) {
		switch p {
		case "/Users/u/src/proj", "/host/data", "/host/data/sub":
			return true, nil
		case "/host/data/sub/config":
			return false, nil
		}
		t.Fatalf("unexpected Stat(%q)", p)
		return false, nil
	}
	in.CommandWithBinds = func(b applecontainer.GuestBinds) []string {
		return applecontainer.InitCommand(cfg, 502, nil, "asb-proj", "192.168.65.1", b)
	}
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(binds.Lock, []string{"/mnt/data/sub"}) {
		t.Errorf("Lock = %q, want [/mnt/data/sub]", binds.Lock)
	}
	if !slices.Equal(binds.ReadOnlyPaths, []string{"/mnt/data/sub/config"}) {
		t.Errorf("ReadOnlyPaths = %q, want [/mnt/data/sub/config]", binds.ReadOnlyPaths)
	}
	if !slices.Contains(binds.RoRuntime, "/mnt/data/sub/config") {
		t.Errorf("RoRuntime = %q, want the nested read-only file target", binds.RoRuntime)
	}
	if !slices.Contains(args.Args, "--lock-ancestor=/mnt/data/sub") {
		t.Errorf("PID 1 argv lacks lock ancestor: %q", args.Args)
	}
}

// A read-only file overlay under the writable host-backed home volume gets
// its guest lock ancestor from OverlayAncestors (the plan has no host Lock
// mount for host-volume providers), and lowering passes --lock-ancestor.
func TestLowerLocksHomeVolumeOverlayAncestor(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{
		{Src: "/Users/u/.kube/kind.yaml", Dst: "/Users/u/.kube/config", RO: true},
	}
	_, in := lowerFixture(t, nil, cfg)
	in.CommandWithBinds = func(b applecontainer.GuestBinds) []string {
		return applecontainer.InitCommand(cfg, 502, nil, "asb-proj", "192.168.65.1", b)
	}
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(binds.Lock, []string{"/Users/u/.kube"}) {
		t.Errorf("Lock = %q, want [/Users/u/.kube]", binds.Lock)
	}
	if !slices.Contains(args.Args, "--lock-ancestor=/Users/u/.kube") {
		t.Errorf("PID 1 argv lacks home-volume lock ancestor: %q", args.Args)
	}
}

// The actual PID 1 argv with every guest bind kind is covered by a golden
// too, not only by the separate bind assertions.
func TestInitCommandGoldenBinds(t *testing.T) {
	cfg := config.Defaults()
	binds := applecontainer.GuestBinds{
		Lock:      []string{"/Users/u/src/proj/.claude"},
		RoFrom:    []initd.Bind{{Src: "/run/asb-files/0/kind.yaml", Dst: "/Users/u/.kube/config"}},
		RwFrom:    []initd.Bind{{Src: "/run/asb-shares/0/settings.json", Dst: "/Users/u/.config/x/settings.json"}},
		Detach:    []string{"/run/asb-shares/0"},
		RoRuntime: []string{"/Users/u/src/proj/.envrc", "/Users/u/src/proj/.claude/hooks", "/run/asb-files/0"},
	}
	golden(t, "init-binds", applecontainer.InitCommand(cfg, 502, nil, "asb-proj", "192.168.65.1", binds))
}

// A read-only file is remounted in place only if the mount that provides its
// guest path is a host bind that maps the path to the file's own source.
func TestLowerROFileInPlaceOnlyFromItsOwnBind(t *testing.T) {
	root := "/Users/u/src/proj"
	file := func(src, dst string) mounts.Mount { return mounts.Mount{Src: src, Dst: dst, RO: true} }
	proj := mounts.Mount{Src: root, Dst: root}
	cases := []struct {
		name       string
		plan       []mounts.Mount
		wantInPlc  []string
		wantStaged []string // Src of staged files
	}{
		{
			name:      "deny-list file under the project",
			plan:      []mounts.Mount{proj, file(root+"/.envrc", root+"/.envrc")},
			wantInPlc: []string{root + "/.envrc"},
		},
		{
			name: "other bind, same layout",
			plan: []mounts.Mount{proj,
				{Src: "/Users/u/data", Dst: "/data"},
				file("/Users/u/data/x.conf", "/data/x.conf")},
			wantInPlc: []string{"/data/x.conf"},
		},
		{
			// /data/x.conf in the guest is the other bind's file; the
			// source ~/x.conf is not visible anywhere.
			name: "other bind provides another file",
			plan: []mounts.Mount{proj,
				{Src: "/Users/u/data", Dst: "/data"},
				file("/Users/u/x.conf", "/data/x.conf")},
			wantStaged: []string{"/Users/u/x.conf"},
		},
		{
			name: "host volume between the bind and the file",
			plan: []mounts.Mount{proj,
				{Src: dataDir + "/volumes/proj-1a2b3c4d/home", Dst: root + "/sub", HostVolume: true},
				file(root+"/sub/f", root+"/sub/f")},
			wantStaged: []string{root + "/sub/f"},
		},
		{
			name: "deepest bind wins over an outer one",
			plan: []mounts.Mount{proj,
				{Src: "/Users/u/other", Dst: root + "/sub"},
				file(root+"/sub/f", root+"/sub/f")},
			wantStaged: []string{root + "/sub/f"},
		},
		{
			name: "not covered by any mount",
			plan: []mounts.Mount{proj,
				file("/Users/u/.kube/kind.yaml", "/Users/u/.kube/config")},
			wantStaged: []string{"/Users/u/.kube/kind.yaml"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, in := lowerFixture(t, nil, config.Defaults())
			in.Plan = mounts.Plan{Mounts: c.plan}
			in.Stat = func(p string) (bool, error) {
				return !strings.Contains(p, ".") && !strings.HasSuffix(p, "/f"), nil
			}
			args, binds, err := applecontainer.Lower(in)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(c.wantInPlc, binds.ReadOnlyPaths); diff != "" {
				t.Errorf("in place (-want +got):\n%s", diff)
			}
			var staged []string
			for _, s := range args.Staged {
				staged = append(staged, s.Src)
			}
			if diff := cmp.Diff(c.wantStaged, staged); diff != "" {
				t.Errorf("staged (-want +got):\n%s", diff)
			}
		})
	}
}

// Apple plans use HostVolume for home/cache state; a raw runtime named
// volume mount is rejected fail-closed.
func TestLowerRefusesNamedVolumeMount(t *testing.T) {
	root := "/Users/u/src/proj"
	_, in := lowerFixture(t, nil, config.Defaults())
	in.Plan = mounts.Plan{Mounts: []mounts.Mount{
		{Src: root, Dst: root},
		{Src: "asb-vol", Dst: "/cache", Volume: true},
	}}
	in.Stat = func(p string) (bool, error) {
		if p == root {
			return true, nil
		}
		t.Fatalf("unexpected Stat(%q)", p)
		return false, nil
	}
	if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), "not supported by Apple container") {
		t.Errorf("named volume mount = %v, want refusal", err)
	}
}

// A read-only runtime volume mount must not silently become writable; both
// host-backed and named volume mounts are refused with their exact message.
func TestLowerRefusesReadOnlyVolumeMount(t *testing.T) {
	root := "/Users/u/src/proj"
	for _, tc := range []struct {
		name  string
		mount mounts.Mount
		want  string
	}{
		{
			name:  "named volume",
			mount: mounts.Mount{Src: "asb-vol", Dst: "/cache", Volume: true, RO: true},
			want:  "volume mount asb-vol -> /cache cannot be read-only",
		},
		{
			name:  "host volume",
			mount: mounts.Mount{Src: dataDir + "/volumes/proj-1a2b3c4d/home", Dst: "/Users/u", HostVolume: true, RO: true},
			want:  "host volume mount " + dataDir + "/volumes/proj-1a2b3c4d/home -> /Users/u cannot be read-only",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, in := lowerFixture(t, nil, config.Defaults())
			in.Plan = mounts.Plan{Mounts: []mounts.Mount{
				{Src: root, Dst: root},
				tc.mount,
			}}
			in.Stat = func(p string) (bool, error) {
				if p == root {
					return true, nil
				}
				t.Fatalf("unexpected Stat(%q)", p)
				return false, nil
			}
			if _, _, err := applecontainer.Lower(in); err == nil || err.Error() != tc.want {
				t.Errorf("read-only volume mount = %v, want exact %q", err, tc.want)
			}
		})
	}
}

// A read-write file mount shares the file's real parent directory, which
// _init detaches after binding the file: writes reach the host file itself,
// as through a podman single-file bind mount, and siblings stay out of
// sessions. Two files in one directory share it once.
func TestLowerRWFileMount(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{
		{Src: "/Users/u/.kube/kind.yaml", Dst: "/Users/u/.kube/config"},
		{Src: "/Users/u/.kube/other.yaml", Dst: "/Users/u/.kube/other"},
	}
	_, in := lowerFixture(t, []string{".git"}, cfg)
	in.Resolve = func(p string) (string, error) { return p, nil }
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(args.Staged) != 0 {
		t.Errorf("read-write files staged: %+v", args.Staged)
	}
	wantArgs := []string{"--mount", "type=bind,source=/Users/u/.kube,target=/run/asb-shares/0"}
	if !containsSeq(args.Args, wantArgs) {
		t.Errorf("run argv lacks %q:\n%q", wantArgs, args.Args)
	}
	if n := strings.Count(strings.Join(args.Args, "\n"), "type=bind,source=/Users/u/.kube,target=/run/asb-shares/0"); n != 1 {
		t.Errorf("parent shared %d times in run mounts", n)
	}
	want := applecontainer.GuestBinds{
		MaskedPaths: []string{"/Users/u/.agent-sandbox-volume"},
		RwFrom: []initd.Bind{
			{Src: "/run/asb-shares/0/kind.yaml", Dst: "/Users/u/.kube/config"},
			{Src: "/run/asb-shares/0/other.yaml", Dst: "/Users/u/.kube/other"},
		},
		Detach: []string{"/run/asb-shares/0"},
		// The home volume at /Users/u is the outer governor of the segment
		// holding the project mount, so /Users/u/src is locked as well.
		Lock:      []string{"/Users/u/src"},
		RoRuntime: []string{"/Users/u/src/proj/.git", "/opt/agent-sandbox/bin"},
	}
	if diff := cmp.Diff(want, binds); diff != "" {
		t.Errorf("binds (-want +got):\n%s", diff)
	}
	cmd := applecontainer.InitCommand(cfg, 502, nil, "asb-proj", "192.168.65.1", binds)
	for _, a := range []string{"--bind-from=/run/asb-shares/0/kind.yaml:/Users/u/.kube/config", "--detach=/run/asb-shares/0"} {
		if !slices.Contains(cmd, a) {
			t.Errorf("init command lacks %s: %q", a, cmd)
		}
	}
}

// lowerRWFile must use the validated source without resolving it a second
// time, and must re-run CheckShare on the shared parent directory.
func TestLowerRWFileUsesValidatedSourceAndRechecksCheckShare(t *testing.T) {
	root := "/Users/u/src/proj"
	src := "/Users/u/notes/settings.json"
	_, in := lowerFixture(t, nil, config.Defaults())
	in.Plan = mounts.Plan{Mounts: []mounts.Mount{
		{Src: root, Dst: root},
		{Src: src, Dst: "/Users/u/.tool/settings.json"},
	}}
	in.Stat = func(p string) (bool, error) { return p == root, nil }
	resolveCalls := 0
	in.Resolve = func(p string) (string, error) {
		if p == src {
			resolveCalls++
			if resolveCalls > 1 {
				return "", errors.New("resolved twice")
			}
		}
		return p, nil
	}
	var checked []string
	in.CheckShare = func(dir string) error {
		checked = append(checked, dir)
		return nil
	}
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if resolveCalls != 1 {
		t.Errorf("Resolve called %d times for the rw source, want 1", resolveCalls)
	}
	if diff := cmp.Diff([]string{"/Users/u/notes"}, checked); diff != "" {
		t.Errorf("CheckShare dirs (-want +got):\n%s", diff)
	}
	if !containsSeq(args.Args, []string{"--mount", "type=bind,source=/Users/u/notes,target=/run/asb-shares/0"}) {
		t.Errorf("run argv: %q", args.Args)
	}
	if diff := cmp.Diff([]initd.Bind{{Src: "/run/asb-shares/0/settings.json", Dst: "/Users/u/.tool/settings.json"}}, binds.RwFrom); diff != "" {
		t.Errorf("RwFrom (-want +got):\n%s", diff)
	}
	// A CheckShare refusal fails closed, and a missing callback is refused.
	in2 := in
	in2.Resolve = func(p string) (string, error) { return p, nil }
	in2.CheckShare = func(dir string) error { return fmt.Errorf("refused %s", dir) }
	if _, _, err := applecontainer.Lower(in2); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("CheckShare refusal = %v", err)
	}
	in2.CheckShare = nil
	if _, _, err := applecontainer.Lower(in2); err == nil || !strings.Contains(err.Error(), "CheckShare") {
		t.Errorf("missing CheckShare = %v, want refusal", err)
	}
}

// Every read-write file mount re-runs CheckShare on its shared directory,
// even when an earlier mount in the same directory already shared it.
func TestLowerRWFileRechecksCheckSharePerFile(t *testing.T) {
	root := "/Users/u/src/proj"
	a, b := "/Users/u/notes/a.json", "/Users/u/notes/b.json"
	_, in := lowerFixture(t, nil, config.Defaults())
	in.Plan = mounts.Plan{Mounts: []mounts.Mount{
		{Src: root, Dst: root},
		{Src: a, Dst: "/Users/u/.tool/a.json"},
		{Src: b, Dst: "/Users/u/.tool/b.json"},
	}}
	in.Stat = func(p string) (bool, error) {
		switch p {
		case root:
			return true, nil
		case a, b:
			return false, nil
		}
		t.Fatalf("unexpected Stat(%q)", p)
		return false, nil
	}
	checks := 0
	in.CheckShare = func(dir string) error {
		checks++
		if checks == 2 {
			return fmt.Errorf("second check refused %s", dir)
		}
		return nil
	}
	if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), "second check refused") {
		t.Errorf("second file CheckShare = %v, want refusal", err)
	}
	if checks != 2 {
		t.Errorf("CheckShare called %d times, want 2", checks)
	}
}

func TestLowerWorktree(t *testing.T) {
	cfg := config.Defaults()
	cfg.Git = "worktree"
	cfg.Caches = []string{"go"}
	root := "/Users/u/src/proj"
	wt := "/Users/u/.local/share/agent-sandbox/worktrees/proj-1a2b3c4d/wt"
	gitDir := root + "/.git"
	admin := gitDir + "/worktrees/wt"
	p := project.Project{Root: root, HasGit: true, ID: "proj-1a2b3c4d"}
	plan, err := mounts.Build(mounts.Input{
		Root:     wt,
		Deny:     []string{".git", ".agent-sandbox"},
		Worktree: &mounts.GitMount{GitDir: gitDir, AdminDir: admin, ConfigWorktree: true},
		ID:       p.ID,
		Home:     home,
		Binary:   dataDir + "/bin/0123456789abcdef/agent-sandbox",
		Config:   cfg,
		HostVolumeDir: func(projectID, suffix string) (string, error) {
			return volstore.VolumeDir(dataDir+"/volumes", projectID, suffix)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{
		wt: true, wt + "/.git": false, wt + "/.agent-sandbox": true,
		gitDir: true, gitDir + "/objects": true,
		gitDir + "/objects/pack": true, gitDir + "/objects/info": true,
		gitDir + "/refs/heads/asb": true, gitDir + "/logs/refs/heads/asb": true,
		admin: true, admin + "/commondir": false, admin + "/gitdir": false,
		admin + "/config.worktree":        false,
		dataDir + "/bin/0123456789abcdef": true,
	}
	in := applecontainer.Input{
		Container: project.ContainerName(p.ID, "wt"),
		Labels:    labels.Container(p, "wt", "worktree", "feedface", "beef"),
		Resources: cfg.Resources,
		Plan:      plan,
		Image:     "localhost/agent-sandbox-base:0123456789abcdef",
		DataDir:   dataDir,
		Stat: func(path string) (bool, error) {
			isDir, ok := kinds[path]
			if !ok {
				t.Fatalf("unexpected Stat(%q)", path)
			}
			return isDir, nil
		},
		Resolve: func(p string) (string, error) { return p, nil },
		CommandWithBinds: func(b applecontainer.GuestBinds) []string {
			return applecontainer.InitCommand(cfg, 502, nil, project.Hostname(p.Root), "192.168.65.1", b)
		},
	}
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	wantBinds := []string{wt + "/.git", admin + "/commondir", admin + "/gitdir", admin + "/config.worktree"}
	if diff := cmp.Diff(wantBinds, binds.ReadOnlyPaths); diff != "" {
		t.Errorf("ReadOnlyPaths (-want +got):\n%s", diff)
	}
	if len(binds.RoFrom) != 0 || len(args.Staged) != 0 {
		t.Errorf("unexpected staged/from: %+v %+v", args.Staged, binds.RoFrom)
	}
	if !slices.Contains(binds.RoRuntime, "/opt/agent-sandbox/bin") {
		t.Errorf("RoRuntime = %q, want staged binary directory target", binds.RoRuntime)
	}
	if !slices.Contains(args.Args, "--ro-runtime=/opt/agent-sandbox/bin") {
		t.Errorf("PID 1 argv lacks staged binary --ro-runtime: %q", args.Args)
	}
	for _, b := range wantBinds {
		if !containsSeq(args.Args, []string{"--read-only-path", b}) {
			t.Errorf("run argv lacks the native read-only path %s: %q", b, args.Args)
		}
		if !slices.Contains(args.Args, "--ro-runtime="+b) {
			t.Errorf("PID 1 argv lacks --ro-runtime for %s: %q", b, args.Args)
		}
	}
	for _, target := range []string{home, "/cache/go-mod", "/cache/go-build"} {
		if !containsSeq(args.Args, []string{"--masked-path", target + "/.agent-sandbox-volume"}) {
			t.Errorf("run argv lacks --masked-path for %s marker: %q", target, args.Args)
		}
	}
	golden(t, "run-worktree", args.Args)
	// A changed bind set changes the policy hash too.
	plan2, err := mounts.Build(mounts.Input{
		Root: wt, Deny: []string{".git", ".agent-sandbox"},
		Worktree: &mounts.GitMount{GitDir: gitDir, AdminDir: admin, ConfigWorktree: false},
		ID:       p.ID, Home: home, Binary: dataDir + "/bin/0123456789abcdef/agent-sandbox",
		Config: cfg, HostVolumeDir: func(projectID, suffix string) (string, error) {
			return volstore.VolumeDir(dataDir+"/volumes", projectID, suffix)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	in2 := in
	in2.Plan = plan2
	h, err := applecontainer.ConfigHash(in2)
	if err != nil {
		t.Fatal(err)
	}
	if h == args.Hash {
		t.Error("removing the config.worktree bind did not change the policy hash")
	}
}

func TestLowerRefusesInvalidContainerName(t *testing.T) {
	_, in := lowerFixture(t, nil, config.Defaults())
	in.Container = "../escape"
	if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), "refusing staging") {
		t.Errorf("invalid container name: %v, want refusal", err)
	}
}

func TestLowerRefusesInvalidInput(t *testing.T) {
	root := "/Users/u/src/proj"
	cases := []struct {
		name string
		mod  func(*applecontainer.Input)
		want string
	}{
		{"nil Stat", func(in *applecontainer.Input) { in.Stat = nil }, "Stat callback"},
		{"nil Resolve", func(in *applecontainer.Input) { in.Resolve = nil }, "Resolve callback"},
		{"empty data dir", func(in *applecontainer.Input) { in.DataDir = "" }, "data dir"},
		{"relative data dir", func(in *applecontainer.Input) { in.DataDir = "relative/data" }, "data dir"},
		{"unclean data dir", func(in *applecontainer.Input) { in.DataDir = dataDir + "/../x" }, "data dir"},
		{"empty plan", func(in *applecontainer.Input) { in.Plan = mounts.Plan{} }, "mount plan is empty"},
		{"read-only first mount", func(in *applecontainer.Input) {
			in.Plan = mounts.Plan{Mounts: []mounts.Mount{{Src: root, Dst: root, RO: true}}}
		}, "first mount must be the writable project or worktree"},
		{"host volume first mount", func(in *applecontainer.Input) {
			in.Plan = mounts.Plan{Mounts: []mounts.Mount{{Src: dataDir + "/volumes/p-home", Dst: root, HostVolume: true}}}
		}, "first mount must be the writable project or worktree"},
		{"no command", func(in *applecontainer.Input) {
			in.Command = nil
			in.CommandWithBinds = nil
		}, "no PID 1 command"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, in := lowerFixture(t, nil, config.Defaults())
			tc.mod(&in)
			if _, _, err := applecontainer.Lower(in); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Lower = %v, want error containing %q", err, tc.want)
			}
		})
	}
	_, in := lowerFixture(t, nil, config.Defaults())
	in.Stat = nil
	if _, err := applecontainer.ConfigHash(in); err == nil {
		t.Error("ConfigHash accepted a lowering error")
	}
}

func TestLowerPlainCommand(t *testing.T) {
	_, in := lowerFixture(t, []string{".git"}, config.Defaults())
	in.CommandWithBinds = nil
	in.Command = []string{"_init", "--network=open"}
	args, _, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := args.Args[len(args.Args)-2:]; !slices.Equal(got, in.Command) {
		t.Errorf("PID 1 command = %q, want %q", got, in.Command)
	}
}

func TestExecArgsNoTTY(t *testing.T) {
	args := applecontainer.ExecArgs(sandbox.ExecInput{
		Container: "c", UID: 502, GID: 20, Workdir: "/w", Cmd: []string{"true"},
	})
	if slices.Contains(args, "-t") || !slices.Contains(args, "-i") {
		t.Errorf("without a TTY want -i and no -t: %q", args)
	}
	if len(args) < 2 || args[len(args)-1] != "true" || !slices.Contains(args, "_session") {
		t.Errorf("session wrapper or command missing at the end: %q", args)
	}
}

// Package config cannot import this package, so it keeps its own list of the
// guest paths Apple sandboxes use. A mount on, under or above any of them
// must be refused.
func TestAppleGuestPathsReservedInConfig(t *testing.T) {
	reserved := config.AppleReservedDsts()
	for _, p := range []string{
		filepath.Dir(applecontainer.BinaryPath),
		"/run/asb-files/0",
		"/run/asb-shares/0",
	} {
		if !slices.ContainsFunc(reserved, func(r string) bool { return fspath.Overlap(p, r) }) {
			t.Errorf("%s is not covered by config.AppleReservedDsts() = %q", p, reserved)
		}
	}
}

func stagedFor(dir, src string) []applecontainer.Staged {
	return []applecontainer.Staged{{Src: src, Path: filepath.Join(dir, "staged", "asb-c", "0", "f")}}
}

// The source may lie in a directory another sandbox can write: a symlink
// or FIFO in its place must be refused, not followed or waited on.

func TestPrepareStaged(t *testing.T) {
	// macOS's temporary directory is below the /var symlink.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "kind.yaml")
	if err := os.WriteFile(src, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(dir, "staged", "asb-c", "0")
	st := []applecontainer.Staged{{Src: src, Path: filepath.Join(staging, "kind.yaml")}}
	if err := applecontainer.PrepareStaged(dir, "asb-c", st); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(st[0].Path)
	if err != nil || string(b) != "apiVersion: v1\n" {
		t.Errorf("staged copy = %q, %v", b, err)
	}
	if fi, _ := os.Stat(st[0].Path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode())
	}
	// A stale file from an earlier container with the same name is removed.
	stale := filepath.Join(filepath.Dir(st[0].Path), "stale")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := applecontainer.PrepareStaged(dir, "asb-c", st); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("stale staging file survived")
	}
}

// Apple container has no --hostname; _init sets the same hostname podman's
// --hostname gives a Linux sandbox (asb-<project directory>).
// The actual PID 1 argv with every guest bind kind is covered by a golden
// too, not only by the separate bind assertions.

func TestPrepareStagedRefusesSymlinkAndFIFO(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := applecontainer.PrepareStaged(dir, "asb-c", stagedFor(dir, link)); err == nil {
		t.Error("symlink source accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- applecontainer.PrepareStaged(dir, "asb-c", stagedFor(dir, fifo)) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("FIFO source accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PrepareStaged hangs on a FIFO source")
	}
}

// Apple plans use HostVolume for home/cache state; a raw runtime named
// volume mount is rejected fail-closed.

func TestPrepareStagedRefusesInvalidContainer(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, "keep")
	if err := os.MkdirAll(keep, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", ".", "..", "/", "../keep", "a/b"} {
		if err := applecontainer.PrepareStaged(dir, name, nil); err == nil {
			t.Errorf("PrepareStaged(%q) accepted an invalid container name", name)
		}
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("an invalid name removed %s: %v", keep, err)
	}
}

func TestInitCommandSetsLinuxHostname(t *testing.T) {
	cfg := config.Defaults()
	cmd := applecontainer.InitCommand(cfg, 502, nil, "asb-my-project", "192.168.65.1", applecontainer.GuestBinds{})
	if !slices.Contains(cmd, "--hostname=asb-my-project") {
		t.Errorf("init command lacks --hostname: %q", cmd)
	}
}

// Every sandbox runs on its own network, named after its container, and
// _init gets that network's gateway as its only DNS forwarder.

func TestLowerUsesTheSandboxNetwork(t *testing.T) {
	_, in := lowerFixture(t, []string{".git", ".agent-sandbox"}, config.Defaults())
	args, _, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.Index(args.Args, "--network")
	if i < 0 || args.Args[i+1] != in.Container {
		t.Errorf("--network = %q, want the container name %q", args.Args, in.Container)
	}
	if !slices.Contains(args.Args, "--vmnet-gateway=192.168.65.1") {
		t.Errorf("PID 1 argv lacks --vmnet-gateway: %q", args.Args)
	}
}

// A read-only file is remounted in place only if the mount that provides its
// guest path is a host bind that maps the path to the file's own source.

func TestCopyVolumeArgs(t *testing.T) {
	args, err := applecontainer.CopyVolumeArgs("asb-p-1-home", "/Users/u/data/staging", "img", labels.VolumeInit("asb-p-1-home", map[string]string{
		labels.Managed: labels.ManagedValue,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !containsSeq(args, []string{"run", "--rm",
		"--label", labels.Managed + "=" + labels.ManagedValue,
		"--label", labels.VolumeName + "=asb-p-1-home",
	}) {
		t.Errorf("migration argv lacks labels: %q", args)
	}
	if !slices.Contains(args, "DAC_OVERRIDE") {
		t.Errorf("migration argv lacks DAC_OVERRIDE: %q", args)
	}
	if !containsSeq(args, []string{"-v", "asb-p-1-home:/from"}) {
		t.Errorf("migration argv lacks old volume mount: %q", args)
	}
	if !containsSeq(args, []string{"--mount", "type=bind,source=/Users/u/data/staging,target=/to"}) {
		t.Errorf("migration argv lacks staging bind: %q", args)
	}
	cmd := args[len(args)-1]
	if !strings.Contains(cmd, "if [ ! -f /from/.agent-sandbox-volume ] || [ -L /from/.agent-sandbox-volume ]; then exit 0; fi") {
		t.Errorf("migration script does not check the old regular marker: %q", cmd)
	}
	if !strings.Contains(cmd, "rm -rf /to/.agent-sandbox-volume") {
		t.Errorf("migration script does not replace a non-regular marker: %q", cmd)
	}
	// Copy each top-level entry, not /from/. to /to/: virtiofs does not
	// allow preserving the source root's times/mode on the bind mount root.
	for _, want := range []string{
		`for f in /from/* /from/.[!.]* /from/..?*; do`,
		`[ -e "$f" ] || [ -L "$f" ] || continue`,
		`cp -R --preserve=mode,timestamps "$f" /to/`,
		"done",
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("migration script lacks %q: %q", want, cmd)
		}
	}
	if strings.Contains(cmd, "/from/. /to/") {
		t.Errorf("migration script copies the source root onto the virtiofs bind root: %q", cmd)
	}
	if strings.Index(cmd, "cp -R") > strings.Index(cmd, "touch /to/.agent-sandbox-volume") {
		t.Errorf("migration marker written before copy: %q", cmd)
	}
	if _, err := applecontainer.CopyVolumeArgs("asb-p-1-home", "/bad,path", "img", nil); err == nil {
		t.Error("migration argv with path delimiter accepted")
	}
}
