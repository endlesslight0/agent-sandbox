package applecontainer_test

import (
	"flag"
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
		Root:       p.Root,
		Deny:       deny,
		ID:         p.ID,
		Home:       home,
		Binary:     dataDir + "/bin/0123456789abcdef/agent-sandbox",
		Config:     cfg,
		VolumesDir: dataDir + "/volumes",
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
		Image:     "localhost/agent-sandbox-base:0123456789abcdef",
		Command:   applecontainer.InitCommand(cfg, 502, nil, project.Hostname(p.Root), "192.168.65.1", applecontainer.GuestBinds{}),
		DataDir:   dataDir,
		Stat: func(path string) (bool, error) {
			isDir, ok := kinds[path]
			if !ok {
				t.Fatalf("unexpected Stat(%q)", path)
			}
			return isDir, nil
		},
	}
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
	otherCmd := in
	otherCmd.Command = append(slices.Clone(in.Command), "--host-addr=192.0.2.1/24")
	if got, err := applecontainer.ConfigHash(otherCmd); err != nil || got != h {
		t.Errorf("host address changed the config hash: %q, %v", got, err)
	}

	differ := map[string]func(*applecontainer.Input){
		"resources": func(i *applecontainer.Input) { i.Resources.Memory = "1g" },
		"init flags": func(i *applecontainer.Input) {
			i.Command = append(slices.Clone(in.Command), "--allow-cidr=10.0.0.0/8")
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
	if len(binds.Ro) != 0 || len(binds.RoFrom) != 0 || len(args.Staged) != 0 {
		t.Errorf("unexpected binds/staged: %+v %+v", binds, args.Staged)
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
	if len(binds.Ro) != 0 {
		t.Errorf("binds.Ro = %q, want none for a directory", binds.Ro)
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
		return []string{"_init", "--ro-bind=" + strings.Join(b.Ro, ",")}
	}
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("CommandWithBinds called %d times, want 1", calls)
	}
	if diff := cmp.Diff([]string{envrc}, binds.Ro); diff != "" {
		t.Errorf("Ro (-want +got):\n%s", diff)
	}
	if got := args.Args[len(args.Args)-2:]; !slices.Equal(got, []string{"_init", "--ro-bind=" + envrc}) {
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
	if diff := cmp.Diff([]string{"/run/asb-files/0/kind.yaml:/Users/u/.kube/config"}, binds.RoFrom); diff != "" {
		t.Errorf("RoFrom (-want +got):\n%s", diff)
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
	if n := strings.Count(strings.Join(args.Args, " "), "/run/asb-shares/"); n != 1 {
		t.Errorf("parent shared %d times", n)
	}
	want := applecontainer.GuestBinds{
		RwFrom: []string{"/run/asb-shares/0/kind.yaml:/Users/u/.kube/config", "/run/asb-shares/0/other.yaml:/Users/u/.kube/other"},
		Detach: []string{"/run/asb-shares/0"},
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

// A symlinked source shares the directory of the file it points to.
func TestLowerRWFileMountResolvesSymlinks(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{{Src: "/Users/u/.kube/kind.yaml", Dst: "/Users/u/.kube/config"}}
	_, in := lowerFixture(t, []string{".git"}, cfg)
	in.Resolve = func(p string) (string, error) { return "/Users/u/dotfiles/kube/kind.yaml", nil }
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	if !containsSeq(args.Args, []string{"--mount", "type=bind,source=/Users/u/dotfiles/kube,target=/run/asb-shares/0"}) {
		t.Errorf("run argv: %q", args.Args)
	}
	if diff := cmp.Diff([]string{"/run/asb-shares/0/kind.yaml:/Users/u/.kube/config"}, binds.RwFrom); diff != "" {
		t.Errorf("RwFrom (-want +got):\n%s", diff)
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

func TestExecArgsSecretNames(t *testing.T) {
	golden(t, "exec-env", applecontainer.ExecArgs(sandbox.ExecInput{
		Container:   "asb-proj-1a2b3c4d-default",
		UID:         502,
		GID:         20,
		Workdir:     "/Users/u/src/proj/pkg",
		TTY:         true,
		Env:         []string{"A=b"},
		SecretNames: []string{"CLAUDE_CODE_OAUTH_TOKEN", "OPENCODE_API_KEY"},
		Cmd:         []string{"claude"},
	}))
}

// A later --env NAME overrides an earlier --env NAME=VALUE in `container
// exec`; secrets must never override a key the wrapper sets, even if one
// reaches ExecArgs directly.
func TestExecArgsSkipsReservedSecretNames(t *testing.T) {
	args := applecontainer.ExecArgs(sandbox.ExecInput{
		Container:   "c",
		UID:         502,
		GID:         20,
		Workdir:     "/w",
		Env:         []string{"HOME=/Users/u", "HTTPS_PROXY=http://127.0.0.1:3128"},
		SecretNames: []string{"HOME", "HTTPS_PROXY", "GIT_CONFIG_COUNT", "GOCACHE", "MY-VAR"},
		Cmd:         []string{"true"},
	})
	// Find the --env values after the container name: none of the reserved
	// names may be passed at all.
	i := slices.Index(args, "c")
	if i < 0 {
		t.Fatalf("container name missing: %q", args)
	}
	for _, a := range args[:i] {
		for _, reserved := range []string{"HOME", "HTTPS_PROXY", "GIT_CONFIG_COUNT", "GOCACHE"} {
			if a == reserved {
				t.Errorf("reserved secret %s passed in argv: %q", reserved, args)
			}
		}
	}
	for _, want := range []string{"HOME=/Users/u", "HTTPS_PROXY=http://127.0.0.1:3128", "MY-VAR"} {
		if !slices.Contains(args, want) {
			t.Errorf("argv lacks %q: %q", want, args)
		}
	}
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
}

func TestAppleVolumeInitArgs(t *testing.T) {
	args := applecontainer.VolumeInitArgs("vol", 502, 20, "img", "/tmp/seed", labels.VolumeInit("vol", map[string]string{
		labels.Managed: labels.ManagedValue,
	}))
	wantLabels := []string{"run", "--rm",
		"--label", labels.Managed + "=" + labels.ManagedValue,
		"--label", labels.VolumeName + "=vol",
	}
	if !containsSeq(args, wantLabels) {
		t.Errorf("init argv lacks labels: %q", args)
	}
	for _, want := range []string{"CHOWN", "DAC_OVERRIDE"} {
		if !slices.Contains(args, want) {
			t.Errorf("init argv lacks capability %s: %q", want, args)
		}
	}
	cmd := args[len(args)-1]
	// The marker check makes initialization idempotent, so volumes from
	// earlier versions and interrupted retries are safe.
	if !strings.Contains(cmd, "if [ -e /v/.agent-sandbox-volume ]; then exit 0; fi") {
		t.Errorf("init script lacks marker check: %q", cmd)
	}
	// The marker is the last step, after seed copy and chown.
	if strings.Index(cmd, "chown -R 502:20 /v") > strings.Index(cmd, "touch /v/.agent-sandbox-volume") {
		t.Errorf("marker written before chown: %q", cmd)
	}
	if !strings.Contains(cmd, "cp -R --preserve=mode,timestamps /seed/. /v/") {
		t.Errorf("seed not copied: %q", cmd)
	}
}

// The migration helper copies an initialized old named volume into a host
// directory staging bind; it is labelled like the R6 init helper and checks
// the marker first so an uninitialized old volume is never copied.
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
	if !strings.Contains(cmd, "if [ ! -e /from/.agent-sandbox-volume ]; then exit 0; fi") {
		t.Errorf("migration script does not check the old marker: %q", cmd)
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

// Worktree mode: the main .git is a read-only bind with narrow writable
// openings, and every read-only file inside a host bind (commondir, gitdir,
// config.worktree, the worktree .git file) is a guest bind.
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
		Root:       wt,
		Deny:       []string{".git", ".agent-sandbox"},
		Worktree:   &mounts.GitMount{GitDir: gitDir, AdminDir: admin, ConfigWorktree: true},
		ID:         p.ID,
		Home:       home,
		Binary:     dataDir + "/bin/0123456789abcdef/agent-sandbox",
		Config:     cfg,
		VolumesDir: dataDir + "/volumes",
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
		Command:   []string{"_init"},
		DataDir:   dataDir,
		Stat: func(path string) (bool, error) {
			isDir, ok := kinds[path]
			if !ok {
				t.Fatalf("unexpected Stat(%q)", path)
			}
			return isDir, nil
		},
	}
	in.Command = applecontainer.InitCommand(cfg, 502, nil, project.Hostname(p.Root), "192.168.65.1", applecontainer.GuestBinds{})
	args, binds, err := applecontainer.Lower(in)
	if err != nil {
		t.Fatal(err)
	}
	wantBinds := []string{wt + "/.git", admin + "/commondir", admin + "/gitdir", admin + "/config.worktree"}
	if diff := cmp.Diff(wantBinds, binds.Ro); diff != "" {
		t.Errorf("Ro binds (-want +got):\n%s", diff)
	}
	if len(binds.RoFrom) != 0 || len(args.Staged) != 0 {
		t.Errorf("unexpected staged/from: %+v %+v", args.Staged, binds.RoFrom)
	}
	golden(t, "run-worktree", args.Args)
}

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
	staging := filepath.Join(dir, "staged", "c", "0")
	st := []applecontainer.Staged{{Src: src, Path: filepath.Join(staging, "kind.yaml")}}
	if err := applecontainer.PrepareStaged(dir, "c", st); err != nil {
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
	if err := applecontainer.PrepareStaged(dir, "c", st); err != nil {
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
func TestInitCommandGoldenBinds(t *testing.T) {
	cfg := config.Defaults()
	binds := applecontainer.GuestBinds{
		Ro:     []string{"/Users/u/src/proj/.envrc"},
		RoFrom: []string{"/run/asb-files/0/kind.yaml:/Users/u/.kube/config"},
		RwFrom: []string{"/run/asb-shares/0/settings.json:/Users/u/.config/x/settings.json"},
		Detach: []string{"/run/asb-shares/0"},
	}
	golden(t, "init-binds", applecontainer.InitCommand(cfg, 502, nil, "asb-proj", "192.168.65.1", binds))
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
	if !slices.Contains(in.Command, "--vmnet-gateway=192.168.65.1") {
		t.Errorf("init command lacks --vmnet-gateway: %q", in.Command)
	}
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
			name: "volume between the bind and the file",
			plan: []mounts.Mount{proj,
				{Src: "asb-vol", Dst: root + "/sub", Volume: true},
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
			if diff := cmp.Diff(c.wantInPlc, binds.Ro); diff != "" {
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

func stagedFor(dir, src string) []applecontainer.Staged {
	return []applecontainer.Staged{{Src: src, Path: filepath.Join(dir, "staged", "c", "0", "f")}}
}

// The source may lie in a directory another sandbox can write: a symlink
// or FIFO in its place must be refused, not followed or waited on.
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
	if err := applecontainer.PrepareStaged(dir, "c", stagedFor(dir, link)); err == nil {
		t.Error("symlink source accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- applecontainer.PrepareStaged(dir, "c", stagedFor(dir, fifo)) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("FIFO source accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PrepareStaged hangs on a FIFO source")
	}
}

// `-v name:dst` splits at ':' (and takes options after a second one), so a
// volume destination with one would mount something else than intended.
func TestLowerRefusesColonInVolumeMount(t *testing.T) {
	_, in := lowerFixture(t, []string{".git"}, config.Defaults())
	ms := slices.Clone(in.Plan.Mounts)
	for i := range ms {
		if ms[i].HostVolume {
			ms[i].HostVolume = false
			ms[i].Volume = true
			ms[i].Dst = "/Users/a:ro"
			break
		}
	}
	in.Plan.Mounts = ms
	if _, _, err := applecontainer.Lower(in); err == nil {
		t.Error("a volume destination with ':' was lowered")
	}
}
