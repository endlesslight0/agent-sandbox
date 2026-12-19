package mounts

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/volstore"
)

func volumeDirFunc(root string) func(string, string) (string, error) {
	return func(projectID, suffix string) (string, error) {
		return volstore.VolumeDir(root, projectID, suffix)
	}
}

func TestArg(t *testing.T) {
	for m, want := range map[Mount]string{
		{Src: "/a", Dst: "/b"}:                          "/a:/b",
		{Src: "/a", Dst: "/b", RO: true}:                "/a:/b:ro",
		{Src: "/a", Dst: "/b", Relabel: true}:           "/a:/b:z",
		{Src: "/a", Dst: "/b", RO: true, Relabel: true}: "/a:/b:ro,z",
		{Src: "vol", Dst: "/h", Volume: true}:           "vol:/h",
	} {
		if got := m.Arg(); got != want {
			t.Errorf("%+v.Arg() = %q, want %q", m, got, want)
		}
	}
}

func TestBuildRO(t *testing.T) {
	cfg := config.Defaults()
	cfg.Caches = []string{"go", "npm"}
	cfg.Mounts = []config.Mount{{Src: "/home/u/data/kind.yaml", Dst: "/home/u/.kube/config", RO: true}}
	p, err := Build(Input{Root: "/home/u/src/proj", Deny: []string{".git", ".envrc"}, ID: "proj-1a2b3c4d", Home: "/home/u", Binary: "/home/u/.local/share/agent-sandbox/bin/0123/agent-sandbox", Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	want := Plan{
		Mounts: []Mount{
			{Src: "/home/u/src/proj", Dst: "/home/u/src/proj", Relabel: true},
			{Src: "/home/u/src/proj/.git", Dst: "/home/u/src/proj/.git", RO: true},
			{Src: "/home/u/src/proj/.envrc", Dst: "/home/u/src/proj/.envrc", RO: true},
			{Src: "/home/u/data/kind.yaml", Dst: "/home/u/.kube/config", RO: true, Relabel: true},
			{Src: "/home/u/.local/share/agent-sandbox/bin/0123/agent-sandbox", Dst: "/usr/local/bin/agent-sandbox", RO: true, Relabel: true},
			{Src: "asb-proj-1a2b3c4d-home", Dst: "/home/u", Volume: true},
			{Src: "asb-proj-1a2b3c4d-go-mod", Dst: "/cache/go-mod", Volume: true},
			{Src: "asb-proj-1a2b3c4d-go-build", Dst: "/cache/go-build", Volume: true},
			{Src: "asb-proj-1a2b3c4d-npm", Dst: "/cache/npm", Volume: true},
		},
		Volumes: []Volume{
			{Name: "asb-proj-1a2b3c4d-home", Home: true},
			{Name: "asb-proj-1a2b3c4d-go-mod"},
			{Name: "asb-proj-1a2b3c4d-go-build"},
			{Name: "asb-proj-1a2b3c4d-npm"},
		},
		Env: []string{"GOMODCACHE=/cache/go-mod", "GOCACHE=/cache/go-build", "npm_config_cache=/cache/npm"},
	}
	if diff := cmp.Diff(want, p); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// On macOS/Apple container, home and cache volumes are host directories
// under the volume store, mounted as writable directory binds rather than
// named runtime volumes.
func TestBuildHostVolumes(t *testing.T) {
	cfg := config.Defaults()
	cfg.Caches = []string{"go", "npm"}
	volRoot := "/Users/u/.local/share/agent-sandbox/volumes"
	p, err := Build(Input{
		Root: "/Users/u/src/proj", Deny: []string{".git"}, ID: "proj-1a2b3c4d",
		Home: "/Users/u", Binary: "/Users/u/.local/share/agent-sandbox/bin/0123/agent-sandbox",
		Config: cfg, HostVolumeDir: volumeDirFunc(volRoot),
	})
	if err != nil {
		t.Fatal(err)
	}
	home := volRoot + "/proj-1a2b3c4d/home"
	goMod := volRoot + "/proj-1a2b3c4d/go-mod"
	goBuild := volRoot + "/proj-1a2b3c4d/go-build"
	npm := volRoot + "/proj-1a2b3c4d/npm"
	wantVolumes := []Volume{
		{Name: "asb-proj-1a2b3c4d-home", Home: true, Dir: home},
		{Name: "asb-proj-1a2b3c4d-go-mod", Dir: goMod},
		{Name: "asb-proj-1a2b3c4d-go-build", Dir: goBuild},
		{Name: "asb-proj-1a2b3c4d-npm", Dir: npm},
	}
	if diff := cmp.Diff(wantVolumes, p.Volumes); diff != "" {
		t.Errorf("Volumes (-want +got):\n%s", diff)
	}
	wantMounts := []Mount{
		{Src: home, Dst: "/Users/u", HostVolume: true},
		{Src: goMod, Dst: "/cache/go-mod", HostVolume: true},
		{Src: goBuild, Dst: "/cache/go-build", HostVolume: true},
		{Src: npm, Dst: "/cache/npm", HostVolume: true},
	}
	var got []Mount
	for _, m := range p.Mounts {
		if m.HostVolume {
			got = append(got, m)
		}
	}
	if diff := cmp.Diff(wantMounts, got); diff != "" {
		t.Errorf("host volume mounts (-want +got):\n%s", diff)
	}
	for _, m := range got {
		if m.RO || m.Volume {
			t.Errorf("host volume mount %+v is read-only or a named volume", m)
		}
	}
	// Unsafe project IDs are refused rather than turned into paths.
	if _, err := Build(Input{
		Root: "/Users/u/src/proj", ID: "../escape", Home: "/Users/u", Binary: "/b",
		Config: config.Defaults(), HostVolumeDir: volumeDirFunc(volRoot),
	}); err == nil {
		t.Error("unsafe project ID accepted in host volume plan")
	}
}

func TestBuildWithoutGit(t *testing.T) {
	p, err := Build(Input{Root: "/p", ID: "p-1", Home: "/home/u", Binary: "/b", Config: config.Defaults()})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range p.Mounts {
		if m.Dst == "/p/.git" {
			t.Error(".git overlay planned for a project without .git")
		}
	}
}

func TestBuildWorktree(t *testing.T) {
	cfg := config.Defaults()
	cfg.Git = "worktree"
	wt := "/home/u/.local/share/agent-sandbox/worktrees/proj-1/default"
	p, err := Build(Input{
		Root: wt, Deny: []string{".git"}, ID: "proj-1", Home: "/home/u", Binary: "/b", Config: cfg,
		Worktree: &GitMount{GitDir: "/home/u/src/proj/.git", AdminDir: "/home/u/src/proj/.git/worktrees/default", ConfigWorktree: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range p.Mounts {
		if !m.Volume && m.Dst != BinaryPath {
			got = append(got, m.Arg())
		}
	}
	want := []string{
		wt + ":" + wt + ":z",
		wt + "/.git:" + wt + "/.git:ro",
		"/home/u/src/proj/.git:/home/u/src/proj/.git:ro,z",
		"/home/u/src/proj/.git/objects:/home/u/src/proj/.git/objects",
		"/home/u/src/proj/.git/objects/pack:/home/u/src/proj/.git/objects/pack:ro",
		"/home/u/src/proj/.git/objects/info:/home/u/src/proj/.git/objects/info:ro",
		"/home/u/src/proj/.git/refs/heads/asb:/home/u/src/proj/.git/refs/heads/asb",
		"/home/u/src/proj/.git/logs/refs/heads/asb:/home/u/src/proj/.git/logs/refs/heads/asb",
		"/home/u/src/proj/.git/worktrees/default:/home/u/src/proj/.git/worktrees/default",
		"/home/u/src/proj/.git/worktrees/default/commondir:/home/u/src/proj/.git/worktrees/default/commondir:ro",
		"/home/u/src/proj/.git/worktrees/default/gitdir:/home/u/src/proj/.git/worktrees/default/gitdir:ro",
		"/home/u/src/proj/.git/worktrees/default/config.worktree:/home/u/src/proj/.git/worktrees/default/config.worktree:ro",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestBuildModeChecks(t *testing.T) {
	ro, wt := config.Defaults(), config.Defaults()
	wt.Git = "worktree"
	g := &GitMount{GitDir: "/p/.git", AdminDir: "/p/.git/worktrees/x"}
	for name, in := range map[string]Input{
		"worktree without git mount": {Root: "/w", Binary: "/b", Config: wt},
		"ro with git mount":          {Root: "/p", Binary: "/b", Config: ro, Worktree: g},
		"admin outside worktrees":    {Root: "/w", Binary: "/b", Config: wt, Worktree: &GitMount{GitDir: "/p/.git", AdminDir: "/p/.git"}},
		"admin nested":               {Root: "/w", Binary: "/b", Config: wt, Worktree: &GitMount{GitDir: "/p/.git", AdminDir: "/p/.git/worktrees/x/y"}},
		"admin elsewhere":            {Root: "/w", Binary: "/b", Config: wt, Worktree: &GitMount{GitDir: "/p/.git", AdminDir: "/q/.git/worktrees/x"}},
	} {
		if _, err := Build(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBuildRequiresBinary(t *testing.T) {
	if _, err := Build(Input{Root: "/p", ID: "p-1", Home: "/home/u", Config: config.Defaults()}); err == nil {
		t.Error("a plan without the binary mount must be refused")
	}
}

func TestBuildRefusesDenyOutsideRoot(t *testing.T) {
	for _, bad := range []string{"../x", ".", "/etc"} {
		if _, err := Build(Input{Root: "/p", Deny: []string{bad}, ID: "p-1", Home: "/home/u", Binary: "/b", Config: config.Defaults()}); err == nil {
			t.Errorf("deny entry %q accepted", bad)
		}
	}
}

// A read-only overlay under a writable host bind gets every missing ancestor
// directory between the provider and the overlay as a guest lock; direct
// children need none and read-only providers are already protected.
func TestOverlayAncestors(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{
		{Src: "/host/data", Dst: "/mnt/data"},
		{Src: "/host/data/sub/config", Dst: "/mnt/data/sub/config", RO: true},
	}
	p, err := Build(Input{
		Root: "/p", Deny: []string{".git", ".claude/settings.json", ".claude/hooks"},
		ID: "p-1", Home: "/home/u", Binary: "/b", Config: cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/mnt/data/sub", "/p/.claude"}
	if diff := cmp.Diff(want, OverlayAncestors(p.Mounts)); diff != "" {
		t.Errorf("OverlayAncestors (-want +got):\n%s", diff)
	}
	direct, err := Build(Input{
		Root: "/p", Deny: []string{".git"}, ID: "p-1", Home: "/home/u", Binary: "/b", Config: config.Defaults(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if anc := OverlayAncestors(direct.Mounts); len(anc) != 0 {
		t.Errorf("direct child overlay got locks %q", anc)
	}
}

// Every segment of the covering-mount chain is locked when its outer mount is
// a writable host bind or host-backed volume: a non-mountpoint directory
// between two covering mounts is renameable too. A read-only intermediate
// cover adds no locks under it, and the runtime named-volume case stays as a
// defensive unit test for direct callers (Apple lowering refuses runtime
// named volumes before OverlayAncestors runs).
func TestOverlayAncestorsNestedMounts(t *testing.T) {
	for name, tc := range map[string]struct {
		ms   []Mount
		want []string
	}{
		"writable outer and inner": {
			ms: []Mount{
				{Src: "/host/data", Dst: "/mnt/data"},
				{Src: "/host/data/x/B", Dst: "/mnt/data/x/B"},
				{Src: "/host/data/x/B/.git", Dst: "/mnt/data/x/B/.git", RO: true},
			},
			want: []string{"/mnt/data/x"},
		},
		"host volume outer": {
			ms: []Mount{
				{Src: "/vols/p/home", Dst: "/home/u", HostVolume: true},
				{Src: "/host/data/x/B", Dst: "/home/u/x/B"},
				{Src: "/host/data/x/B/.git", Dst: "/home/u/x/B/.git", RO: true},
			},
			want: []string{"/home/u/x"},
		},
		"read-only intermediate": {
			ms: []Mount{
				{Src: "/host/data", Dst: "/mnt/data"},
				{Src: "/host/data/x", Dst: "/mnt/data/x", RO: true},
				{Src: "/host/data/x/y/B", Dst: "/mnt/data/x/y/B"},
				{Src: "/host/data/x/y/B/.git", Dst: "/mnt/data/x/y/B/.git", RO: true},
			},
			want: nil,
		},
		"named volume intermediate": {
			ms: []Mount{
				{Src: "/host/data", Dst: "/mnt/data"},
				{Src: "asb-p-cache", Dst: "/mnt/data/x", Volume: true},
				{Src: "/host/data/x/y/B", Dst: "/mnt/data/x/y/B"},
				{Src: "/host/data/x/y/B/.git", Dst: "/mnt/data/x/y/B/.git", RO: true},
			},
			want: nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := OverlayAncestors(tc.ms); !slices.Equal(got, tc.want) {
				t.Errorf("OverlayAncestors = %q, want %q", got, tc.want)
			}
		})
	}
}

// A read-only overlay under a host-backed volume (for example ~/.kube/config
// under the home volume) gets its missing ancestor locked inside the guest.
func TestOverlayAncestorsHostVolume(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{
		{Src: "/host/kind.yaml", Dst: "/home/u/.kube/config", RO: true},
	}
	p, err := Build(Input{
		Root: "/p", ID: "p-1", Home: "/home/u", Binary: "/b",
		Config: cfg, HostVolumeDir: volumeDirFunc("/vols"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := OverlayAncestors(p.Mounts); !slices.Equal(got, []string{"/home/u/.kube"}) {
		t.Errorf("OverlayAncestors = %q, want [/home/u/.kube]", got)
	}
}

// A runtime named home volume (Linux) is not guest-locked.
func TestOverlayAncestorsSkipsNamedVolume(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mounts = []config.Mount{
		{Src: "/host/kind.yaml", Dst: "/home/u/.kube/config", RO: true},
	}
	p, err := Build(Input{
		Root: "/p", ID: "p-1", Home: "/home/u", Binary: "/b", Config: cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := OverlayAncestors(p.Mounts); len(got) != 0 {
		t.Errorf("OverlayAncestors = %q, want none for runtime named-volume provider", got)
	}
}

// A deny entry that does not exist through a symlinked ancestor is skipped
// like any missing entry; an existing one is still refused.
func TestResolveDenySkipsMissingEntryThroughSymlink(t *testing.T) {
	base := t.TempDir()
	root, shared := filepath.Join(base, "proj"), filepath.Join(base, "shared")
	for _, d := range []string{root, filepath.Join(shared, "commands")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(shared, filepath.Join(root, ".claude")); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	if got, err := ResolveDeny(root, []string{".claude/commands/missing.md"}, os.Lstat); err != nil || len(got) != 0 {
		t.Errorf("missing entry through a symlink = %q, %v; want skipped", got, err)
	}
	if err := os.WriteFile(filepath.Join(shared, "commands", "present.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveDeny(root, []string{".claude/commands/present.md"}, os.Lstat); err == nil {
		t.Error("existing entry through a symlink accepted")
	}
}

// fakeInfo is a FileInfo for the injected ResolveDeny probe.
type fakeInfo struct{ mode fs.FileMode }

func (f fakeInfo) Name() string       { return "x" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return nil }

// ResolveDeny is pure: the host probe is injected. Under a symlinked
// ancestor, only a genuinely missing entry (ErrNotExist/ENOTDIR) is skipped;
// any other probe error, or an existing entry (including a dangling
// symlink), refuses the start (spec 5.2).
func TestResolveDenyInjectedProbeUnderSymlinkedAncestor(t *testing.T) {
	const root = "/p"
	for name, tc := range map[string]struct {
		leaf     error
		leafMode fs.FileMode
		refuse   bool
	}{
		"missing":       {leaf: fs.ErrNotExist},
		"parent file":   {leaf: syscall.ENOTDIR},
		"permission":    {leaf: fs.ErrPermission, refuse: true},
		"loop":          {leaf: syscall.ELOOP, refuse: true},
		"io error":      {leaf: syscall.EIO, refuse: true},
		"exists":        {refuse: true},
		"dangling link": {leafMode: fs.ModeSymlink | 0o777, refuse: true},
	} {
		lstat := func(p string) (fs.FileInfo, error) {
			switch p {
			case "/p/.claude":
				return fakeInfo{mode: fs.ModeSymlink | 0o777}, nil
			case "/p/.claude/commands/x.md":
				if tc.leaf != nil {
					return nil, &fs.PathError{Op: "lstat", Path: p, Err: tc.leaf}
				}
				return fakeInfo{mode: tc.leafMode}, nil
			}
			t.Errorf("%s: unexpected probe of %s", name, p)
			return nil, fs.ErrNotExist
		}
		got, err := ResolveDeny(root, []string{".claude/commands/x.md"}, lstat)
		if tc.refuse && err == nil {
			t.Errorf("%s: accepted (%q), want refusal", name, got)
		}
		if !tc.refuse && (err != nil || len(got) != 0) {
			t.Errorf("%s: = %q, %v; want skipped", name, got, err)
		}
	}
}
