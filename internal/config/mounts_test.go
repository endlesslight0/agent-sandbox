package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// mountEnv builds a fake home with the interesting locations in it.
func mountEnv(t *testing.T) Env {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "home")
	for _, d := range []string{
		".ssh", ".config", ".local/bin", ".local/share/agent-sandbox", ".local/share/containers",
		"src/proj/.git", "data/kube", "bin",
	} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(base, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{".ssh/id_ed25519", ".bashrc", "data/kube/kind.yaml"} {
		writeFile(t, filepath.Join(home, f), "x")
	}
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(home, "data", "innocent")); err != nil {
		t.Fatal(err)
	}
	return Env{
		Home:        home,
		ConfigHome:  filepath.Join(home, ".config"),
		DataHome:    filepath.Join(home, ".local", "share"),
		XDGRuntime:  filepath.Join(base, "run"),
		DataDir:     filepath.Join(home, ".local", "share", "agent-sandbox"),
		ProjectRoot: filepath.Join(home, "src", "proj"),
		PathDirs:    []string{filepath.Join(home, "bin"), "relative/ignored"},
	}
}

func TestResolveMountAccepts(t *testing.T) {
	env := mountEnv(t)
	tests := []struct {
		in, want Mount
	}{
		{
			Mount{Src: "~/data/kube/kind.yaml", Dst: "~/.kube/config", RO: true},
			Mount{Src: env.Home + "/data/kube/kind.yaml", Dst: env.Home + "/.kube/config", RO: true},
		},
		{Mount{Src: "~/data", Dst: "/data"}, Mount{Src: env.Home + "/data", Dst: "/data"}},
		{Mount{Src: "~/.bashrc", Dst: "/x", RO: true}, Mount{Src: env.Home + "/.bashrc", Dst: "/x", RO: true}},
		{Mount{Src: "~/bin", Dst: "/b", RO: true}, Mount{Src: env.Home + "/bin", Dst: "/b", RO: true}},
	}
	for _, tt := range tests {
		got, err := resolveMount(tt.in, env)
		if err != nil {
			t.Errorf("resolveMount(%+v): %v", tt.in, err)
			continue
		}
		if got != tt.want {
			t.Errorf("resolveMount(%+v) = %+v, want %+v", tt.in, got, tt.want)
		}
	}
}

func TestResolveMountRefuses(t *testing.T) {
	env := mountEnv(t)
	tests := []struct {
		name string
		m    Mount
		want string
	}{
		{"root", Mount{Src: "/", Dst: "/r", RO: true}, "not allowed"},
		{"home", Mount{Src: "~", Dst: "/h", RO: true}, "not allowed"},
		{"etc", Mount{Src: "/etc", Dst: "/e", RO: true}, "protected"},
		{"ssh key", Mount{Src: "~/.ssh/id_ed25519", Dst: "/k", RO: true}, "protected"},
		{"symlink into ssh", Mount{Src: "~/data/innocent", Dst: "/k", RO: true}, "protected"},
		{"config", Mount{Src: "~/.config", Dst: "/c", RO: true}, "protected"},
		{"runtime dir", Mount{Src: env.XDGRuntime, Dst: "/r", RO: true}, "protected"},
		{"podman storage", Mount{Src: "~/.local/share/containers", Dst: "/s", RO: true}, "protected"},
		{"data dir", Mount{Src: "~/.local/share/agent-sandbox", Dst: "/d", RO: true}, "protected"},
		{"project ancestor", Mount{Src: "~/src", Dst: "/s"}, "overlaps"},
		{"inside project", Mount{Src: "~/src/proj/.git", Dst: "/g"}, "overlaps"},
		{"rw dotfile", Mount{Src: "~/.bashrc", Dst: "/x"}, "dot"},
		{"rw inside dot-dir", Mount{Src: "~/.local/bin", Dst: "/x"}, "dot"},
		{"rw PATH dir", Mount{Src: "~/bin", Dst: "/x"}, "$PATH"},
		{"missing src", Mount{Src: "~/nope", Dst: "/x", RO: true}, "no such file"},
		{"tilde user", Mount{Src: "~root/x", Dst: "/x", RO: true}, "only ~"},
		{"relative src", Mount{Src: "data", Dst: "/x", RO: true}, "absolute"},
		{"colon", Mount{Src: "~/da:ta", Dst: "/x", RO: true}, "not allowed in mount paths"},
		{"comma dst", Mount{Src: "~/data", Dst: "/x,ro", RO: true}, "not allowed in mount paths"},
		{"empty", Mount{Dst: "/x"}, "required"},
		{"dst in project", Mount{Src: "~/data", Dst: "~/src/proj/.git", RO: true}, "shadow"},
		{"dst home", Mount{Src: "~/data", Dst: "~", RO: true}, "home volume"},
		{"dst in data dir", Mount{Src: "~/data", Dst: "~/.local/share/agent-sandbox/worktrees/x", RO: true}, "data dir"},
		{"dst root", Mount{Src: "~/data", Dst: "/", RO: true}, "home volume"},
		{"dst relative", Mount{Src: "~/data", Dst: "x", RO: true}, "absolute"},
		{"dst cache", Mount{Src: "~/data", Dst: "/cache/go", RO: true}, "reserved"},
		{"dst binary", Mount{Src: "~/data", Dst: "/usr/local/bin/agent-sandbox", RO: true}, "reserved"},
		{"dst parent of ready dir", Mount{Src: "~/data", Dst: "/run", RO: true}, "reserved"},
		{"dst parent of binary", Mount{Src: "~/data", Dst: "/usr/local/bin", RO: true}, "reserved"},
		{"dst grandparent of binary", Mount{Src: "~/data", Dst: "/usr", RO: true}, "reserved"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveMount(tt.m, env)
			if err == nil {
				t.Fatalf("accepted: %+v", got)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestLoadResolvesMountsAndNamesFile(t *testing.T) {
	env := mountEnv(t)
	dir := t.TempDir()
	g := writeFile(t, filepath.Join(dir, "global.toml"), `mounts = [{ src = "~/data", dst = "/data", ro = true }]`)
	p := writeFile(t, filepath.Join(dir, "project.toml"), `mounts = [{ src = "~/data", dst = "/data", ro = true }]`)
	c, err := Load(g, p, env)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Mounts) != 1 || c.Mounts[0].Src != env.Home+"/data" {
		t.Errorf("mounts not resolved and deduplicated: %+v", c.Mounts)
	}

	writeFile(t, p, `mounts = [{ src = "~/.ssh", dst = "/k", ro = true }]`)
	_, err = Load(g, p, env)
	if err == nil || !strings.Contains(err.Error(), "project.toml: mounts[0]") {
		t.Errorf("want error naming project.toml and mounts[0], got %v", err)
	}
}

func TestMountSourceDarwinPaths(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-specific refused sources")
	}
	env := mountEnv(t)
	lib := filepath.Join(env.Home, "Library", "Keychains")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{lib, "/Volumes", os.TempDir()} {
		if _, err := resolveMount(Mount{Src: src, Dst: "/x", RO: true}, env); err == nil {
			t.Errorf("mount source %s accepted", src)
		}
	}
}

// Apple container shares whole directories, so a read-write file mount
// shares the file's folder with the VM: on macOS that folder must pass as a
// read-write directory mount itself and contain nothing protected.
func TestReadWriteFileMountFolderDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Apple container shares the folder of a read-write file mount")
	}
	env := mountEnv(t)
	notes := filepath.Join(env.Home, "notes")
	if err := os.MkdirAll(notes, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(notes, "todo.txt"), "x")
	writeFile(t, filepath.Join(env.Home, "todo.txt"), "x")
	base := filepath.Dir(env.Home)
	writeFile(t, filepath.Join(base, "top.txt"), "x")

	if _, err := resolveMount(Mount{Src: "~/notes/todo.txt", Dst: "/w/todo.txt"}, env); err != nil {
		t.Errorf("file in a folder of its own: %v", err)
	}
	if _, err := resolveMount(Mount{Src: "~/todo.txt", Dst: "/w/todo.txt", RO: true}, env); err != nil {
		t.Errorf("read-only file in $HOME (a staged copy, nothing shared): %v", err)
	}
	for _, src := range []string{
		"~/todo.txt",                   // the folder is $HOME
		filepath.Join(base, "top.txt"), // the folder contains $HOME, the runtime dir, the project
		"~/data/kube/kind.yaml",        // allowed; checked below as a control
	} {
		_, err := resolveMount(Mount{Src: src, Dst: "/w/f"}, env)
		if src == "~/data/kube/kind.yaml" {
			if err != nil {
				t.Errorf("%s: %v", src, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "folder") {
			t.Errorf("%s: %v, want a refusal naming the shared folder", src, err)
		}
	}
}

// Worktrees on a project's volume (spec 5.3) are as protected as the data
// dir: no mount source may overlap the volume's worktree folder, whether or
// not it exists yet, and no mount may shadow a worktree in the guest.
func TestMountsKeepOffVolumeWorktrees(t *testing.T) {
	env := mountEnv(t)
	vol := filepath.Join(filepath.Dir(env.Home), "vol")
	for _, d := range []string{"other", ".agent-sandbox-worktrees/p-1/feat"} {
		if err := os.MkdirAll(filepath.Join(vol, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env.MountPoint = func(p string) (string, error) {
		if p == vol || strings.HasPrefix(p, vol+"/") {
			return vol, nil
		}
		return "/", nil
	}
	if _, err := resolveMount(Mount{Src: filepath.Join(vol, "other"), Dst: "/o"}, env); err != nil {
		t.Fatalf("a folder next to the worktrees: %v", err)
	}
	for _, m := range []Mount{
		{Src: vol, Dst: "/v", RO: true},
		{Src: filepath.Join(vol, ".agent-sandbox-worktrees", "p-1", "feat"), Dst: "/w"},
		{Src: filepath.Join(vol, "other"), Dst: "/Volumes/x/.agent-sandbox-worktrees/p-1/feat", RO: true},
	} {
		_, err := resolveMount(m, env)
		if err == nil || !strings.Contains(err.Error(), "worktree") {
			t.Errorf("resolveMount(%+v) = %v, want a worktree refusal", m, err)
		}
	}
}

// The Apple container guest keeps its binary, staged files and shared
// directories under these paths; a mount on, under or above one would shadow
// or replace them (spec 12).
func TestReservedDstsOnDarwin(t *testing.T) {
	for _, r := range AppleReservedDsts() {
		for _, dst := range []string{r, r + "/0", filepath.Dir(r)} {
			if err := checkReserved("darwin", dst); err == nil {
				t.Errorf("darwin: dst %s accepted, %s is reserved", dst, r)
			}
		}
	}
	// Linux has no such paths.
	if err := checkReserved("linux", "/opt/agent-sandbox/bin"); err != nil {
		t.Errorf("linux: %v", err)
	}
}
