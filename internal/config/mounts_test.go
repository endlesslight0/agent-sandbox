package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// testTempRoot returns a temporary root outside $TMPDIR on macOS, so test
// home and mount directories are not themselves protected by the $TMPDIR
// subtree rule. Linux uses t.TempDir as before.
func testTempRoot(t *testing.T) string {
	t.Helper()
	var dir string
	var err error
	if runtime.GOOS == "darwin" {
		dir, err = os.MkdirTemp("/private/tmp", "asb-config-test-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	} else {
		dir = t.TempDir()
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// mountEnv builds a fake home with the interesting locations in it.
func mountEnv(t *testing.T) Env {
	t.Helper()
	base := testTempRoot(t)
	home := filepath.Join(base, "home")
	for _, d := range []string{
		".ssh", ".config", ".local/bin", ".local/share/agent-sandbox", ".local/share/containers",
		"src/proj/.git", "data/kube", "bin", "notes/.hidden", "src/other/.aws",
	} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(base, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{".ssh/id_ed25519", ".bashrc", "data/kube/kind.yaml", "notes/.hidden/todo.txt", "notes/.env", "src/other/.aws/credentials"} {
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
		// Read-only mounts inside nested dot-directories stay allowed.
		{Mount{Src: "~/notes/.hidden/todo.txt", Dst: "/t", RO: true}, Mount{Src: env.Home + "/notes/.hidden/todo.txt", Dst: "/t", RO: true}},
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

// A mount source that contains a protected path exposes that subtree even
// when it is not inside it itself (for example an ancestor of $HOME or
// $XDG_RUNTIME_DIR).
func TestResolveMountRefusesProtectedAncestors(t *testing.T) {
	base := testTempRoot(t)
	parent := filepath.Join(base, "parent")
	home := filepath.Join(parent, "home")
	for _, d := range []string{".ssh", ".config", ".local/share/containers", "src/proj"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(home, ".ssh", "id"), "x")
	runtimeParent := filepath.Join(base, "run-parent")
	xdg := filepath.Join(runtimeParent, "xdg")
	if err := os.MkdirAll(xdg, 0o700); err != nil {
		t.Fatal(err)
	}
	env := Env{
		Home:        home,
		ConfigHome:  filepath.Join(home, ".config"),
		DataHome:    filepath.Join(home, ".local", "share"),
		XDGRuntime:  xdg,
		DataDir:     filepath.Join(home, ".local", "share", "agent-sandbox"),
		ProjectRoot: filepath.Join(home, "src", "proj"),
	}
	for _, tc := range []struct {
		name string
		src  string
		env  Env
		want string
	}{
		{"parent of home", parent, env, "protected"},
		{"parent of runtime dir", runtimeParent, env, "protected"},
		{"parent of data dir", filepath.Dir(env.DataDir), env, "protected"},
		{"parent of container storage", filepath.Join(home, ".local", "share"), env, "protected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := resolveMount(Mount{Src: tc.src, Dst: "/x", RO: true}, tc.env)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("resolveMount(%s) = %v, want %q", tc.src, err, tc.want)
			}
		})
	}
	if err := checkShare(parent, env); err == nil || !strings.Contains(err.Error(), "contains") {
		t.Errorf("checkShare(%s) = %v, want containment refusal", parent, err)
	}
}

// Outside macOS '=' stays valid in mount paths; only Apple container's
// --mount syntax cannot express it.
func TestEqualsMountPathAllowedOutsideDarwin(t *testing.T) {
	if hostOS() == "darwin" {
		t.Skip("macOS refuses '=' in mount paths")
	}
	env := mountEnv(t)
	src := filepath.Join(env.Home, "data", "a=b")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveMount(Mount{Src: src, Dst: "/x=a", RO: true}, env)
	if err != nil {
		t.Fatalf("Linux mount with '=' refused: %v", err)
	}
	if got.Src != src || got.Dst != "/x=a" {
		t.Errorf("resolveMount = %+v", got)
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
		{"dst var run alias", Mount{Src: "~/data", Dst: "/var/run/asb", RO: true}, "reserved"},
		{"dst var run parent", Mount{Src: "~/data", Dst: "/var/run", RO: true}, "reserved"},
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

// The read-write dot rule for mounts covers every dot component below
// $HOME, not only the first (stricter than earlier releases; README, spec 3.1).
func TestResolveMountRefusesNestedDotDirectoryDirs(t *testing.T) {
	env := mountEnv(t)
	for _, src := range []string{
		"~/notes/.hidden", "~/src/other/.aws",
		"~/notes/.hidden/todo.txt", "~/src/other/.aws/credentials",
	} {
		if _, err := resolveMount(Mount{Src: src, Dst: "/x"}, env); err == nil || !strings.Contains(err.Error(), "dot") {
			t.Errorf("rw %s: %v, want the dot refusal", src, err)
		}
	}
}

// A read-write file's shared folder (Apple container) must not be a
// dot-directory at any depth below $HOME: the VM sees the whole folder,
// siblings included, not just the file the user named.
func TestCheckShareRefusesNestedDotDirectories(t *testing.T) {
	env := mountEnv(t)
	for _, dir := range []string{
		filepath.Join(env.Home, "notes", ".hidden"),
		filepath.Join(env.Home, "src", "other", ".aws"),
	} {
		if err := CheckShare(dir, env); err == nil || !strings.Contains(err.Error(), "dot") {
			t.Errorf("CheckShare(%s) = %v, want a dot-directory refusal", dir, err)
		}
	}
	if err := CheckShare(filepath.Join(env.Home, "notes"), env); err != nil {
		t.Errorf("CheckShare(~/notes) = %v, want accepted (it passes as a read-write directory mount)", err)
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
	for _, src := range []string{lib, "/Volumes", os.TempDir(), "/private", "/System", "/System/Volumes", "/System/Volumes/Data", filepath.Dir(os.TempDir())} {
		if _, err := resolveMount(Mount{Src: src, Dst: "/x", RO: true}, env); err == nil {
			t.Errorf("mount source %s accepted", src)
		}
	}
	// A parent of $TMPDIR is an ancestor of a protected path too.
	if _, err := resolveMount(Mount{Src: filepath.Dir(os.TempDir()), Dst: "/x", RO: true}, env); err == nil {
		t.Error("parent of $TMPDIR accepted")
	}
	// The whole $TMPDIR subtree is protected even when XDG_RUNTIME_DIR
	// points elsewhere.
	sub, err := os.MkdirTemp(os.TempDir(), "asb-tmp-sub-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sub) })
	if _, err := resolveMount(Mount{Src: sub, Dst: "/x", RO: true}, env); err == nil {
		t.Errorf("mount source under $TMPDIR accepted: %s", sub)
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
	// /var/run is a symlink to /run in the guest images, so it is the same
	// reserved namespace.
	for _, dst := range []string{"/var/run/asb", "/var/run/asb/ready"} {
		if err := checkReserved("linux", dst); err == nil {
			t.Errorf("linux: dst %s accepted, /var/run aliases /run", dst)
		}
	}
	for _, dst := range []string{"/var/run/asb", "/var/run/asb/ready", "/var/run/asb-files/0", "/var/run/asb-shares/0"} {
		if err := checkReserved("darwin", dst); err == nil {
			t.Errorf("darwin: dst %s accepted, /var/run aliases /run", dst)
		}
	}
	for _, goos := range []string{"linux", "darwin"} {
		if err := checkReserved(goos, "/var/run/other"); err != nil {
			t.Errorf("%s: unrelated /var/run path refused: %v", goos, err)
		}
	}
}

func TestResolveMountRejectsResolvedColonComma(t *testing.T) {
	base := testTempRoot(t)
	home := filepath.Join(base, "home")
	for _, d := range []string{"data", filepath.Join("weird:dir,ro")} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(home, "weird:dir,ro", "f")
	writeFile(t, target, "x")
	link := filepath.Join(home, "data", "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	env := Env{Home: home, ConfigHome: filepath.Join(home, ".config"), DataHome: filepath.Join(home, ".local", "share"), XDGRuntime: filepath.Join(base, "run"), DataDir: filepath.Join(home, ".local", "share", "agent-sandbox"), ProjectRoot: filepath.Join(home, "src", "proj")}
	if _, err := resolveMount(Mount{Src: "~/data/link", Dst: "/x", RO: true}, env); err == nil || !strings.Contains(err.Error(), "not allowed in mount paths") {
		t.Errorf("resolved src with ':'/',' = %v, want refusal", err)
	}

	// A destination expanded from ~ contains the comma of a hostile HOME.
	home2 := filepath.Join(base, "ho,me")
	if err := os.MkdirAll(home2, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(base, "plain-src")
	writeFile(t, src, "x")
	env2 := Env{Home: home2, ConfigHome: filepath.Join(home2, ".config"), DataHome: filepath.Join(home2, ".local", "share"), XDGRuntime: filepath.Join(base, "run2"), DataDir: filepath.Join(home2, ".local", "share", "agent-sandbox"), ProjectRoot: filepath.Join(home2, "src", "proj")}
	if _, err := resolveMount(Mount{Src: src, Dst: "~/dst", RO: true}, env2); err == nil || !strings.Contains(err.Error(), "not allowed in mount paths") {
		t.Errorf("expanded dst with ',' = %v, want refusal", err)
	}
}

func TestCheckDstResolvesSymlinkedEnvPaths(t *testing.T) {
	env := mountEnv(t)
	base := filepath.Dir(env.Home)
	src := filepath.Join(env.Home, "data", "kube", "kind.yaml")
	link := func(target, name string) string {
		p := filepath.Join(base, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Project root through a symlink: the resolved spelling must still be
	// refused as shadowing the project.
	env.ProjectRoot = link(env.ProjectRoot, "project-link")
	if _, err := resolveMount(Mount{Src: src, Dst: filepath.Join(filepath.Join(env.Home, "src", "proj"), "shadow"), RO: true}, env); err == nil || !strings.Contains(err.Error(), "shadow") {
		t.Errorf("symlinked ProjectRoot dst = %v, want shadow refusal", err)
	}
	// Data dir through a symlink.
	env.DataDir = link(env.DataDir, "data-link")
	if _, err := resolveMount(Mount{Src: src, Dst: filepath.Join(filepath.Join(env.Home, ".local", "share", "agent-sandbox"), "shadow"), RO: true}, env); err == nil || !strings.Contains(err.Error(), "data dir") {
		t.Errorf("symlinked DataDir dst = %v, want data dir refusal", err)
	}
	// Home through a symlink: both the literal spelling and ~ expansion
	// must still be refused as the home volume.
	env.Home = link(env.Home, "home-link")
	if _, err := resolveMount(Mount{Src: src, Dst: filepath.Join(filepath.Join(base, "home")), RO: true}, env); err == nil || !strings.Contains(err.Error(), "home volume") {
		t.Errorf("symlinked HOME dst = %v, want home volume refusal", err)
	}
	if _, err := resolveMount(Mount{Src: src, Dst: "~", RO: true}, env); err == nil || !strings.Contains(err.Error(), "home volume") {
		t.Errorf("symlinked HOME ~ dst = %v, want home volume refusal", err)
	}
	if _, err := resolveMount(Mount{Src: src, Dst: env.Home, RO: true}, env); err == nil || !strings.Contains(err.Error(), "home volume") {
		t.Errorf("raw symlink HOME dst = %v, want home volume refusal", err)
	}
}

// The guest gets the raw destination spelling and its filesystem is
// case-sensitive: host case canonicalization must not hide a reserved path.
func TestCheckDstReservedUsesRawSpelling(t *testing.T) {
	// With a host directory /opt/Agent-Sandbox, Canonical rewrites
	// /opt/agent-sandbox/bin, but the guest still mounts the raw spelling.
	if err := checkDstReserved("darwin", "/opt/agent-sandbox/bin", "/opt/Agent-Sandbox/bin"); err == nil {
		t.Error("raw reserved spelling accepted after canonicalization hid it")
	}
	if err := checkDstReserved("darwin", "/data/x", "/data/x"); err != nil {
		t.Errorf("unreserved destination refused: %v", err)
	}
}

// A /.vol/<fsid>/<inode> path aliases another file invisibly to every
// path-based check, so it is refused as a mount source on macOS (confirmed
// on a Mac: /.vol/<dev>/<ino> of $HOME lists its .ssh).
func TestCheckSrcRefusesVolAlias(t *testing.T) {
	if hostOS() != "darwin" {
		t.Skip("synthetic /.vol paths are macOS only")
	}
	for _, src := range []string{"/.vol", "/.vol/", "/.vol/16777230/66173"} {
		if err := checkSrc(src, true, mountEnv(t)); err == nil || !strings.Contains(err.Error(), "/.vol") {
			t.Errorf("checkSrc(%s) = %v, want the alias refusal", src, err)
		}
	}
	link := filepath.Join(t.TempDir(), "vol")
	if err := os.Symlink("/.vol", link); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSrc(real, true, mountEnv(t)); err == nil || !strings.Contains(err.Error(), "/.vol") {
		t.Errorf("checkSrc(symlink to /.vol) = %v, want the alias refusal", err)
	}
}
