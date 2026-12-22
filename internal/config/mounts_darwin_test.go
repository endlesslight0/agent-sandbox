//go:build darwin

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/hostfs"
)

// darwinAliasEnv builds a temp home with protected paths and a project on
// the default APFS volume so case-swapped and firmlink spellings can be
// tested against the real filesystem.
func darwinAliasEnv(t *testing.T) Env {
	t.Helper()
	base := testTempRoot(t)
	parent := filepath.Join(base, "Parent")
	home := filepath.Join(parent, "Home")
	for _, d := range []string{
		"Library/Keychains", ".ssh", ".config", ".local/share/Agent-Sandbox",
		"Src/Proj/.git", "Notes",
	} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(parent, "Run"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{
		"Library/Keychains/key", ".ssh/id", ".config/config.toml",
		".local/share/Agent-Sandbox/state", "Src/Proj/file.txt", "Notes/todo.txt",
	} {
		if err := os.WriteFile(filepath.Join(home, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(parent, "todo.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Env{
		Home:        home,
		ConfigHome:  filepath.Join(home, ".config"),
		DataHome:    filepath.Join(home, ".local", "share"),
		XDGRuntime:  filepath.Join(parent, "Run"),
		DataDir:     filepath.Join(home, ".local", "share", "Agent-Sandbox"),
		ProjectRoot: filepath.Join(home, "Src", "Proj"),
	}
}

// caseAlias returns path with the temp home's basename and path relative to
// it lowercased. It only exists as a path when the volume is case-insensitive.
func caseAlias(home, path string) string {
	aliasHome := filepath.Join(filepath.Dir(home), strings.ToLower(filepath.Base(home)))
	rel, err := filepath.Rel(home, path)
	if err != nil {
		return path
	}
	return filepath.Join(aliasHome, strings.ToLower(rel))
}

func basenameAlias(path string) string {
	return filepath.Join(filepath.Dir(path), strings.ToLower(filepath.Base(path)))
}

// dataVolumeAlias returns the /System/Volumes/Data spelling of path when the
// firmlink exists and resolves to the same file.
func dataVolumeAlias(path string) (string, bool) {
	if _, err := os.Stat("/System/Volumes/Data"); err != nil {
		return "", false
	}
	alias := "/System/Volumes/Data" + path
	a, errA := os.Stat(path)
	b, errB := os.Stat(alias)
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		return "", false
	}
	return alias, true
}

func TestDarwinMountAliasesRefused(t *testing.T) {
	env := darwinAliasEnv(t)
	if cs, err := hostfs.CaseSensitive(env.Home); err != nil {
		t.Fatal(err)
	} else if cs {
		t.Skip("home is on a case-sensitive volume")
	}
	cases := []struct {
		name    string
		path    string
		wantErr string
	}{
		{"protected library case", filepath.Join(env.Home, "Library", "Keychains", "key"), "protected"},
		{"home case", env.Home, "not allowed"},
		{"config dir case", filepath.Join(env.ConfigHome, "config.toml"), "protected"},
		{"data dir case", filepath.Join(env.DataDir, "state"), "protected"},
		{"runtime dir case", basenameAlias(env.XDGRuntime), "protected"},
		{"project overlap case", filepath.Join(env.ProjectRoot, "file.txt"), "overlaps"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := caseAlias(env.Home, c.path)
			if c.name == "runtime dir case" {
				src = basenameAlias(env.XDGRuntime)
			}
			if _, err := os.Stat(src); err != nil {
				t.Fatalf("case alias %s does not exist on this volume: %v", src, err)
			}
			if _, err := resolveMount(Mount{Src: src, Dst: "/x", RO: true}, env); err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("resolveMount(%s) = %v, want %q", src, err, c.wantErr)
			}
		})
	}
	for _, c := range cases {
		t.Run("firmlink "+c.name, func(t *testing.T) {
			path := c.path
			if c.name == "runtime dir case" {
				path = env.XDGRuntime
			}
			src, ok := dataVolumeAlias(path)
			if !ok {
				t.Skip("/System/Volumes/Data alias not available for this path")
			}
			if _, err := resolveMount(Mount{Src: src, Dst: "/x", RO: true}, env); err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("resolveMount(%s) = %v, want %q", src, err, c.wantErr)
			}
		})
	}

	// Destinations under another spelling must not shadow the project or data
	// dir or replace the home volume.
	notes := filepath.Join(env.Home, "Notes", "todo.txt")
	dstCases := []struct {
		name    string
		dst     string
		wantErr string
	}{
		{"home alias", caseAlias(env.Home, env.Home), "home volume"},
		{"project alias", caseAlias(env.Home, env.ProjectRoot) + "/shadow", "shadow"},
		{"data dir alias", caseAlias(env.Home, env.DataDir) + "/shadow", "data dir"},
	}
	for _, c := range dstCases {
		t.Run("dst "+c.name, func(t *testing.T) {
			if _, err := resolveMount(Mount{Src: notes, Dst: c.dst, RO: true}, env); err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("dst %s: %v, want %q", c.dst, err, c.wantErr)
			}
		})
	}
	if alias, ok := dataVolumeAlias(env.Home); ok {
		if _, err := resolveMount(Mount{Src: notes, Dst: alias, RO: true}, env); err == nil || !strings.Contains(err.Error(), "home volume") {
			t.Errorf("firmlink home dst: %v", err)
		}
	}

	// Legitimate mounts still work under another spelling and resolve to the
	// real path.
	got, err := resolveMount(Mount{Src: caseAlias(env.Home, notes), Dst: "/x", RO: true}, env)
	if err != nil {
		t.Errorf("legitimate mount under case alias: %v", err)
	} else if got.Src != notes {
		t.Errorf("resolved src = %q, want %q", got.Src, notes)
	}

	// The guest destination is not host-canonicalized: a case variant that
	// happens to match a host directory must stay as configured.
	dst := filepath.Join(env.Home, "notes", "config")
	got, err = resolveMount(Mount{Src: notes, Dst: dst, RO: true}, env)
	if err != nil {
		t.Errorf("mount with case-variant guest dst: %v", err)
	} else if got.Dst != dst {
		t.Errorf("resolved dst = %q, want clean expanded %q", got.Dst, dst)
	}
}

// On macOS both source and destination '=' are refused during config
// validation because Apple container's --mount syntax cannot express them.
func TestDarwinResolveMountRefusesEquals(t *testing.T) {
	env := mountEnv(t)
	srcWithEq := filepath.Join(env.Home, "data", "a=b")
	if err := os.MkdirAll(srcWithEq, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveMount(Mount{Src: srcWithEq, Dst: "/x", RO: true}, env); err == nil ||
		!strings.Contains(err.Error(), "'='") || !strings.Contains(err.Error(), "not allowed in mount paths") {
		t.Errorf("source with '=' = %v, want clear macOS refusal", err)
	}
	src := filepath.Join(env.Home, "data")
	if _, err := resolveMount(Mount{Src: src, Dst: "/x=a", RO: true}, env); err == nil ||
		!strings.Contains(err.Error(), "'='") || !strings.Contains(err.Error(), "not allowed in mount paths") {
		t.Errorf("destination with '=' = %v, want clear macOS refusal", err)
	}
}
