package project

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func tempReal(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func mkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestFindRoot(t *testing.T) {
	base := tempReal(t)

	dirRepo := filepath.Join(base, "dirrepo")
	mkdir(t, filepath.Join(dirRepo, ".git"))
	mkdir(t, filepath.Join(dirRepo, "pkg", "x"))

	fileRepo := filepath.Join(base, "filerepo")
	mkdir(t, filepath.Join(fileRepo, "sub"))
	if err := os.WriteFile(filepath.Join(fileRepo, ".git"), []byte("gitdir: /elsewhere\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	nested := filepath.Join(dirRepo, "pkg", "inner")
	mkdir(t, filepath.Join(nested, ".git"))

	plain := filepath.Join(base, "plain", "deep")
	mkdir(t, plain)

	tests := []struct {
		start, root string
		hasGit      bool
	}{
		{filepath.Join(dirRepo, "pkg", "x"), dirRepo, true},
		{dirRepo, dirRepo, true},
		{filepath.Join(fileRepo, "sub"), fileRepo, true},
		{nested, nested, true},
		{plain, plain, false},
	}
	for _, tt := range tests {
		root, hasGit := FindRoot(tt.start)
		if root != tt.root || hasGit != tt.hasGit {
			t.Errorf("FindRoot(%q) = %q, %v; want %q, %v", tt.start, root, hasGit, tt.root, tt.hasGit)
		}
	}
}

func TestComputeID(t *testing.T) {
	id := ComputeID("/home/u/src/My_Project.v2")
	if !regexp.MustCompile(`^my-project-v2-[0-9a-f]{8}$`).MatchString(id) {
		t.Errorf("ComputeID = %q", id)
	}
	if id != ComputeID("/home/u/src/My_Project.v2") {
		t.Error("ComputeID must be deterministic")
	}
	if ComputeID("/a/proj") == ComputeID("/b/proj") {
		t.Error("two checkouts with the same basename must get different IDs")
	}
	if got := ComputeID("/"); !strings.HasPrefix(got, "project-") {
		t.Errorf("ComputeID(/) = %q, want project- prefix", got)
	}
	long := ComputeID("/" + strings.Repeat("a", 100))
	if len(long) != 40+1+8 {
		t.Errorf("long basename not truncated: %q", long)
	}
}

func TestValidateName(t *testing.T) {
	for _, ok := range []string{"default", "a", "feature-1", strings.Repeat("a", 31)} {
		if err := ValidateName(ok); err != nil {
			t.Errorf("ValidateName(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-x", "Upper", "a_b", "a.b", "a/b", strings.Repeat("a", 32)} {
		if err := ValidateName(bad); err == nil {
			t.Errorf("ValidateName(%q) accepted", bad)
		}
	}
}

func TestNames(t *testing.T) {
	if got := ContainerName("proj-1a2b3c4d", "default"); got != "asb-proj-1a2b3c4d-default" {
		t.Errorf("ContainerName = %q", got)
	}
	if got := Hostname("/src/My Proj"); got != "asb-my-proj" {
		t.Errorf("Hostname = %q", got)
	}
	if got := Hostname("/" + strings.Repeat("x", 100)); len(got) > 63 {
		t.Errorf("Hostname too long: %d", len(got))
	}
}

func TestMapWorkdir(t *testing.T) {
	tests := []struct{ cwd, root, mounted, want string }{
		{"/r/pkg/tasks", "/r", "/r", "/r/pkg/tasks"},
		{"/r", "/r", "/r", "/r"},
		{"/r/pkg", "/r", "/w", "/w/pkg"},
		{"/other", "/r", "/w", "/w"},
	}
	for _, tt := range tests {
		if got := MapWorkdir(tt.cwd, tt.root, tt.mounted); got != tt.want {
			t.Errorf("MapWorkdir(%q, %q, %q) = %q, want %q", tt.cwd, tt.root, tt.mounted, got, tt.want)
		}
	}
}

func TestCheckRoot(t *testing.T) {
	// Paths are built under a real temporary directory instead of /home/u so
	// the test also runs on macOS, where /home is a firmlink and fspath.Real
	// resolves it to /System/Volumes/Data/home.
	base := tempReal(t)
	home := filepath.Join(base, "home")
	cfg := filepath.Join(home, ".config", "agent-sandbox")
	ssh := filepath.Join(home, ".ssh")
	mkdir(t, cfg)
	mkdir(t, ssh)
	mkdir(t, filepath.Join(home, ".config", "nvim"))
	protected := []string{cfg, ssh}
	ok := []string{
		filepath.Join(home, "src", "proj"),
		filepath.Join(base, "elsewhere", "proj"),
	}
	for _, root := range ok {
		if err := CheckRoot(root, home, protected); err != nil {
			t.Errorf("CheckRoot(%q) = %v", root, err)
		}
	}
	bad := []string{
		home,                           // $HOME
		base,                           // above $HOME
		"/",                            // above everything
		filepath.Join(home, ".config"), // contains agent-sandbox config
		filepath.Join(cfg, "base"),     // inside it
		filepath.Join(ssh, "repo"),     // inside ~/.ssh
		filepath.Join(home, "src/a:b"), // podman -v syntax
		filepath.Join(home, "src/a,b"), // podman -v syntax
	}
	for _, root := range bad {
		if err := CheckRoot(root, home, protected); err == nil {
			t.Errorf("CheckRoot(%q) accepted", root)
		}
	}
}

func TestCheckMountChars(t *testing.T) {
	base := tempReal(t)
	for _, p := range []string{filepath.Join(base, "a:b"), filepath.Join(base, "a,b")} {
		if err := CheckMountChars(p); err == nil || !strings.Contains(err.Error(), "':'") || !strings.Contains(err.Error(), "','") {
			t.Errorf("CheckMountChars(%q) = %v, want ':' and ',' refusal", p, err)
		}
	}
	if err := CheckMountChars(filepath.Join(base, "ok")); err != nil {
		t.Errorf("CheckMountChars(ok) = %v", err)
	}
	eq := filepath.Join(base, "a=b")
	if err := checkMountChars(eq, "darwin"); err == nil || !strings.Contains(err.Error(), "'='") {
		t.Errorf("darwin checkMountChars(%q) = %v, want '=' refusal", eq, err)
	}
	if err := checkMountChars(eq, "linux"); err != nil {
		t.Errorf("linux checkMountChars(%q) = %v", eq, err)
	}
}

// The mount-syntax check follows the host platform: '=' is refused only for
// macOS.
func TestCheckRootEqualsFollowsHostOS(t *testing.T) {
	base := tempReal(t)
	home := filepath.Join(base, "home")
	mkdir(t, home)
	root := filepath.Join(home, "src", "a=b")
	mkdir(t, root)
	if err := checkRoot(root, home, nil, "darwin"); err == nil || !strings.Contains(err.Error(), "'='") {
		t.Errorf("darwin: CheckRoot(%q) = %v, want the '=' refusal", root, err)
	}
	if err := checkRoot(root, home, nil, "linux"); err != nil {
		t.Errorf("linux: CheckRoot(%q) = %v, want accepted", root, err)
	}
}
