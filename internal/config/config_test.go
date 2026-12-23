package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func load(t *testing.T, global, project string) (Config, error) {
	t.Helper()
	dir := t.TempDir()
	g, p := filepath.Join(dir, "global.toml"), filepath.Join(dir, "project.toml")
	if global != "" {
		writeFile(t, g, global)
	}
	if project != "" {
		writeFile(t, p, project)
	}
	return Load(g, p, Env{})
}

func TestLoadMissingFilesGiveDefaults(t *testing.T) {
	c, err := load(t, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(Defaults(), c); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestLoadMerge(t *testing.T) {
	global := `
base = "alpine:3"
command = ["claude"]
network = "open"
allow_cidrs = ["10.0.0.1", "192.168.1.0/24"]
caches = ["go"]
env = { A = "global", B = "global" }
resources = { memory = "4g", cpus = 2 }
strict = true
git_user_name = "Agent"
`
	project := `
base = "debian:12"
command = ["opencode", "--x"]
git = "worktree"
idle_timeout = "30m"
allow_cidrs = ["10.0.0.1", "10.0.0.2"]
caches = ["go", "npm"]
env = { B = "project", C = "project" }
resources = { cpus = 3 }
strict = false
`
	c, err := load(t, global, project)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Base:        "debian:12",
		Command:     []string{"opencode", "--x"},
		Network:     "open",
		AllowCIDRs:  []string{"10.0.0.1", "192.168.1.0/24", "10.0.0.2"},
		Git:         "worktree",
		IdleTimeout: 30 * time.Minute,
		Env:         map[string]string{"A": "global", "B": "project", "C": "project"},
		Caches:      []string{"go", "npm"},
		Resources:   Resources{Memory: "4g", CPUs: 3, PIDs: 4096},
		Strict:      false,
		GitUserName: "Agent",
	}
	if diff := cmp.Diff(want, c); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name, project string
		want          []string // substrings of the error
	}{
		{"unknown key", "netwrok = \"open\"", []string{"project.toml", "unknown key", "netwrok"}},
		{"unknown nested key", "[[mounts]]\nsrc = \"/x\"\ndst = \"/y\"\nmode = \"ro\"", []string{"mounts.mode"}},
		{"bad base", `base = "fedora:44"`, []string{"base", "fedora:44", "debian:12"}},
		{"bad network", `network = "wide"`, []string{"project.toml", "network", "wide"}},
		{"bad git", `git = "rw"`, []string{"git"}},
		{"bad cache", `caches = ["cargo"]`, []string{"caches", "cargo"}},
		{"bad cidr", `allow_cidrs = ["10.0.0.0/33"]`, []string{"allow_cidrs"}},
		{"bad domain", `allow_domains = ["Example.com"]`, []string{"allow_domains"}},
		{"zero idle", `idle_timeout = "0s"`, []string{"idle_timeout"}},
		{"bad duration", `idle_timeout = "ten"`, []string{"project.toml"}},
		{"empty command", `command = []`, []string{"command"}},
		{"readonly escape", `readonly = ["../x"]`, []string{"readonly"}},
		{"readonly abs", `readonly = ["/x"]`, []string{"readonly"}},
		{"worktree_copy escape", `worktree_copy = ["a/../../b"]`, []string{"worktree_copy"}},
		{"env reserved", `env = { HOME = "/tmp" }`, []string{"env", "HOME", "reserved"}},
		{"env git config", `env = { GIT_CONFIG_COUNT = "1" }`, []string{"GIT_CONFIG_COUNT"}},
		{"env cache var", `env = { GOCACHE = "/tmp" }`, []string{"GOCACHE"}},
		{"env bad name", `env = { "A-B" = "x" }`, []string{"A-B"}},
		{"bad memory", `resources = { memory = "lots" }`, []string{"resources.memory"}},
		{"bad cpus type", `resources = { cpus = "4" }`, []string{"cpus"}},
		{"bad pids", `resources = { pids = 0 }`, []string{"resources.pids"}},
		{"empty git user", `git_user_name = " "`, []string{"git_user_name"}},
		{"multiline git email", "git_user_email = \"a\\nb\"", []string{"git_user_email"}},
		{"bad profile", `profile = "Claude Code"`, []string{"profile", "invalid profile name"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := load(t, "", tt.project)
			if err == nil {
				t.Fatal("expected error")
			}
			for _, s := range tt.want {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("error %q does not contain %q", err, s)
				}
			}
		})
	}
}

func TestParseCIDR(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1":      "10.0.0.1/32",
		"10.0.0.7/24":   "10.0.0.0/24",
		"fd00::1":       "fd00::1/128",
		"2001:db8::/32": "2001:db8::/32",
	} {
		p, err := ParseCIDR(in)
		if err != nil || p.String() != want {
			t.Errorf("ParseCIDR(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
}

func TestCheckSecrets(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.env")
	if ok, err := CheckSecrets(missing); ok || err != nil {
		t.Errorf("missing file: %v, %v", ok, err)
	}
	p := writeFile(t, filepath.Join(dir, "secrets.env"), "A=b\n")
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckSecrets(p); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("0644 file: want chmod hint, got %v", err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := CheckSecrets(p); !ok || err != nil {
		t.Errorf("0600 file: %v, %v", ok, err)
	}
	if _, err := CheckSecrets(dir); err == nil {
		t.Error("directory accepted as secrets file")
	}
	link := filepath.Join(dir, "secrets-link.env")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if ok, err := CheckSecrets(link); ok || err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("symlink to 0600 file: %v, %v; want not a regular file", ok, err)
	}
	dangling := filepath.Join(dir, "dangling.env")
	if err := os.Symlink(filepath.Join(dir, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	if ok, err := CheckSecrets(dangling); ok || err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("dangling symlink: %v, %v; want not a regular file", ok, err)
	}
}

// Pass-through names and anti-telemetry defaults are emitted before config
// env and are intentionally not reserved, so config env may override them.
func TestConfigEnvAllowsPassThroughAndTelemetryDefaults(t *testing.T) {
	c, err := load(t, "", `env = { TERM = "xterm", COLORTERM = "truecolor", LANG = "C", ZELLIJ = "0", DISABLE_TELEMETRY = "0", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "0" }`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Env["TERM"] != "xterm" || c.Env["DISABLE_TELEMETRY"] != "0" {
		t.Errorf("config env = %+v", c.Env)
	}
}

func TestAllowDomainsWithDefaults(t *testing.T) {
	c := Config{AllowDomains: []string{"api.anthropic.com", "*.example.com"}}
	got := c.AllowDomainsWithDefaults()
	if got[0] != "api.anthropic.com" || got[len(got)-1] != "*.example.com" || len(got) != len(DefaultAllowDomains)+1 {
		t.Errorf("got %q", got)
	}
	for _, d := range DefaultAllowDomains {
		if !ValidDomain(d) {
			t.Errorf("default %q is not a valid allow_domains entry", d)
		}
	}
}

// The profile key: the project overrides the global value, and "" there
// disables a global profile.
func TestLoadProfile(t *testing.T) {
	for _, tt := range []struct{ global, project, want string }{
		{`profile = "claude"`, "", "claude"},
		{`profile = "claude"`, `profile = "opencode"`, "opencode"},
		{`profile = "claude"`, `profile = ""`, ""},
		{"", "", ""},
	} {
		c, err := load(t, tt.global, tt.project)
		if err != nil || c.Profile != tt.want {
			t.Errorf("global %q, project %q: %q, %v; want %q", tt.global, tt.project, c.Profile, err, tt.want)
		}
	}
}

// CheckEnvKey is the one rule for config env and profile keys.
func TestCheckEnvKey(t *testing.T) {
	for _, k := range []string{"A", "_x", "ANTHROPIC_API_KEY", "TERM", "DISABLE_TELEMETRY"} {
		if err := CheckEnvKey(k); err != nil {
			t.Errorf("CheckEnvKey(%q) = %v", k, err)
		}
	}
	for _, k := range []string{"", "1A", "A-B", "HOME", "PATH", "USER", "https_proxy", "NO_PROXY", "GIT_CONFIG_KEY_0", "npm_config_cache"} {
		if err := CheckEnvKey(k); err == nil {
			t.Errorf("CheckEnvKey(%q) = nil", k)
		}
	}
}

func TestCacheDomains(t *testing.T) {
	if CachePresets["go"][0].Suffix != GoModSuffix || CachePresets["go"][0].Dst != GoModCacheDst {
		t.Errorf("go preset = %+v, want suffix %q and dst %q", CachePresets["go"][0], GoModSuffix, GoModCacheDst)
	}
	if got, want := CacheDomains([]string{"pip", "go", "unknown", "go"}), []string{
		"pypi.org", "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org",
	}; !slices.Equal(got, want) {
		t.Errorf("CacheDomains = %q, want %q", got, want)
	}
	c := Config{Caches: []string{"npm"}, AllowDomains: []string{"example.com"}}
	got := c.AllowDomainsWithDefaults()
	for _, want := range []string{"registry.npmjs.org", "example.com", "api.anthropic.com"} {
		if !slices.Contains(got, want) {
			t.Errorf("AllowDomainsWithDefaults = %q, missing %q", got, want)
		}
	}
	if len(got) != len(DefaultAllowDomains)+2 {
		t.Errorf("AllowDomainsWithDefaults = %q, want no duplicates", got)
	}
}

func TestValidDomain(t *testing.T) {
	for _, d := range []string{"example.com", "*.example.com", "localhost"} {
		if !ValidDomain(d) {
			t.Errorf("ValidDomain(%q) = false", d)
		}
	}
	for _, d := range []string{"Example.com", "a b", "", "example.com/path"} {
		if ValidDomain(d) {
			t.Errorf("ValidDomain(%q) = true", d)
		}
	}
}

// projects_dir stays global while the project overrides profile; both keys
// load together.
func TestLoadProfileWithProjectsDir(t *testing.T) {
	c, err := load(t, "profile = \"claude\"\nprojects_dir = \"/Volumes/cs\"\n", `profile = "work"`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile != "work" || c.ProjectsDir != "/Volumes/cs" {
		t.Errorf("profile %q, projects_dir %q; want work, /Volumes/cs", c.Profile, c.ProjectsDir)
	}
	_, err = load(t, "", "profile = \"work\"\nprojects_dir = \"/Volumes/cs\"\n")
	if err == nil || !strings.Contains(err.Error(), "projects_dir: is global only") {
		t.Errorf("project projects_dir = %v, want the global-only refusal", err)
	}
}

func TestLoadEmptyPathMeansNone(t *testing.T) {
	c, err := Load("", "", Env{})
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(Defaults(), c); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestAllowCaseInsensitiveFSGlobalOnly(t *testing.T) {
	c, err := load(t, "allow_case_insensitive_fs = true\n", "")
	if err != nil || !c.AllowCaseInsensitiveFS {
		t.Errorf("global opt-in: %+v, %v", c, err)
	}
	_, err = load(t, "", "allow_case_insensitive_fs = true\n")
	if err == nil || !strings.Contains(err.Error(), "global") ||
		!strings.Contains(err.Error(), "project.toml") ||
		!strings.Contains(err.Error(), "allow_case_insensitive_fs") {
		t.Errorf("project opt-in: %v, want a path/key/global-only validation error", err)
	}
}

func TestVolumeSuffixes(t *testing.T) {
	got := VolumeSuffixes()
	want := []string{"go-build", "go-mod", "home", "npm", "pip"}
	if !slices.Equal(got, want) {
		t.Errorf("VolumeSuffixes = %q, want %q", got, want)
	}
}

// Apple container's --cpus takes an integer (verified: --cpus 1.5 is
// rejected at run time), so a fractional value is refused at validation on
// macOS.
func TestValidateRefusesFractionalCPUsDarwin(t *testing.T) {
	if hostOS() != "darwin" {
		t.Skip("Apple container is macOS only")
	}
	if _, err := load(t, "", `resources = { cpus = 1.5 }`); err == nil || !strings.Contains(err.Error(), "whole number") {
		t.Errorf("fractional cpus = %v, want the whole-number refusal", err)
	}
	if _, err := load(t, "", `resources = { cpus = 2 }`); err != nil {
		t.Errorf("integer cpus: %v", err)
	}
}

// projects_dir must be a clean absolute path and is global only.
func TestValidateProjectsDir(t *testing.T) {
	for _, tc := range []struct{ name, global, project, want string }{
		{"relative projects dir", `projects_dir = "rel/dir"`, "", "projects_dir"},
		{"unclean projects dir", `projects_dir = "/a/../b"`, "", "projects_dir"},
		{"absolute projects dir", `projects_dir = "/Volumes/cs"`, "", ""},
		{"projects dir in project", "", `projects_dir = "/Volumes/cs"`, "global only"},
	} {
		_, err := load(t, tc.global, tc.project)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %s", tc.name, err, tc.want)
		}
	}
}

func TestQuoteStrings(t *testing.T) {
	if got := QuoteStrings([]string{"go", `a"b`}); got != `"go", "a\"b"` {
		t.Errorf("QuoteStrings = %s", got)
	}
	if got := QuoteStrings(nil); got != "" {
		t.Errorf("QuoteStrings(nil) = %q", got)
	}
}

// Every global-only key is refused by the validation layer itself, so a
// caller validating without Load gets the same rule.
func TestValidateRefusesGlobalOnlyKeysInProject(t *testing.T) {
	for key, line := range map[string]string{
		"allow_case_insensitive_fs": `allow_case_insensitive_fs = true`,
		"projects_dir":              `projects_dir = "/Volumes/cs"`,
	} {
		p := filepath.Join(t.TempDir(), "project.toml")
		writeFile(t, p, line+"\n")
		f, err := decodeFile(p)
		if err != nil {
			t.Fatal(err)
		}
		err = f.validate(p, Env{}, true)
		if err == nil || !strings.Contains(err.Error(), key+": is global only") {
			t.Errorf("%s in a project: validate = %v", key, err)
		}
	}
}
