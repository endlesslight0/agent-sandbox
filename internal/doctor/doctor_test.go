package doctor

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

func okProbes() Probes {
	return Probes{
		Platform:             Platform{GOOS: "darwin", GOARCH: "arm64", Version: "26.7.3"},
		Container:            Tool{Path: "/opt/homebrew/bin/container", Version: "1.7.1"},
		ServiceRunning:       true,
		KernelInstalled:      true,
		GuestBinary:          true,
		Secrets:              Secrets{Present: true, Mode: 0o600, Keys: []string{"CLAUDE_CODE_OAUTH_TOKEN"}},
		HostClaude:           "/opt/homebrew/bin/claude",
		HostOpenCode:         "/opt/homebrew/bin/opencode",
		BaseImage:            true,
		CaseSensitiveVolumes: []string{"/Volumes/Code"},
		Project:              Project{IsProject: true, CaseSensitive: true},
		Seed:                 Seed{ClaudeOnboarding: true, ClaudePermissive: true, OpenCodePermissive: true},
	}
}

func find(t *testing.T, checks []Check, name string) Check {
	t.Helper()
	for _, c := range checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %q in %+v", name, checks)
	return Check{}
}

// The rows follow spec 13.1's order: the project before the volumes.
func TestRunOrder(t *testing.T) {
	p := okProbes()
	p.Project.Allowlist = true
	var names []string
	for _, c := range Run(p) {
		names = append(names, c.Name)
	}
	want := []string{"macOS", "container", "container service", "kernel", "guest binary", "global config",
		"secrets store", "secrets.env", "agent credentials", "host agents", "base image",
		"project filesystem", "package hosts", "case-sensitive volumes", "home seed"}
	if !slices.Equal(names, want) {
		t.Errorf("order = %q\nwant    %q", names, want)
	}
}

func TestRunAllOK(t *testing.T) {
	checks := Run(okProbes())
	if len(checks) != 14 {
		t.Fatalf("checks = %d, want 14", len(checks))
	}
	for _, c := range checks {
		if c.Status != OK {
			t.Errorf("%s = %s: %s", c.Name, c.Status, c.Detail)
		}
		if c.Fix != "" {
			t.Errorf("%s has a fix while ok: %q", c.Name, c.Fix)
		}
	}
}

func TestRunProblems(t *testing.T) {
	tests := map[string]struct {
		mutate func(*Probes)
		check  string
		status Status
		fix    string
		detail string
	}{
		"linux":             {func(p *Probes) { p.Platform.GOOS = "linux" }, "macOS", Fail, "macOS", "linux"},
		"old macOS":         {func(p *Probes) { p.Platform.Version = "15.7" }, "macOS", Fail, "macOS 26", "15.7"},
		"intel":             {func(p *Probes) { p.Platform.GOARCH = "amd64" }, "macOS", Fail, "Apple silicon", "amd64"},
		"no container":      {func(p *Probes) { p.Container = Tool{} }, "container", Fail, "brew install container", "not found"},
		"old container":     {func(p *Probes) { p.Container.Version = "1.6.2" }, "container", Fail, "1.7.0", "1.6.2"},
		"stopped service":   {func(p *Probes) { p.ServiceRunning = false }, "container service", Fail, "container system start", "not running"},
		"missing kernel":    {func(p *Probes) { p.KernelInstalled = false }, "kernel", Fail, "container system start", "not installed"},
		"no guest binary":   {func(p *Probes) { p.GuestBinary = false }, "guest binary", Fail, "make build", "no embedded"},
		"bad global config": {func(p *Probes) { p.GlobalConfigErr = errors.New("bad key") }, "global config", Fail, "config", "bad key"},
		"no secrets":        {func(p *Probes) { p.Secrets = Secrets{} }, "secrets.env", Warn, "agent-sandbox setup", "not found"},
		"bad secrets mode":  {func(p *Probes) { p.Secrets.Present = true; p.Secrets.Mode = 0o644 }, "secrets.env", Warn, "chmod 600", "0644"},
		"no credentials":    {func(p *Probes) { p.Secrets.Keys = []string{"OTHER"} }, "agent credentials", Warn, "agent-sandbox setup", "none"},
		"no host claude":    {func(p *Probes) { p.HostClaude = "" }, "host agents", OK, "", "claude"},
		"no base image":     {func(p *Probes) { p.BaseImage = false }, "base image", Warn, "agent-sandbox build", "not built"},
		"case-insensitive":  {func(p *Probes) { p.Project.CaseSensitive = false; p.CaseSensitiveVolumes = nil }, "project filesystem", Warn, "agent-sandbox setup", "case-insensitive"},
		"case-insensitive, projects_dir": {func(p *Probes) {
			p.Project.CaseSensitive = false
			p.Project.ProjectsDir = "/Volumes/Code"
			p.Project.ProjectsDirCaseSensitive = true
		}, "project filesystem", Warn, "run agent-sandbox here: it offers to clone the project to /Volumes/Code", "case-insensitive"},
		// A run refuses a projects_dir that is not case-sensitive, so doctor
		// must not promise a clone there (nor fall back to another volume:
		// projects_dir wins).
		"case-insensitive, case-insensitive projects_dir": {func(p *Probes) {
			p.Project.CaseSensitive = false
			p.Project.ProjectsDir = "/Users/u/Projects"
		}, "project filesystem", Warn, "projects_dir /Users/u/Projects is not case-sensitive", "case-insensitive"},
		"case-insensitive, unreadable projects_dir": {func(p *Probes) {
			p.Project.CaseSensitive = false
			p.Project.ProjectsDir = "/Volumes/Gone"
			p.Project.ProjectsDirErr = errors.New("no such file or directory")
		}, "project filesystem", Warn, "projects_dir /Volumes/Gone could not be checked: no such file or directory", "case-insensitive"},
		"case-insensitive, one volume": {func(p *Probes) { p.Project.CaseSensitive = false }, "project filesystem", Warn,
			"run agent-sandbox here: it offers to clone the project to /Volumes/Code", "case-insensitive"},
		"no case volumes":     {func(p *Probes) { p.CaseSensitiveVolumes = nil }, "case-sensitive volumes", Warn, "agent-sandbox setup", "none"},
		"case scan error":     {func(p *Probes) { p.CaseVolumesErr = errors.New("scan failed") }, "case-sensitive volumes", Warn, "agent-sandbox setup", "scan failed"},
		"no volumes, opt-in":  {func(p *Probes) { p.CaseSensitiveVolumes = nil; p.Project.AllowCaseInsensitive = true }, "case-sensitive volumes", OK, "", "allow_case_insensitive_fs"},
		"no volumes, home CS": {func(p *Probes) { p.CaseSensitiveVolumes = nil; p.HomeCaseSensitive = true }, "case-sensitive volumes", OK, "", "home volume is case-sensitive"},
		"home check failed":   {func(p *Probes) { p.CaseSensitiveVolumes = nil; p.HomeCaseErr = errors.New("pathconf failed") }, "case-sensitive volumes", Warn, "agent-sandbox setup", "couldn't check the home volume"},
		"both stores": {func(p *Probes) {
			p.Secrets.FileKeys = []string{"A"}
			p.Secrets.KeychainKeys = []string{"B"}
			p.Secrets.Keys = []string{"A"}
		}, "secrets store", Warn, "remove the unused keys", ""},
		// The unselected store is inspected too: an error there means
		// stranded keys could not be checked (spec 13.1).
		"keychain unreadable, file selected": {func(p *Probes) {
			p.Secrets.UnselectedErr = errors.New("security: keychain locked")
		}, "secrets store", Warn, "", "couldn't check the Keychain: security: keychain locked"},
		"file unreadable, keychain selected": {func(p *Probes) {
			p.Secrets.Store = "keychain"
			p.Secrets.UnselectedErr = errors.New("secrets.env: permission denied")
		}, "secrets store", Warn, "", "couldn't check secrets.env: secrets.env: permission denied"},
		"unreadable key": {func(p *Probes) { p.Secrets.Unreadable = []string{"CLAUDE_CODE_OAUTH_TOKEN"} }, "agent credentials", Warn, "agent-sandbox setup", ""},
		// An empty value is read fine (spec 13.3): not unreadable, but an
		// empty credential is no credential.
		"only an empty credential": {func(p *Probes) {
			p.Secrets.Keys = []string{"CLAUDE_CODE_OAUTH_TOKEN", "OTHER"}
			p.Secrets.Empty = []string{"CLAUDE_CODE_OAUTH_TOKEN"}
		}, "agent credentials", Warn, "agent-sandbox setup", "empty: CLAUDE_CODE_OAUTH_TOKEN"},
		"an empty non-credential": {func(p *Probes) {
			p.Secrets.Keys = []string{"CLAUDE_CODE_OAUTH_TOKEN", "OTHER"}
			p.Secrets.Empty = []string{"OTHER"}
		}, "agent credentials", OK, "", "CLAUDE_CODE_OAUTH_TOKEN"},
		"an empty credential next to a set one": {func(p *Probes) {
			p.Secrets.Keys = []string{"CLAUDE_CODE_OAUTH_TOKEN", "OPENCODE_API_KEY"}
			p.Secrets.Empty = []string{"OPENCODE_API_KEY"}
		}, "agent credentials", OK, "", "CLAUDE_CODE_OAUTH_TOKEN"},
		"no seed": {func(p *Probes) { p.Seed = Seed{} }, "home seed", Warn, "agent-sandbox setup", "onboarding"},
		"allowlist misses hosts": {func(p *Probes) {
			p.Project.Allowlist = true
			p.Project.UnallowedHosts = []string{"npm.corp.example", "git.example.com"}
		}, "package hosts", Warn, "allow_domains", "npm.corp.example, git.example.com"},
		"allowlist has hosts": {func(p *Probes) { p.Project.Allowlist = true }, "package hosts", OK, "", "allowed"},
		"host scan error": {func(p *Probes) {
			p.Project.Allowlist = true
			p.Project.HostsErr = errors.New("read failed")
		}, "package hosts", Warn, "", "read failed"},
		"no permissive": {func(p *Probes) { p.Seed.ClaudePermissive = false }, "home seed", Warn, "agent-sandbox setup", "permissive"},
		// A deliberate decline is not a missing seed (spec 13.1).
		"permissive declined": {func(p *Probes) {
			p.Seed = Seed{ClaudeOnboarding: true, PermissiveDeclined: true}
		}, "home seed", OK, "", "declined"},
		"declined but onboarding missing": {func(p *Probes) { p.Seed = Seed{PermissiveDeclined: true} }, "home seed", Warn, "agent-sandbox setup", "onboarding"},
		// The engine check (applecontainer.Check) and doctor share one
		// version parser: a version Check refuses must not show as OK here.
		"unparsable container minor": {func(p *Probes) { p.Container.Version = "2.beta" }, "container", Fail, "1.7.0", "2.beta"},
		"major-only container":       {func(p *Probes) { p.Container.Version = "2" }, "container", OK, "", "2"},
		"sw_vers failed": {func(p *Probes) {
			p.Platform.Version = ""
			p.Platform.VersionErr = errors.New("reading the macOS version with sw_vers: boom")
		}, "macOS", Fail, "macOS 26", "sw_vers: boom"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			p := okProbes()
			tt.mutate(&p)
			c := find(t, Run(p), tt.check)
			if c.Status != tt.status {
				t.Errorf("%s status = %s, want %s (%s)", tt.check, c.Status, tt.status, c.Detail)
			}
			if !strings.Contains(strings.ToLower(c.Fix), strings.ToLower(tt.fix)) {
				t.Errorf("%s fix = %q, want %q", tt.check, c.Fix, tt.fix)
			}
			if !strings.Contains(strings.ToLower(c.Detail), strings.ToLower(tt.detail)) {
				t.Errorf("%s detail = %q, want %q", tt.check, c.Detail, tt.detail)
			}
		})
	}
}

func TestSecretsDetailsNeverContainValues(t *testing.T) {
	p := okProbes()
	p.Secrets.Keys = []string{"CLAUDE_CODE_OAUTH_TOKEN", "OPENCODE_API_KEY"}
	checks := Run(p)
	c := find(t, checks, "secrets.env")
	if !strings.Contains(c.Detail, "CLAUDE_CODE_OAUTH_TOKEN") || !strings.Contains(c.Detail, "OPENCODE_API_KEY") {
		t.Errorf("detail lacks key names: %q", c.Detail)
	}
}

func TestRender(t *testing.T) {
	checks := []Check{
		{Name: "macOS", Status: OK, Detail: "26.7.3 arm64"},
		{Name: "container service", Status: Fail, Detail: "not running", Fix: "container system start"},
		{Name: "secrets.env", Status: Warn, Detail: "CLAUDE_CODE_OAUTH_TOKEN: set; OPENCODE_API_KEY: not set", Fix: "agent-sandbox setup"},
	}
	golden(t, "doctor", Render(checks))
}

var _ fs.FileMode = 0o600
