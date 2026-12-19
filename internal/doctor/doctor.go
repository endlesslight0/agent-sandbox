// Package doctor runs read-only checks for a first-time macOS setup and
// renders them for `agent-sandbox doctor` (spec 13).
package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"text/tabwriter"
)

// Names of the checks with behaviour beyond the table.
const (
	checkService = "container service"
	checkKernel  = "kernel"
)

// Status is a check result.
type Status string

const (
	OK   Status = "ok"
	Warn Status = "warn"
	Fail Status = "fail"
)

// ErrUnsupported means this build has no doctor for the host OS (Linux).
var ErrUnsupported = errors.New("agent-sandbox doctor is not supported on Linux yet")

// Check is one doctor row.
type Check struct {
	Name   string
	Status Status
	Detail string
	Fix    string
}

// Platform is the host identity.
type Platform struct {
	GOOS, GOARCH, Version string
}

// Tool is an external command found on PATH.
type Tool struct {
	Path, Version string
	Err           error
}

// Secrets is the state of ~/.config/agent-sandbox/secrets.env. Only key
// names are carried; never values.
type Secrets struct {
	Path         string
	Present      bool
	Mode         fs.FileMode
	Store        string // "file" or "keychain"
	Service      string // Keychain service, when store is keychain
	Keys         []string
	FileKeys     []string
	KeychainKeys []string
	Unreadable   []string
	Err          error
}

// Project is the current directory and its filesystem.
type Project struct {
	IsProject            bool
	CaseSensitive        bool
	CaseErr              error
	AllowCaseInsensitive bool
	ProjectsDir          string // global projects_dir, where a run clones the project
	// Allowlist is set when the project runs in allowlist mode; then
	// UnallowedHosts are the dedicated hosts it declares that the allowlist
	// does not reach (spec 4.5), or HostsErr why the scan failed.
	Allowlist      bool
	UnallowedHosts []string
	HostsErr       error
}

// Seed is the home seed's agent settings.
type Seed struct {
	ClaudeOnboarding   bool
	ClaudePermissive   bool
	OpenCodePermissive bool
}

// Probes are the observed inputs. They are injected so the checks are
// unit-testable without a Mac or a runtime.
type Probes struct {
	Platform             Platform
	Container            Tool
	ServiceRunning       bool
	KernelInstalled      bool
	GuestBinary          bool
	GuestErr             error
	GlobalConfigErr      error
	Secrets              Secrets
	HostClaude           string
	HostOpenCode         string
	BaseImage            bool
	BaseImageErr         error
	CaseSensitiveVolumes []string
	CaseVolumesErr       error
	HomeCaseSensitive    bool
	HomeCaseErr          error
	Project              Project
	Seed                 Seed
}

// Run evaluates every check in display order.
func Run(_ context.Context, p Probes) []Check {
	var checks []Check
	add := func(name string, status Status, detail, fix string) {
		checks = append(checks, Check{Name: name, Status: status, Detail: detail, Fix: fix})
	}

	// macOS / Apple silicon / version.
	switch {
	case p.Platform.GOOS != "darwin" || p.Platform.GOARCH != "arm64":
		add("macOS", Fail, fmt.Sprintf("%s/%s", p.Platform.GOOS, p.Platform.GOARCH),
			"Apple container requires macOS on Apple silicon")
	case !versionAtLeast(p.Platform.Version, 26, 0):
		add("macOS", Fail, p.Platform.Version, "Apple container requires macOS 26 or newer")
	default:
		add("macOS", OK, p.Platform.Version+" "+p.Platform.GOARCH, "")
	}

	// Container CLI.
	switch {
	case p.Container.Err != nil:
		add("container", Fail, p.Container.Err.Error(), "brew install container")
	case p.Container.Path == "" || p.Container.Version == "":
		add("container", Fail, "not found", "brew install container")
	case !versionAtLeast(p.Container.Version, 1, 7):
		add("container", Fail, p.Container.Version, "container 1.7.0 or newer is required; brew upgrade container")
	default:
		add("container", OK, p.Container.Version, "")
	}

	if p.ServiceRunning {
		add(checkService, OK, "running", "")
	} else {
		add(checkService, Fail, "not running", "container system start")
	}
	if p.KernelInstalled {
		add(checkKernel, OK, "installed", "")
	} else {
		add(checkKernel, Fail, "not installed", "container system start (it offers the kernel download)")
	}

	switch {
	case p.GuestErr != nil:
		add("guest binary", Fail, p.GuestErr.Error(), "make build")
	case !p.GuestBinary:
		add("guest binary", Fail, "no embedded Linux binary", "make build")
	default:
		add("guest binary", OK, "embedded linux/arm64", "")
	}

	if p.GlobalConfigErr != nil {
		add("global config", Fail, p.GlobalConfigErr.Error(), "fix the global config, then run `agent-sandbox doctor` again")
	} else {
		add("global config", OK, "valid", "")
	}

	store := p.Secrets.Store
	if store == "" {
		store = "file"
	}
	unselected := 0
	if store == "keychain" {
		unselected = len(p.Secrets.FileKeys)
	} else {
		unselected = len(p.Secrets.KeychainKeys)
	}
	switch {
	case unselected > 0:
		add("secrets store", Warn,
			fmt.Sprintf("both the file (%d keys) and the Keychain (%d keys) hold keys; using %s", len(p.Secrets.FileKeys), len(p.Secrets.KeychainKeys), store),
			"remove the unused keys, or run `agent-sandbox setup`")
	case p.Secrets.Err != nil && store == "keychain":
		add("secrets store", Warn, p.Secrets.Err.Error(), "agent-sandbox setup")
	default:
		detail := store + ": " + keyList(p.Secrets.Keys)
		if store == "keychain" && p.Secrets.Service != "" {
			detail = store + " (" + p.Secrets.Service + "): " + keyList(p.Secrets.Keys)
		}
		add("secrets store", OK, detail, "")
	}

	if store == "keychain" {
		add("secrets.env", OK, "not used (Keychain selected)", "")
	} else {
		switch {
		case p.Secrets.Present && p.Secrets.Mode.Perm() != 0o600:
			fix := "chmod 600 " + secretsPathPlaceholder
			if p.Secrets.Path != "" {
				fix = "chmod 600 " + p.Secrets.Path
			}
			add("secrets.env", Warn, fmt.Sprintf("mode %04o", p.Secrets.Mode.Perm()), fix)
		case p.Secrets.Err != nil:
			add("secrets.env", Warn, p.Secrets.Err.Error(), "agent-sandbox setup")
		case !p.Secrets.Present:
			add("secrets.env", Warn, "not found", "agent-sandbox setup")
		default:
			add("secrets.env", OK, keyList(p.Secrets.Keys), "")
		}
	}

	creds := presentCredentials(p.Secrets.Keys)
	switch {
	case len(p.Secrets.Unreadable) > 0:
		add("agent credentials", Warn, "unreadable: "+strings.Join(p.Secrets.Unreadable, ", "),
			"run `agent-sandbox setup`")
	case len(creds) == 0:
		add("agent credentials", Warn, "none of CLAUDE_CODE_OAUTH_TOKEN, ANTHROPIC_API_KEY, OPENCODE_API_KEY",
			"agent-sandbox setup")
	default:
		add("agent credentials", OK, strings.Join(creds, ", "), "")
	}

	var missing []string
	if p.HostClaude == "" {
		missing = append(missing, "claude (brew install claude-code)")
	}
	if p.HostOpenCode == "" {
		missing = append(missing, "opencode (see opencode.ai)")
	}
	if len(missing) > 0 {
		// Informational: a host agent is convenient, not required.
		add("host agents", OK, "missing (optional): "+strings.Join(missing, ", "), "")
	} else {
		add("host agents", OK, "claude and opencode found", "")
	}

	if p.BaseImageErr != nil {
		add("base image", Warn, p.BaseImageErr.Error(), "agent-sandbox build")
	} else if !p.BaseImage {
		add("base image", Warn, "not built", "agent-sandbox build")
	} else {
		add("base image", OK, "built", "")
	}

	switch {
	case p.CaseVolumesErr != nil:
		add("case-sensitive volumes", Warn, p.CaseVolumesErr.Error(), "run `agent-sandbox setup`")
	case len(p.CaseSensitiveVolumes) > 0:
		add("case-sensitive volumes", OK, strings.Join(p.CaseSensitiveVolumes, ", "), "")
	case p.HomeCaseSensitive:
		add("case-sensitive volumes", OK, "none under /Volumes; the home volume is case-sensitive", "")
	case p.Project.AllowCaseInsensitive:
		add("case-sensitive volumes", OK, "none under /Volumes; allow_case_insensitive_fs is set", "")
	case p.HomeCaseErr != nil:
		add("case-sensitive volumes", Warn, "none under /Volumes; couldn't check the home volume: "+p.HomeCaseErr.Error(),
			"run `agent-sandbox setup`")
	default:
		add("case-sensitive volumes", Warn, "none under /Volumes", "run `agent-sandbox setup` to create or choose one")
	}
	switch {
	case p.Project.CaseErr != nil:
		add("project filesystem", Warn, p.Project.CaseErr.Error(), "check the project's filesystem")
	case !p.Project.IsProject:
		add("project filesystem", Warn, "not inside a git project", "run `agent-sandbox setup` inside a project, or ignore this")
	case p.Project.CaseSensitive:
		add("project filesystem", OK, "case-sensitive", "")
	case p.Project.AllowCaseInsensitive:
		add("project filesystem", OK, "case-insensitive, accepted by allow_case_insensitive_fs", "")
	default:
		dir := p.Project.ProjectsDir
		if dir == "" && len(p.CaseSensitiveVolumes) == 1 {
			dir = p.CaseSensitiveVolumes[0]
		}
		fix := "run `agent-sandbox setup` to create a case-sensitive volume, or set allow_case_insensitive_fs = true"
		switch {
		case dir != "":
			fix = "run agent-sandbox here: it offers to clone the project to " + dir + " and continue there"
		case len(p.CaseSensitiveVolumes) > 1:
			fix = "run agent-sandbox here: it asks which case-sensitive volume to clone the project to"
		}
		add("project filesystem", Warn, "case-insensitive volume", fix)
	}

	if p.Project.Allowlist {
		switch {
		case p.Project.HostsErr != nil:
			add("package hosts", Warn, p.Project.HostsErr.Error(), "")
		case len(p.Project.UnallowedHosts) > 0:
			add("package hosts", Warn, "allowlist mode cannot reach "+strings.Join(p.Project.UnallowedHosts, ", "),
				"add them to allow_domains in .agent-sandbox/config.toml, then run `agent-sandbox trust`")
		default:
			add("package hosts", OK, "the hosts the project fetches from are allowed", "")
		}
	}

	switch {
	case !p.Seed.ClaudeOnboarding:
		add("home seed", Warn, "Claude onboarding keys not seeded", "agent-sandbox setup")
	case !p.Seed.ClaudePermissive || !p.Seed.OpenCodePermissive:
		add("home seed", Warn, "permissive defaults are not seeded", "run `agent-sandbox setup` to enable them; ignore if you declined")
	default:
		add("home seed", OK, "onboarding and permissive defaults", "")
	}
	return checks
}

const secretsPathPlaceholder = "~/.config/agent-sandbox/secrets.env"

func keyList(keys []string) string {
	if len(keys) == 0 {
		return "no keys"
	}
	return "set: " + strings.Join(keys, ", ")
}

func presentCredentials(keys []string) []string {
	var out []string
	for _, want := range []string{"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "OPENCODE_API_KEY"} {
		for _, k := range keys {
			if k == want {
				out = append(out, want)
				break
			}
		}
	}
	return out
}

func versionAtLeast(v string, wantMajor, wantMinor int) bool {
	maj, min, ok := parseVersion(v)
	if !ok {
		return false
	}
	return maj > wantMajor || (maj == wantMajor && min >= wantMinor)
}

func parseVersion(v string) (int, int, bool) {
	for _, f := range strings.Fields(v) {
		parts := strings.Split(f, ".")
		if len(parts) < 1 {
			continue
		}
		maj, err := strconv.Atoi(parts[0])
		if err != nil {
			continue
		}
		min := 0
		if len(parts) > 1 {
			if n, err := strconv.Atoi(parts[1]); err == nil {
				min = n
			}
		}
		return maj, min, true
	}
	return 0, 0, false
}

// Render formats the checks as an aligned table plus a summary line.
func Render(checks []Check) string {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	fails, warns := 0, 0
	for _, c := range checks {
		sym := "✓"
		switch c.Status {
		case Warn:
			sym, warns = "!", warns+1
		case Fail:
			sym, fails = "✗", fails+1
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", sym, c.Name, c.Detail)
		if c.Fix != "" {
			fmt.Fprintf(tw, "\t\tfix: %s\n", c.Fix)
		}
	}
	_ = tw.Flush()
	switch {
	case fails > 0:
		fmt.Fprintf(&b, "\n%d problem(s)", fails)
		if warns > 0 {
			fmt.Fprintf(&b, ", %d warning(s)", warns)
		}
		b.WriteString(": fix the listed items and run `agent-sandbox setup`.\n")
	case warns > 0:
		fmt.Fprintf(&b, "\n%d warning(s): run `agent-sandbox setup` for the setup-related ones.\n", warns)
	default:
		b.WriteString("\nall checks passed.\n")
	}
	return b.String()
}

// Blocking separates the failing checks that must stop `setup` from the
// service being down, which setup can offer to start. Warnings never block.
func Blocking(checks []Check) (failures []Check, serviceStopped bool) {
	for _, c := range checks {
		if c.Status != Fail {
			continue
		}
		if c.Name == checkService {
			serviceStopped = true
			continue
		}
		// A fresh Mac has no kernel until the service starts, and starting
		// it offers the kernel download. Do not block on the kernel yet.
		if c.Name == checkKernel && serviceStopped {
			continue
		}
		failures = append(failures, c)
	}
	return failures, serviceStopped
}
