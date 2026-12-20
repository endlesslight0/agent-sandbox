// Package doctor runs read-only checks for a first-time macOS setup and
// renders them for `agent-sandbox doctor` (spec 13).
package doctor

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"text/tabwriter"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/hostreq"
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

// Platform is the host identity. VersionErr is why the macOS version could
// not be read (sw_vers failed and the service did not report it).
type Platform struct {
	GOOS, GOARCH, Version string
	VersionErr            error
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
	Store        string // a config secrets_store value; "" is the file store
	Service      string // Keychain service, when store is keychain
	Keys         []string
	FileKeys     []string
	KeychainKeys []string
	Unreadable   []string
	// Empty lists the keys read with an empty value: readable (spec 13.3),
	// but an empty credential is no credential.
	Empty []string
	Err   error
	// UnselectedErr is why the unselected store could not be listed, so
	// keys stranded there could not be checked.
	UnselectedErr error
}

// Project is the current directory and its filesystem.
type Project struct {
	IsProject            bool
	CaseSensitive        bool
	CaseErr              error
	AllowCaseInsensitive bool
	ProjectsDir          string // global projects_dir, where a run clones the project
	// ProjectsDirCaseSensitive is projects_dir's case probe (a run refuses
	// to clone into a case-insensitive one), or ProjectsDirErr why it failed.
	ProjectsDirCaseSensitive bool
	ProjectsDirErr           error
	// Allowlist is set when the project runs in allowlist mode; then
	// UnallowedHosts are the dedicated hosts it declares that the allowlist
	// does not reach (spec 4.5), or HostsErr why the scan failed.
	Allowlist      bool
	UnallowedHosts []string
	HostsErr       error
}

// Seed is the home seed's agent settings. PermissiveDeclined means the seed
// holds the explicit values setup writes when permissive mode is declined,
// and no permissive one.
type Seed struct {
	ClaudeOnboarding   bool
	ClaudePermissive   bool
	OpenCodePermissive bool
	PermissiveDeclined bool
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

// checks is the display order, spec 13.1's. Each function looks at the probes and
// returns its rows (usually one; none when the check does not apply).
var checks = []func(Probes) []Check{
	checkPlatform,
	checkContainer,
	checkServiceRow,
	checkKernelRow,
	checkGuestBinary,
	checkGlobalConfig,
	checkSecretsStore,
	checkSecretsFile,
	checkCredentials,
	checkHostAgents,
	checkBaseImage,
	checkProjectFS,
	checkPackageHosts,
	checkCaseVolumes,
	checkHomeSeed,
}

// Run evaluates every check in display order. It is pure: the probes are
// collected before it runs.
func Run(p Probes) []Check {
	var out []Check
	for _, check := range checks {
		out = append(out, check(p)...)
	}
	return out
}

func row(name string, status Status, detail, fix string) []Check {
	return []Check{{Name: name, Status: status, Detail: detail, Fix: fix}}
}

// checkPlatform: macOS on Apple silicon, version from internal/hostreq (the
// same parser the engine check uses).
func checkPlatform(p Probes) []Check {
	const fixVersion = "Apple container requires macOS 26 or newer"
	switch {
	case p.Platform.GOOS != "darwin" || p.Platform.GOARCH != "arm64":
		return row("macOS", Fail, fmt.Sprintf("%s/%s", p.Platform.GOOS, p.Platform.GOARCH),
			"Apple container requires macOS on Apple silicon")
	case p.Platform.Version == "" && p.Platform.VersionErr != nil:
		return row("macOS", Fail, p.Platform.VersionErr.Error(), fixVersion)
	case !hostreq.MacOSOK(p.Platform.Version):
		return row("macOS", Fail, p.Platform.Version, fixVersion)
	default:
		return row("macOS", OK, p.Platform.Version+" "+p.Platform.GOARCH, "")
	}
}

// checkContainer: the container CLI and its version (internal/hostreq).
func checkContainer(p Probes) []Check {
	switch {
	case p.Container.Err != nil:
		return row("container", Fail, p.Container.Err.Error(), "brew install container")
	case p.Container.Path == "" || p.Container.Version == "":
		return row("container", Fail, "not found", "brew install container")
	case !hostreq.ContainerOK(p.Container.Version):
		return row("container", Fail, p.Container.Version,
			"container "+hostreq.MinContainer+" or newer is required; brew upgrade container")
	default:
		return row("container", OK, p.Container.Version, "")
	}
}

func checkServiceRow(p Probes) []Check {
	if p.ServiceRunning {
		return row(checkService, OK, "running", "")
	}
	return row(checkService, Fail, "not running", "container system start")
}

func checkKernelRow(p Probes) []Check {
	if p.KernelInstalled {
		return row(checkKernel, OK, "installed", "")
	}
	return row(checkKernel, Fail, "not installed", "container system start (it offers the kernel download)")
}

func checkGuestBinary(p Probes) []Check {
	switch {
	case p.GuestErr != nil:
		return row("guest binary", Fail, p.GuestErr.Error(), "make build")
	case !p.GuestBinary:
		return row("guest binary", Fail, "no embedded Linux binary", "make build")
	default:
		return row("guest binary", OK, "embedded linux/arm64", "")
	}
}

func checkGlobalConfig(p Probes) []Check {
	if p.GlobalConfigErr != nil {
		return row("global config", Fail, p.GlobalConfigErr.Error(), "fix the global config, then run `agent-sandbox doctor` again")
	}
	return row("global config", OK, "valid", "")
}

// secretsStore is the selected store (config.SecretsStoreKind).
func secretsStore(s Secrets) string { return config.SecretsStoreKind(s.Store) }

func checkSecretsStore(p Probes) []Check {
	store := secretsStore(p.Secrets)
	unselected := len(p.Secrets.KeychainKeys)
	if store == config.SecretsStoreKeychain {
		unselected = len(p.Secrets.FileKeys)
	}
	switch {
	case unselected > 0:
		return row("secrets store", Warn,
			fmt.Sprintf("both the file (%d keys) and the Keychain (%d keys) hold keys; using %s", len(p.Secrets.FileKeys), len(p.Secrets.KeychainKeys), store),
			"remove the unused keys, or run `agent-sandbox setup`")
	case p.Secrets.Err != nil && store == config.SecretsStoreKeychain:
		return row("secrets store", Warn, p.Secrets.Err.Error(), "agent-sandbox setup")
	case p.Secrets.UnselectedErr != nil:
		other := "the Keychain"
		if store == config.SecretsStoreKeychain {
			other = "secrets.env"
		}
		return row("secrets store", Warn,
			fmt.Sprintf("using %s; couldn't check %s: %v", store, other, p.Secrets.UnselectedErr),
			"make it readable, then run `agent-sandbox doctor` again")
	default:
		detail := store + ": " + keyList(p.Secrets.Keys)
		if store == config.SecretsStoreKeychain && p.Secrets.Service != "" {
			detail = store + " (" + p.Secrets.Service + "): " + keyList(p.Secrets.Keys)
		}
		return row("secrets store", OK, detail, "")
	}
}

func checkSecretsFile(p Probes) []Check {
	if secretsStore(p.Secrets) == config.SecretsStoreKeychain {
		return row("secrets.env", OK, "not used (Keychain selected)", "")
	}
	switch {
	case p.Secrets.Present && p.Secrets.Mode.Perm() != 0o600:
		fix := "chmod 600 " + secretsPathPlaceholder
		if p.Secrets.Path != "" {
			fix = "chmod 600 " + p.Secrets.Path
		}
		return row("secrets.env", Warn, fmt.Sprintf("mode %04o", p.Secrets.Mode.Perm()), fix)
	case p.Secrets.Err != nil:
		return row("secrets.env", Warn, p.Secrets.Err.Error(), "agent-sandbox setup")
	case !p.Secrets.Present:
		return row("secrets.env", Warn, "not found", "agent-sandbox setup")
	default:
		return row("secrets.env", OK, keyList(p.Secrets.Keys), "")
	}
}

func checkCredentials(p Probes) []Check {
	var creds, empty []string
	for _, c := range presentCredentials(p.Secrets.Keys) {
		if slices.Contains(p.Secrets.Empty, c) {
			empty = append(empty, c)
		} else {
			creds = append(creds, c)
		}
	}
	switch {
	case len(p.Secrets.Unreadable) > 0:
		return row("agent credentials", Warn, "unreadable: "+strings.Join(p.Secrets.Unreadable, ", "),
			"run `agent-sandbox setup`")
	case len(creds) == 0 && len(empty) > 0:
		return row("agent credentials", Warn, "empty: "+strings.Join(empty, ", "), "agent-sandbox setup")
	case len(creds) == 0:
		return row("agent credentials", Warn, "none of CLAUDE_CODE_OAUTH_TOKEN, ANTHROPIC_API_KEY, OPENCODE_API_KEY",
			"agent-sandbox setup")
	default:
		return row("agent credentials", OK, strings.Join(creds, ", "), "")
	}
}

// checkHostAgents is informational: a host agent is convenient, not
// required.
func checkHostAgents(p Probes) []Check {
	var missing []string
	if p.HostClaude == "" {
		missing = append(missing, "claude (brew install claude-code)")
	}
	if p.HostOpenCode == "" {
		missing = append(missing, "opencode (see opencode.ai)")
	}
	if len(missing) > 0 {
		return row("host agents", OK, "missing (optional): "+strings.Join(missing, ", "), "")
	}
	return row("host agents", OK, "claude and opencode found", "")
}

func checkBaseImage(p Probes) []Check {
	switch {
	case p.BaseImageErr != nil:
		return row("base image", Warn, p.BaseImageErr.Error(), "agent-sandbox build")
	case !p.BaseImage:
		return row("base image", Warn, "not built", "agent-sandbox build")
	default:
		return row("base image", OK, "built", "")
	}
}

func checkCaseVolumes(p Probes) []Check {
	const name = "case-sensitive volumes"
	switch {
	case p.CaseVolumesErr != nil:
		return row(name, Warn, p.CaseVolumesErr.Error(), "run `agent-sandbox setup`")
	case len(p.CaseSensitiveVolumes) > 0:
		return row(name, OK, strings.Join(p.CaseSensitiveVolumes, ", "), "")
	case p.HomeCaseSensitive:
		return row(name, OK, "none under /Volumes; the home volume is case-sensitive", "")
	case p.Project.AllowCaseInsensitive:
		return row(name, OK, "none under /Volumes; allow_case_insensitive_fs is set", "")
	case p.HomeCaseErr != nil:
		return row(name, Warn, "none under /Volumes; couldn't check the home volume: "+p.HomeCaseErr.Error(),
			"run `agent-sandbox setup`")
	default:
		return row(name, Warn, "none under /Volumes", "run `agent-sandbox setup` to create or choose one")
	}
}

func checkProjectFS(p Probes) []Check {
	const name = "project filesystem"
	switch {
	case p.Project.CaseErr != nil:
		return row(name, Warn, p.Project.CaseErr.Error(), "check the project's filesystem")
	case !p.Project.IsProject:
		return row(name, Warn, "not inside a git project", "run `agent-sandbox setup` inside a project, or ignore this")
	case p.Project.CaseSensitive:
		return row(name, OK, "case-sensitive", "")
	case p.Project.AllowCaseInsensitive:
		return row(name, OK, "case-insensitive, accepted by allow_case_insensitive_fs", "")
	}
	fix := "run `agent-sandbox setup` to create a case-sensitive volume, or set allow_case_insensitive_fs = true"
	// A run uses projects_dir when it is set and refuses to clone there if
	// it is not case-sensitive (spec 12.6); only without it does it look at
	// the volumes.
	if pd := p.Project.ProjectsDir; pd != "" {
		switch {
		case p.Project.ProjectsDirErr != nil:
			fix = "projects_dir " + pd + " could not be checked: " + p.Project.ProjectsDirErr.Error() +
				"; mount it, or " + fix
		case !p.Project.ProjectsDirCaseSensitive:
			fix = "projects_dir " + pd + " is not case-sensitive, so a run refuses to clone there; " + fix
		default:
			fix = "run agent-sandbox here: it offers to clone the project to " + pd + " and continue there"
		}
		return row(name, Warn, "case-insensitive volume", fix)
	}
	dir := ""
	if len(p.CaseSensitiveVolumes) == 1 {
		dir = p.CaseSensitiveVolumes[0]
	}
	switch {
	case dir != "":
		fix = "run agent-sandbox here: it offers to clone the project to " + dir + " and continue there"
	case len(p.CaseSensitiveVolumes) > 1:
		fix = "run agent-sandbox here: it asks which case-sensitive volume to clone the project to"
	}
	return row(name, Warn, "case-insensitive volume", fix)
}

// checkPackageHosts applies only in allowlist mode.
func checkPackageHosts(p Probes) []Check {
	if !p.Project.Allowlist {
		return nil
	}
	switch {
	case p.Project.HostsErr != nil:
		return row("package hosts", Warn, p.Project.HostsErr.Error(), "")
	case len(p.Project.UnallowedHosts) > 0:
		return row("package hosts", Warn, "allowlist mode cannot reach "+strings.Join(p.Project.UnallowedHosts, ", "),
			"add them to allow_domains in .agent-sandbox/config.toml, then run `agent-sandbox trust`")
	default:
		return row("package hosts", OK, "the hosts the project fetches from are allowed", "")
	}
}

func checkHomeSeed(p Probes) []Check {
	switch {
	case !p.Seed.ClaudeOnboarding:
		return row("home seed", Warn, "Claude onboarding keys not seeded", "agent-sandbox setup")
	case p.Seed.PermissiveDeclined:
		return row("home seed", OK, "onboarding; permissive defaults declined", "")
	case !p.Seed.ClaudePermissive || !p.Seed.OpenCodePermissive:
		return row("home seed", Warn, "permissive defaults are not seeded", "run `agent-sandbox setup` to enable or decline them")
	default:
		return row("home seed", OK, "onboarding and permissive defaults", "")
	}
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
	// Two passes, so the result does not depend on the display order.
	for _, c := range checks {
		if c.Name == checkService && c.Status == Fail {
			serviceStopped = true
		}
	}
	for _, c := range checks {
		if c.Status != Fail || c.Name == checkService {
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
