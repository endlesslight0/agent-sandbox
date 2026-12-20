package config

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Bases are the built-in base images (spec 3.3); the first is the default.
var Bases = []string{"fedora:45", "debian:12", "ubuntu:26.04", "alpine:3"}

var (
	networks = []string{"restricted", "open", "allowlist"}
	gitModes = []string{"ro", "worktree"}
)

// CheckGitMode reports whether mode is a valid git mode (the --git flag).
func CheckGitMode(mode string) error {
	if !slices.Contains(gitModes, mode) {
		return fmt.Errorf("git mode %q is not one of %s", mode, strings.Join(gitModes, ", "))
	}
	return nil
}

// CacheVolume is one named volume a cache preset mounts.
type CacheVolume struct {
	Suffix string // volume name is asb-<project-id>-<Suffix>
	Dst    string // mount point in the container
	EnvVar string // session env var pointing at Dst
}

// GoModSuffix and GoModCacheDst are the "go" preset's module cache volume,
// which the allowlist-mode module download also writes (spec 4.5).
const (
	GoModSuffix   = "go-mod"
	GoModCacheDst = "/cache/go-mod"
)

// CachePresets maps the caches config values to their volumes (spec 3.5).
var CachePresets = map[string][]CacheVolume{
	"go": {
		{Suffix: GoModSuffix, Dst: GoModCacheDst, EnvVar: "GOMODCACHE"},
		{Suffix: "go-build", Dst: "/cache/go-build", EnvVar: "GOCACHE"},
	},
	"npm": {{Suffix: "npm", Dst: "/cache/npm", EnvVar: "npm_config_cache"}},
	"pip": {{Suffix: "pip", Dst: "/cache/pip", EnvVar: "PIP_CACHE_DIR"}},
}

// VolumeSuffixes returns home plus every cache volume suffix, sorted. It is
// the set of directory names under a project's host volume store.
func VolumeSuffixes() []string {
	out := []string{"home"}
	for _, vols := range CachePresets {
		for _, v := range vols {
			out = append(out, v.Suffix)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

var (
	envKeyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	memoryRE = regexp.MustCompile(`^[0-9]+[bkmgBKMG]?$`)
	// secretsStore are the credential backends; keychain is macOS only.
	secretsStore = []string{SecretsStoreFile, SecretsStoreKeychain}

	domainRE = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ReservedEnv reports whether config env or secrets may not set key:
// agent-sandbox sets these itself, and letting them override its values would
// undo its settings.
func ReservedEnv(key string) bool {
	if strings.HasPrefix(key, "GIT_CONFIG") {
		return true
	}
	if SessionDefaultKey(key) {
		return true
	}
	switch key {
	case "HOME", "PATH", "USER", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy":
		return true
	}
	for _, vols := range CachePresets {
		for _, v := range vols {
			if v.EnvVar == key {
				return true
			}
		}
	}
	return false
}

// ParseCIDR parses a CIDR or a bare IP address (as a single-host prefix).
func ParseCIDR(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// checkRelPath validates a project-relative path (readonly, worktree_copy).
func checkRelPath(p string) error {
	if p == "" || filepath.IsAbs(p) {
		return fmt.Errorf("%q must be a non-empty relative path", p)
	}
	clean := filepath.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("%q must stay inside the project", p)
	}
	return nil
}

// validate checks one file and resolves its mounts in place. project reports
// whether path is the project config file, so global-only rules stay in the
// validation layer with the file path in their error.
func (f *file) validate(path string, env Env, project bool) error {
	var errs []error
	bad := func(key, format string, a ...any) {
		errs = append(errs, fmt.Errorf("%s: %s: %s", path, key, fmt.Sprintf(format, a...)))
	}

	if project {
		if f.AllowCaseInsensitiveFS != nil {
			bad("allow_case_insensitive_fs", "is global only; a project cannot relax host protection")
		}
		if f.SecretsStore != nil {
			bad("secrets_store", "is global only; a project cannot choose the host credential store")
		}
		if f.KeychainPrompt != nil {
			bad("keychain_prompt", "is global only")
		}
		if f.ProjectsDir != nil {
			bad("projects_dir", "is global only")
		}
	}

	for key, v := range map[string]*string{"git_user_name": f.GitUserName, "git_user_email": f.GitUserEmail} {
		if v != nil && (strings.TrimSpace(*v) == "" || strings.ContainsAny(*v, "\n\x00")) {
			bad(key, "must be a non-empty single line")
		}
	}
	if f.Base != nil && !slices.Contains(Bases, *f.Base) {
		bad("base", "%q is not one of %s", *f.Base, strings.Join(Bases, ", "))
	}
	if f.Command != nil && len(f.Command) == 0 {
		bad("command", "must not be empty")
	}
	if f.Network != nil && !slices.Contains(networks, *f.Network) {
		bad("network", "%q is not one of %s", *f.Network, strings.Join(networks, ", "))
	}
	if f.Git != nil && !slices.Contains(gitModes, *f.Git) {
		bad("git", "%q is not one of %s", *f.Git, strings.Join(gitModes, ", "))
	}
	if f.IdleTimeout != nil && f.IdleTimeout.Duration <= 0 {
		bad("idle_timeout", "must be positive")
	}
	for _, c := range f.Caches {
		if _, ok := CachePresets[c]; !ok {
			bad("caches", "unknown preset %q (known: go, npm, pip)", c)
		}
	}
	for _, s := range f.AllowCIDRs {
		if _, err := ParseCIDR(s); err != nil {
			bad("allow_cidrs", "%q: %v", s, err)
		}
	}
	for _, d := range f.AllowDomains {
		if !domainRE.MatchString(d) {
			bad("allow_domains", "%q is not a lowercase domain or *.domain", d)
		}
	}
	for _, p := range f.ReadOnly {
		if err := checkRelPath(p); err != nil {
			bad("readonly", "%v", err)
		}
	}
	for _, p := range f.WorktreeCopy {
		if err := checkRelPath(p); err != nil {
			bad("worktree_copy", "%v", err)
		}
	}
	for k := range f.Env {
		switch {
		case !envKeyRE.MatchString(k):
			bad("env", "%q is not a valid variable name", k)
		case ReservedEnv(k):
			bad("env", "%q is reserved; agent-sandbox sets it", k)
		}
	}
	if r := f.Resources; r != nil {
		if r.Memory != nil && !memoryRE.MatchString(*r.Memory) {
			bad("resources.memory", "%q is not a size like 8g or 512m", *r.Memory)
		}
		if r.CPUs != nil && *r.CPUs <= 0 {
			bad("resources.cpus", "must be positive")
		}
		if r.CPUs != nil && hostOS() == "darwin" && float64(*r.CPUs) != math.Trunc(float64(*r.CPUs)) {
			bad("resources.cpus", "%v is not a whole number; Apple container's --cpus takes an integer", *r.CPUs)
		}
		if r.PIDs != nil && *r.PIDs <= 0 {
			bad("resources.pids", "must be positive")
		}
	}

	if f.SecretsStore != nil {
		if !slices.Contains(secretsStore, *f.SecretsStore) {
			bad("secrets_store", "%q is not one of %s", *f.SecretsStore, strings.Join(secretsStore, ", "))
		} else if *f.SecretsStore == SecretsStoreKeychain && hostOS() != "darwin" {
			bad("secrets_store", "keychain is macOS only")
		}
	}
	// Only the Keychain is macOS only: false (the default) is accepted
	// everywhere so a shared global config loads on Linux.
	if f.KeychainPrompt != nil && *f.KeychainPrompt && hostOS() != "darwin" {
		bad("keychain_prompt", "true is macOS only (the Keychain store)")
	}
	if f.ProjectsDir != nil {
		if d := *f.ProjectsDir; !filepath.IsAbs(d) || filepath.Clean(d) != d {
			bad("projects_dir", "%q must be a clean absolute path", d)
		}
	}
	for i, m := range f.Mounts {
		resolved, err := resolveMount(m, env)
		if err != nil {
			bad(fmt.Sprintf("mounts[%d]", i), "%v", err)
			continue
		}
		f.Mounts[i] = resolved
	}
	return errors.Join(errs...)
}
