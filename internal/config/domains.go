package config

import "slices"

// DefaultAllowDomains are always allowed in allowlist mode (spec 3.1): the
// agents' API and login endpoints, nothing else. Keep this list short and
// auditable.
//
// Deliberately excluded: telemetry and error reporting (statsig, sentry.io,
// datadog, ...). Shared third-party services where anyone can create a
// project are open exfiltration channels; sessions set DISABLE_TELEMETRY and
// CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC so agents do not wait on them.
var DefaultAllowDomains = []string{
	// Claude Code: API, and OAuth login.
	"api.anthropic.com",
	"claude.ai",
	"console.anthropic.com",
	// Codex: API, and ChatGPT login and backend.
	"api.openai.com",
	"auth.openai.com",
	"chatgpt.com",
	// opencode: its own login/service and the model catalog it loads.
	"opencode.ai",
	"models.dev",
}

// CacheAllowDomains are allowed in allowlist mode for each configured cache
// preset: the package registry the cache is for. Only dedicated hosts: large
// Go module and toolchain zips redirect to storage.googleapis.com, which is
// not added, as anyone can create a bucket there.
var CacheAllowDomains = map[string][]string{
	"go":  {"proxy.golang.org", "sum.golang.org"},
	"npm": {"registry.npmjs.org"},
	"pip": {"pypi.org", "files.pythonhosted.org"},
}

// CacheDomains returns the hosts the given cache presets allow, in order.
func CacheDomains(caches []string) []string {
	var out []string
	for _, c := range caches {
		for _, d := range CacheAllowDomains[c] {
			if !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
}

// AllowDomainsWithDefaults returns the defaults, the hosts of the configured
// caches and the configured domains.
func (c Config) AllowDomainsWithDefaults() []string {
	out := slices.Clone(DefaultAllowDomains)
	for _, d := range append(CacheDomains(c.Caches), c.AllowDomains...) {
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// ValidDomain reports whether d is a lowercase domain or *.domain, the form
// allow_domains accepts.
func ValidDomain(d string) bool { return domainRE.MatchString(d) }
