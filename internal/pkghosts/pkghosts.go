// Package pkghosts finds the hosts a project declares that it fetches code
// or packages from: git remotes and submodules, npm registries and tarball
// URLs, pip indexes (spec 4.5). init offers to allow them in allowlist mode.
//
// The project tree is the agent's: files are parsed, never executed, files
// are opened component-wise no-follow from the pinned project root (a
// symlinked file or parent directory is never read), and only names that
// pass allow_domains validation become hosts. In a linked worktree the
// remotes are read from the common dir's config, which the .git file names,
// as run does (hostgit.GitDirs).
package pkghosts

import (
	"encoding/json"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/hostgit"
)

// Host is a host the project declares.
type Host struct {
	Name    string
	Sources []string // files that name it, in scan order: project-relative, or a linked worktree's absolute git config
	Shared  bool     // see Shared
}

// maxFileSize bounds what is read from one file; lockfiles can be large.
const maxFileSize = 64 << 20

// sharedHosts are hosts where anyone can create a repository, bucket or
// upload: allowing one lets an agent send data to an account of its choice,
// which is what allowlist mode is meant to stop.
var sharedHosts = []string{
	"github.com", "gitlab.com", "bitbucket.org", "codeberg.org",
	"githubusercontent.com", "googleapis.com", "amazonaws.com", "blob.core.windows.net",
	"dev.azure.com", "visualstudio.com", "huggingface.co",
}

// Shared reports whether h is, or lies under, a shared host.
func Shared(h string) bool {
	for _, s := range sharedHosts {
		if h == s || strings.HasSuffix(h, "."+s) {
			return true
		}
	}
	return false
}

// Scan returns the hosts declared by root's top-level project files, sorted
// by name.
func Scan(root string) ([]Host, error) {
	dir, err := hostfs.OpenDirTrusted(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	s := &scan{root: root, dir: dir, byName: map[string]*Host{}}
	s.gitRemotes()
	s.gitConfig(".gitmodules", "submodule")
	s.lines(".npmrc", npmrcRE)
	s.packageJSON()
	s.lines("package-lock.json", resolvedRE)
	s.lines("npm-shrinkwrap.json", resolvedRE)
	s.lines("yarn.lock", yarnRE)
	s.lines("pnpm-lock.yaml", pnpmRE)
	for _, rel := range s.requirementsFiles() {
		s.requirements(rel)
	}
	s.pyproject()
	if s.err != nil {
		return nil, s.err
	}
	out := make([]Host, 0, len(s.byName))
	for _, h := range s.byName {
		out = append(out, *h)
	}
	slices.SortFunc(out, func(a, b Host) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

type scan struct {
	root   string
	dir    *hostfs.Dir // the pinned project root
	byName map[string]*Host
	err    error
}

// read returns a project file's contents (readFrom on the pinned root).
func (s *scan) read(rel string) ([]byte, bool) { return s.readFrom(s.dir, rel) }

// readFrom returns a regular file's contents; a missing, oversized or
// non-regular file (a symlink, a FIFO) or one below a symlinked directory is
// skipped. The tree is the agent's, so the file is opened component-wise
// no-follow and non-blocking below dir and checked on its own descriptor: a
// swap between the check and the read cannot hang or redirect it.
func (s *scan) readFrom(dir *hostfs.Dir, rel string) ([]byte, bool) {
	f, fi, err := dir.OpenRegular(rel)
	if err != nil {
		if s.err == nil {
			s.err = err
		}
		return nil, false
	}
	if f == nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	if fi.Size() > maxFileSize {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		if s.err == nil {
			s.err = err
		}
		return nil, false
	}
	if len(b) > maxFileSize {
		return nil, false
	}
	return b, true
}

// add records the host of rawURL, if it has a valid one.
func (s *scan) add(rawURL, source string) {
	h := hostOf(rawURL)
	if h == "" {
		return
	}
	e, ok := s.byName[h]
	if !ok {
		e = &Host{Name: h, Shared: Shared(h)}
		s.byName[h] = e
	}
	if !slices.Contains(e.Sources, source) {
		e.Sources = append(e.Sources, source)
	}
}

// scpLikeRE is git's user@host:path form.
var scpLikeRE = regexp.MustCompile(`^(?:[^@/]+@)?([^:/]+):[^/]`)

// hostOf returns the lowercase host of a URL (http, https, git, ssh, git+*
// or git's scp-like form), or "" for local paths, IP addresses, localhost and
// anything allow_domains would not accept.
func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "git+")
	var host string
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		host = u.Hostname()
	} else if m := scpLikeRE.FindStringSubmatch(raw); m != nil && !strings.Contains(raw, "://") {
		host = m[1]
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || net.ParseIP(host) != nil {
		return ""
	}
	if !config.ValidDomain(host) || strings.HasPrefix(host, "*.") || !strings.Contains(host, ".") {
		return ""
	}
	return host
}

var (
	gitSectionRE = regexp.MustCompile(`^\s*\[\s*([A-Za-z0-9.-]+)(?:\s+"[^"]*")?\s*\]`)
	gitURLRE     = regexp.MustCompile(`^\s*(?i:url)\s*=\s*"?([^"\s;#]+)`)
)

// gitConfig adds the url values in section's sections of a git config file
// (remote or submodule). Includes are not followed: the file is the
// agent's, and an include could name any file on the host.
// gitRemotes scans the [remote] urls of the repository's config: .git/config
// when .git is a directory, or the common dir's config of a linked worktree
// (a "gitdir:" .git file), read no-follow at its last component like run's
// hostgit.RepoConfig reads it. Includes are not followed.
func (s *scan) gitRemotes() {
	fi, err := s.dir.StatInfo(".git")
	if err != nil || !fi.Exists() {
		return
	}
	if fi.IsDir() {
		s.gitConfig(".git/config", "remote")
		return
	}
	if !fi.IsRegular() {
		return
	}
	_, commonDir, ok, err := hostgit.GitDirs(s.root)
	if err != nil || !ok {
		return // not a gitdir file: nothing to scan
	}
	d, err := hostfs.OpenDirTrusted(commonDir)
	if err != nil {
		return // a missing or symlinked git dir: nothing to scan
	}
	defer func() { _ = d.Close() }()
	if b, ok := s.readFrom(d, "config"); ok {
		s.gitSections(b, "remote", filepath.Join(commonDir, "config"))
	}
}

// requirementsFiles lists requirements*.txt at the root and *.txt in a
// requirements directory, by name only and without following a symlinked
// requirements directory.
func (s *scan) requirementsFiles() []string {
	var out []string
	if names, err := s.dir.Names(); err == nil {
		for _, n := range names {
			if ok, _ := filepath.Match("requirements*.txt", n); ok {
				out = append(out, n)
			}
		}
	}
	if sub, err := s.dir.OpenDir("requirements"); err == nil {
		defer func() { _ = sub.Close() }()
		if names, err := sub.Names(); err == nil {
			for _, n := range names {
				if ok, _ := filepath.Match("*.txt", n); ok {
					out = append(out, filepath.Join("requirements", n))
				}
			}
		}
	}
	return out
}

func (s *scan) gitConfig(rel, section string) {
	b, ok := s.read(rel)
	if !ok {
		return
	}
	s.gitSections(b, section, rel)
}

// gitSections adds the url values of the named git config section.
func (s *scan) gitSections(b []byte, section, source string) {
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		if m := gitSectionRE.FindStringSubmatch(line); m != nil {
			in = strings.EqualFold(m[1], section)
			continue
		}
		if m := gitURLRE.FindStringSubmatch(line); in && m != nil {
			s.add(m[1], source)
		}
	}
}

var (
	npmrcRE    = regexp.MustCompile(`(?m)^\s*(?:@[^:\s]+:)?registry\s*=\s*(\S+)`)
	resolvedRE = regexp.MustCompile(`"resolved"\s*:\s*"([^"]+)"`)
	yarnRE     = regexp.MustCompile(`(?m)^\s*resolved:?\s+"?([^"\s#]+)`)
	pnpmRE     = regexp.MustCompile(`tarball:\s*['"]?([^'"\s,}]+)`)
)

// lines adds the first group of every match of re in rel.
func (s *scan) lines(rel string, re *regexp.Regexp) {
	b, ok := s.read(rel)
	if !ok {
		return
	}
	for _, m := range re.FindAllSubmatch(b, -1) {
		s.add(string(m[1]), rel)
	}
}

// packageJSON adds dependency specs that are URLs or hosted-git shortcuts.
func (s *scan) packageJSON() {
	b, ok := s.read("package.json")
	if !ok {
		return
	}
	var pkg map[string]json.RawMessage
	if json.Unmarshal(b, &pkg) != nil {
		return
	}
	for _, field := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		var deps map[string]string
		if json.Unmarshal(pkg[field], &deps) != nil {
			continue
		}
		for _, spec := range deps {
			for prefix, host := range map[string]string{"github:": "github.com", "gitlab:": "gitlab.com", "bitbucket:": "bitbucket.org"} {
				if strings.HasPrefix(spec, prefix) {
					spec = "https://" + host + "/" + strings.TrimPrefix(spec, prefix)
				}
			}
			if strings.Contains(spec, "://") {
				s.add(spec, "package.json")
			}
		}
	}
}

var reqOptionRE = regexp.MustCompile(`^(?:-i|--index-url|--extra-index-url|-f|--find-links)(?:\s+|=)(\S+)`)

// requirements adds index options and URL requirements of a pip
// requirements file.
func (s *scan) requirements(rel string) {
	b, ok := s.read(rel)
	if !ok {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := reqOptionRE.FindStringSubmatch(line); m != nil {
			s.add(m[1], rel)
			continue
		}
		for _, f := range strings.Fields(line) {
			if strings.Contains(f, "://") {
				s.add(f, rel)
			}
		}
	}
}

// pyproject adds package sources of poetry, uv and pdm; project URLs
// (homepage, docs) are not fetched and are left out.
func (s *scan) pyproject() {
	b, ok := s.read("pyproject.toml")
	if !ok {
		return
	}
	var doc struct {
		Tool struct {
			Poetry struct {
				Source []struct{ URL string } `toml:"source"`
			} `toml:"poetry"`
			UV struct {
				Index         []struct{ URL string } `toml:"index"`
				IndexURL      string                 `toml:"index-url"`
				ExtraIndexURL []string               `toml:"extra-index-url"`
			} `toml:"uv"`
			PDM struct {
				Source []struct{ URL string } `toml:"source"`
			} `toml:"pdm"`
		} `toml:"tool"`
	}
	if _, err := toml.Decode(string(b), &doc); err != nil {
		return
	}
	var urls []string
	for _, src := range doc.Tool.Poetry.Source {
		urls = append(urls, src.URL)
	}
	for _, src := range doc.Tool.UV.Index {
		urls = append(urls, src.URL)
	}
	urls = append(append(urls, doc.Tool.UV.IndexURL), doc.Tool.UV.ExtraIndexURL...)
	for _, src := range doc.Tool.PDM.Source {
		urls = append(urls, src.URL)
	}
	for _, u := range urls {
		s.add(u, "pyproject.toml")
	}
}
