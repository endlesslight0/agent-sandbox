// Package pkghosts finds the hosts a project declares that it fetches code
// or packages from: git remotes and submodules, npm registries and tarball
// URLs, pip indexes (spec 4.5). init offers to allow them in allowlist mode.
//
// The project tree is the agent's: files are parsed, never executed, a file
// that is a symlink is never read, and only names that pass allow_domains
// validation become hosts.
package pkghosts

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/BurntSushi/toml"

	"k8c.io/agent-sandbox/internal/config"
)

// Host is a host the project declares.
type Host struct {
	Name    string
	Sources []string // project-relative files that name it, in scan order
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
	s := &scan{root: root, byName: map[string]*Host{}}
	if fi, err := os.Lstat(filepath.Join(root, ".git")); err == nil && fi.IsDir() {
		s.gitConfig(".git/config", "remote")
	}
	s.gitConfig(".gitmodules", "submodule")
	s.lines(".npmrc", npmrcRE)
	s.packageJSON()
	s.lines("package-lock.json", resolvedRE)
	s.lines("npm-shrinkwrap.json", resolvedRE)
	s.lines("yarn.lock", yarnRE)
	s.lines("pnpm-lock.yaml", pnpmRE)
	reqs, _ := filepath.Glob(filepath.Join(root, "requirements*.txt"))
	more, _ := filepath.Glob(filepath.Join(root, "requirements", "*.txt"))
	for _, p := range append(reqs, more...) {
		rel, _ := filepath.Rel(root, p)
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
	byName map[string]*Host
	err    error
}

// read returns a regular file's contents; a missing, oversized or
// non-regular file (a symlink, a FIFO) is skipped. The tree is the agent's, so
// the file is opened no-follow and non-blocking and checked on its own
// descriptor: a swap between the check and the read cannot hang or redirect it.
func (s *scan) read(rel string) ([]byte, bool) {
	p := filepath.Join(s.root, rel)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, false // a symlink: skipped like any non-regular file
		}
		if !errors.Is(err, fs.ErrNotExist) && s.err == nil {
			s.err = err
		}
		return nil, false
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFileSize {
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
func (s *scan) gitConfig(rel, section string) {
	b, ok := s.read(rel)
	if !ok {
		return
	}
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		if m := gitSectionRE.FindStringSubmatch(line); m != nil {
			in = strings.EqualFold(m[1], section)
			continue
		}
		if m := gitURLRE.FindStringSubmatch(line); in && m != nil {
			s.add(m[1], rel)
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
