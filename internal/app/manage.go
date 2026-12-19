package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/hostgit"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/pkghosts"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/selfbin"
	"k8c.io/agent-sandbox/internal/setup"
	"k8c.io/agent-sandbox/internal/trust"
	"k8c.io/agent-sandbox/internal/volstore"
	"k8c.io/agent-sandbox/internal/worktree"
)

// shortID abbreviates a container ID the way podman ps does.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// sandboxContainers filters out one-shot volume helper containers (init and
// migration), which carry the project labels but are not sandboxes (spec 2.1,
// 3.5).
func sandboxContainers(cs []engine.Container) []engine.Container {
	out := make([]engine.Container, 0, len(cs))
	for _, c := range cs {
		if c.Labels[labels.VolumeName] != "" {
			continue
		}
		out = append(out, c)
	}
	return out
}

// Status lists the sandboxes of this project, or of all projects, with
// their volumes in the latter case (spec 2.3, 3.5).
func Status(ctx context.Context, all bool, out io.Writer) error {
	e, err := resolve()
	if err != nil {
		return err
	}
	if err := e.prepare(ctx); err != nil {
		return err
	}
	return e.status(ctx, all, out)
}

func (e *env) status(ctx context.Context, all bool, out io.Writer) error {
	filter := labels.Owned()
	if !all {
		filter[labels.ProjectID] = e.proj.ID
	}
	cs, err := e.pm.ListContainers(ctx, filter)
	if err != nil {
		return err
	}
	cs = sandboxContainers(cs)
	binHash := ""
	if exe, err := executable(); err == nil {
		binHash, _ = selfbin.HashForHost(exe)
	}
	slices.SortFunc(cs, func(a, b engine.Container) int {
		return strings.Compare(a.Labels[labels.Project]+a.Labels[labels.Name],
			b.Labels[labels.Project]+b.Labels[labels.Name])
	})

	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	if len(cs) == 0 {
		fmt.Fprintln(out, "no sandboxes")
	} else {
		fmt.Fprintln(tw, "NAME\tCONTAINER\tSTATE\tUPTIME\tSESSIONS\tSTALE\tGIT\tPROJECT")
		for _, c := range cs {
			uptime, sessions := "-", "-"
			if c.State == "running" {
				uptime = formatUptime(time.Since(time.Unix(c.StartedAt, 0)))
				if n, err := e.pm.SessionCount(ctx, c.ID); err == nil {
					sessions = fmt.Sprint(n)
				}
			}
			stale := "no"
			if e.isStale(ctx, c, binHash) {
				stale = "yes"
			}
			id := c.ID
			if !e.pm.ContainerIDsAreNames() {
				id = shortID(id)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				c.Labels[labels.Name], id, c.State, uptime, sessions, stale,
				c.Labels[labels.GitMode], c.Labels[labels.Project])
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if !all {
		return nil
	}

	byProject, err := e.volumeNames(ctx)
	if err != nil {
		return err
	}
	if len(byProject) == 0 {
		return nil
	}
	fmt.Fprintln(out)
	fmt.Fprintln(tw, "PROJECT-ID\tVOLUMES")
	for _, id := range slices.Sorted(func(yield func(string) bool) {
		for k := range byProject {
			if !yield(k) {
				return
			}
		}
	}) {
		names := byProject[id]
		slices.Sort(names)
		fmt.Fprintf(tw, "%s\t%s\n", id, strings.Join(names, " "))
	}
	fmt.Fprintln(tw, "\t(remove with: agent-sandbox prune volumes, in the project; --orphaned for deleted projects)")
	return tw.Flush()
}

// volumeNames lists every project's home/cache state by logical volume name:
// runtime named volumes (podman) plus host-directory-backed volumes (Apple
// container, spec 3.5).
func (e *env) volumeNames(ctx context.Context) (map[string][]string, error) {
	vs, err := e.pm.ListVolumes(ctx, labels.Owned())
	if err != nil {
		return nil, err
	}
	byProject := map[string][]string{}
	for _, v := range vs {
		id := v.Labels[labels.ProjectID]
		byProject[id] = append(byProject[id], v.Name)
	}
	hostDirs, err := volstore.List(volstore.Root(e.paths.DataDir))
	if err != nil {
		return nil, err
	}
	for _, v := range hostDirs {
		name := mounts.VolumeName(v.ProjectID, v.Suffix)
		if !slices.Contains(byProject[v.ProjectID], name) {
			byProject[v.ProjectID] = append(byProject[v.ProjectID], name)
		}
	}
	return byProject, nil
}

// isStale reports whether a sandbox runs an older binary, or an image whose
// tag a newer build has taken over.
func (e *env) isStale(ctx context.Context, c engine.Container, binHash string) bool {
	if binHash != "" && c.Labels[labels.Binary] != binHash {
		return true
	}
	tags, err := e.pm.ImageTags(ctx, c.Labels[labels.ImageID])
	return err != nil || len(tags) == 0
}

func formatUptime(d time.Duration) string {
	switch {
	case d < time.Minute:
		return d.Truncate(time.Second).String()
	case d < time.Hour:
		return d.Truncate(time.Minute).String()
	default:
		return strings.TrimSuffix(d.Truncate(time.Minute).String(), "0s")
	}
}

// Stop stops a sandbox of this project now, or all of them, instead of
// waiting for the idle timeout.
func Stop(ctx context.Context, name string, all bool, out io.Writer) error {
	e, err := resolve()
	if err != nil {
		return err
	}
	if err := e.prepare(ctx); err != nil {
		return err
	}
	filter := map[string]string{labels.ProjectID: e.proj.ID}
	if !all {
		if err := project.ValidateName(name); err != nil {
			return err
		}
		filter = labels.Lookup(e.proj.ID, name)
	}
	cs, err := e.pm.ListContainers(ctx, filter)
	if err != nil {
		return err
	}
	cs = sandboxContainers(cs)
	if len(cs) == 0 {
		fmt.Fprintln(out, "no sandbox to stop")
		return nil
	}
	return e.stopContainers(ctx, cs, out)
}

// stopContainers stops every given container, collecting per-container
// errors so one sandbox's cleanup failure does not leave the others running.
func (e *env) stopContainers(ctx context.Context, cs []engine.Container, out io.Writer) error {
	var errs []error
	for _, c := range cs {
		if err := e.stopContainer(ctx, c); err != nil {
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		fmt.Fprintf(out, "stopped %s\n", c.Labels[labels.Name])
	}
	return errors.Join(errs...)
}

func (e *env) stopContainer(ctx context.Context, c engine.Container) error {
	if len(c.Names) == 0 || c.Names[0] == "" {
		return fmt.Errorf("container %s has no name; refusing to stop it without serializing with its start", c.ID)
	}
	name := c.Names[0]
	// Serialize with a concurrent start of the same sandbox: run holds this
	// lock from its network ensure through the container start (spec 12.5),
	// so stop cannot tear down what is being started. The wait honours the
	// command's context, so Ctrl-C/SIGTERM ends it instead of blocking.
	unlock, err := flock.LockContext(ctx, filepath.Join(e.paths.RuntimeDir, name+".lock"))
	if err != nil {
		return err
	}
	defer unlock()
	// The caller listed before the lock: a concurrent start may have
	// replaced the container since, and acting on the stale ID could remove
	// a fresh container the listing called stopped.
	cur, cerr := e.currentContainer(ctx, c)
	if cerr != nil {
		// Presence is unknown: still clear the staged copies (they can hold
		// a kubeconfig), but never touch the network.
		return errors.Join(cerr, engine.RemoveStaged(e.paths.DataDir, name))
	}
	if cur != nil {
		c = *cur
	} else {
		c = engine.Container{Names: []string{name}, Labels: c.Labels}
	}
	var errs []error
	if c.ID != "" && c.State == "running" {
		if err := e.pm.Stop(ctx, c.ID, 10); err != nil {
			errs = append(errs, err)
		}
	}
	gone := c.ID == ""
	if !gone {
		if err := e.pm.Remove(ctx, c.ID); err != nil {
			errs = append(errs, err)
			present, perr := e.containerPresent(ctx, c.ID, name)
			if perr != nil {
				errs = append(errs, perr)
			} else {
				gone = !present
			}
		} else {
			gone = true
		}
	}
	// The staged copies go even if removal failed: they can hold a
	// kubeconfig. The network is Apple container's, the sandbox's own, named
	// after it, and is removed only when the container is actually gone.
	if err := engine.RemoveStaged(e.paths.DataDir, name); err != nil {
		errs = append(errs, err)
	}
	if gone {
		if err := e.pm.NetworkRemove(ctx, name, containerNetworkLabels(c)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// currentContainer returns the container that now carries c's ID or name,
// or nil when it is gone. It runs under the caller's sandbox lock, so the
// answer cannot change while stop acts on it.
func (e *env) currentContainer(ctx context.Context, c engine.Container) (*engine.Container, error) {
	name := ""
	if len(c.Names) > 0 {
		name = c.Names[0]
	}
	filter := map[string]string{}
	if c.Labels[labels.ProjectID] != "" && c.Labels[labels.Name] != "" {
		filter = labels.Lookup(c.Labels[labels.ProjectID], c.Labels[labels.Name])
	}
	cs, err := e.pm.ListContainers(ctx, filter)
	if err != nil {
		return nil, err
	}
	for i := range cs {
		if cs[i].ID == c.ID || (name != "" && len(cs[i].Names) > 0 && cs[i].Names[0] == name) {
			return &cs[i], nil
		}
	}
	return nil, nil
}

// containerNetworkLabels returns the full labels.Network expectation for the
// network named after c. Missing container labels stay empty so NetworkRemove
// refuses to delete a network whose ownership cannot be proven.
func containerNetworkLabels(c engine.Container) map[string]string {
	return labels.Network(
		project.Project{Root: c.Labels[labels.Project], ID: c.Labels[labels.ProjectID]},
		c.Labels[labels.Name])
}

// containerPresent reports whether a container with id or name still exists.
func (e *env) containerPresent(ctx context.Context, id, name string) (bool, error) {
	cs, err := e.pm.ListContainers(ctx, nil)
	if err != nil {
		return false, err
	}
	for _, c := range cs {
		if c.ID == id || c.ID == name || slices.Contains(c.Names, id) || slices.Contains(c.Names, name) {
			return true, nil
		}
	}
	return false, nil
}

// WorktreeList shows this project's sandbox worktrees (spec 5.3).
func WorktreeList(ctx context.Context, out io.Writer) error {
	e, err := resolve()
	if err != nil {
		return err
	}
	if err := e.prepare(ctx); err != nil {
		return err
	}
	dirs, err := worktree.Dirs(e.paths.DataDir, e.proj.Root, e.proj.ID, hostVolumes)
	if err != nil {
		return err
	}
	var paths []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, ent := range entries {
			if ent.IsDir() {
				paths = append(paths, filepath.Join(dir, ent.Name()))
			}
		}
	}
	if len(paths) == 0 {
		fmt.Fprintln(out, "no worktrees")
		return nil
	}
	git := hostgit.Runner{}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tBRANCH\tAHEAD\tDIRTY\tRUNNING\tPATH")
	for _, path := range paths {
		name := filepath.Base(path)
		branch := worktree.Branch(name)
		ahead := "?"
		if b, err := git.Run(ctx, e.proj.Root, "rev-list", "--count", "HEAD.."+branch); err == nil {
			ahead = strings.TrimSpace(string(b))
		}
		dirty := "?"
		if d, err := worktreeDirty(ctx, git, path); err == nil {
			dirty = yesNo(d)
		}
		running := "no"
		if cs, err := e.pm.ListContainers(ctx, labels.Lookup(e.proj.ID, name)); err == nil {
			for _, c := range cs {
				if c.State == "running" {
					running = "yes"
				}
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", name, branch, ahead, dirty, running, path)
	}
	return tw.Flush()
}

// worktreeDirty runs git status in a worktree the agent controls; the
// hardened runner keeps its hooks and fsmonitor from running.
func worktreeDirty(ctx context.Context, git hostgit.Runner, path string) (bool, error) {
	out, err := git.Run(ctx, path, "status", "--porcelain")
	if err != nil {
		return false, err
	}
	return len(strings.TrimSpace(string(out))) > 0, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// WorktreeRm removes a sandbox worktree. It refuses while the sandbox runs
// or the worktree is dirty, unless forced. The branch stays unless
// deleteBranch is set.
func WorktreeRm(ctx context.Context, name string, force, deleteBranch bool, out io.Writer) error {
	if err := project.ValidateName(name); err != nil {
		return err
	}
	e, err := resolve()
	if err != nil {
		return err
	}
	if err := e.prepare(ctx); err != nil {
		return err
	}
	cs, err := e.pm.ListContainers(ctx, labels.Lookup(e.proj.ID, name))
	if err != nil {
		return err
	}
	for _, c := range cs {
		if c.State == "running" && !force {
			return fmt.Errorf("sandbox %s is running; 'agent-sandbox stop -n %s' first, or use --force", name, name)
		}
		if err := e.stopContainer(ctx, c); err != nil {
			return err
		}
	}

	git := hostgit.Runner{}
	dirs, err := worktree.Dirs(e.paths.DataDir, e.proj.Root, e.proj.ID, hostVolumes)
	if err != nil {
		return err
	}
	path := worktree.Find(dirs, name)
	if _, err := os.Lstat(path); err == nil {
		dirty, err := worktreeDirty(ctx, git, path)
		if err != nil {
			return err
		}
		if dirty && !force {
			return fmt.Errorf("worktree %s has uncommitted changes; commit them, or use --force to discard them", path)
		}
		args := []string{"worktree", "remove"}
		if force {
			args = append(args, "--force")
		}
		if _, err := git.Run(ctx, e.proj.Root, append(args, path)...); err != nil {
			return err
		}
		fmt.Fprintf(out, "removed worktree %s\n", path)
	} else {
		if _, err := git.Run(ctx, e.proj.Root, "worktree", "prune"); err != nil {
			return err
		}
	}
	if deleteBranch {
		branch := worktree.Branch(name)
		if _, err := git.Run(ctx, e.proj.Root, "branch", "-D", branch); err != nil {
			return err
		}
		fmt.Fprintf(out, "deleted branch %s\n", branch)
	}
	return nil
}

// InitOptions are the init flags.
type InitOptions struct {
	// Base, if not empty (one of config.Bases), is written to config.toml.
	Base string
	// Caches, if DetectCaches is false, are the cache presets written to
	// config.toml; empty leaves the caches key commented out.
	Caches []string
	// DetectCaches picks the cache presets from the project's files instead.
	DetectCaches bool
}

// cacheMarkers maps each cache preset to the files at the project root that
// select it in init's detection.
var cacheMarkers = []struct {
	preset string
	files  []string
}{
	{"go", []string{"go.mod", "go.work"}},
	{"npm", []string{"package.json"}},
	{"pip", []string{"requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile"}},
}

// detectCaches returns the cache presets whose marker files exist at the
// project root. It only stats the root: no subdirectories, no git.
func detectCaches(root string) []string {
	var caches []string
	for _, m := range cacheMarkers {
		for _, f := range m.files {
			if fi, err := os.Stat(filepath.Join(root, f)); err == nil && fi.Mode().IsRegular() {
				caches = append(caches, m.preset)
				break
			}
		}
	}
	return caches
}

// Init scaffolds .agent-sandbox/ and records it as trusted (spec 3.4). A
// non-empty base (one of config.Bases) is written to config.toml; otherwise
// the base key stays commented out and the global config or the default
// applies. Cache presets are written the same way, either given or detected
// from the project's files.
func Init(_ context.Context, o InitOptions, out io.Writer) error {
	base := o.Base
	if base != "" && !slices.Contains(config.Bases, base) {
		return fmt.Errorf("--base %q is not one of %s", base, strings.Join(config.Bases, ", "))
	}
	var caches []string
	for _, c := range o.Caches {
		if c = strings.TrimSpace(c); c == "" || slices.Contains(caches, c) {
			continue
		}
		if _, ok := config.CachePresets[c]; !ok {
			return fmt.Errorf("--caches %q is not one of %s", c, strings.Join(cachePresetNames(), ", "))
		}
		caches = append(caches, c)
	}
	e, err := resolve()
	if err != nil {
		return err
	}
	release, err := e.holdPruneLock()
	if err != nil {
		return err
	}
	defer release()
	if o.DetectCaches {
		caches = detectCaches(e.proj.Root)
	}
	dir := filepath.Join(e.proj.Root, trust.DirName)
	if _, err := os.Lstat(dir); err == nil {
		return fmt.Errorf("%s already exists; edit it, then run 'agent-sandbox trust'", dir)
	}
	// Scan and prompt before creating anything: an error or Ctrl-C must not
	// leave an empty .agent-sandbox/ that makes every later init refuse.
	goProject := slices.Contains(caches, "go")
	domains, err := e.declaredHosts(caches, out)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	files := map[string]string{"config.toml": scaffoldConfig(base, caches, domains), "Containerfile": scaffoldContainerfile(base, goProject)}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			return err
		}
	}
	c, err := trust.Evaluate(e.proj.Root, e.trustStore())
	if err != nil {
		return err
	}
	defer c.Discard()
	if c.State == trust.Untrusted {
		if err := c.Approve(); err != nil {
			return err
		}
	}
	fmt.Fprint(out, initSummary(caches, o.DetectCaches))
	fmt.Fprintf(out, "created %s/config.toml and %s/Containerfile (trusted); after editing them, run 'agent-sandbox trust'\n", dir, dir)
	return nil
}

// initSummary is what init prints about the caches and the Go install. Go
// is installed for the go cache, which detection selects for a go.mod or
// go.work and --caches selects without either.
func initSummary(caches []string, detected bool) string {
	var b strings.Builder
	if len(caches) > 0 {
		how := ""
		if detected {
			how = " (detected; override with --caches)"
		}
		fmt.Fprintf(&b, "caches: %s%s\n", strings.Join(caches, ", "), how)
	}
	if slices.Contains(caches, "go") {
		why := "the go cache is selected"
		if detected {
			why = "go.mod or go.work found"
		}
		fmt.Fprintf(&b, "Containerfile: installs Go (%s)\n", why)
	}
	return b.String()
}

// declaredHosts scans the project for the hosts it fetches from and offers
// to allow them (spec 4.5); it returns those to put into allow_domains.
func (e *env) declaredHosts(caches []string, out io.Writer) ([]string, error) {
	found, err := pkghosts.Scan(e.proj.Root)
	if err != nil {
		return nil, fmt.Errorf("scanning the project for package hosts: %w", err)
	}
	allowed := append(slices.Clone(config.DefaultAllowDomains), config.CacheDomains(caches)...)
	if !interactive() {
		return offerDeclaredHosts(found, allowed, false, nil, out)
	}
	term := setup.NewTerminal(os.Stdin, os.Stderr)
	return offerDeclaredHosts(found, allowed, true, term.Confirm, os.Stderr)
}

// cachePresetNames returns the known cache presets, sorted.
func cachePresetNames() []string {
	names := make([]string, 0, len(config.CachePresets))
	for k := range config.CachePresets {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// baseTemplateLine and cachesTemplateLine are lines of configTemplate that
// init can set.
const (
	baseTemplateLine   = `# base          = "fedora:45"         # fedora:45 | debian:12 | ubuntu:26.04 | alpine:3`
	cachesTemplateLine = `# caches        = ["go"]              # go | npm | pip`

	allowDomainsTemplateLine = `# allow_domains = []                  # allowlist mode, on top of the agent API defaults`
)

const configTemplate = `# agent-sandbox project config. Changes need approval: 'agent-sandbox trust'.
# The global config is ~/.config/agent-sandbox/config.toml; lists add up,
# other keys here override it.

` + baseTemplateLine + `
# command       = ["claude"]          # default command; bash -l if unset
# network       = "restricted"        # restricted | open | allowlist
# allow_cidrs   = []                  # extra reachable private addresses
` + allowDomainsTemplateLine + `
# git           = "ro"                # ro | worktree
# idle_timeout  = "10m"
# readonly      = []                  # extra read-only paths, project-relative
# worktree_copy = []                  # worktree mode: untracked files copied into a new worktree
# env           = {}
# mounts        = []                  # [{ src = "~/.kube/kind.yaml", dst = "~/.kube/config", ro = true }]
` + cachesTemplateLine + `
# resources     = { memory = "8g", cpus = 4, pids = 4096 }
# strict        = false               # refuse to start while scan findings are unresolved
# allow_case_insensitive_fs is global only, in ~/.config/agent-sandbox/config.toml (macOS; see README)
# secrets_store is global only: "file" (default) or "keychain" (macOS; see README)
# keychain_prompt = true asks on every Keychain read (global only; see README)
# projects_dir is global only: where to clone a project from a case-insensitive disk (macOS; setup sets it)
# git_user_name  = ""                 # worktree mode commit identity, default "agent-sandbox (<name>)"
# git_user_email = ""                 # default "agent-sandbox@localhost"
`

const containerfileTemplate = `# Project image, built on the agent-sandbox base image (%s with git,
# ripgrep, gcc, node and the agents). RUN steps run as root at build time;
# sessions run as your uid.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}

%s
`

// scaffoldConfig returns the config.toml init writes: configTemplate, with
// the base, caches and allow_domains keys set if not empty.
func scaffoldConfig(base string, caches, domains []string) string {
	cfg := configTemplate
	if len(domains) > 0 {
		cfg = setTemplateLine(cfg, allowDomainsTemplateLine, "[]", quoteList(domains))
	}
	if base != "" {
		cfg = setTemplateLine(cfg, baseTemplateLine, `"fedora:45"`, strconv.Quote(base))
	}
	if len(caches) > 0 {
		cfg = setTemplateLine(cfg, cachesTemplateLine, `["go"]`, quoteList(caches))
	}
	return cfg
}

// quoteList renders a TOML list of strings.
func quoteList(vs []string) string {
	quoted := make([]string, len(vs))
	for i, v := range vs {
		quoted[i] = strconv.Quote(v)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// setTemplateLine uncomments line in cfg and replaces its example value,
// keeping the trailing comment aligned where the new value fits.
func setTemplateLine(cfg, line, example, value string) string {
	i, j := strings.Index(line, example), strings.LastIndex(line, " # ")
	set := line[:i] + fmt.Sprintf("%-*s", j-i, value) + line[j:]
	return strings.Replace(cfg, line, strings.TrimPrefix(set, "# "), 1)
}

// scaffoldContainerfile returns the Containerfile init writes, with an
// example in the base's package manager. An empty base is the default.
func scaffoldContainerfile(base string, goProject bool) string {
	if base == "" {
		base = config.Bases[0]
	}
	name, example := "Fedora", "RUN dnf -y install golang && dnf clean all"
	switch image.Distro(base) {
	case "debian", "ubuntu":
		name = map[string]string{"debian": "Debian", "ubuntu": "Ubuntu"}[image.Distro(base)]
		example = "RUN apt-get update && apt-get install -y --no-install-recommends golang-go && rm -rf /var/lib/apt/lists/*"
	case "alpine":
		name, example = "Alpine", "RUN apk add --no-cache go"
	}
	if goProject {
		example = "# Go, for the go cache. GOTOOLCHAIN=auto lets a newer go directive in go.mod or\n" +
			"# go.work fetch that toolchain from proxy.golang.org (Fedora's default is local).\n" +
			example + "\nENV GOTOOLCHAIN=auto"
	} else {
		example = "# " + example
	}
	return fmt.Sprintf(containerfileTemplate, name, example)
}
