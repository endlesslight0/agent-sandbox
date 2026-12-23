// Package app wires the packages together into the CLI's commands (spec 2.3, 2.4).
package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/credstore"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/trust"
	"k8c.io/agent-sandbox/internal/worktree"

	"golang.org/x/term"
)

// env is the resolved host context shared by the commands.
type env struct {
	paths paths.Paths
	cwd   string
	proj  project.Project
	pm    engine.Engine

	// gitDirs looks up a project's git directories; nil means hostgit.GitDirs.
	gitDirs func(root string) (gitDir, commonDir string, ok bool, err error)
	// networkCleanupTimeout overrides defaultNetworkCleanupTimeout for a failed
	// start's network cleanup; zero means the default.
	networkCleanupTimeout time.Duration
	// openStore opens the credential profile store; nil means
	// credstore.Open (the host keychain).
	openStore func() (*credstore.Store, error)
}

// hostVolumes describes the host volumes for worktree placement (spec 5.3).
func hostVolumes() worktree.Volumes {
	return worktree.Volumes{CaseSensitive: hostfs.CaseSensitive, MountPoint: hostfs.MountPoint}
}

// canonicalHostPath resolves symlinks and the on-disk case/firmlink spelling
// of p, keeping missing trailing components.
func canonicalHostPath(p string) string {
	return fspath.Canonical(fspath.Real(p))
}

// canonicalPaths canonicalizes the host config, data and runtime directories
// so one on-disk spelling is used for project IDs, trust, baselines, volumes
// and mounts. Home is kept as the raw $HOME spelling because it is the guest
// home path (the home-volume mount destination and session HOME); host-side
// comparisons and protected-path checks canonicalize it where needed.
func canonicalPaths(p paths.Paths) paths.Paths {
	p.ConfigHome = canonicalHostPath(p.ConfigHome)
	p.DataHome = canonicalHostPath(p.DataHome)
	p.XDGRuntime = canonicalHostPath(p.XDGRuntime)
	p.ConfigDir = canonicalHostPath(p.ConfigDir)
	p.DataDir = canonicalHostPath(p.DataDir)
	p.RuntimeDir = canonicalHostPath(p.RuntimeDir)
	return p
}

// hostPaths is paths.FromEnv canonicalized (canonicalPaths): every command,
// in a project or not, uses the one on-disk spelling of the config, data and
// runtime directories, which the no-follow volume store walks require.
func hostPaths(getenv func(string) string) (paths.Paths, error) {
	p, err := paths.FromEnv(getenv)
	if err != nil {
		return paths.Paths{}, err
	}
	return canonicalPaths(p), nil
}

// resolve finds the paths and the project for the current directory.
func resolve() (*env, error) {
	p, err := hostPaths(os.Getenv)
	if err != nil {
		return nil, err
	}
	wd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	cwd, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return nil, err
	}
	cwd = canonicalHostPath(cwd)
	proj := project.Resolve(cwd)
	proj.Root = canonicalHostPath(proj.Root)
	proj.ID = project.ComputeID(proj.Root)
	resolvedHome := canonicalHostPath(p.Home)
	protected := []string{p.ConfigDir, p.DataDir, p.XDGRuntime, filepath.Join(resolvedHome, ".ssh"), filepath.Join(resolvedHome, ".gnupg")}
	protected = append(protected, hostProtectedPaths()...)
	// Worktrees on the project's volume (spec 5.3).
	vb, err := worktree.VolumeBase(p.DataDir, proj.Root, hostVolumes())
	if err != nil {
		return nil, err
	}
	if vb != "" {
		protected = append(protected, vb)
	}
	if err := project.CheckRoot(proj.Root, resolvedHome, protected); err != nil {
		return nil, err
	}
	return &env{paths: p, cwd: cwd, proj: proj, pm: newEngine()}, nil
}

// prepare checks the runtime and creates the runtime dir.
func (e *env) prepare(ctx context.Context) error {
	if err := e.pm.Check(ctx); err != nil {
		return err
	}
	return os.MkdirAll(e.paths.RuntimeDir, 0o700)
}

// holdPruneLock takes the prune lock shared, so prune waits until this
// command has stopped creating or reading what prune removes. The returned
// func releases it and may be called more than once.
func (e *env) holdPruneLock() (func(), error) {
	unlock, err := flock.LockShared(e.paths.PruneLock())
	if err != nil {
		return nil, err
	}
	return sync.OnceFunc(unlock), nil
}

func (e *env) trustStore() trust.Store {
	return trust.NewStore(e.paths.DataDir, e.proj.ID)
}

// errUntrusted is returned when approval is needed but nobody can give it.
var errUntrusted = errors.New("untrusted sandbox config; run 'agent-sandbox trust'")

// checkTrust gates .agent-sandbox/ (spec 3.4): trusted or absent passes; an
// untrusted one is shown and prompted for on a terminal, refused otherwise.
func (e *env) checkTrust() (trust.State, error) {
	c, err := trust.Evaluate(e.proj.Root, e.trustStore())
	if err != nil {
		return 0, err
	}
	defer c.Discard()
	if c.State != trust.Untrusted {
		return c.State, nil
	}
	if !interactive() {
		return 0, errUntrusted
	}
	ok, err := trust.PromptContext(c, e.proj.Root, e.trustPromptContext(), os.Stdin, os.Stderr)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, errors.New("sandbox config not trusted")
	}
	if err := c.Approve(); err != nil {
		return 0, fmt.Errorf("recording approval: %w", err)
	}
	return trust.Trusted, nil
}

// trustPromptContext returns the global-only settings shown alongside the
// project config diff in both the implicit run prompt and `agent-sandbox
// trust` (spec 3.4).
func (e *env) trustPromptContext() string {
	if g, err := e.loadConfig(trust.Implicit); err == nil && g.AllowCaseInsensitiveFS {
		return "  allow_case_insensitive_fs = true (global): protected files on a case-insensitive volume are hashed before the session and changes are reported afterwards, not prevented.\n"
	}
	return ""
}

// projectConfig is the project config file to load for a checkTrust state:
// the approved snapshot's copy when trusted, none otherwise. An Implicit
// project had no .agent-sandbox/ when checked, so a config.toml that
// appears later is unapproved and ignored.
func (e *env) projectConfig(state trust.State) string {
	if state != trust.Trusted {
		return ""
	}
	return filepath.Join(e.trustStore().SnapshotDir(), "config.toml")
}

// configEnv is the host context used to validate config mounts.
func (e *env) configEnv() config.Env {
	p := e.paths
	return config.Env{
		Home:        p.Home,
		ConfigHome:  p.ConfigHome,
		DataHome:    p.DataHome,
		XDGRuntime:  p.XDGRuntime,
		DataDir:     p.DataDir,
		ProjectRoot: e.proj.Root,
		PathDirs:    filepath.SplitList(os.Getenv("PATH")),
		MountPoint:  hostfs.MountPoint,
	}
}

// loadConfig loads the global config and, if the project is trusted, the
// approved project config.
func (e *env) loadConfig(state trust.State) (config.Config, error) {
	p := e.paths
	return config.Load(p.GlobalConfig(), e.projectConfig(state), e.configEnv())
}

// interactive reports whether a person can answer a prompt.
func interactive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
}

// images are the images a sandbox of this project runs.
type images struct {
	base    string // base image tag, also used for volume init
	tag     string // the sandbox image: project image if any, else base
	imageID string
}

// ensureImages builds what is missing (or everything with force), on the
// base image base (config key base). The
// project image is built from the trusted snapshot, never the live dir.
func (e *env) ensureImages(ctx context.Context, state trust.State, base string, opts image.BuildOptions, force bool) (images, error) {
	var im images
	var err error
	if im.base, err = image.EnsureBase(ctx, e.pm, base, e.paths.BaseOverrideDir(), e.paths.RuntimeDir, opts, force, os.Stderr); err != nil {
		return im, err
	}
	baseID, err := e.pm.ImageID(ctx, im.base)
	if err != nil {
		return im, err
	}
	im.tag, im.imageID = im.base, baseID
	if state != trust.Trusted {
		return im, nil
	}
	snap := e.trustStore().SnapshotDir()
	if _, err := os.Stat(filepath.Join(snap, "Containerfile")); err != nil {
		return im, nil
	}
	im.tag, err = image.EnsureProject(ctx, e.pm, image.ProjectInput{
		ProjectID:   e.proj.ID,
		ProjectRoot: e.proj.Root,
		ContextDir:  snap,
		BaseTag:     im.base,
		BaseImageID: baseID,
		WorkDir:     e.paths.RuntimeDir,
	}, opts, force, os.Stderr)
	if err != nil {
		return im, err
	}
	im.imageID, err = e.pm.ImageID(ctx, im.tag)
	return im, err
}

// executable is the running binary with symlinks (such as asb) resolved.
func executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}
