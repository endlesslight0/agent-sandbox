//go:build darwin

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/doctor"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/pkghosts"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/secrets"
	"k8c.io/agent-sandbox/internal/selfbin"
	"k8c.io/agent-sandbox/internal/setup"
	"k8c.io/agent-sandbox/internal/trust"
)

// Doctor runs the read-only first-time setup checks and prints the table.
// It returns the exit code: 0 when no check fails, 1 when one does.
func Doctor(ctx context.Context, out io.Writer) (int, error) {
	p, err := hostPaths(os.Getenv)
	if err != nil {
		return 1, err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return 1, err
	}
	proj, err := doctorProject(cwd)
	if err != nil {
		return 1, err
	}
	cfg, cfgErr := config.Load(p.GlobalConfig(), "", setupConfigEnv(p))
	if cfgErr != nil {
		cfg = config.Defaults()
	}
	e := newEngine()
	pr := runtimeProbes(ctx, p, e)
	pr.GlobalConfigErr = cfgErr
	pr.Secrets = inspectSecrets(ctx, p.SecretsFile(), cfg.SecretsStore, secrets.ServiceFor(p), cfg.KeychainPrompt)
	pr.HostClaude = lookPath("claude")
	pr.HostOpenCode = lookPath("opencode")
	pr.Project = doctor.Project{
		IsProject:            proj.HasGit,
		AllowCaseInsensitive: cfg.AllowCaseInsensitiveFS,
		ProjectsDir:          cfg.ProjectsDir,
	}
	if cfg.ProjectsDir != "" {
		pr.Project.ProjectsDirCaseSensitive, pr.Project.ProjectsDirErr = hostfs.CaseSensitive(cfg.ProjectsDir)
	}
	pr.Seed = inspectSeed(p.HomeSeedDir())
	pr.CaseSensitiveVolumes, pr.CaseVolumesErr = caseProbes{home: p.Home, out: setup.ExecOutput{}}.CaseSensitiveVolumes()
	pr.HomeCaseSensitive, pr.HomeCaseErr = hostfs.CaseSensitive(p.Home)

	if proj.HasGit {
		// The project config is parsed only, never acted on: doctor reads it
		// to know the network mode, trusted or not.
		env := setupConfigEnv(p)
		env.ProjectRoot = proj.Root
		if pc, err := config.Load(p.GlobalConfig(), filepath.Join(proj.Root, trust.DirName, "config.toml"), env); err == nil && pc.Network == "allowlist" {
			pr.Project.Allowlist = true
			found, err := pkghosts.Scan(proj.Root)
			pr.Project.HostsErr = err
			dedicated, _ := unallowedHosts(found, pc.AllowDomainsWithDefaults())
			for _, h := range dedicated {
				pr.Project.UnallowedHosts = append(pr.Project.UnallowedHosts, h.Name)
			}
		}
	}
	if cs, err := hostfs.CaseSensitive(proj.Root); err == nil {
		pr.Project.CaseSensitive = cs
	} else {
		pr.Project.CaseErr = err
	}

	// The current tag only: an old tag left by an upgrade is not the image a
	// run would use (setup checks the same one).
	if tag, err := image.BaseTagFor(cfg.Base, p.BaseOverrideDir()); err != nil {
		pr.BaseImageErr = err
	} else if ok, err := e.ImageExists(ctx, tag); err != nil {
		pr.BaseImageErr = err
	} else {
		pr.BaseImage = ok
	}

	checks := doctor.Run(ctx, pr)
	fmt.Fprint(out, doctor.Render(checks))
	for _, c := range checks {
		if c.Status == doctor.Fail {
			return 1, nil
		}
	}
	return 0, nil
}

// doctorProject resolves the project for the working directory wd with the
// canonical on-disk spelling resolve uses (spec 12.6), so doctor probes the
// project root a run would use.
func doctorProject(wd string) (project.Project, error) {
	cwd, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return project.Project{}, err
	}
	return resolveProject(canonicalHostPath(cwd)), nil
}

// runtimeProbes collects the host and runtime checks that both doctor and
// setup need. It makes no writes and goes through the Apple container
// wrapper, never a raw `container` command.
func runtimeProbes(ctx context.Context, p paths.Paths, e engine.Engine) doctor.Probes {
	client, ok := e.(applecontainer.Client)
	if !ok {
		return doctor.Probes{Container: doctor.Tool{Err: fmt.Errorf("no Apple container client")}}
	}
	info := client.Host(ctx)
	pr := doctor.Probes{
		Platform:       doctor.Platform{GOOS: info.OS, GOARCH: info.Arch, Version: info.OSVersion, VersionErr: info.OSVersionErr},
		Container:      doctor.Tool{Path: info.Path, Version: info.Version, Err: info.VersionErr},
		ServiceRunning: info.ServiceRunning,
	}
	appRoot := info.AppRoot
	if appRoot == "" {
		appRoot = filepath.Join(p.Home, "Library", "Application Support", "com.apple.container")
	}
	pr.KernelInstalled = kernelInstalled(appRoot, info.Arch)
	if _, err := selfbin.LinuxBinary(); err == nil {
		pr.GuestBinary = true
	} else {
		pr.GuestErr = err
	}
	return pr
}

// baseImageTag returns the current base image tag, or "" when it is not
// built. It computes the same tag image.EnsureBase uses.
// kernelInstalled reports whether Apple container's default kernel is
// installed: <appRoot>/kernels/default.kernel-<arch>, which the CLI makes a
// symlink to the versioned vmlinux file (seen with container CLI 1.8.0), so
// the link is followed to a regular file.
func kernelInstalled(appRoot, arch string) bool {
	fi, err := os.Stat(filepath.Join(appRoot, "kernels", "default.kernel-"+arch))
	return err == nil && fi.Mode().IsRegular()
}

func baseImageTag(ctx context.Context, e engine.Engine, p paths.Paths, base string) string {
	dir, cleanup, err := image.BaseContext(base, p.BaseOverrideDir(), p.RuntimeDir)
	if err != nil {
		return ""
	}
	defer cleanup()
	tag, err := image.BaseTag(dir)
	if err != nil {
		return ""
	}
	ok, err := e.ImageExists(ctx, tag)
	if err != nil || !ok {
		return ""
	}
	return tag
}

// setupProbes is doctor's check input for setup: the runtime facts plus the
// global config error. setup fills only the fields it needs.
func setupProbes(ctx context.Context, p paths.Paths, e engine.Engine, cfgErr error) doctor.Probes {
	pr := runtimeProbes(ctx, p, e)
	pr.GlobalConfigErr = cfgErr
	return pr
}

// setupConfigEnv is the host context for loading and validating the global
// config outside a project (setup.ConfigEnv, shared with setup's editor).
func setupConfigEnv(p paths.Paths) config.Env { return setup.ConfigEnv(p) }

func lookPath(name string) string {
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

// inspectSecrets reads the stores under ctx, doctor's command context: a
// Keychain read can wait on an access prompt and must stop with it.
func inspectSecrets(ctx context.Context, path, storeKind, keychainService string, keychainPrompt bool) doctor.Secrets {
	if storeKind == "" {
		storeKind = "file"
	}
	file := secrets.FileStore{Path: path}
	fileKeys, fileKeysErr := file.Keys(ctx)
	keychain := secrets.NewKeychainStore(secrets.ExecRunner{}, keychainService, keychainPrompt)
	keychainKeys, keychainErr := keychain.Keys(ctx)

	s := doctor.Secrets{
		Path:         path,
		Store:        storeKind,
		Service:      keychainService,
		FileKeys:     fileKeys,
		KeychainKeys: keychainKeys,
	}
	var selected secrets.Store
	switch storeKind {
	case "keychain":
		selected = keychain
		s.Keys = keychainKeys
		if keychainErr != nil {
			s.Err = keychainErr
		}
	case "file":
		selected = file
		s.Keys = fileKeys
		present, err := config.CheckSecrets(path)
		if err != nil {
			var modeErr *config.SecretsModeError
			if errors.As(err, &modeErr) {
				s.Present = true
				s.Mode = modeErr.Mode
			}
			s.Err = err
		} else if present {
			s.Present = true
			if fi, err := os.Lstat(path); err == nil {
				s.Mode = fi.Mode()
			}
		}
		if fileKeysErr != nil {
			s.Err = errors.Join(s.Err, fileKeysErr)
		}
	}
	if selected != nil {
		for _, key := range s.Keys {
			value, err := selected.Get(ctx, key)
			if err != nil || value == "" {
				s.Unreadable = append(s.Unreadable, key)
			}
		}
	}
	return s
}

func inspectSeed(dir string) doctor.Seed {
	s := doctor.Seed{}
	var claude map[string]any
	if b, err := os.ReadFile(filepath.Join(dir, ".claude.json")); err == nil {
		_ = json.Unmarshal(b, &claude)
	}
	s.ClaudeOnboarding = claude != nil
	for _, k := range setup.ClaudeOnboardingKeys {
		if v, _ := claude[k].(bool); !v {
			s.ClaudeOnboarding = false
		}
	}
	var settings struct {
		Permissions struct {
			DefaultMode string `json:"defaultMode"`
		} `json:"permissions"`
		SkipDangerous bool `json:"skipDangerousModePermissionPrompt"`
	}
	if b, err := os.ReadFile(filepath.Join(dir, ".claude", "settings.json")); err == nil {
		if json.Unmarshal(b, &settings) == nil && settings.Permissions.DefaultMode == "bypassPermissions" && settings.SkipDangerous {
			s.ClaudePermissive = true
		}
	}
	var oc struct {
		Permissions []struct {
			Action   string `json:"action"`
			Resource string `json:"resource"`
			Effect   string `json:"effect"`
		} `json:"permissions"`
	}
	if b, err := os.ReadFile(filepath.Join(dir, ".config", "opencode", "opencode.json")); err == nil {
		if json.Unmarshal(b, &oc) == nil {
			for _, r := range oc.Permissions {
				if r.Effect == "allow" && (r.Action == "*" || r.Resource == "*") {
					s.OpenCodePermissive = true
				}
			}
		}
	}
	return s
}
