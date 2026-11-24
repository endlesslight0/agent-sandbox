//go:build darwin

package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/doctor"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/selfbin"
)

// Doctor runs the read-only first-time setup checks and prints the table.
// It returns the exit code: 0 when no check fails, 1 when one does.
func Doctor(ctx context.Context, out io.Writer) (int, error) {
	p, err := paths.FromEnv(os.Getenv)
	if err != nil {
		return 1, err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return 1, err
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	if err != nil {
		return 1, err
	}
	proj := project.Resolve(cwd)
	cfg, cfgErr := config.Load(p.GlobalConfig(), "", config.Env{
		Home:        p.Home,
		ConfigHome:  p.ConfigHome,
		DataHome:    p.DataHome,
		XDGRuntime:  p.XDGRuntime,
		DataDir:     p.DataDir,
		ProjectRoot: proj.Root,
		PathDirs:    filepath.SplitList(os.Getenv("PATH")),
	})
	if cfgErr != nil {
		cfg = config.Defaults()
	}

	pr := runtimeProbes(ctx, p)
	pr.GlobalConfigErr = cfgErr
	pr.Secrets = inspectSecrets(p.SecretsFile())
	pr.HostClaude = lookPath("claude")
	pr.HostOpenCode = lookPath("opencode")
	pr.Project = doctor.Project{
		Root:                 proj.Root,
		IsProject:            proj.HasGit,
		AllowCaseInsensitive: cfg.AllowCaseInsensitiveFS,
	}
	pr.Seed = inspectSeed(p.HomeSeedDir())

	if cs, err := fspath.CaseSensitive(proj.Root); err == nil {
		pr.Project.CaseSensitive = cs
	} else {
		pr.Project.CaseErr = err
	}

	engine := newEngine()
	if ims, err := engine.ListImages(ctx); err == nil {
		for _, im := range ims {
			for _, tag := range im.RepoTags {
				if strings.HasPrefix(tag, image.BaseRepo+":") {
					pr.BaseImage = true
				}
			}
		}
	} else {
		pr.BaseImageErr = err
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

// runtimeProbes collects the host and runtime checks that both doctor and
// setup need. It makes no writes.
func runtimeProbes(ctx context.Context, p paths.Paths) doctor.Probes {
	pr := doctor.Probes{
		Platform: doctor.Platform{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Version: hostVersion()},
	}
	if path, err := exec.LookPath("container"); err == nil {
		pr.Container.Path = path
		pr.Container.Version = containerVersion(ctx)
		if pr.Container.Version == "" {
			pr.Container.Err = fmt.Errorf("container system version did not report a version")
		}
	} else {
		pr.Container.Err = err
	}
	var status struct {
		Status string `json:"status"`
		Paths  struct {
			AppRoot string `json:"appRoot"`
		} `json:"paths"`
		Host struct {
			Architecture    string `json:"architecture"`
			OperatingSystem string `json:"operatingSystem"`
		} `json:"host"`
	}
	if out, err := exec.CommandContext(ctx, "container", "system", "status", "--format", "json").Output(); err == nil || len(out) > 0 {
		if json.Unmarshal(out, &status) == nil {
			pr.ServiceRunning = status.Status == "running"
			if status.Host.Architecture != "" {
				pr.Platform.GOARCH = status.Host.Architecture
			}
			if status.Host.OperatingSystem != "" && pr.Platform.Version == "" {
				pr.Platform.Version = status.Host.OperatingSystem
			}
		}
	}
	appRoot := status.Paths.AppRoot
	if appRoot == "" {
		appRoot = filepath.Join(p.Home, "Library", "Application Support", "com.apple.container")
	}
	if fi, err := os.Stat(filepath.Join(appRoot, "kernels", "default.kernel-"+runtime.GOARCH)); err == nil && fi.Mode().IsRegular() {
		pr.KernelInstalled = true
	}
	if _, err := selfbin.LinuxBinary(); err == nil {
		pr.GuestBinary = true
	} else {
		pr.GuestErr = err
	}
	return pr
}

// baseImageTag returns the current base image tag, or "" when it is not
// built. It computes the same tag image.EnsureBase uses.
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

// setupConfigEnv is the host context for loading and validating the global
// config outside a project.
func setupConfigEnv(p paths.Paths) config.Env {
	return config.Env{
		Home:       p.Home,
		ConfigHome: p.ConfigHome,
		DataHome:   p.DataHome,
		XDGRuntime: p.XDGRuntime,
		DataDir:    p.DataDir,
		PathDirs:   filepath.SplitList(os.Getenv("PATH")),
	}
}

func hostVersion() string {
	out, err := exec.Command("sw_vers", "-productVersion").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func containerVersion(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "container", "system", "version", "--format", "json").Output()
	if err != nil {
		return ""
	}
	var versions []struct {
		AppName string `json:"appName"`
		Version string `json:"version"`
	}
	if json.Unmarshal(out, &versions) != nil {
		return ""
	}
	for _, v := range versions {
		if v.AppName == "container" {
			return v.Version
		}
	}
	return ""
}

func lookPath(name string) string {
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

func inspectSecrets(path string) doctor.Secrets {
	present, err := config.CheckSecrets(path)
	if err != nil {
		return doctor.Secrets{Err: err}
	}
	s := doctor.Secrets{Present: present}
	if !present {
		return s
	}
	if fi, err := os.Stat(path); err == nil {
		s.Mode = fi.Mode()
	}
	s.Keys = secretKeyNames(path)
	return s
}

// secretKeyNames reads names only. It must never return or log a value.
func secretKeyNames(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var keys []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, _, ok := strings.Cut(line, "=")
		if ok && k != "" {
			keys = append(keys, k)
		}
	}
	return keys
}

func inspectSeed(dir string) doctor.Seed {
	s := doctor.Seed{}
	var claude map[string]any
	if b, err := os.ReadFile(filepath.Join(dir, ".claude.json")); err == nil {
		_ = json.Unmarshal(b, &claude)
	}
	if v, _ := claude["hasCompletedOnboarding"].(bool); v {
		s.ClaudeOnboarding = true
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
