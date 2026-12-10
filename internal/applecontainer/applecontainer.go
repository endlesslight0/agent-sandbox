// Package applecontainer is a thin wrapper around Apple's `container` CLI
// (macOS 26+, Apple silicon, one lightweight VM per container). It
// implements engine.Engine; the argv builders and mount lowering live in
// lower.go so they stay pure and golden-testable.
package applecontainer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
)

// BinaryPath is where the sandbox binary is mounted in Apple containers.
// The plan's lowering mounts a staged directory read-only here.
const BinaryPath = "/opt/agent-sandbox/bin/agent-sandbox"

// MinVersion is the oldest Apple container CLI this code was verified
// against; the spec records 1.7.1.
const MinVersion = "1.7.0"

// Client implements engine.Engine on top of a Runner.
type Client struct {
	R engine.Runner

	// HostOS, HostArch and HostVersion default to runtime.GOOS/GOARCH and
	// `sw_vers -productVersion`; tests set them.
	HostOS      string
	HostArch    string
	HostVersion string
}

var _ engine.Engine = Client{}

// Name implements engine.Engine.
func (c Client) Name() string { return "container" }

func (c Client) hostOS() string {
	if c.HostOS != "" {
		return c.HostOS
	}
	return runtime.GOOS
}

func (c Client) hostArch() string {
	if c.HostArch != "" {
		return c.HostArch
	}
	return runtime.GOARCH
}

func (c Client) hostVersion() (string, error) {
	if c.HostVersion != "" {
		return c.HostVersion, nil
	}
	out, err := exec.Command("sw_vers", "-productVersion").Output()
	if err != nil {
		return "", fmt.Errorf("reading the macOS version with sw_vers: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// Check implements engine.Engine: macOS >= 26, Apple silicon, container CLI
// >= 1.7.0 and a running service. It never starts the service implicitly.
func (c Client) Check(ctx context.Context) error {
	if os, arch := c.hostOS(), c.hostArch(); os != "darwin" || arch != "arm64" {
		return fmt.Errorf("this build runs on %s/%s; Apple container requires macOS on Apple silicon", os, arch)
	}
	hv, err := c.hostVersion()
	if err != nil {
		return err
	}
	if n, ok := majorVersion(hv); !ok || n < 26 {
		return fmt.Errorf("macOS %s is too old; Apple container requires macOS 26 or newer", hv)
	}
	out, err := c.R.Output(ctx, "system", "version", "--format", "json")
	if err != nil {
		return fmt.Errorf("container is missing or not working: %w", err)
	}
	var versions []struct {
		AppName string `json:"appName"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(out, &versions); err != nil {
		return fmt.Errorf("parsing container system version: %w", err)
	}
	ver := ""
	for _, v := range versions {
		if v.AppName == "container" {
			ver = v.Version
		}
	}
	if ver == "" {
		return errors.New("container system version did not report the container CLI version")
	}
	if !atLeast(ver, MinVersion) {
		return fmt.Errorf("container %s is too old; agent-sandbox needs %s or newer", ver, MinVersion)
	}
	out, err = c.R.Output(ctx, "system", "status", "--format", "json")
	var status struct {
		Status string `json:"status"`
	}
	if err == nil {
		if uerr := json.Unmarshal(out, &status); uerr != nil {
			return fmt.Errorf("parsing container system status: %w", uerr)
		}
	}
	if err != nil || status.Status != "running" {
		return errors.New("the container service is not running; start it with 'container system start'")
	}
	return nil
}

// majorVersion parses "26.7.3" or "Version 26.7.3 (Build ...)".
func majorVersion(v string) (int, bool) {
	for _, f := range strings.Fields(v) {
		if n, err := strconv.Atoi(strings.Split(f, ".")[0]); err == nil {
			return n, true
		}
	}
	return 0, false
}

// atLeast reports whether version v is >= want, comparing major.minor.
func atLeast(v, want string) bool {
	parse := func(s string) (int, int, bool) {
		parts := strings.SplitN(s, ".", 3)
		if len(parts) < 2 {
			return 0, 0, false
		}
		maj, err1 := strconv.Atoi(parts[0])
		min, err2 := strconv.Atoi(parts[1])
		return maj, min, err1 == nil && err2 == nil
	}
	vmaj, vmin, ok := parse(v)
	if !ok {
		return false
	}
	wmaj, wmin, ok := parse(want)
	if !ok {
		return false
	}
	return vmaj > wmaj || (vmaj == wmaj && vmin >= wmin)
}

type imageJSON struct {
	ID            string `json:"id"`
	Configuration struct {
		Name string `json:"name"`
	} `json:"configuration"`
	Variants []struct {
		Config struct {
			Config struct {
				Labels map[string]string `json:"Labels"`
			} `json:"config"`
		} `json:"config"`
	} `json:"variants"`
}

func (im imageJSON) labels() map[string]string {
	if len(im.Variants) == 0 {
		return nil
	}
	return im.Variants[0].Config.Config.Labels
}

type containerJSON struct {
	ID            string `json:"id"`
	Configuration struct {
		Labels map[string]string `json:"labels"`
		Image  struct {
			Reference string `json:"reference"`
		} `json:"image"`
		Mounts []struct {
			Destination string `json:"destination"`
		} `json:"mounts"`
	} `json:"configuration"`
	Status struct {
		State       string `json:"state"`
		StartedDate string `json:"startedDate"`
		ExitCode    *int   `json:"exitCode"`
	} `json:"status"`
}

func (c containerJSON) engineContainer() engine.Container {
	out := engine.Container{
		ID:     c.ID,
		Names:  []string{c.ID},
		State:  c.Status.State,
		Labels: c.Configuration.Labels,
	}
	if c.Status.ExitCode != nil {
		out.ExitCode = *c.Status.ExitCode
	}
	if t, err := time.Parse(time.RFC3339, c.Status.StartedDate); err == nil {
		out.StartedAt = t.Unix()
	}
	return out
}

type volumeJSON struct {
	ID            string `json:"id"`
	Configuration struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"configuration"`
}

// listJSON runs a `list --format json` style command and decodes it.
func (c Client) listJSON(ctx context.Context, args []string, v any) error {
	out, err := c.R.Output(ctx, args...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(out, v); err != nil {
		return fmt.Errorf("parsing container %s output: %w", strings.Join(args, " "), err)
	}
	return nil
}

// matches reports whether got carries every label in want.
func matches(got, want map[string]string) bool {
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// ListContainers implements engine.Engine. The CLI has no --filter, so the
// labels are matched client-side.
func (c Client) ListContainers(ctx context.Context, want map[string]string) ([]engine.Container, error) {
	var raw []containerJSON
	if err := c.listJSON(ctx, []string{"list", "--all", "--format", "json"}, &raw); err != nil {
		return nil, err
	}
	var out []engine.Container
	for _, cj := range raw {
		if !matches(cj.Configuration.Labels, want) {
			continue
		}
		ec := cj.engineContainer()
		if ec.State == "stopped" && cj.Status.ExitCode == nil {
			ec.ExitCode = c.exitFromLogs(ctx, cj.ID)
		}
		out = append(out, ec)
	}
	return out, nil
}

// exitFromLogs reads a stopped container's exit code from _init's last log
// line (initd.ExitMarker): Apple's CLI does not report it. Without the line
// (_init was killed) or the logs, the code is engine.ExitUnknown.
func (c Client) exitFromLogs(ctx context.Context, id string) int {
	logs, err := c.R.Output(ctx, "logs", id)
	if err != nil {
		return engine.ExitUnknown
	}
	if code, ok := initd.ParseExit(logs); ok {
		return code
	}
	return engine.ExitUnknown
}

// ImageExists implements engine.Engine.
func (c Client) ImageExists(ctx context.Context, ref string) (bool, error) {
	_, err := c.R.Output(ctx, "image", "inspect", ref)
	var ee *engine.ExitError
	if errors.As(err, &ee) && ee.Code == 1 {
		return false, nil
	}
	return err == nil, err
}

// ImageID implements engine.Engine.
func (c Client) ImageID(ctx context.Context, ref string) (string, error) {
	var ims []imageJSON
	if err := c.listJSON(ctx, []string{"image", "inspect", ref}, &ims); err != nil {
		return "", err
	}
	if len(ims) == 0 {
		return "", fmt.Errorf("image %s not found", ref)
	}
	return ims[0].ID, nil
}

// ImageRemove implements engine.Engine. Without --force, the CLI refuses to
// delete an image a container uses.
func (c Client) ImageRemove(ctx context.Context, ref string) error {
	_, err := c.R.Output(ctx, "image", "delete", ref)
	return err
}

// ImageTags implements engine.Engine: every name with this image ID. No
// names means a newer build took them over.
func (c Client) ImageTags(ctx context.Context, id string) ([]string, error) {
	var ims []imageJSON
	if err := c.listJSON(ctx, []string{"image", "list", "--format", "json"}, &ims); err != nil {
		return nil, err
	}
	var tags []string
	for _, im := range ims {
		if im.ID == id {
			tags = append(tags, im.Configuration.Name)
		}
	}
	return tags, nil
}

// ListImages implements engine.Engine. The CLI lists one entry per tag, so
// an image with several tags appears several times; Containers counts the
// containers using that tag (or carrying this image's ID label).
func (c Client) ListImages(ctx context.Context) ([]engine.Image, error) {
	var ims []imageJSON
	if err := c.listJSON(ctx, []string{"image", "list", "--format", "json"}, &ims); err != nil {
		return nil, err
	}
	var cs []containerJSON
	if err := c.listJSON(ctx, []string{"list", "--all", "--format", "json"}, &cs); err != nil {
		return nil, err
	}
	out := make([]engine.Image, len(ims))
	for i, im := range ims {
		ei := engine.Image{ID: im.ID, RepoTags: []string{im.Configuration.Name}, Labels: im.labels()}
		for _, cj := range cs {
			if cj.Configuration.Image.Reference == im.Configuration.Name ||
				cj.Configuration.Labels[labels.ImageID] == im.ID {
				ei.Containers++
			}
		}
		out[i] = ei
	}
	return out, nil
}

// Build implements engine.Engine.
func (c Client) Build(ctx context.Context, stdio engine.Stdio, spec engine.BuildSpec) error {
	args := []string{"build", "--tag", spec.Tag}
	file := spec.File
	if file == "" {
		file = spec.ContextDir + "/Containerfile"
	}
	args = append(args, "--file", file)
	for _, k := range slices.Sorted(maps.Keys(spec.Labels)) {
		args = append(args, "--label", k+"="+spec.Labels[k])
	}
	for _, b := range spec.BuildArgs {
		args = append(args, "--build-arg", b)
	}
	switch {
	case spec.Pull:
		args = append(args, "--pull", "--no-cache")
	case spec.NoCache:
		args = append(args, "--no-cache")
	}
	if spec.Memory != "" {
		args = append(args, "--memory", spec.Memory)
	}
	code, err := c.R.Stream(ctx, stdio, append(args, spec.ContextDir)...)
	if err != nil {
		return err
	}
	if code != 0 {
		// The BuildKit builder can wedge: the build hangs and its logs repeat
		// "reset healthcheck failure". Deleting it is the fix, but it also
		// drops the build cache, so it is named here instead of done.
		return fmt.Errorf("container build %s: exit %d; if the build hung or the builder logs repeat "+
			"`reset healthcheck failure`, run `container builder delete` and retry", spec.Tag, code)
	}
	return nil
}

// InitVolume implements engine.Engine.
func (c Client) InitVolume(ctx context.Context, volume string, uid, gid int, image, seedDir string) error {
	return c.Run(ctx, engine.RunSpec{Args: VolumeInitArgs(volume, uid, gid, image, seedDir)})
}

// VolumeExists implements engine.Engine.
func (c Client) VolumeExists(ctx context.Context, name string) (bool, error) {
	_, err := c.R.Output(ctx, "volume", "inspect", name)
	var ee *engine.ExitError
	if errors.As(err, &ee) && ee.Code == 1 {
		return false, nil
	}
	return err == nil, err
}

// VolumeCreate implements engine.Engine.
func (c Client) VolumeCreate(ctx context.Context, name string, l map[string]string) error {
	args := []string{"volume", "create"}
	for _, k := range slices.Sorted(maps.Keys(l)) {
		args = append(args, "--label", k+"="+l[k])
	}
	_, err := c.R.Output(ctx, append(args, name)...)
	return err
}

// VolumeRemove implements engine.Engine. Apple's volume delete has no
// --force: a volume a container uses is refused.
func (c Client) VolumeRemove(ctx context.Context, name string) error {
	_, err := c.R.Output(ctx, "volume", "delete", name)
	return ignoreNotFound(err)
}

// VolumeRemoveUnused implements engine.Engine.
func (c Client) VolumeRemoveUnused(ctx context.Context, name string) error {
	_, err := c.R.Output(ctx, "volume", "delete", name)
	return err
}

// ListVolumes implements engine.Engine, filtering client-side.
func (c Client) ListVolumes(ctx context.Context, want map[string]string) ([]engine.Volume, error) {
	var raw []volumeJSON
	if err := c.listJSON(ctx, []string{"volume", "list", "--format", "json"}, &raw); err != nil {
		return nil, err
	}
	var out []engine.Volume
	for _, v := range raw {
		if !matches(v.Configuration.Labels, want) {
			continue
		}
		name := v.Configuration.Name
		if name == "" {
			name = v.ID
		}
		out = append(out, engine.Volume{Name: name, Labels: v.Configuration.Labels})
	}
	return out, nil
}

// Run implements engine.Engine with a complete argv built by Lower.
func (c Client) Run(ctx context.Context, spec engine.RunSpec) error {
	_, err := c.R.Output(ctx, spec.Args...)
	return err
}

// Exec implements engine.Engine with a complete argv built by ExecArgs.
func (c Client) Exec(ctx context.Context, stdio engine.Stdio, spec engine.ExecSpec) (int, error) {
	return c.R.Stream(ctx, stdio, spec.Args...)
}

// ReadyArgs implements engine.Engine.
func (c Client) ReadyArgs(container string) []string {
	return []string{"exec", container, "test", "-s", initd.ReadyFile}
}

// Stop implements engine.Engine. A missing container is not an error.
func (c Client) Stop(ctx context.Context, nameOrID string, timeout int) error {
	_, err := c.R.Output(ctx, "stop", "--time", strconv.Itoa(timeout), nameOrID)
	return ignoreNotFound(err)
}

// Remove implements engine.Engine. A missing container is not an error.
func (c Client) Remove(ctx context.Context, nameOrID string) error {
	_, err := c.R.Output(ctx, "delete", "--force", nameOrID)
	return ignoreNotFound(err)
}

// ignoreNotFound treats the CLI's "not found" diagnostics as success, so
// cleanup is idempotent like podman's --ignore.
func ignoreNotFound(err error) error {
	var ee *engine.ExitError
	if errors.As(err, &ee) && strings.Contains(strings.ToLower(ee.Stderr), "not found") {
		return nil
	}
	return err
}

// Logs implements engine.Engine.
func (c Client) Logs(ctx context.Context, nameOrID string, w io.Writer) error {
	code, err := c.R.Stream(ctx, engine.Stdio{Out: w, Err: w}, "logs", nameOrID)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("container logs %s: exit %d", nameOrID, code)
	}
	return nil
}

// MountDestinations implements engine.Engine.
func (c Client) MountDestinations(ctx context.Context, nameOrID string) ([]string, error) {
	var raw []containerJSON
	if err := c.listJSON(ctx, []string{"inspect", nameOrID}, &raw); err != nil {
		return nil, err
	}
	var out []string
	for _, cj := range raw {
		for _, m := range cj.Configuration.Mounts {
			out = append(out, m.Destination)
		}
	}
	return out, nil
}

// SessionCount implements engine.Engine by running the sandbox binary's
// _sessions subcommand, which counts /proc entries inside the guest.
func (c Client) SessionCount(ctx context.Context, nameOrID string) (int, error) {
	out, err := c.R.Output(ctx, "exec", nameOrID, BinaryPath, "_sessions")
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return 0, fmt.Errorf("parsing _sessions output %q: %w", strings.TrimSpace(string(out)), err)
	}
	return n, nil
}
