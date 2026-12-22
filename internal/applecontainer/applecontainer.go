// Package applecontainer is a thin wrapper around Apple's `container` CLI
// (macOS 26+, Apple silicon, one lightweight VM per container). It
// implements engine.Engine.
package applecontainer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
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
// The lowering mounts a staged directory read-only here.
const BinaryPath = "/opt/agent-sandbox/bin/agent-sandbox"

// MinVersion is the oldest Apple container CLI accepted; 1.8.0 is the first
// version with native list --label and the experimental path flags.
const MinVersion = "1.8.0"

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

// RetriesExecOn125 implements engine.Engine: Apple's CLI passes a command's
// own exit code through unchanged and never uses 125 for a stopped/missing
// container, so an exit 125 must not be retried.
func (c Client) RetriesExecOn125() bool { return false }

// ContainerIDsAreNames implements engine.Engine: Apple container IDs are
// full container names such as asb-<project-id>-<name>, so truncating them
// would collide between sandboxes of one project.
func (c Client) ContainerIDsAreNames() bool { return true }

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

func (c Client) hostVersion(ctx context.Context) (string, error) {
	if c.HostVersion != "" {
		return c.HostVersion, nil
	}
	out, err := exec.CommandContext(ctx, "sw_vers", "-productVersion").Output()
	if err != nil {
		return "", fmt.Errorf("reading the macOS version with sw_vers: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// Check implements engine.Engine: macOS >= 26, Apple silicon, container CLI
// >= 1.8.0 and a running service. It never starts the service implicitly.
func (c Client) Check(ctx context.Context) error {
	if hostOS, arch := c.hostOS(), c.hostArch(); hostOS != "darwin" || arch != "arm64" {
		return fmt.Errorf("this build runs on %s/%s; Apple container requires macOS on Apple silicon", hostOS, arch)
	}
	hv, err := c.hostVersion(ctx)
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
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("the container service is not running; start it with 'container system start': %w", err)
	}
	var status struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(out, &status); err != nil {
		return fmt.Errorf("parsing container system status: %w", err)
	}
	if status.Status != "running" {
		return errors.New("the container service is not running; start it with 'container system start'")
	}
	return nil
}

// majorVersion parses "26.7.3" or "Version 26.7.3 (Build ...)".
func majorVersion(v string) (int, bool) {
	for f := range strings.FieldsSeq(v) {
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
			Reference  string `json:"reference"`
			Descriptor struct {
				Digest string `json:"digest"`
			} `json:"descriptor"`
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

// ListContainers implements engine.Engine using the CLI's native --label
// filter (1.8.0): repeated --label key=value flags are ANDed. Volume, network
// and image lists have no label filter and stay client-side.
func (c Client) ListContainers(ctx context.Context, want map[string]string) ([]engine.Container, error) {
	args := append([]string{"list", "--all", "--format", "json"}, labels.Args(want)...)
	var raw []containerJSON
	if err := c.listJSON(ctx, args, &raw); err != nil {
		return nil, err
	}
	var out []engine.Container
	for _, cj := range raw {
		ec := cj.engineContainer()
		// The exit code comes from the logs, and only agent-sandbox
		// containers have _init's exit marker: never read (or keep in
		// memory) a foreign stopped container's log on every start.
		if ec.State == "stopped" && cj.Status.ExitCode == nil {
			if cj.Configuration.Labels[labels.Managed] == labels.ManagedValue {
				ec.ExitCode = c.exitFromLogs(ctx, cj.ID)
			} else {
				ec.ExitCode = engine.ExitUnknown
			}
		}
		out = append(out, ec)
	}
	return out, nil
}

// exitLogTail bounds how much of a stopped container's log exitFromLogs
// keeps in memory. _init's exit line is the last thing PID 1 writes, so the
// tail holds it; the rest of the log is under the sandbox's control (an
// allowlist sandbox can make the proxy log a denial line per request) and is
// never read whole into host memory.
const exitLogTail = 64 << 10

// exitFromLogs reads a stopped container's exit code from _init's last log
// line (initd.ExitMarker): Apple's CLI does not report it. Only the last
// exitLogTail bytes of the log are kept. Without the line (_init was killed)
// or the logs, the code is engine.ExitUnknown.
func (c Client) exitFromLogs(ctx context.Context, id string) int {
	// The marker is the last line: ask for a few lines only, so a sandbox
	// that flooded its log does not stream megabytes on every listing. The
	// tail bound still caps a long line.
	logs, err := c.R.OutputTail(ctx, exitLogTail, "logs", "-n", "5", id)
	if err != nil {
		return engine.ExitUnknown
	}
	if code, ok := initd.ParseExit(logs); ok {
		return code
	}
	return engine.ExitUnknown
}

// ImageExists implements engine.Engine. Only a "not found" diagnostic means
// missing; any other inspect failure is an error.
func (c Client) ImageExists(ctx context.Context, ref string) (bool, error) {
	_, err := c.R.Output(ctx, "image", "inspect", ref)
	if err == nil {
		return true, nil
	}
	if isNotFound(err, "image") {
		return false, nil
	}
	return false, err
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

// ImageRemove implements engine.Engine. The CLI deletes an image even if a
// container uses it (verified on 1.7.1; 1.8.0's delete still does not check
// container use), so a reference, or an ID, that a container in any state
// uses is refused here. `image delete --force` (supported since 1.7.0) only
// ignores not-found images; real deletion failures still error.
func (c Client) ImageRemove(ctx context.Context, ref string) error {
	ims, err := c.ListImages(ctx)
	if err != nil {
		return err
	}
	for _, im := range ims {
		if (normalizeImageID(im.ID) == normalizeImageID(ref) || slices.Contains(im.RepoTags, ref)) && im.Containers > 0 {
			return fmt.Errorf("image %s is in use by %d container(s); remove them first", ref, im.Containers)
		}
	}
	_, err = c.R.Output(ctx, "image", "delete", "--force", ref)
	return ignoreNotFound(err, "image")
}

// ImageTags implements engine.Engine: every real tag name with this image ID,
// skipping empty and <none> placeholders. No names means a newer build took
// the tag over or the image is untagged.
func (c Client) ImageTags(ctx context.Context, id string) ([]string, error) {
	var ims []imageJSON
	if err := c.listJSON(ctx, []string{"image", "list", "--format", "json"}, &ims); err != nil {
		return nil, err
	}
	tags := []string{}
	for _, im := range ims {
		if normalizeImageID(im.ID) != normalizeImageID(id) {
			continue
		}
		name := im.Configuration.Name
		if !validImageTagName(name) {
			continue
		}
		tags = append(tags, name)
	}
	return tags, nil
}

// normalizeImageID strips the sha256: prefix so container image descriptors
// and image list IDs compare equal.
func normalizeImageID(id string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(id)), "sha256:")
}

// validImageTagName reports whether name is a real image tag name rather than
// an empty or <none> placeholder (including repo:<none>).
func validImageTagName(name string) bool {
	return name != "" && !strings.EqualFold(name, "<none>") && !strings.HasSuffix(strings.ToLower(name), ":<none>")
}

// ListImages implements engine.Engine. The CLI lists one entry per tag, so
// an image with several tags appears several times; Containers counts the
// containers using the image, any state: by the container's parsed
// configuration.image.descriptor.digest matched to image IDs (sha256
// normalized), falling back to the image ID label and reference/tag matching.
func (c Client) ListImages(ctx context.Context) ([]engine.Image, error) {
	var ims []imageJSON
	if err := c.listJSON(ctx, []string{"image", "list", "--format", "json"}, &ims); err != nil {
		return nil, err
	}
	var cs []containerJSON
	if err := c.listJSON(ctx, []string{"list", "--all", "--format", "json"}, &cs); err != nil {
		return nil, err
	}
	refsByID := map[string]map[string]bool{}
	ids := map[string]bool{}
	for _, im := range ims {
		key := normalizeImageID(im.ID)
		ids[key] = true
		if refsByID[key] == nil {
			refsByID[key] = map[string]bool{}
		}
		if validImageTagName(im.Configuration.Name) {
			refsByID[key][im.Configuration.Name] = true
		}
	}
	counts := map[string]int{}
	for _, cj := range cs {
		// A container's descriptor digest identifies the image it actually
		// runs even after its tag has moved to a newer image, so it takes
		// precedence over the reference/tag fallback.
		if digest := normalizeImageID(cj.Configuration.Image.Descriptor.Digest); digest != "" && ids[digest] {
			counts[digest]++
			continue
		}
		used := map[string]bool{}
		if id := normalizeImageID(cj.Configuration.Labels[labels.ImageID]); id != "" && ids[id] {
			used[id] = true
		}
		ref := cj.Configuration.Image.Reference
		if validImageTagName(ref) {
			if key := normalizeImageID(ref); key != "" && ids[key] {
				used[key] = true
			}
			for id, refs := range refsByID {
				if refs[ref] {
					used[id] = true
				}
			}
		}
		for id := range used {
			counts[id]++
		}
	}
	out := make([]engine.Image, len(ims))
	for i, im := range ims {
		var repoTags []string
		name := im.Configuration.Name
		if validImageTagName(name) {
			repoTags = []string{name}
		}
		out[i] = engine.Image{
			ID: im.ID, RepoTags: repoTags,
			Labels: im.labels(), Containers: counts[normalizeImageID(im.ID)],
		}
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
	args = append(args, labels.Args(spec.Labels)...)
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

// InitVolume implements engine.Engine. Runtime named volumes are never used
// on Apple container: home and cache state are host directories, so this
// refuses instead of silently doing nothing.
func (c Client) InitVolume(context.Context, string, int, int, string, string, map[string]string, bool) error {
	return errors.New("apple container: runtime named volumes are not used; home and cache state are host directories")
}

// CopyVolumeToDir implements engine.Engine with the labelled one-shot helper
// that copies an old named volume into a host staging directory.
func (c Client) CopyVolumeToDir(ctx context.Context, volume, dir, image string, l map[string]string) error {
	args, err := CopyVolumeArgs(volume, dir, image, l)
	if err != nil {
		return err
	}
	return c.Run(ctx, engine.RunSpec{Args: args})
}

// VolumeExists implements engine.Engine. Only a "not found" diagnostic means
// missing; any other inspect failure is an error.
func (c Client) VolumeExists(ctx context.Context, name string) (bool, error) {
	_, err := c.R.Output(ctx, "volume", "inspect", name)
	if err == nil {
		return true, nil
	}
	if isNotFound(err, "volume") {
		return false, nil
	}
	return false, err
}

// VolumeCreate implements engine.Engine.
func (c Client) VolumeCreate(ctx context.Context, name string, l map[string]string) error {
	args := append([]string{"volume", "create"}, labels.Args(l)...)
	_, err := c.R.Output(ctx, append(args, name)...)
	return err
}

// VolumeRemove implements engine.Engine. Apple's volume delete has no
// --force: a volume a container uses is refused; a missing volume is not an
// error, so cleanup is idempotent. The 1.8.0 CLI reports a missing volume as
// the generic "failed to delete one or more volumes" diagnostic, so that
// error is confirmed by inspecting existence before it is ignored; an in-use
// volume still exists and its error is returned.
func (c Client) VolumeRemove(ctx context.Context, name string) error {
	_, err := c.R.Output(ctx, "volume", "delete", name)
	if err == nil || isNotFound(err, "volume") {
		return nil
	}
	if isDeleteFailureDiagnostic(err, "volume") {
		// Treat it as missing only when inspect proves the volume is gone.
		if ok, ierr := c.VolumeExists(ctx, name); ierr == nil && !ok {
			return nil
		}
	}
	return err
}

// VolumeRemoveUnused implements engine.Engine; a missing or in-use volume is
// reported, as podman's volume rm does.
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

// Run implements engine.Engine with a complete argv.
func (c Client) Run(ctx context.Context, spec engine.RunSpec) error {
	_, err := c.R.Output(ctx, spec.Args...)
	return err
}

// Exec implements engine.Engine with a complete argv.
func (c Client) Exec(ctx context.Context, stdio engine.Stdio, spec engine.ExecSpec) (int, error) {
	return c.R.Stream(ctx, stdio, spec.Args...)
}

// ReadyArgs is the readiness probe's argv (spec 4.2): the staged binary's
// _ready subcommand, by absolute path, as nobody, in /. Without --uid,
// `container exec` runs as the guest's root with the sandbox's added
// capabilities and no seccomp filter or no_new_privs, and `test` would be
// resolved through root's PATH, where a configured mount could plant one.
func ReadyArgs(container string) []string {
	return execAsNobody(container, BinaryPath, "_ready")
}

// execAsNobody builds `container exec` as the unprivileged nobody user in /:
// wrapper probes and short commands never run as the guest's capability-
// holding root.
func execAsNobody(container string, argv ...string) []string {
	nobody := strconv.Itoa(initd.NobodyID)
	return append([]string{"exec", "--uid", nobody, "--gid", nobody, "--workdir", "/", container}, argv...)
}

// ProbeReady implements engine.Engine. It runs through Output, which stops
// with ctx, unlike the interactive Stream. `container exec` on a container
// that is not running exits 1, the probe's own "no file yet" code (verified
// on 1.7.1 and 1.8.0), so those diagnostics are reported as 125 (the
// engine's own failure): waitReady then checks the container instead of
// polling a dead one until the timeout.
func (c Client) ProbeReady(ctx context.Context, container string) (int, error) {
	_, err := c.R.Output(ctx, ReadyArgs(container)...)
	code, cerr := engine.ExitCode(ctx, err)
	if cerr == nil && code == 1 && (isNotFound(err, "container") || isContainerNotRunning(err)) {
		return 125, nil
	}
	return code, cerr
}

// isContainerNotRunning reports the CLI's exit-1 "container <name> is not
// running" diagnostic, excluding non-object names such as "helper".
func isContainerNotRunning(err error) bool {
	var ee *engine.ExitError
	if !errors.As(err, &ee) || ee.Code != 1 {
		return false
	}
	rest, ok := strings.CutPrefix(diagnosticText(ee), "container ")
	if !ok {
		return false
	}
	i := strings.Index(rest, " is not running")
	if i <= 0 {
		return false
	}
	tail := rest[i+len(" is not running"):]
	if tail != "" && !strings.HasPrefix(tail, ":") && !strings.HasPrefix(tail, " ") {
		return false
	}
	name := strings.TrimSpace(rest[:i])
	return name != "" && !nonObjectName(name)
}

// diagnosticText normalizes a CLI exit-error diagnostic for structured
// parsing: lower-cased with the optional "Error:" and "get failed:" prefixes
// removed.
func diagnosticText(ee *engine.ExitError) string {
	low := strings.ToLower(strings.TrimSpace(ee.Stderr))
	if rest, ok := strings.CutPrefix(low, "error:"); ok {
		low = strings.TrimSpace(rest)
	}
	if rest, ok := strings.CutPrefix(low, "get failed:"); ok {
		low = strings.TrimSpace(rest)
	}
	return low
}

// Stop implements engine.Engine. A missing container is not an error (both
// 1.7's "container <name> not found" and 1.8.0's notFound wrapper).
func (c Client) Stop(ctx context.Context, nameOrID string, timeout int) error {
	_, err := c.R.Output(ctx, "stop", "--time", strconv.Itoa(timeout), nameOrID)
	return ignoreNotFound(err, "container")
}

// Remove implements engine.Engine. A missing container is not an error.
func (c Client) Remove(ctx context.Context, nameOrID string) error {
	_, err := c.R.Output(ctx, "delete", "--force", nameOrID)
	return ignoreNotFound(err, "container")
}

// ignoreNotFound treats the CLI's "not found" diagnostic for the given
// object kind as success, so cleanup is idempotent like podman's --ignore.
func ignoreNotFound(err error, kind string) error {
	if isNotFound(err, kind) {
		return nil
	}
	return err
}

// isDeleteFailureDiagnostic reports whether err is the 1.8.0 CLI's exit-1
// "failed to delete one or more <kind>s: [names]" diagnostic. Volume and
// network delete emit it when the object is missing, but the text alone does
// not say why deletion failed, so callers re-inspect existence before treating
// it as an idempotent removal. Image delete uses the same text for both
// missing images and real delete failures, so ImageRemove uses --force
// instead.
func isDeleteFailureDiagnostic(err error, kind string) bool {
	var ee *engine.ExitError
	if !errors.As(err, &ee) || ee.Code != 1 {
		return false
	}
	return strings.HasPrefix(diagnosticText(ee), "failed to delete one or more "+strings.ToLower(kind)+"s:")
}

// isNotFound reports whether err is the CLI's exit-1 "not found" diagnostic
// for the given object kind ("image", "volume", "network" or "container").
// Accepted shapes are the 1.7/inspect/exec form "Error: <kind> [name] not
// found[: name]" and the 1.8.0 stop/delete form
// `Error: notFound: "<kind> with ID <name> not found"`. Other exit codes, or
// unrelated "not found" messages (a missing config file, helper or wrapper
// error), are not a missing object.
func isNotFound(err error, kind string) bool {
	var ee *engine.ExitError
	if !errors.As(err, &ee) || ee.Code != 1 {
		return false
	}
	low := diagnosticText(ee)
	kind = strings.ToLower(kind)
	if wrapped, ok := strings.CutPrefix(low, `notfound: "`); ok {
		inner, ok := strings.CutSuffix(wrapped, `"`)
		if !ok {
			return false
		}
		rest, ok := strings.CutPrefix(inner, kind+" with id ")
		if !ok {
			return false
		}
		name, tail, ok := strings.Cut(rest, " ")
		return ok && name != "" && strings.TrimSpace(tail) == "not found"
	}
	if !strings.HasPrefix(low, kind) {
		return false
	}
	after := low[len(kind):]
	if after == "" || (after[0] != ' ' && after[0] != '\t') {
		return false
	}
	rest := strings.TrimSpace(after)
	if notFoundTail(rest) {
		return true
	}
	// The CLI may name the object between the kind and "not found":
	// "container c not found". Exactly one name token is allowed, so
	// "image config file not found" is not mistaken for a missing image.
	name, tail, ok := strings.Cut(rest, " ")
	if !ok || name == "" || nonObjectName(name) {
		return false
	}
	return notFoundTail(strings.TrimSpace(tail))
}

// nonObjectName reports words that can follow the kind in a CLI diagnostic
// without naming an object, so "<kind> helper not found" (or a config/file
// diagnostic) is never mistaken for a missing object.
func nonObjectName(name string) bool {
	switch name {
	case "helper", "config", "file", "binary", "blob", "plugin":
		return true
	}
	return false
}

func notFoundTail(s string) bool {
	const nf = "not found"
	if !strings.HasPrefix(s, nf) {
		return false
	}
	rest := strings.TrimSpace(s[len(nf):])
	return rest == "" || (strings.HasPrefix(rest, ":") && strings.TrimSpace(rest[1:]) != "")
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
	// As nobody, like the ready probe: _sessions only reads world-readable
	// /proc entries, and running it as guest root would give it the
	// sandbox's capabilities without seccomp or no_new_privs.
	out, err := c.R.Output(ctx, execAsNobody(nameOrID, BinaryPath, "_sessions")...)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return 0, fmt.Errorf("parsing _sessions output %q: %w", strings.TrimSpace(string(out)), err)
	}
	return n, nil
}

// networkTimeout bounds every `container network` call. Apple's network
// helper can wedge (for example when vmnet's address pool is exhausted) and
// then blocks every network operation without a timeout.
const networkTimeout = 15 * time.Second

// networkPoll and networkSettle pace the wait for a parallel create.
var networkPoll, networkSettle = 100 * time.Millisecond, networkTimeout

// vmnetPool is vmnet's automatic NAT pool. Networks created without
// --subnet take /24s from it: 64 in all, the default network included. A
// network beyond that does not fail; Apple's helper hangs.
var vmnetPool = netip.MustParsePrefix("192.168.64.0/18")

const vmnetPoolSize = 64

type networkJSON struct {
	ID            string `json:"id"`
	Configuration struct {
		Labels map[string]string `json:"labels"`
	} `json:"configuration"`
	Status struct {
		IPv4Gateway string `json:"ipv4Gateway"`
		IPv4Subnet  string `json:"ipv4Subnet"`
	} `json:"status"`
}

var errNetworkTimeout = errors.New("container network timeout")

// networkOutput runs a `container network` subcommand with networkTimeout.
func (c Client) networkOutput(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, networkTimeout, errNetworkTimeout)
	defer cancel()
	out, err := c.R.Output(ctx, append([]string{"network"}, args...)...)
	if context.Cause(ctx) == errNetworkTimeout {
		return out, networkTimeoutError(args)
	}
	return out, err
}

// networkTimeoutError explains a hung `container network` call. Every
// subcommand but list ends in the name of the one network it works on, which
// names the helper to restart; list has no single network, so it names the
// recovery generically. The supported CLI recovery leads; removing just the
// wedged helper with launchctl stays as the targeted fallback (verified on
// 1.8.0: the helper labels still exist under gui/<uid>).
func networkTimeoutError(args []string) error {
	if args[0] == "list" {
		return fmt.Errorf("`container network list` did not finish in %s: Apple's network helpers may be wedged; "+
			"try `container system stop` and `container system start`; if only one helper is stuck, find it with "+
			"`launchctl list | grep container-network-vmnet` and remove it with `launchctl bootout gui/%d/<label>`, then retry",
			networkTimeout, os.Getuid())
	}
	return fmt.Errorf("`container network %s` did not finish in %s: Apple's network helper may be wedged; "+
		"try `container system stop` and `container system start` (or remove just the helper with "+
		"`launchctl bootout gui/%d/com.apple.container.container-network-vmnet.%s`), then retry",
		args[0], networkTimeout, os.Getuid(), args[len(args)-1])
}

// inspectNetwork returns the network, or ok=false if it does not exist.
func (c Client) inspectNetwork(ctx context.Context, name string) (networkJSON, bool, error) {
	out, err := c.networkOutput(ctx, "inspect", name)
	if isNotFound(err, "network") {
		return networkJSON{}, false, nil
	}
	if err != nil {
		return networkJSON{}, false, err
	}
	var ns []networkJSON
	if err := json.Unmarshal(out, &ns); err != nil {
		return networkJSON{}, false, fmt.Errorf("parsing container network inspect output: %w", err)
	}
	if len(ns) != 1 {
		return networkJSON{}, false, fmt.Errorf("container network inspect %s: %d results", name, len(ns))
	}
	return ns[0], true, nil
}

func (c Client) listNetworks(ctx context.Context) ([]networkJSON, error) {
	out, err := c.networkOutput(ctx, "list", "--format", "json")
	if err != nil {
		return nil, err
	}
	var ns []networkJSON
	if err := json.Unmarshal(out, &ns); err != nil {
		return nil, fmt.Errorf("parsing container network list output: %w", err)
	}
	return ns, nil
}

// validateNetworkOwnership refuses a same-named network that is not an
// agent-sandbox network of this sandbox (managed plus matching labels such as
// project ID/name), so an unlabelled or foreign network is never joined,
// reused or deleted.
func validateNetworkOwnership(n networkJSON, name string, want map[string]string) error {
	if !labels.IsOwned(n.Configuration.Labels) {
		return fmt.Errorf("network %s exists but is not an agent-sandbox network; refusing to use or remove it", name)
	}
	if !matches(n.Configuration.Labels, want) {
		return fmt.Errorf("network %s exists but does not have this sandbox's labels; refusing to use or remove it", name)
	}
	return nil
}

// requireCompleteNetworkLabels refuses expectations that do not carry the
// complete labels.Network set: managed value plus non-empty project root,
// project ID and sandbox name.
func requireCompleteNetworkLabels(want map[string]string) error {
	if !labels.IsOwned(want) || want[labels.Project] == "" || want[labels.ProjectID] == "" || want[labels.Name] == "" {
		return errors.New("expected agent-sandbox network labels are incomplete (managed, project root, project ID and sandbox name are required)")
	}
	return nil
}

// cleanupCreatedNetwork removes a network this call created after a later
// step failed, using a non-cancelled context so a cancelled start still
// cleans up. NetworkRemove re-inspects and re-validates full ownership before
// deleting, so a swapped or foreign network is refused rather than removed.
func (c Client) cleanupCreatedNetwork(ctx context.Context, name string, want map[string]string, created bool, cause error) error {
	if !created {
		return cause
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), networkTimeout)
	defer cancel()
	if err := c.NetworkRemove(cleanupCtx, name, want); err != nil {
		return errors.Join(cause, fmt.Errorf("removing network %s created by this start: %w", name, err))
	}
	return cause
}

// parallel create outcomes: an already-existing or pending network belongs to
// another invocation (or may still be being created by one), so it is adopted
// only after inspect proves it carries our labels. Any other create error may
// have committed and is probed with a non-cancelled context.
func parallelCreateError(err error) (pending, parallel bool) {
	if err == nil {
		return false, false
	}
	msg := err.Error()
	if ee, ok := errors.AsType[*engine.ExitError](err); ok {
		msg = ee.Stderr
	}
	low := strings.ToLower(msg)
	if strings.Contains(low, "has a pending operation") {
		return true, true
	}
	if strings.Contains(low, "already exists") {
		return false, true
	}
	return false, false
}

// EnsureNetwork implements engine.Engine.
func (c Client) EnsureNetwork(ctx context.Context, name string, want map[string]string) (string, bool, error) {
	if err := requireCompleteNetworkLabels(want); err != nil {
		return "", false, fmt.Errorf("network %s: refusing to ensure a network: %w", name, err)
	}
	n, ok, err := c.inspectNetwork(ctx, name)
	if err != nil {
		return "", false, err
	}
	created := false
	if !ok {
		all, err := c.listNetworks(ctx)
		if err != nil {
			return "", false, err
		}
		inPool := 0
		for _, n := range all {
			p, perr := netip.ParsePrefix(n.Status.IPv4Subnet)
			if perr != nil || vmnetPool.Overlaps(p) {
				// An overlapping subnet and a missing or unparseable one both
				// count toward the pool cap. The guard fails closed when the
				// listing is not understood; a malformed or foreign listing
				// may refuse before 64 valid pool entries exist.
				inPool++
			}
		}
		if inPool >= vmnetPoolSize {
			return "", false, fmt.Errorf("the Apple container network pool is full (%d networks in %s); "+
				"remove unused sandboxes with `agent-sandbox prune` or `agent-sandbox stop`", inPool, vmnetPool)
		}
		args := append([]string{"create"}, labels.Args(want)...)
		_, createErr := c.networkOutput(ctx, append(args, name)...)
		pending, parallel := parallelCreateError(createErr)
		switch {
		case createErr == nil:
			created = true
		case !parallel:
			// The create may have committed before returning an error
			// (cancellation, timeout or a lost response). Probe with a
			// non-cancelled short context; if the network exists with our
			// complete labels, report it as possibly created by this call
			// with the original error. It is not deleted here: labels do
			// not prove this call created it, so the caller removes it
			// under the sandbox lock only when no container of the sandbox
			// remains.
			original := fmt.Errorf("creating network %s: %w", name, createErr)
			probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), networkTimeout)
			probed, exists, perr := c.inspectNetwork(probeCtx, name)
			cancel()
			if perr != nil {
				return "", false, errors.Join(original, fmt.Errorf("checking whether network %s was created: %w", name, perr))
			}
			if !exists {
				return "", false, original
			}
			if verr := validateNetworkOwnership(probed, name, want); verr != nil {
				return "", false, errors.Join(original, verr)
			}
			return "", true, original
		}
		// A parallel invocation may have created it first: then it exists.
		// While that create is still running, ours fails with "pending
		// operation" and inspect says "not found" for a moment longer.
		deadline := time.Now().Add(networkSettle)
		for {
			if n, ok, err = c.inspectNetwork(ctx, name); err != nil {
				return "", false, c.cleanupCreatedNetwork(ctx, name, want, created, err)
			}
			if ok || !pending || time.Now().After(deadline) {
				break
			}
			select {
			case <-ctx.Done():
				return "", false, c.cleanupCreatedNetwork(ctx, name, want, created, ctx.Err())
			case <-time.After(networkPoll):
			}
		}
		if !ok {
			if createErr != nil {
				return "", false, c.cleanupCreatedNetwork(ctx, name, want, created, fmt.Errorf("creating network %s: %w", name, createErr))
			}
			return "", false, c.cleanupCreatedNetwork(ctx, name, want, created, fmt.Errorf("network %s missing after create", name))
		}
	}
	if err := validateNetworkOwnership(n, name, want); err != nil {
		return "", false, c.cleanupCreatedNetwork(ctx, name, want, created, err)
	}
	gw, err := netip.ParseAddr(n.Status.IPv4Gateway)
	if err != nil || !gw.Is4() {
		err = fmt.Errorf("network %s has no IPv4 gateway (%q)", name, n.Status.IPv4Gateway)
		return "", false, c.cleanupCreatedNetwork(ctx, name, want, created, err)
	}
	return gw.String(), created, nil
}

// NetworkRemove implements engine.Engine. Apple's delete exits 1 both for a
// missing network and one still in use, so expected labels, existence and
// full ownership are checked first; an unlabelled network or one with another
// sandbox's labels is never deleted. The expected labels are validated as the
// complete labels.Network set (managed plus project root, project ID and
// sandbox name) before inspecting anything. A 1.8.0 "failed to delete one or
// more networks" diagnostic is confirmed by re-inspecting existence, so a
// network that vanished between inspect and delete is idempotent while an
// in-use network's error is returned.
func (c Client) NetworkRemove(ctx context.Context, name string, want map[string]string) error {
	if err := requireCompleteNetworkLabels(want); err != nil {
		return fmt.Errorf("refusing to remove network %s: %w", name, err)
	}
	n, ok, err := c.inspectNetwork(ctx, name)
	if err != nil || !ok {
		return err
	}
	if err := validateNetworkOwnership(n, name, want); err != nil {
		return err
	}
	_, err = c.networkOutput(ctx, "delete", name)
	if err == nil || isNotFound(err, "network") {
		return nil
	}
	if isDeleteFailureDiagnostic(err, "network") {
		// Treat it as missing only when inspect proves the network is gone.
		if _, exists, ierr := c.inspectNetwork(ctx, name); ierr == nil && !exists {
			return nil
		}
	}
	return err
}

// ListNetworks implements engine.Engine. Apple's list has no --filter.
func (c Client) ListNetworks(ctx context.Context, want map[string]string) ([]engine.Network, error) {
	all, err := c.listNetworks(ctx)
	if err != nil {
		return nil, err
	}
	var out []engine.Network
	for _, n := range all {
		if matches(n.Configuration.Labels, want) {
			out = append(out, engine.Network{Name: n.ID, Labels: n.Configuration.Labels})
		}
	}
	return out, nil
}
