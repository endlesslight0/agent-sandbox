// Package podman is a thin wrapper around the podman CLI. It deliberately
// avoids the podman Go bindings: every operation is a podman command line,
// so what agent-sandbox does can be reproduced by hand.
package podman

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
)

// The engine seam's shared types; aliases keep the podman package's
// historical names and the existing argv tests working.
type (
	ExitError = engine.ExitError
	Stdio     = engine.Stdio
	Runner    = engine.Runner
	CLI       = engine.CLI
	Container = engine.Container
	Volume    = engine.Volume
	Image     = engine.Image
)

type Client struct {
	R Runner
}

// BuildArgs returns the podman build argv for spec.
func BuildArgs(spec engine.BuildSpec) []string {
	file := spec.File
	if file == "" {
		file = filepath.Join(spec.ContextDir, "Containerfile")
	}
	args := []string{"build", "--tag", spec.Tag, "--file", file}
	// Build args before labels keeps the project build's historical argv
	// order (the base build has none).
	for _, b := range spec.BuildArgs {
		args = append(args, "--build-arg", b)
	}
	args = append(args, labels.Args(spec.Labels)...)
	switch {
	case spec.Pull:
		args = append(args, "--pull=always", "--no-cache")
	case spec.NoCache:
		args = append(args, "--no-cache")
	}
	return append(args, spec.ContextDir)
}

// InitVolume implements engine.Engine with the podman one-shot volume init.
// A volume whose marker exists is already initialized and is left alone;
// this also covers interrupted starts from before the marker was checked.
func (c Client) InitVolume(ctx context.Context, volume string, uid, gid int, image, seedDir string, l map[string]string, existing bool) error {
	initialized, err := c.VolumeInitialized(ctx, volume)
	if err != nil {
		return err
	}
	if initialized {
		return nil
	}
	return c.Run(ctx, engine.RunSpec{Args: VolumeInitArgs(volume, uid, gid, image, seedDir, existing, l)})
}

// VolumeInitialized reports whether the volume holds the init marker. The
// rootless volume's mountpoint is accessible to the host user; checking it
// avoids starting (and attaching) a container for every existing volume and
// lets the caller skip staging the home seed for an initialized volume. The
// marker must be a regular, non-symlink file.
func (c Client) VolumeInitialized(ctx context.Context, volume string) (bool, error) {
	out, err := c.R.Output(ctx, "volume", "inspect", "--format", "{{.Mountpoint}}", volume)
	if err != nil {
		return false, err
	}
	mp := strings.TrimSpace(string(out))
	if mp == "" {
		// Without a mountpoint we cannot prove the volume is initialized;
		// initialize it (the next run can check the marker once it exists).
		return false, nil
	}
	fi, err := os.Lstat(filepath.Join(mp, engine.VolumeMarker))
	switch {
	case err == nil:
		return fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// volumeMarkerScript returns the shell script that restores the regular
// volume marker. It removes any existing marker entry without following
// symlinks: a symlink or non-directory is unlinked; a directory tree is made
// owner-writable top-down (chmod u+rwx on each real directory before
// descending) and emptied/removed with rm -f/rmdir, so a non-empty read-only
// directory (0555/0000 and nested read-only directories) can still be removed
// by the session user under --cap-drop=all. The marker is created last, after
// any seed copy.
func volumeMarkerScript(seed bool) string {
	var b strings.Builder
	b.WriteString("set -e\n")
	if seed {
		b.WriteString("cp -R --preserve=mode,timestamps /seed/. /v/\n")
	}
	b.WriteString(`repair_tree() {
  chmod u+rwx "$1"
  set -- "$1"/* "$1"/.[!.]* "$1"/..?*
  while [ $# -gt 0 ]; do
    if [ -L "$1" ] || [ ! -d "$1" ]; then
      if [ -e "$1" ] || [ -L "$1" ]; then
        rm -f "$1"
      fi
      shift
      continue
    fi
    repair_tree "$1"
    rmdir "$1"
    shift
  done
}
remove_marker() {
  if [ -L "$1" ] || [ ! -d "$1" ]; then
    rm -f "$1"
    return
  fi
  repair_tree "$1"
  rmdir "$1"
}
remove_marker /v/`)
	b.WriteString(engine.VolumeMarker)
	b.WriteString("\ntouch /v/")
	b.WriteString(engine.VolumeMarker)
	b.WriteString("\n")
	return b.String()
}

// VolumeInitArgs returns the one-shot podman run that gives a new volume to
// the session user (spec 3.5): under keep-id a fresh volume belongs to
// container root, and :U chowns it to --user. With a seedDir, its contents
// are copied in. Optional label maps are added as --label flags so a
// leftover init container can be found and pruned.
//
// An existing volume (existing=true) is only repaired: it is mounted without
// :U so existing files are not recursively chowned, the seed is never copied,
// and the marker is restored. Both scripts remove any existing non-regular
// marker entry (a directory or symlink) without following symlinks and repair
// owner permissions top-down while removing a directory tree, so non-empty
// read-only markers (0555/0000, nested read-only directories) are removable
// as the session user under --cap-drop=all; the regular marker is written
// last after the seed copy. Podman chowns a volume that is still empty to the
// user of the next container that mounts it, which is the main container's
// --user 0:0, undoing :U (verified on podman 6.1).
func VolumeInitArgs(volume string, uid, gid int, image, seedDir string, existing bool, l ...map[string]string) []string {
	args := []string{"run", "--rm"}
	for _, m := range l {
		args = append(args, labels.Args(m)...)
	}
	mount := volume + ":/v:U"
	if existing {
		mount = volume + ":/v"
	}
	args = append(args,
		"--userns=keep-id", "--user", fmt.Sprintf("%d:%d", uid, gid),
		"--network", "none", "--cap-drop=all", "--security-opt", "no-new-privileges",
		"-v", mount,
	)
	seed := !existing && seedDir != ""
	if seed {
		args = append(args, "-v", seedDir+":/seed:ro,Z")
	}
	return append(args, image, "sh", "-c", volumeMarkerScript(seed))
}

// VolumeRemoveUnused removes a named volume; podman refuses if a container

// Name implements engine.Engine.
func (c Client) Name() string { return "podman" }

// RetriesExecOn125 implements engine.Engine: podman reserves exit 125 for its
// own failures, including a vanished container.
func (c Client) RetriesExecOn125() bool { return true }

// ContainerIDsAreNames implements engine.Engine: podman IDs are hashes.
func (c Client) ContainerIDsAreNames() bool { return false }

// Check implements engine.Engine: the CLI must be new enough.
func (c Client) Check(ctx context.Context) error {
	v, err := c.Version(ctx)
	if err != nil {
		return fmt.Errorf("podman is missing or not working: %w", err)
	}
	return CheckVersion(v)
}

// Build implements engine.Engine.
func (c Client) Build(ctx context.Context, stdio Stdio, spec engine.BuildSpec) error {
	code, err := c.R.Stream(ctx, stdio, BuildArgs(spec)...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("podman build %s: exit %d", spec.Tag, code)
	}
	return nil
}

// Run implements engine.Engine.
func (c Client) Run(ctx context.Context, spec engine.RunSpec) error {
	_, err := c.R.Output(ctx, spec.Args...)
	return err
}

// Exec implements engine.Engine.
func (c Client) Exec(ctx context.Context, stdio Stdio, spec engine.ExecSpec) (int, error) {
	return c.R.Stream(ctx, stdio, spec.Args...)
}

// ReadyArgs is the readiness probe's argv (spec 4.2): the staged binary's
// _ready subcommand, by absolute path, as nobody, in /. Running a
// PATH-resolved `test` as the container's root would let a mount on root's
// PATH substitute a program that runs with the sandbox's added capabilities.
func ReadyArgs(container string) []string {
	nobody := strconv.Itoa(initd.NobodyID)
	return []string{"exec", "--user", nobody + ":" + nobody, "--workdir", "/", container, mounts.BinaryPath, "_ready"}
}

// ProbeReady implements engine.Engine. It runs through Output, which stops
// with ctx, unlike the interactive Stream.
func (c Client) ProbeReady(ctx context.Context, container string) (int, error) {
	_, err := c.R.Output(ctx, ReadyArgs(container)...)
	return engine.ExitCode(ctx, err)
}

// SessionCount implements engine.Engine through podman top.
func (c Client) SessionCount(ctx context.Context, nameOrID string) (int, error) {
	ps, err := c.Top(ctx, nameOrID)
	if err != nil {
		return 0, err
	}
	return CountSessions(ps), nil
}

// CountSessions counts session processes in podman top output: everything
// but PID 1 and the proxy, which run as nobody and 65533.
func CountSessions(ps []Process) int {
	n := 0
	for _, p := range ps {
		if p.PID == "1" || p.User == "nobody" || p.User == "65534" || p.User == "65533" {
			continue
		}
		n++
	}
	return n
}

// Version returns the podman client version, e.g. "6.1.3".
func (c Client) Version(ctx context.Context) (string, error) {
	out, err := c.R.Output(ctx, "version", "--format", "{{.Client.Version}}")
	return strings.TrimSpace(string(out)), err
}

// CheckVersion refuses podman older than 5.0.
func CheckVersion(v string) error {
	major, _, _ := strings.Cut(v, ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return fmt.Errorf("cannot parse podman version %q", v)
	}
	if n < 5 {
		return fmt.Errorf("podman %s is too old; agent-sandbox needs 5.0 or newer", v)
	}
	return nil
}

// exists runs a podman "exists" command: exit 0 is true, exit 1 is false.
func (c Client) exists(ctx context.Context, args ...string) (bool, error) {
	_, err := c.R.Output(ctx, args...)
	var ee *ExitError
	if errors.As(err, &ee) && ee.Code == 1 {
		return false, nil
	}
	return err == nil, err
}

// ImageExists reports whether the image ref exists locally.
func (c Client) ImageExists(ctx context.Context, ref string) (bool, error) {
	return c.exists(ctx, "image", "exists", ref)
}

// ImageID returns the ID of the local image ref.
func (c Client) ImageID(ctx context.Context, ref string) (string, error) {
	out, err := c.R.Output(ctx, "image", "inspect", "--format", "{{.Id}}", ref)
	return strings.TrimSpace(string(out)), err
}

// VolumeExists reports whether the named volume exists.
func (c Client) VolumeExists(ctx context.Context, name string) (bool, error) {
	return c.exists(ctx, "volume", "exists", name)
}

// VolumeCreate creates a named volume with labels.
func (c Client) VolumeCreate(ctx context.Context, name string, labels map[string]string) error {
	args := []string{"volume", "create"}
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		args = append(args, "--label", k+"="+labels[k])
	}
	_, err := c.R.Output(ctx, append(args, name)...)
	return err
}

// VolumeRemove force-removes a named volume. Force also removes every
// container that uses it: only for volumes no container can use yet.
func (c Client) VolumeRemove(ctx context.Context, name string) error {
	_, err := c.R.Output(ctx, "volume", "rm", "--force", name)
	return err
}

// CopyVolumeToDir is unused on podman: it keeps named volumes (spec 3.5).
func (c Client) CopyVolumeToDir(context.Context, string, string, string, map[string]string) error {
	return errors.New("podman uses named volumes, not host-directory volume migration")
}

// VolumeRemoveUnused removes a named volume; podman refuses if a container
// uses it.
func (c Client) VolumeRemoveUnused(ctx context.Context, name string) error {
	_, err := c.R.Output(ctx, "volume", "rm", name)
	return err
}

// Container is one entry of podman ps --format json.
// ListContainers returns all containers (running or not) carrying every label.
func (c Client) ListContainers(ctx context.Context, labels map[string]string) ([]Container, error) {
	args := []string{"ps", "--all", "--format", "json"}
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		args = append(args, "--filter", "label="+k+"="+labels[k])
	}
	out, err := c.R.Output(ctx, args...)
	if err != nil {
		return nil, err
	}
	var cs []Container
	if err := json.Unmarshal(out, &cs); err != nil {
		return nil, fmt.Errorf("parsing podman ps output: %w", err)
	}
	return cs, nil
}

// Remove force-removes a container without waiting for it to stop; a missing
// container is not an error.
func (c Client) Remove(ctx context.Context, nameOrID string) error {
	_, err := c.R.Output(ctx, "rm", "--force", "--time", "0", "--ignore", nameOrID)
	return err
}

// Stop stops a container, giving it timeout seconds before SIGKILL.
func (c Client) Stop(ctx context.Context, nameOrID string, timeout int) error {
	_, err := c.R.Output(ctx, "stop", "--ignore", "--time", strconv.Itoa(timeout), nameOrID)
	return err
}

// Process is one row of podman top.
type Process struct {
	PID  string
	User string // as the container's /etc/passwd names it
}

// Top lists a running container's processes.
func (c Client) Top(ctx context.Context, nameOrID string) ([]Process, error) {
	out, err := c.R.Output(ctx, "top", nameOrID, "pid", "user")
	if err != nil {
		return nil, err
	}
	var ps []Process
	for i, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 2 {
			continue // header
		}
		ps = append(ps, Process{PID: f[0], User: f[1]})
	}
	return ps, nil
}

// Volume is one entry of podman volume ls --format json.
// ListVolumes returns the volumes carrying every label.
func (c Client) ListVolumes(ctx context.Context, labels map[string]string) ([]Volume, error) {
	args := []string{"volume", "ls", "--format", "json"}
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		args = append(args, "--filter", "label="+k+"="+labels[k])
	}
	out, err := c.R.Output(ctx, args...)
	if err != nil {
		return nil, err
	}
	var vs []Volume
	if err := json.Unmarshal(out, &vs); err != nil {
		return nil, fmt.Errorf("parsing podman volume ls output: %w", err)
	}
	return vs, nil
}

// ListImages returns all local images (not intermediate build layers).
// podman images --format json leaves RepoTags null and lists the tags in
// Names, together with any repo@digest references, which are not tags.
func (c Client) ListImages(ctx context.Context) ([]Image, error) {
	out, err := c.R.Output(ctx, "images", "--format", "json")
	if err != nil {
		return nil, err
	}
	var raw []struct {
		Image
		Names []string `json:"Names"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, fmt.Errorf("parsing podman images output: %w", err)
	}
	is := make([]Image, 0, len(raw))
	for _, r := range raw {
		im := r.Image
		if len(im.RepoTags) == 0 {
			for _, n := range r.Names {
				if !strings.Contains(n, "@") {
					im.RepoTags = append(im.RepoTags, n)
				}
			}
		}
		is = append(is, im)
	}
	return is, nil
}

// ImageRemove removes an image tag, or an image by ID; podman refuses if a
// container uses it.
func (c Client) ImageRemove(ctx context.Context, ref string) error {
	_, err := c.R.Output(ctx, "rmi", ref)
	return err
}

// ImageTags returns an image's tags; none means a newer build took them.
func (c Client) ImageTags(ctx context.Context, id string) ([]string, error) {
	out, err := c.R.Output(ctx, "image", "inspect", "--format", "{{range .RepoTags}}{{.}} {{end}}", id)
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(out)), nil
}

// MountDestinations returns the container paths of a container's mounts.
func (c Client) MountDestinations(ctx context.Context, nameOrID string) ([]string, error) {
	out, err := c.R.Output(ctx, "container", "inspect", "--format", "{{range .Mounts}}{{.Destination}}{{\"\\n\"}}{{end}}", nameOrID)
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(out)), nil
}

// Logs copies a container's logs to w.
func (c Client) Logs(ctx context.Context, nameOrID string, w io.Writer) error {
	code, err := c.R.Stream(ctx, Stdio{Out: w, Err: w}, "logs", nameOrID)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("podman logs %s: exit %d", nameOrID, code)
	}
	return nil
}

// EnsureNetwork implements engine.Engine. pasta gives every container its
// own network namespace, so there is nothing to create.
func (c Client) EnsureNetwork(context.Context, string, map[string]string) (string, bool, error) {
	return "", false, nil
}

// NetworkRemove implements engine.Engine; podman sandboxes have no network.
func (c Client) NetworkRemove(context.Context, string, map[string]string) error { return nil }

// ListNetworks implements engine.Engine; podman sandboxes have no network.
func (c Client) ListNetworks(context.Context, map[string]string) ([]engine.Network, error) {
	return nil, nil
}
