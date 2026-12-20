// Package engine is the container runtime agent-sandbox drives (spec 8).
//
// It is a seam, not an abstraction over every runtime feature: the argv
// builders stay in the backend (podman, applecontainer) where their golden
// tests are, and Engine carries the typed operations that the wrapper needs
// to find, start, exec in and remove sandboxes.
package engine

import (
	"context"
	"fmt"
	"io"
	"strings"
)

// VolumeMarker is written into every named volume by its init container.
const VolumeMarker = ".agent-sandbox-volume"

// Stdio connects a streamed command to the terminal or buffers.
type Stdio struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
	// Env is added to the child process environment (K=V). It never enters
	// argv; Apple sessions use it for the secret values.
	Env []string
}

// ExitError is an engine command that exited non-zero.
type ExitError struct {
	Command string // "podman" or "container"
	Args    []string
	Code    int
	Stderr  string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("%s %s: exit %d: %s", e.Command, strings.Join(e.Args, " "), e.Code, strings.TrimSpace(e.Stderr))
}

// Runner executes engine commands. It exists so tests can record argv
// without a runtime, and so both backends share one CLI runner.
type Runner interface {
	// Output runs the command and returns its stdout. A non-zero exit is an *ExitError.
	// When ctx ends, the command's whole process group is killed and WaitDelay
	// bounds the wait for its output; if I/O is still open after that, the
	// error wraps exec.ErrWaitDelay.
	Output(ctx context.Context, args ...string) ([]byte, error)
	// OutputTail is Output keeping only the last max bytes of stdout (and of
	// stderr for an *ExitError), starting at a line boundary when anything
	// was dropped (TailBuffer), so an unbounded output such as a sandbox's
	// logs costs O(max) host memory. Cancellation works as for Output: the
	// process group is killed, WaitDelay bounds the wait, and I/O still open
	// after that makes the error wrap exec.ErrWaitDelay.
	OutputTail(ctx context.Context, max int, args ...string) ([]byte, error)
	// Stream runs the command attached to stdio and returns its exit code. The
	// error is non-nil only if the command could not be run at all.
	Stream(ctx context.Context, stdio Stdio, args ...string) (int, error)
}

// Network is one sandbox network (Apple container only).
type Network struct {
	Name   string
	Labels map[string]string
}

// ExitUnknown is a stopped container's ExitCode when the engine cannot tell
// it: Apple container reads it from _init's last log line, which a killed
// _init never writes. Podman always reports the code.
const ExitUnknown = -1

// ExitNotRead is a stopped container's ExitCode in a listing when the engine
// reads it only on demand (Apple container: from _init's last log line);
// Engine.StoppedExitCode resolves it. Listings never read logs.
const ExitNotRead = -3

// Container is one sandbox container as the wrapper sees it.
type Container struct {
	ID        string            `json:"Id"`
	Names     []string          `json:"Names"`
	State     string            `json:"State"`
	ExitCode  int               `json:"ExitCode"` // ExitUnknown when the engine cannot tell; ExitNotRead until StoppedExitCode
	Labels    map[string]string `json:"Labels"`
	StartedAt int64             `json:"StartedAt"` // unix seconds
}

// Volume is one named volume.
type Volume struct {
	Name   string            `json:"Name"`
	Labels map[string]string `json:"Labels"`
}

// Image is one local image.
type Image struct {
	ID         string            `json:"Id"`
	RepoTags   []string          `json:"RepoTags"`
	Labels     map[string]string `json:"Labels"`
	Containers int               `json:"Containers"` // containers using it, any state
	Dangling   bool              `json:"Dangling"`
}

// BuildSpec is one image build. File defaults to ContextDir/Containerfile.
// Pull refreshes the distribution image and implies NoCache.
type BuildSpec struct {
	Tag        string
	ContextDir string
	File       string
	Labels     map[string]string
	BuildArgs  []string // KEY=VAL
	NoCache    bool
	Pull       bool
}

// RunSpec is a complete engine argv for a run, built by the backend's pure
// argv builder (sandbox.RunArgs or applecontainer.Lower). It starts with
// "run"; Run waits for a one-shot command, and a detached run returns once
// the runtime has created the container.
type RunSpec struct {
	Args []string
}

// ExecSpec is a complete engine argv for an exec, built by the backend's
// argv builder. It starts with "exec".
type ExecSpec struct {
	Args []string
}

// Engine is the container runtime agent-sandbox drives (spec 3.1): what
// every backend implements. A capability only one backend has is an
// optional interface the caller asserts (VolumeInitializer for podman's
// runtime named volumes; Networker and VolumeMigrator for Apple container),
// so neither backend carries a refusing or no-op stub for the other's.
type Engine interface {
	Name() string
	// RetriesExecOn125 reports whether container exec exit code 125 means the
	// engine itself failed (the container vanished) and the wrapper may retry
	// once. Podman reserves 125 for its own failures; Apple container passes a
	// command's own exit code through unchanged and reports a missing/stopped
	// container as exit 1, so retrying exit 125 there could run a command
	// twice (spec 2.4, 12.3).
	RetriesExecOn125() bool
	// ContainerIDsAreNames reports whether Container.ID is a name rather than
	// a hash, so status must show it in full instead of abbreviating it.
	// Podman IDs are hashes; Apple container IDs are names (spec 12.3).
	ContainerIDsAreNames() bool
	// Check verifies that the runtime is installed, new enough, and (for
	// Apple container) that its service is running.
	Check(ctx context.Context) error

	ImageExists(ctx context.Context, ref string) (bool, error)
	ImageID(ctx context.Context, ref string) (string, error)
	ImageRemove(ctx context.Context, ref string) error
	ImageTags(ctx context.Context, id string) ([]string, error)
	ListImages(ctx context.Context) ([]Image, error)
	Build(ctx context.Context, stdio Stdio, spec BuildSpec) error

	VolumeExists(ctx context.Context, name string) (bool, error)
	VolumeCreate(ctx context.Context, name string, labels map[string]string) error
	VolumeRemove(ctx context.Context, name string) error
	VolumeRemoveUnused(ctx context.Context, name string) error
	ListVolumes(ctx context.Context, labels map[string]string) ([]Volume, error)

	ListContainers(ctx context.Context, labels map[string]string) ([]Container, error)
	// StoppedExitCode returns a listed stopped container's exit code,
	// reading it now if the listing left it ExitNotRead (ExitUnknown when it
	// cannot be told).
	StoppedExitCode(ctx context.Context, c Container) int
	Run(ctx context.Context, spec RunSpec) error
	Exec(ctx context.Context, stdio Stdio, spec ExecSpec) (int, error)
	// ProbeReady runs the staged binary's `_ready` (by absolute path, as
	// nobody: never a PATH-resolved program as the guest's root) on the ready
	// file in the container and returns its exit code (0: ready, 1: not yet;
	// 2: the file cannot be checked; ReadyUnsupported: the staged binary
	// predates `_ready`; the engine's own failure codes mean the container
	// may be gone). It must stop with ctx, which is returned as the error.
	ProbeReady(ctx context.Context, container string) (int, error)
	Stop(ctx context.Context, nameOrID string, timeout int) error
	Remove(ctx context.Context, nameOrID string) error
	Logs(ctx context.Context, nameOrID string, w io.Writer) error
	MountDestinations(ctx context.Context, nameOrID string) ([]string, error)
	// SessionCount counts a sandbox's session processes, excluding PID 1
	// and the allowlist proxy. podman uses top; Apple container execs
	// `agent-sandbox _sessions`.
	SessionCount(ctx context.Context, nameOrID string) (int, error)
}

// VolumeInitializer is an engine with runtime named volumes (podman). Apple
// container has none: home and cache state are host directories (spec 3.5,
// 12.3), so it does not implement it.
type VolumeInitializer interface {
	// InitVolume makes sure a volume is initialized for the session user:
	// the marker is written last, after the seed (if seedDir is not "") is
	// copied and ownership fixed. An already-initialized volume (marker
	// present) is left untouched: podman checks the marker on the host
	// mountpoint and starts no container. existing reports that the
	// volume already existed before this start, so its seed is not copied and
	// the initializer only restores the marker without recursively changing
	// ownership of existing files; any non-regular marker entry (including
	// non-empty read-only marker directories) is removed/replaced without
	// following symlinks before the regular marker is written last. Any
	// one-shot init container gets labels,
	// so leftovers from an interrupted init can be found and removed (spec
	// 2.1, 3.5, 12.3).
	InitVolume(ctx context.Context, volume string, uid, gid int, image, seedDir string, labels map[string]string, existing bool) error
}

// VolumeMigrator is an engine whose volumes are host directories and that
// can copy an old named volume into one (Apple container).
type VolumeMigrator interface {
	// CopyVolumeToDir copies an initialized named volume's contents into the
	// host directory dir (bind-mounted read-write by the one-shot helper) so
	// an old named volume can be migrated to host-directory-backed state
	// (Apple container; spec 3.5, 12.3). An uninitialized volume is not copied.
	// labels label the one-shot container so leftovers can be found/pruned.
	CopyVolumeToDir(ctx context.Context, volume, dir, image string, labels map[string]string) error
}

// Networker is an engine with one network per sandbox (Apple container).
// Podman gives each container its own network namespace with pasta, so it
// has no sandbox network and does not implement it.
type Networker interface {
	// EnsureNetwork creates the sandbox's own network if it is missing and
	// returns its IPv4 gateway and whether this call created it. Apple
	// container needs one network per sandbox for the isolation pasta gives
	// each Linux sandbox.
	// With an error, created reports a network this call may have created
	// and did not remove (an ambiguous create error with the labelled
	// network present); the caller removes it under the sandbox lock only
	// when no container of the sandbox remains. Callers hold the sandbox
	// lock through the container start.
	EnsureNetwork(ctx context.Context, name string, labels map[string]string) (string, bool, error)
	// NetworkRemove removes a sandbox network carrying every expected label.
	// A same-named network with missing or foreign labels is refused; a
	// missing network is not an error.
	NetworkRemove(ctx context.Context, name string, labels map[string]string) error
	ListNetworks(ctx context.Context, labels map[string]string) ([]Network, error)
}
