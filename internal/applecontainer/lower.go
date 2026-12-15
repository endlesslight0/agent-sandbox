package applecontainer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/sandbox"
)

// Input is everything the Apple container argv needs. Plan comes from
// mounts.Build, the single source of what is visible and read-only.
type Input struct {
	Container string
	Labels    map[string]string
	Resources config.Resources
	Plan      mounts.Plan
	Image     string
	Command   []string // PID 1

	// CommandWithBinds, if set, builds PID 1 from the lowered guest binds.
	// Lower lowers the mounts once, calls it with the binds and then derives
	// both the hash and the returned argv from that one lowering, so the
	// policy hash, binds and _init flags cannot describe different states.
	// Command is ignored when it is set.
	CommandWithBinds func(GuestBinds) []string

	// DataDir holds staged files for read-only single-file mounts.
	DataDir string
	// Stat reports whether a path is a directory. Required: Lower stays
	// pure and never touches the filesystem itself.
	Stat func(path string) (isDir bool, err error)
	// Resolve, if set, resolves symlinks in a read-write file mount's
	// source: its real parent directory is what gets shared.
	Resolve func(path string) (string, error)
}

// Staged is one host file copied into a directory that is then mounted
// read-only at /run/asb-files/<n>; _init binds it over Path.
type Staged struct {
	Src  string // host file to copy
	Path string // destination inside the staging directory
}

// RunArgs is the lowered `container run` argv plus the copies the caller
// must make before running it.
type RunArgs struct {
	Args   []string
	Staged []Staged
	Hash   string // policy hash, also the agent-sandbox.config label
}

// GuestBinds are applied by _init after nftables and before the privilege
// drop: Ro entries are remounted read-only, RoFrom entries are bound from a
// staged read-only directory over their destination, RwFrom entries are bound
// read-write from a shared parent directory, and Detach are those parent
// directories' mounts, removed once the files are bound (spec 12.3, 12.4).
type GuestBinds struct {
	Ro     []string
	RoFrom []string // "src:dst"
	RwFrom []string // "src:dst"
	Detach []string
}

// Lower turns the mount plan into Apple container's `run` argv and the
// guest-side binds. It is pure: Stat is injected, and staging is returned
// as a plan for the caller to materialize. It lowers the mounts once: the
// returned argv, binds, staged copies and policy hash all come from that one
// evaluation, so a path changing type or symlink target cannot make them
// describe different filesystems.
//
// Apple's CLI cannot mount single files (only directories), so file-level
// overlays happen inside the guest. A read-only file that no host bind
// already shows is staged (copied) into a directory mounted at
// /run/asb-files/<n>; a read-write file is shared from its real parent
// directory at /run/asb-shares/<n> (lowerRWFile).
func Lower(in Input) (RunArgs, GuestBinds, error) {
	lm, err := lowerMounts(in)
	if err != nil {
		return RunArgs{}, GuestBinds{}, err
	}
	command := in.Command
	if in.CommandWithBinds != nil {
		command = in.CommandWithBinds(lm.binds)
	}
	if len(command) == 0 {
		return RunArgs{}, GuestBinds{}, fmt.Errorf("no PID 1 command")
	}
	// The policy hash covers the rendered argv without labels, image and
	// host addresses; binary sources are normalized in lm.policyMounts. Both
	// renderings come from the same lowering decisions.
	hash := policyHash(runArgs(in, nil, "", lm.policyMounts, command))
	l := maps.Clone(in.Labels)
	if l == nil {
		l = map[string]string{}
	}
	l[labels.Config] = hash
	args := runArgs(in, l, in.Image, lm.realMounts, command)
	return RunArgs{Args: args, Staged: lm.staged, Hash: hash}, lm.binds, nil
}

// loweredMounts is the result of evaluating every mount in the plan once.
type loweredMounts struct {
	realMounts   []string // --mount / -v arguments with the real binary source
	policyMounts []string // the same, with the binary source normalized for hashing
	binds        GuestBinds
	staged       []Staged
}

func lowerMounts(in Input) (loweredMounts, error) {
	var lm loweredMounts
	if in.Stat == nil {
		return lm, fmt.Errorf("Lower needs a Stat callback")
	}
	if len(in.Plan.Mounts) == 0 {
		return lm, fmt.Errorf("the mount plan is empty")
	}
	tree := in.Plan.Mounts[0]
	if tree.Volume || tree.HostVolume || tree.RO {
		return lm, fmt.Errorf("the first mount must be the writable project or worktree, got %+v", tree)
	}
	push := func(args ...string) {
		lm.realMounts = append(lm.realMounts, args...)
		lm.policyMounts = append(lm.policyMounts, args...)
	}
	staged := 0
	shares := map[string]string{} // shared parent directory -> guest target
	for i, m := range in.Plan.Mounts {
		switch {
		case m.Dst == mounts.BinaryPath:
			// The staged binary is a file, which Apple cannot mount. Mount
			// its content-addressed directory read-only and run
			// BinaryPath from there. The policy hash normalizes its source
			// (spec 2.4), so a new binary is stale, not a policy change.
			dir := filepath.Dir(m.Src)
			if err := checkMountPath(dir, filepath.Dir(BinaryPath)); err != nil {
				return lm, err
			}
			lm.realMounts = append(lm.realMounts, "--mount", "type=bind,source="+dir+",target="+filepath.Dir(BinaryPath)+",readonly")
			policyDir := filepath.Dir(mounts.HashBinarySrc)
			lm.policyMounts = append(lm.policyMounts, "--mount", "type=bind,source="+policyDir+",target="+filepath.Dir(BinaryPath)+",readonly")
		case m.HostVolume:
			// Home and cache state are host directories on Apple container,
			// shared by every sandbox VM of a project (spec 3.5, 12.3).
			if m.RO {
				return lm, fmt.Errorf("host volume mount %s -> %s cannot be read-only", m.Src, m.Dst)
			}
			if err := checkMountPath(m.Src, m.Dst); err != nil {
				return lm, err
			}
			push("--mount", "type=bind,source="+m.Src+",target="+m.Dst)
		case m.Volume:
			// -v splits at ':' and reads what follows the second as options.
			if strings.Contains(m.Src+m.Dst, ":") {
				return lm, fmt.Errorf("volume %s -> %s contains ':', which Apple container's -v syntax cannot express", m.Src, m.Dst)
			}
			push("-v", m.Src+":"+m.Dst)
		default:
			isDir, err := in.Stat(m.Src)
			if err != nil {
				return lm, fmt.Errorf("stat %s: %w", m.Src, err)
			}
			if !isDir {
				if m.RO && mounts.ProvidedInPlace(m, in.Plan.Mounts, i) {
					// A host bind already shows this very file; _init binds
					// it to itself and remounts it read-only.
					lm.binds.Ro = append(lm.binds.Ro, m.Dst)
					continue
				}
				if !m.RO {
					bind, shareArgs, err := lowerRWFile(in, m, shares, &lm.binds)
					if err != nil {
						return lm, err
					}
					push(shareArgs...)
					lm.binds.RwFrom = append(lm.binds.RwFrom, bind)
					continue
				}
				dir := filepath.Join(in.DataDir, "staged", in.Container, strconv.Itoa(staged))
				path := filepath.Join(dir, filepath.Base(m.Src))
				lm.staged = append(lm.staged, Staged{Src: m.Src, Path: path})
				target := "/run/asb-files/" + strconv.Itoa(staged)
				if err := checkMountPath(dir, target); err != nil {
					return lm, err
				}
				if strings.ContainsAny(target, ":") || strings.ContainsAny(m.Dst, ":") {
					return lm, fmt.Errorf("a guest file bind cannot express %s:%s", target, m.Dst)
				}
				// _init runs inside the guest, where the staged directory is
				// at target, not at its host path.
				push("--mount", "type=bind,source="+dir+",target="+target+",readonly")
				lm.binds.RoFrom = append(lm.binds.RoFrom, target+"/"+filepath.Base(m.Src)+":"+m.Dst)
				staged++
				continue
			}
			if err := checkMountPath(m.Src, m.Dst); err != nil {
				return lm, err
			}
			spec := "type=bind,source=" + m.Src + ",target=" + m.Dst
			if m.RO {
				spec += ",readonly"
			}
			push("--mount", spec)
		}
	}
	return lm, nil
}

// runArgs renders the container run argv. image is empty for the policy
// rendering, which hashes the same tokens without labels and image.
func runArgs(in Input, l map[string]string, image string, mountArgs, command []string) []string {
	args := []string{"run", "-d", "--name", in.Container}
	args = append(args, labels.Args(l)...)
	args = append(args,
		"--cap-drop", "ALL",
		"--cap-add", "NET_ADMIN", "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "SYS_ADMIN", "--cap-add", "DAC_OVERRIDE",
		"--memory", in.Resources.Memory,
		"--cpus", strconv.FormatFloat(in.Resources.CPUs, 'f', -1, 64),
		"--ulimit", "nproc="+strconv.Itoa(in.Resources.PIDs),
		// Its own network, named after the container (EnsureNetwork), as
		// pasta gives each Linux sandbox its own namespace: sandboxes cannot
		// reach each other or Apple's builder VM on the default network.
		"--network", in.Container,
	)
	args = append(args, mountArgs...)
	args = append(args, image)
	return append(args, command...)
}

// policyHash is the sha256 of a render of the lowered argv without labels,
// image, the content-addressed staged binary path or --host-addr (which
// changes too often to be policy; spec 2.4, 4.4, 12.3).
func policyHash(args []string) string {
	h := sha256.New()
	for _, a := range args {
		if a == "" || strings.HasPrefix(a, "--host-addr=") {
			continue
		}
		h.Write([]byte(a))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// checkMountPath refuses what Apple's --mount parser would split or
// misinterpret, instead of mounting something else than intended.
func checkMountPath(src, dst string) error {
	if strings.ContainsAny(src, ",=") || strings.ContainsAny(dst, ",=") {
		return fmt.Errorf("mount %s -> %s contains ',' or '=', which Apple container's --mount syntax cannot express", src, dst)
	}
	return nil
}

// ConfigHash identifies everything an Apple sandbox enforces: the lowered
// run argv without labels, image, staged binary path and host addresses
// (which change too often to be policy; spec 2.4, 4.4, 12.3). A running
// sandbox with another hash was started under another policy and must not be
// reused.
func ConfigHash(in Input) (string, error) {
	in.Labels = nil
	in.Image = ""
	lowered, _, err := Lower(in)
	if err != nil {
		return "", err
	}
	return lowered.Hash, nil
}

// ExecArgs returns the `container exec` argv for a session (spec 4.3, 12.3).
// Every command goes through the _session shim, which sets no_new_privs and
// verifies the uid/capability state before execing the real command.
func ExecArgs(in sandbox.ExecInput) []string {
	args := []string{"exec", "-i"}
	if in.TTY {
		args = append(args, "-t")
	}
	args = append(args,
		"--uid", strconv.Itoa(in.UID),
		"--gid", strconv.Itoa(in.GID),
		"--workdir", in.Workdir,
	)
	args = append(args, sandbox.SessionEnvArgs(in.Env)...)
	for _, name := range in.SecretNames {
		// A later --env NAME in `container exec` overrides an earlier
		// --env NAME=VALUE; never let a secret shadow a wrapper key.
		if config.ReservedEnv(name) {
			continue
		}
		args = append(args, "--env", name)
	}
	args = append(args, in.Container, BinaryPath, "_session", "--")
	return append(args, in.Cmd...)
}

// CopyVolumeArgs returns the one-shot `container run` that copies an old
// named volume's contents (/from) into a staging host directory bind (/to)
// during migration (spec 3.5, 12.3). The script checks the old volume's marker
// first and exits 0 without copying an uninitialized volume; the caller
// checks whether the staging marker appeared. Optional label maps become
// --label flags so an interrupted helper can be found and cleaned.
func CopyVolumeArgs(volume, dir, image string, l ...map[string]string) ([]string, error) {
	if strings.Contains(volume, ":") {
		return nil, fmt.Errorf("volume %s contains ':', which Apple container's -v syntax cannot express", volume)
	}
	if err := checkMountPath(dir, "/to"); err != nil {
		return nil, err
	}
	args := []string{"run", "--rm"}
	for _, m := range l {
		args = append(args, labels.Args(m)...)
	}
	args = append(args,
		"--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
		"--network", "none",
		"-v", volume+":/from",
		"--mount", "type=bind,source="+dir+",target=/to",
	)
	// Copy each top-level entry: /to is the root of a virtiofs host-directory
	// bind, where cp cannot apply the source root's timestamps/mode to `.`.
	cmd := "set -e\n" +
		"if [ ! -e /from/" + engine.VolumeMarker + " ]; then exit 0; fi\n" +
		"for f in /from/* /from/.[!.]* /from/..?*; do\n" +
		"  [ -e \"$f\" ] || [ -L \"$f\" ] || continue\n" +
		"  cp -R --preserve=mode,timestamps \"$f\" /to/\n" +
		"done\n" +
		"rm -f /to/" + engine.VolumeMarker + "\n" +
		"touch /to/" + engine.VolumeMarker + "\n"
	return append(args, image, "sh", "-c", cmd), nil
}

// VolumeInitArgs returns the one-shot `container run` that initializes a
// fresh volume: writes the marker last and gives the volume to the session
// user. An already-initialized volume (marker present) exits immediately, so
// existing volumes from earlier versions keep working and an interrupted
// init is retried on the next start. Optional label maps become --label
// flags so leftovers from an interrupted run are findable and prunable.
//
// It runs as container root (the default), not as the session uid: Apple's
// volume images are ext4 and a fresh volume is root-owned, so the session
// uid cannot create the marker (verified: "Permission denied"). CAP_CHOWN
// makes the volume the session user's; CAP_DAC_OVERRIDE lets root create the
// marker after the chown, when the directory belongs to the session user.
// With a seedDir, its contents are copied in before the chown.
func VolumeInitArgs(volume string, uid, gid int, image, seedDir string, l ...map[string]string) []string {
	args := []string{"run", "--rm"}
	for _, m := range l {
		args = append(args, labels.Args(m)...)
	}
	args = append(args,
		"--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
		"--network", "none",
		"-v", volume+":/v",
	)
	owner := strconv.Itoa(uid) + ":" + strconv.Itoa(gid)
	cmd := "set -e\nif [ -e /v/" + engine.VolumeMarker + " ]; then exit 0; fi\n"
	if seedDir != "" {
		args = append(args, "--mount", "type=bind,source="+seedDir+",target=/seed,readonly")
		cmd += "cp -R --preserve=mode,timestamps /seed/. /v/\n"
	}
	cmd += "chown -R " + owner + " /v\n" +
		"touch /v/" + engine.VolumeMarker + "\n" +
		"chown " + owner + " /v/" + engine.VolumeMarker + "\n"
	return append(args, image, "sh", "-c", cmd)
}

// InitCommand is the Apple container's PID 1: the staged binary's _init plus
// the guest-side read-only binds (spec 12.3, 12.4), the hostname, which
// Apple's CLI cannot set (podman's --hostname does it on Linux), and the
// gateway of the sandbox's own network, its DNS forwarder.
func InitCommand(cfg config.Config, uid int, hostAddrs []netip.Prefix, hostname, gateway string, binds GuestBinds) []string {
	cmd := sandbox.InitCommandAt(BinaryPath, cfg, uid, hostAddrs)
	cmd = append(cmd, "--net-profile=vmnet", "--hostname="+hostname, "--vmnet-gateway="+gateway)
	for _, p := range binds.Ro {
		cmd = append(cmd, "--ro-bind="+p)
	}
	for _, p := range binds.RoFrom {
		cmd = append(cmd, "--ro-bind-from="+p)
	}
	for _, p := range binds.RwFrom {
		cmd = append(cmd, "--bind-from="+p)
	}
	for _, p := range binds.Detach {
		cmd = append(cmd, "--detach="+p)
	}
	return cmd
}

// PrepareStaged materializes Lower's staged copies. It clears the
// container's staging directory first, so stale files from an earlier
// container with the same name can never be mounted into this one.
func PrepareStaged(dataDir, container string, staged []Staged) error {
	root := engine.StagedDir(dataDir, container)
	if err := os.RemoveAll(root); err != nil {
		return err
	}
	if len(staged) == 0 {
		return nil
	}
	for _, st := range staged {
		if !fspath.Within(st.Path, root) {
			return fmt.Errorf("staging path %s escapes %s", st.Path, root)
		}
		// Open once and look at the descriptor: the source may lie in a
		// directory another sandbox can write, so nothing may be checked by
		// path and then opened again. No-follow refuses a symlink (anywhere
		// in the path on macOS) and non-blocking keeps a FIFO from hanging
		// the open.
		in, err := os.OpenFile(st.Src, os.O_RDONLY|openNoFollow|syscall.O_NONBLOCK, 0)
		if err != nil {
			return fmt.Errorf("staged mount source %s: %w", st.Src, err)
		}
		fi, err := in.Stat()
		if err != nil {
			_ = in.Close()
			return err
		}
		if !fi.Mode().IsRegular() {
			_ = in.Close()
			return fmt.Errorf("staged mount source %s is not a regular file", st.Src)
		}
		if err := os.MkdirAll(filepath.Dir(st.Path), 0o700); err != nil {
			_ = in.Close()
			return err
		}
		out, err := os.OpenFile(st.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fi.Mode().Perm())
		if err != nil {
			_ = in.Close()
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			_ = in.Close()
			return err
		}
		if err := out.Close(); err != nil {
			_ = in.Close()
			return err
		}
		if err := in.Close(); err != nil {
			return err
		}
	}
	return nil
}

// lowerRWFile lowers a read-write single-file mount. Apple shares only
// directories, and a copy or hard link would not stay the host file (Apple
// finds a hard-linked file by whichever name the host used last), so the
// file's real parent directory is shared read-write at /run/asb-shares/<n>.
// _init binds the file over its destination and then detaches the share,
// before any session starts: sessions see the file, not its siblings. The VM
// keeps the share, so config validation only accepts a folder that would pass
// as a read-write directory mount and contains nothing protected.
func lowerRWFile(in Input, m mounts.Mount, shares map[string]string, binds *GuestBinds) (string, []string, error) {
	src := m.Src
	if in.Resolve != nil {
		real, err := in.Resolve(src)
		if err != nil {
			return "", nil, fmt.Errorf("resolving %s: %w", src, err)
		}
		src = real
	}
	dir, base := filepath.Dir(src), filepath.Base(src)
	target, ok := shares[dir]
	var shareArgs []string
	if !ok {
		target = "/run/asb-shares/" + strconv.Itoa(len(shares))
		if err := checkMountPath(dir, target); err != nil {
			return "", nil, err
		}
		shares[dir] = target
		shareArgs = []string{"--mount", "type=bind,source=" + dir + ",target=" + target}
		binds.Detach = append(binds.Detach, target)
	}
	if strings.Contains(base, ":") || strings.Contains(m.Dst, ":") {
		return "", nil, fmt.Errorf("a guest file bind cannot express %s:%s", target+"/"+base, m.Dst)
	}
	return target + "/" + base + ":" + m.Dst, shareArgs, nil
}
