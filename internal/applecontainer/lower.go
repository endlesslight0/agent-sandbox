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

	// DataDir holds staged files for read-only single-file mounts.
	DataDir string
	// Stat reports whether a path is a directory. Required: Lower stays
	// pure and never touches the filesystem itself.
	Stat func(path string) (isDir bool, err error)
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
// staged read-only directory over their destination (spec 3.2).
type GuestBinds struct {
	Ro     []string
	RoFrom []string // "src:dst"
}

// Lower turns the mount plan into Apple container's `run` argv and the
// guest-side binds. It is pure: Stat is injected, and staging is returned
// as a plan for the caller to materialize.
//
// Apple's CLI cannot mount single files (only directories), so file-level
// read-only overlays happen inside the guest. A read-only file outside the
// project is staged into a directory mounted at /run/asb-files/<n>.
func Lower(in Input) (RunArgs, GuestBinds, error) {
	hash, err := ConfigHash(in)
	if err != nil {
		return RunArgs{}, GuestBinds{}, err
	}
	l := maps.Clone(in.Labels)
	if l == nil {
		l = map[string]string{}
	}
	l[labels.Config] = hash
	in.Labels = l
	out, binds, err := lower(in)
	if err != nil {
		return RunArgs{}, GuestBinds{}, err
	}
	out.Hash = hash
	return out, binds, nil
}

func lower(in Input) (RunArgs, GuestBinds, error) {
	if in.Stat == nil {
		return RunArgs{}, GuestBinds{}, fmt.Errorf("Lower needs a Stat callback")
	}
	if len(in.Plan.Mounts) == 0 {
		return RunArgs{}, GuestBinds{}, fmt.Errorf("the mount plan is empty")
	}
	tree := in.Plan.Mounts[0]
	if tree.Volume || tree.RO {
		return RunArgs{}, GuestBinds{}, fmt.Errorf("the first mount must be the writable project or worktree, got %+v", tree)
	}

	args := []string{"run", "-d", "--name", in.Container}
	args = append(args, labels.Args(in.Labels)...)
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
	var out RunArgs
	var binds GuestBinds
	staged := 0
	for i, m := range in.Plan.Mounts {
		switch {
		case m.Dst == mounts.BinaryPath:
			// The staged binary is a file, which Apple cannot mount. Mount
			// its content-addressed directory read-only and run
			// BinaryPath from there.
			dir := filepath.Dir(m.Src)
			if err := checkMountPath(dir, filepath.Dir(BinaryPath)); err != nil {
				return RunArgs{}, GuestBinds{}, err
			}
			args = append(args, "--mount", "type=bind,source="+dir+",target="+filepath.Dir(BinaryPath)+",readonly")
		case m.Volume:
			args = append(args, "-v", m.Src+":"+m.Dst)
		default:
			isDir, err := in.Stat(m.Src)
			if err != nil {
				return RunArgs{}, GuestBinds{}, fmt.Errorf("stat %s: %w", m.Src, err)
			}
			if m.RO && !isDir {
				if visibleIn(m.Dst, in.Plan.Mounts, i) {
					// Visible through the writable project mount; _init
					// binds it to itself and remounts it read-only.
					binds.Ro = append(binds.Ro, m.Dst)
					continue
				}
				dir := filepath.Join(in.DataDir, "staged", in.Container, strconv.Itoa(staged))
				path := filepath.Join(dir, filepath.Base(m.Src))
				out.Staged = append(out.Staged, Staged{Src: m.Src, Path: path})
				target := "/run/asb-files/" + strconv.Itoa(staged)
				if err := checkMountPath(dir, target); err != nil {
					return RunArgs{}, GuestBinds{}, err
				}
				if strings.ContainsAny(target, ":") || strings.ContainsAny(m.Dst, ":") {
					return RunArgs{}, GuestBinds{}, fmt.Errorf("--ro-bind-from cannot express %s:%s", target, m.Dst)
				}
				args = append(args, "--mount", "type=bind,source="+dir+",target="+target+",readonly")
				// _init runs inside the guest, where the staged directory is
				// at target, not at its host path.
				binds.RoFrom = append(binds.RoFrom, target+"/"+filepath.Base(m.Src)+":"+m.Dst)
				staged++
				continue
			}
			if !isDir {
				return RunArgs{}, GuestBinds{}, fmt.Errorf("single-file read-write mounts are not supported by Apple container; mount the directory containing %s", m.Src)
			}
			if err := checkMountPath(m.Src, m.Dst); err != nil {
				return RunArgs{}, GuestBinds{}, err
			}
			spec := "type=bind,source=" + m.Src + ",target=" + m.Dst
			if m.RO {
				spec += ",readonly"
			}
			args = append(args, "--mount", spec)
		}
	}
	if len(in.Command) == 0 {
		return RunArgs{}, GuestBinds{}, fmt.Errorf("no PID 1 command")
	}
	args = append(args, in.Image)
	args = append(args, in.Command...)
	out.Args = args
	return out, binds, nil
}

// visibleIn reports whether path is already visible inside the container
// through a host bind (not a volume: a volume holds the sandbox's own home or
// cache, not the host file). Such files can be remounted read-only in place
// by _init; everything else must be staged.
func visibleIn(path string, ms []mounts.Mount, skip int) bool {
	for i, m := range ms {
		if i == skip || m.Volume {
			continue
		}
		if fspath.Within(path, m.Dst) {
			return true
		}
	}
	return false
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
// run argv without labels, image and host addresses (which change too often
// to be policy; spec 2.4, 4.4). A running sandbox with another hash was
// started under another policy and must not be reused.
func ConfigHash(in Input) (string, error) {
	in.Labels = nil
	in.Image = ""
	lowered, _, err := lower(in)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, a := range lowered.Args {
		if a == "" || strings.HasPrefix(a, "--host-addr=") {
			continue
		}
		h.Write([]byte(a))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ExecArgs returns the `container exec` argv for a session (spec 3.3). Every
// command goes through the _session shim, which sets no_new_privs and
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
		args = append(args, "--env", name)
	}
	args = append(args, in.Container, BinaryPath, "_session", "--")
	return append(args, in.Cmd...)
}

// VolumeInitArgs returns the one-shot `container run` that creates a fresh
// volume's marker and gives the volume to the session user.
//
// It runs as container root (the default), not as the session uid: Apple's
// volume images are ext4 and a fresh volume is root-owned, so the session
// uid cannot create the marker (verified: "Permission denied"). CAP_CHOWN is
// the only capability kept; the marker is written before the chown because
// afterwards root is subject to the new owner's permissions. With a seedDir,
// its contents are copied in before the chown.
func VolumeInitArgs(volume string, uid, gid int, image, seedDir string) []string {
	args := []string{
		"run", "--rm",
		"--cap-drop", "ALL", "--cap-add", "CHOWN",
		"--network", "none",
		"-v", volume + ":/v",
	}
	cmd := "touch /v/" + engine.VolumeMarker + " && chown -R " + strconv.Itoa(uid) + ":" + strconv.Itoa(gid) + " /v"
	if seedDir != "" {
		args = append(args, "--mount", "type=bind,source="+seedDir+",target=/seed,readonly")
		cmd = "cp -R --preserve=mode,timestamps /seed/. /v/ && " + cmd
	}
	return append(args, image, "sh", "-c", cmd)
}

// InitCommand is the Apple container's PID 1: the staged binary's _init plus
// the guest-side read-only binds (spec 3.2), the hostname, which Apple's
// CLI cannot set (podman's --hostname does it on Linux), and the gateway of
// the sandbox's own network, its DNS forwarder.
func InitCommand(cfg config.Config, uid int, hostAddrs []netip.Prefix, hostname, gateway string, binds GuestBinds) []string {
	cmd := sandbox.InitCommandAt(BinaryPath, cfg, uid, hostAddrs)
	cmd = append(cmd, "--net-profile=vmnet", "--hostname="+hostname, "--vmnet-gateway="+gateway)
	for _, p := range binds.Ro {
		cmd = append(cmd, "--ro-bind="+p)
	}
	for _, p := range binds.RoFrom {
		cmd = append(cmd, "--ro-bind-from="+p)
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
		fi, err := os.Lstat(st.Src)
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("staged mount source %s is not a regular file", st.Src)
		}
		in, err := os.Open(st.Src)
		if err != nil {
			return err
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
