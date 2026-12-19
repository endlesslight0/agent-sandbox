package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/sandbox"
	"k8c.io/agent-sandbox/internal/scan"
	"k8c.io/agent-sandbox/internal/volstore"
)

// goModuleFiles decide which modules a Go project needs.
var goModuleFiles = []string{"go.mod", "go.sum", "go.work", "go.work.sum"}

// goDownloadStamp records the hash of the module files whose modules are in
// the project's go-mod cache volume.
func goDownloadStamp(dataDir, projectID string) string {
	return filepath.Join(scan.StatesDir(dataDir), projectID, "go-modules")
}

// readModuleFile reads one of the agent's Go module files: a regular file, no
// symlink at the final component, opened non-blocking so a FIFO or device can
// neither block (a FIFO would hang the start) nor stream forever, and capped.
func readModuleFile(path string) ([]byte, error) {
	const max = 64 << 20
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// goDownloadNeeded reports whether the modules of the Go project in tree
// must be downloaded before an allowlist sandbox starts (spec 4.5), and the
// hash to record afterwards. volumeExists is false when the go-mod volume is
// about to be created, empty: the stamp is then removed.
func goDownloadNeeded(cfg config.Config, tree, stamp string, volumeExists bool) (string, bool, error) {
	if cfg.Network != "allowlist" || !slices.Contains(cfg.Caches, "go") {
		return "", false, nil
	}
	h := sha256.New()
	found := false
	for _, name := range goModuleFiles {
		b, err := readModuleFile(filepath.Join(tree, name))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			fmt.Fprintf(h, "%s\x00-\x00", name)
			continue
		case err != nil:
			return "", false, err
		}
		if name == "go.mod" || name == "go.work" {
			found = true
		}
		fmt.Fprintf(h, "%s\x00%d\x00", name, len(b))
		h.Write(b)
	}
	if !found {
		return "", false, nil
	}
	hash := hex.EncodeToString(h.Sum(nil))
	if !volumeExists {
		if err := os.Remove(stamp); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", false, err
		}
		return hash, true, nil
	}
	b, err := os.ReadFile(stamp)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", false, err
	}
	return hash, strings.TrimSpace(string(b)) != hash, nil
}

func recordGoDownload(stamp, hash string) error {
	if err := os.MkdirAll(filepath.Dir(stamp), 0o700); err != nil {
		return err
	}
	return os.WriteFile(stamp, []byte(hash+"\n"), 0o600)
}

// goDownloadLockPath is the project-wide lock the download step holds: each
// start holds only its own sandbox's lock, so two sandboxes of one project
// can both plan a download.
func (e *env) goDownloadLockPath() string {
	return filepath.Join(e.paths.RuntimeDir, e.proj.ID+"-go-mod.lock")
}

// goDownload returns the step that downloads the project's Go modules into
// its go-mod cache volume before the sandbox starts, or nil when none is
// needed. It runs after the volumes exist and before the sandbox's own
// container (sandbox.Sandbox.Stage). Every problem is reported, never fatal:
// the session starts and only builds that need the missing modules fail.
//
// The step runs under the project's go-mod lock and decides again there: a
// concurrent start of another sandbox of the project that finished the same
// download (the record now matches) is not repeated, and on macOS the
// running-sandbox check and the download cannot interleave with another
// start's.
func (e *env) goDownload(ctx context.Context, cfg config.Config, tree, image string, plan mounts.Plan, uid, gid int, network string) func() error {
	volume := mounts.VolumeName(e.proj.ID, "go-mod")
	volumeSource := volume
	var exists bool
	var err error
	for _, m := range plan.Mounts {
		if m.Dst != sandbox.GoModCache {
			continue
		}
		switch {
		case m.HostVolume:
			// Apple container: the cache is a host-backed directory. Its
			// path is validated by Lower before this runs; check the
			// completion marker to know whether the cache already has state.
			projectDir := filepath.Join(volstore.Root(e.paths.DataDir), e.proj.ID)
			exists, err = volstore.Complete(projectDir, "go-mod")
			if err != nil {
				// Best effort: the session still starts (spec 4.5).
				fmt.Fprintf(os.Stderr, "agent-sandbox: not downloading Go modules: %v\n", err)
				return nil
			}
			volumeSource = m.Src
		case m.Volume:
			exists, err = e.pm.VolumeExists(ctx, volume)
			if err != nil {
				fmt.Fprintf(os.Stderr, "agent-sandbox: not downloading Go modules: %v\n", err)
				return nil
			}
		}
		break
	}
	stamp := goDownloadStamp(e.paths.DataDir, e.proj.ID)
	hash, need, err := goDownloadNeeded(cfg, tree, stamp, exists)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-sandbox: not downloading Go modules: %v\n", err)
		return nil
	}
	if !need {
		return nil
	}
	in := sandbox.GoDownload{Image: image, Tree: tree, Volume: volumeSource, UID: uid, GID: gid, Network: network,
		Labels: labels.VolumeInit(volume, labels.Volume(e.proj))}
	for _, m := range plan.Mounts {
		if m.Src == tree && !m.Volume {
			in.Relabel = m.Relabel
		}
	}
	return func() error {
		unlock, err := flock.LockContext(ctx, e.goDownloadLockPath())
		if err != nil {
			fmt.Fprintf(os.Stderr, "agent-sandbox: not downloading Go modules: %v\n", err)
			return nil
		}
		defer unlock()
		// Another start of this project may have finished this download
		// while this one waited.
		if b, err := os.ReadFile(stamp); err == nil && strings.TrimSpace(string(b)) == hash {
			return nil
		}
		if runtime.GOOS == "darwin" {
			// The go-mod cache is a host directory shared by the project's
			// sandboxes: do not write it under a running session.
			cs, err := e.pm.ListContainers(ctx, map[string]string{labels.ProjectID: e.proj.ID})
			if err != nil {
				fmt.Fprintf(os.Stderr, "agent-sandbox: not downloading Go modules: %v\n", err)
				return nil
			}
			for _, c := range cs {
				if c.State == "running" {
					fmt.Fprintf(os.Stderr, "agent-sandbox: not downloading Go modules: sandbox %s of this project is running and uses the module cache; stop it to download them\n", c.Labels[labels.Name])
					return nil
				}
			}
		}
		fmt.Fprintln(os.Stderr, "agent-sandbox: downloading Go modules for allowlist mode (go mod download, proxy.golang.org only)")
		args := sandbox.GoDownloadArgs(in)
		if runtime.GOOS == "darwin" {
			args = applecontainer.GoDownloadArgs(in)
		}
		if err := e.pm.Run(ctx, engine.RunSpec{Args: args}); err != nil {
			fmt.Fprintf(os.Stderr, "agent-sandbox: downloading Go modules failed; the session starts anyway, and builds that need them will fail: %v\n", err)
			return nil
		}
		if err := recordGoDownload(stamp, hash); err != nil {
			fmt.Fprintf(os.Stderr, "agent-sandbox: recording the Go module download: %v\n", err)
		}
		return nil
	}
}
