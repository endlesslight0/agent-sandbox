package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/volstore"
)

// ensureHostVolume prepares one per-project host directory backing a home or
// cache volume on Apple container (spec 3.5, 12.3). Under a per-volume lock it
// recovers leftovers, migrates an old named volume safely through a staging
// directory, copies the home seed once, and publishes the directory with an
// out-of-band ready marker only after completion.
func (s *Sandbox) ensureHostVolume(ctx context.Context, v mounts.Volume) error {
	projectID := s.VolumeLabels[labels.ProjectID]
	projectRoot := s.VolumeLabels[labels.Project]
	if projectID == "" || projectRoot == "" {
		return fmt.Errorf("host volume %s: project labels are missing", v.Name)
	}
	volRoot := volstore.Root(s.DataDir)
	projectDir, err := volstore.EnsureProject(volRoot, projectID, projectRoot)
	if err != nil {
		return err
	}
	suffix := filepath.Base(v.Dir)
	expected, err := volstore.VolumeDir(volRoot, projectID, suffix)
	if err != nil {
		return err
	}
	if filepath.Clean(v.Dir) != expected {
		return fmt.Errorf("host volume %s: directory %s is not %s", v.Name, v.Dir, expected)
	}
	unlock, err := flock.Lock(filepath.Join(s.LockDir, "volume-"+v.Name+".lock"))
	if err != nil {
		return err
	}
	defer unlock()

	complete, err := volstore.Complete(projectDir, suffix)
	if err != nil {
		return err
	}
	if complete {
		// A previous migration may have finished the directory but not the
		// removal of the old named volume; never leave both to diverge.
		exists, err := s.Engine.VolumeExists(ctx, v.Name)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		if err := s.verifyOldVolume(ctx, v.Name, projectID, projectRoot); err != nil {
			return err
		}
		if err := s.removeVolumeHelpers(ctx, v.Name); err != nil {
			return err
		}
		if err := s.Engine.VolumeRemoveUnused(ctx, v.Name); err != nil {
			return fmt.Errorf("removing old named volume %s after migration: %w", v.Name, err)
		}
		return nil
	}
	if err := s.removeVolumeHelpers(ctx, v.Name); err != nil {
		return err
	}
	if err := volstore.ResetIncomplete(projectDir, suffix); err != nil {
		return err
	}
	if err := volstore.CleanStaging(projectDir, suffix); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(projectDir, "."+suffix+".tmp-")
	if err != nil {
		return err
	}
	cleanupStaging := true
	defer func() {
		if cleanupStaging {
			_ = os.RemoveAll(staging)
		}
	}()

	oldExists, err := s.Engine.VolumeExists(ctx, v.Name)
	if err != nil {
		return err
	}
	if oldExists {
		if err := s.verifyOldVolume(ctx, v.Name, projectID, projectRoot); err != nil {
			return err
		}
	}
	migrated := false
	if oldExists {
		// Do not copy a volume out from under a running old sandbox: it
		// could keep writing to the old volume after the copy and the two
		// copies would diverge.
		cs, err := s.Engine.ListContainers(ctx, map[string]string{labels.ProjectID: projectID})
		if err != nil {
			return err
		}
		for _, c := range cs {
			if c.State == "running" && c.Labels[labels.VolumeName] == "" {
				return fmt.Errorf("migrating volume %s: sandbox %s of this project is still running; stop all sandboxes of this project first", v.Name, c.ID)
			}
		}
		if err := s.Engine.CopyVolumeToDir(ctx, v.Name, staging, s.VolumeImage, labels.VolumeInit(v.Name, s.VolumeLabels)); err != nil {
			return fmt.Errorf("migrating volume %s: %w", v.Name, err)
		}
		fi, err := os.Lstat(filepath.Join(staging, engine.VolumeMarker))
		switch {
		case err == nil:
			if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("migrating volume %s: marker is not a regular file", v.Name)
			}
			migrated = true
		case errors.Is(err, fs.ErrNotExist):
			// The old named volume exists but was never initialized (R6
			// marker semantics): never copy it. Discard it and initialize
			// fresh state instead.
			if err := s.Engine.VolumeRemoveUnused(ctx, v.Name); err != nil {
				return fmt.Errorf("removing uninitialized volume %s: %w", v.Name, err)
			}
			if err := os.RemoveAll(staging); err != nil {
				return err
			}
			if staging, err = os.MkdirTemp(projectDir, "."+suffix+".tmp-"); err != nil {
				return err
			}
		default:
			return err
		}
	}
	if !migrated {
		if v.Home {
			if err := copyHostSeed(s.SeedDir, staging); err != nil {
				return err
			}
		}
		if err := touchHostMarker(staging); err != nil {
			return err
		}
	}
	if err := os.Rename(staging, v.Dir); err != nil {
		return fmt.Errorf("committing host volume %s: %w", v.Name, err)
	}
	cleanupStaging = false
	if err := volstore.MarkReady(projectDir, suffix); err != nil {
		return err
	}
	if migrated {
		if err := s.Engine.VolumeRemoveUnused(ctx, v.Name); err != nil {
			return fmt.Errorf("removing migrated volume %s: %w", v.Name, err)
		}
	}
	return nil
}

// verifyOldVolume refuses a same-named volume that is not an agent-sandbox
// volume of this project (owned label, matching project ID, and root when
// present), so an unlabelled user volume is never migrated or removed.
func (s *Sandbox) verifyOldVolume(ctx context.Context, name, projectID, projectRoot string) error {
	vs, err := s.Engine.ListVolumes(ctx, nil)
	if err != nil {
		return err
	}
	for _, v := range vs {
		if v.Name != name {
			continue
		}
		l := v.Labels
		if !labels.IsOwned(l) || l[labels.ProjectID] != projectID ||
			(l[labels.Project] != "" && l[labels.Project] != projectRoot) {
			return fmt.Errorf("volume %s exists but is not an agent-sandbox volume of project %s; refusing to migrate or remove it", name, projectRoot)
		}
		return nil
	}
	return fmt.Errorf("volume %s exists but is not listed; refusing to migrate or remove it", name)
}

// copyHostSeed copies the trusted home seed into a fresh staging directory,
// preserving modes and timestamps. A missing seed is not an error.
func copyHostSeed(seedDir, dst string) error {
	if seedDir == "" {
		return nil
	}
	fi, err := os.Stat(seedDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("home seed %s is not a directory", seedDir)
	}
	if err := volstore.CopyTree(seedDir, dst); err != nil {
		return fmt.Errorf("copying home seed %s: %w", seedDir, err)
	}
	return nil
}

func touchHostMarker(dir string) error {
	p := filepath.Join(dir, engine.VolumeMarker)
	if fi, err := os.Lstat(p); err == nil {
		if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
			if fi.IsDir() {
				return fmt.Errorf("volume marker %s is a directory", p)
			}
			if err := os.Remove(p); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}
