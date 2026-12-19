//go:build darwin

package app

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/setup"
)

// caseProbes is the real CaseProbes for setup and doctor.
type caseProbes struct {
	home string
	out  setup.OutputRunner
}

func (p caseProbes) HomeCaseSensitive() (bool, error) {
	return hostfs.CaseSensitive(p.home)
}

func (p caseProbes) CaseSensitiveVolumes() ([]string, error) {
	entries, err := os.ReadDir("/Volumes")
	if err != nil {
		return nil, err
	}
	// Only local mounts: a stale network mount under /Volumes can hang every
	// probe.
	local, err := hostfs.LocalMountPoints()
	if err != nil {
		return nil, err
	}
	var vols []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join("/Volumes", e.Name())
		if !slices.Contains(local, path) {
			continue
		}
		cs, err := hostfs.CaseSensitive(path)
		if err != nil || !cs {
			continue
		}
		// Bounded: diskutil can block on a wedged volume.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := p.out.Output(ctx, "diskutil", "info", "-plist", path)
		cancel()
		if err != nil {
			continue
		}
		info, err := fspath.ParseDiskutilInfo(out)
		if err != nil || !strings.EqualFold(info["FilesystemType"], "apfs") {
			continue
		}
		vols = append(vols, path)
	}
	return vols, nil
}

func (p caseProbes) BootAPFSContainer(ctx context.Context) (string, error) {
	out, err := p.out.Output(ctx, "diskutil", "info", "-plist", "/")
	if err != nil {
		return "", err
	}
	return fspath.ParseAPFSContainer(out)
}

func (p caseProbes) VolumeExists(name string) (bool, error) {
	_, err := os.Lstat(filepath.Join("/Volumes", name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (p caseProbes) AddVolume(ctx context.Context, container, name string) error {
	_, err := p.out.Output(ctx, "diskutil", "apfs", "addVolume", container, "Case-sensitive APFS", name)
	return err
}

func (p caseProbes) VolumeCaseSensitive(name string) (bool, error) {
	return hostfs.CaseSensitive(filepath.Join("/Volumes", name))
}

// caseSensitiveVolumes lists the case-sensitive APFS volumes under /Volumes,
// where a project on the case-insensitive disk can be cloned.
func caseSensitiveVolumes(home string) func() ([]string, error) {
	return caseProbes{home: home, out: setup.ExecOutput{}}.CaseSensitiveVolumes
}
