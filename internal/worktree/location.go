package worktree

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"k8c.io/agent-sandbox/internal/fspath"
)

// VolumeDirName is the folder at the root of a project's volume that holds
// its worktrees when the data dir is on a case-insensitive volume and the
// project is not (spec 5.3): a worktree there would fail the case gate.
const VolumeDirName = ".agent-sandbox-worktrees"

// Volumes answers questions about the volumes paths lie on. It is injected
// so the placement decision is testable everywhere.
type Volumes struct {
	CaseSensitive func(string) (bool, error)
	MountPoint    func(string) (string, error)
}

// HostVolumes asks the host.
var HostVolumes = Volumes{CaseSensitive: fspath.CaseSensitive, MountPoint: fspath.MountPoint}

// ProjectsDir holds one directory of worktrees per project in the data dir,
// named by project ID.
func ProjectsDir(dataDir string) string { return filepath.Join(dataDir, "worktrees") }

// ProjectDir returns the directory that holds a project's worktrees: in the
// data dir, or, when the data dir is on a case-insensitive volume and the
// project root is not, in VolumeDirName at the root of the project's volume.
func ProjectDir(dataDir, root, projectID string, v Volumes) (string, error) {
	base, err := VolumeBase(dataDir, root, v)
	if err != nil {
		return "", err
	}
	if base == "" {
		return filepath.Join(ProjectsDir(dataDir), projectID), nil
	}
	return filepath.Join(base, projectID), nil
}

// VolumeBase returns the VolumeDirName folder at the root of root's volume
// when worktrees of projects on that volume go there, or "" when they go into
// the data dir. Every project on the volume must keep out of it, whether it
// exists yet or not: a project containing it would see other projects'
// worktrees. So a project at the root of such a volume is an error.
func VolumeBase(dataDir, root string, v Volumes) (string, error) {
	dataCS, err := v.CaseSensitive(existingParent(dataDir))
	if err != nil {
		return "", fmt.Errorf("checking whether %s is on a case-sensitive filesystem: %w", dataDir, err)
	}
	if dataCS {
		return "", nil
	}
	rootCS, err := v.CaseSensitive(root)
	if err != nil {
		return "", fmt.Errorf("checking whether %s is on a case-sensitive filesystem: %w", root, err)
	}
	if !rootCS {
		return "", nil
	}
	mp, err := v.MountPoint(root)
	if err != nil {
		return "", fmt.Errorf("finding the volume of %s: %w", root, err)
	}
	base := filepath.Join(mp, VolumeDirName)
	if mp == root {
		return "", fmt.Errorf("%s is the root of its volume, and agent-sandbox keeps worktrees in %s there, which the project would contain; move the project into a folder on the volume", root, base)
	}
	if fi, err := os.Lstat(base); err == nil && !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory (a symlink?); remove it", base)
	}
	return base, nil
}

// Dirs returns where a project's worktrees may be: ProjectDir first, then the
// data dir if that differs, where worktrees created before ProjectDir moved
// stay until removed.
func Dirs(dataDir, root, projectID string, v Volumes) ([]string, error) {
	dir, err := ProjectDir(dataDir, root, projectID, v)
	if err != nil {
		return nil, err
	}
	dirs := []string{dir}
	if legacy := filepath.Join(ProjectsDir(dataDir), projectID); !slices.Contains(dirs, legacy) {
		dirs = append(dirs, legacy)
	}
	return dirs, nil
}

// Find returns the worktree called name in the first of dirs that has it, or
// its path in dirs[0] if none has.
func Find(dirs []string, name string) string {
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if _, err := os.Lstat(p); err == nil {
			return p
		}
	}
	return filepath.Join(dirs[0], name)
}

// VolumeDir returns VolumeDirName at the root of p's volume, or "" if the
// volume cannot be found.
func VolumeDir(p string, mountPoint func(string) (string, error)) string {
	mp, err := mountPoint(p)
	if err != nil || mp == "" {
		return ""
	}
	return filepath.Join(mp, VolumeDirName)
}

// InVolumeDir reports whether p is or lies inside a VolumeDirName folder.
func InVolumeDir(p string) bool {
	return slices.Contains(strings.Split(filepath.Clean(p), string(filepath.Separator)), VolumeDirName)
}

// existingParent returns p or its nearest ancestor that exists.
func existingParent(p string) string {
	p = filepath.Clean(p)
	for {
		if _, err := os.Stat(p); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return p
		}
		parent := filepath.Dir(p)
		if parent == p {
			return p
		}
		p = parent
	}
}
