package engine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
)

// StagedDir is where an Apple container's staged read-only file mounts live.
// It is under the data dir, so the copies are only as private as that dir.
func StagedDir(dataDir, container string) string {
	return filepath.Join(dataDir, "staged", container)
}

// stagedNameRE matches the container names (project.ContainerName) staged
// copy directories are named after.
var stagedNameRE = regexp.MustCompile(`^asb-[a-z0-9][a-z0-9-]*$`)

// ListStaged returns the container names that have a staged copy entry in
// the data dir, sorted, so prune can remove those whose container no longer
// exists. Only entries named like a container are listed; their type is not
// looked at (RemoveStaged unlinks a symlink itself, never its target). A
// missing staged dir lists nothing.
func ListStaged(dataDir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(dataDir, "staged"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ent := range entries {
		if stagedNameRE.MatchString(ent.Name()) {
			out = append(out, ent.Name())
		}
	}
	slices.Sort(out)
	return out, nil
}

// CheckStagedName refuses a container name that is not a single path
// component or not a container name, so it cannot turn a staging directory
// into an arbitrary path and always matches ListStaged's predicate.
func CheckStagedName(container string) error {
	if !stagedNameRE.MatchString(container) {
		return fmt.Errorf("refusing staging for %q", container)
	}
	return nil
}

// RemoveStaged deletes a container's staged file copies. It refuses a
// container name that is not a single path component, so a caller cannot
// turn it into an arbitrary RemoveAll. A symlink at the entry is removed
// itself: os.RemoveAll unlinks the final component without following it
// and descends with no-follow opens.
func RemoveStaged(dataDir, container string) error {
	if err := CheckStagedName(container); err != nil {
		return err
	}
	return os.RemoveAll(StagedDir(dataDir, container))
}
