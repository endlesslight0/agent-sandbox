package engine

import (
	"fmt"
	"os"
	"path/filepath"
)

// StagedDir is where an Apple container's staged read-only file mounts live.
// It is under the data dir, so the copies are only as private as that dir.
func StagedDir(dataDir, container string) string {
	return filepath.Join(dataDir, "staged", container)
}

// RemoveStaged deletes a container's staged file copies. It refuses a
// container name that is not a single path component, so a caller cannot
// turn it into an arbitrary RemoveAll.
func RemoveStaged(dataDir, container string) error {
	if container == "" || filepath.Base(container) != container || container == "." || container == ".." {
		return fmt.Errorf("refusing to remove staging for %q", container)
	}
	return os.RemoveAll(StagedDir(dataDir, container))
}
