//go:build !darwin

package applecontainer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"k8c.io/agent-sandbox/internal/hostfs"
)

// openStagedSource opens a staged mount source read-only. Other systems have
// no O_NOFOLLOW_ANY, so the path is walked component by component from /
// without following a symlink anywhere (hostfs), as on macOS; a symlinked
// component, a missing path or a non-regular final entry is refused.
func openStagedSource(path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s is not an absolute path", path)
	}
	root, err := hostfs.OpenDirNoFollow("/")
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, _, err := root.OpenRegular(strings.TrimPrefix(filepath.Clean(path), "/"))
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, fmt.Errorf("%s is missing, not a regular file, or below a symlink", path)
	}
	return f, nil
}
