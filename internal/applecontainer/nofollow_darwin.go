//go:build darwin

package applecontainer

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// openStagedSource opens a staged mount source read-only. O_NOFOLLOW_ANY
// makes open(2) fail on a symlink in any component of the path, not only the
// last one; non-blocking keeps a FIFO from hanging the open. The caller
// checks the descriptor is a regular file.
func openStagedSource(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW_ANY|syscall.O_NONBLOCK, 0)
}
