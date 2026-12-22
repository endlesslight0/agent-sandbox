//go:build darwin

package applecontainer

import "golang.org/x/sys/unix"

// openNoFollow makes open(2) fail on a symlink in any component of the path,
// not only the last one.
const openNoFollow = unix.O_NOFOLLOW_ANY
