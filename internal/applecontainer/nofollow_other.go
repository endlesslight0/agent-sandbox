//go:build !darwin

package applecontainer

import "syscall"

// openNoFollow makes open(2) fail on a symlink as the last component of the
// path. Only macOS has a flag for the other components, and Apple sandboxes
// only run there; sources are resolved by config validation anyway.
const openNoFollow = syscall.O_NOFOLLOW
