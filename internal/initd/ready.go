package initd

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// ReadyMain's exit codes: the ready file is ready, not yet there (or
// empty), or cannot be checked (permission error, not a regular file).
const (
	ReadyOK          = 0
	ReadyNotYet      = 1
	ReadyUncheckable = 2
)

// ReadyMain is the hidden `_ready` subcommand, the wrapper's readiness probe
// (spec 4.2): the engine runs the staged binary by absolute path as nobody,
// so the probe never runs a PATH-resolved program as the guest's root. It
// returns ReadyOK when path is a non-empty regular file (like `test -s`,
// which _init's setup relies on: the file is created empty and written after
// the privilege drop), ReadyNotYet while it is missing, empty or still
// unreachable (a permission error while _init finishes fixing up the
// directory is retried, a permanent one ends in the wait's timeout), and
// ReadyUncheckable, with the reason on log, when the path is not a regular
// file or fails for another reason.
func ReadyMain(path string, log io.Writer) int {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission):
		return ReadyNotYet
	case err != nil:
		fmt.Fprintf(log, "agent-sandbox _ready: %v\n", err)
		return ReadyUncheckable
	case !fi.Mode().IsRegular():
		fmt.Fprintf(log, "agent-sandbox _ready: %s is not a regular file\n", path)
		return ReadyUncheckable
	case fi.Size() == 0:
		return ReadyNotYet
	}
	return ReadyOK
}
