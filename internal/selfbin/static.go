package selfbin

import (
	"errors"
	"runtime/debug"
)

// ErrCgo is returned by CheckStatic for a binary built with cgo.
var ErrCgo = errors.New("this agent-sandbox binary was built with cgo and cannot run as the sandbox's init; " +
	"reinstall it with CGO_ENABLED=0, for example: CGO_ENABLED=0 go install k8c.io/agent-sandbox/cmd/agent-sandbox@main")

// CheckStatic refuses a running binary built with cgo. The binary is mounted
// into the container as PID 1, so it must be static. A cgo build is
// dynamically linked against the host's libc, and in it
// syscall.AllThreadsSyscall always fails with ENOTSUP, so _init could not
// drop its capabilities and would exit (fail closed). Plain `go install`
// enables cgo whenever a C compiler is installed.
func CheckStatic() error {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	return checkStatic(bi)
}

func checkStatic(bi *debug.BuildInfo) error {
	for _, s := range bi.Settings {
		if s.Key == "CGO_ENABLED" && s.Value == "1" {
			return ErrCgo
		}
	}
	return nil
}
