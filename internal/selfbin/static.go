package selfbin

import (
	"bytes"
	"debug/buildinfo"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
)

// ErrCgo is returned by CheckStatic for a binary built with cgo; its hint
// tells users how to build a static binary on their host OS.
var ErrCgo = cgoError(runtime.GOOS)

func cgoError(goos string) error {
	msg := "this agent-sandbox binary was built with cgo and cannot run as the sandbox's init; "
	if goos == "darwin" {
		msg = "the embedded linux/arm64 guest binary was built with cgo and cannot run as the sandbox's init; "
		msg += "on macOS run 'make install' (or 'make build' and copy dist/agent-sandbox), " +
			"or install a release binary: both embed the linux/arm64 guest binary and set CGO_ENABLED=0"
	} else {
		msg += "reinstall it with CGO_ENABLED=0, for example: CGO_ENABLED=0 go install k8c.io/agent-sandbox/cmd/agent-sandbox@main"
	}
	return errors.New(msg)
}

// CheckStatic refuses a guest binary built with cgo: the binary that runs in
// the container as PID 1, so it must be static. A cgo build is dynamically
// linked against the host's libc, and in it syscall.AllThreadsSyscall always
// fails with ENOTSUP, so _init could not drop its capabilities and would
// exit (fail closed). Plain `go install` enables cgo whenever a C compiler is
// installed. On Linux the guest binary is the running binary; on macOS it is
// the embedded linux/arm64 build, and the Mach-O wrapper, which never runs in
// the guest, is not checked (spec 4.1).
func CheckStatic() error { return checkGuestStatic() }

// checkStaticBytes checks the build info of an executable's bytes.
func checkStaticBytes(b []byte) error {
	bi, err := buildinfo.Read(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("reading the guest binary's build info: %w", err)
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
