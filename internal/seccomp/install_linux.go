//go:build linux

package seccomp

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Install loads prog as a seccomp filter on every thread of this process
// (SECCOMP_FILTER_FLAG_TSYNC: Go runs on several threads, and a filter on
// one would leave the others free). It needs no_new_privs or
// CAP_SYS_ADMIN. Filters stack and are inherited across fork and exec.
func Install(prog []Instr) error {
	if len(prog) == 0 {
		return fmt.Errorf("seccomp: empty program")
	}
	if len(prog) > maxInsns {
		return fmt.Errorf("seccomp: %d instructions, the kernel takes %d", len(prog), maxInsns)
	}
	f := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		f[i] = unix.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	fp := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	r, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fp)))
	runtime.KeepAlive(f)
	if errno != 0 {
		return fmt.Errorf("seccomp: installing the filter: %w", errno)
	}
	if r != 0 {
		return fmt.Errorf("seccomp: thread %d could not take the filter", r)
	}
	return nil
}
