package seccomp

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"testing"
)

var linuxCaps = SandboxCaps

// run executes prog the way the kernel does, over a seccomp_data for
// syscall nr with args on arch. It supports the instructions Compile emits.
func run(t *testing.T, prog []Instr, arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data[0:], nr)
	binary.LittleEndian.PutUint32(data[4:], arch)
	for i, a := range args {
		binary.LittleEndian.PutUint64(data[16+8*i:], a)
	}
	var acc uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case opLdAbs:
			acc = binary.LittleEndian.Uint32(data[in.K:])
		case opAnd:
			acc &= in.K
		case opJeq:
			if acc == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case opRet:
			return in.K
		default:
			t.Fatalf("pc %d: unsupported opcode %#x", pc, in.Code)
		}
	}
	t.Fatal("fell off the end of the program")
	return 0
}

func podmanARM64(t *testing.T) []Instr {
	t.Helper()
	prog, err := Podman("arm64", linuxCaps)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

// The embedded profile is podman's, byte for byte (its git blob hash).
func TestEmbeddedProfileIsPodmans(t *testing.T) {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(podmanDefault))
	h.Write(podmanDefault)
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != "5a99e98ed017e43a117785c192434c94002b06b3" {
		t.Errorf("podman-default.json blob = %s, want common/v0.70.0's", got)
	}
}

func TestSysnumTable(t *testing.T) {
	for name, nr := range map[string]uint32{"read": 63, "openat": 56, "socket": 198, "personality": 92, "userfaultfd": 282, "clone3": 435} {
		if sysnumARM64[name] != nr {
			t.Errorf("%s = %d, want %d", name, sysnumARM64[name], nr)
		}
	}
}

// Decisions mirror what podman's filter does in a Linux sandbox.
func TestPodmanProfileDecisions(t *testing.T) {
	prog := podmanARM64(t)
	nr := func(name string) uint32 {
		n, ok := sysnumARM64[name]
		if !ok {
			t.Fatalf("no syscall %s", name)
		}
		return n
	}
	const (
		afNetlink, afVsock, netlinkAudit = 16, 40, 9
		allow, eperm, einval, enosys     = retAllow, retErrno | 1, retErrno | 22, retErrno | 38
	)
	for _, tc := range []struct {
		name string
		nr   uint32
		args []uint64
		want uint32
	}{
		{"read", nr("read"), nil, allow},
		{"clone3 (allowed; the kernel checks caps)", nr("clone3"), nil, allow},
		{"mount (allowed; the kernel checks caps)", nr("mount"), nil, allow},
		{"userfaultfd", nr("userfaultfd"), nil, eperm},
		{"kexec_load", nr("kexec_load"), nil, eperm},
		{"sethostname without CAP_SYS_ADMIN", nr("sethostname"), nil, eperm},
		{"setns without CAP_SYS_ADMIN", nr("setns"), nil, eperm},
		{"bpf without CAP_SYS_ADMIN or CAP_BPF", nr("bpf"), nil, eperm},
		{"open_by_handle_at", nr("open_by_handle_at"), nil, eperm},
		{"socket AF_INET", nr("socket"), []uint64{2, 1, 0}, allow},
		{"socket AF_VSOCK", nr("socket"), []uint64{afVsock, 1, 0}, eperm},
		{"socket AF_NETLINK route", nr("socket"), []uint64{afNetlink, 3, 0}, allow},
		{"socket AF_NETLINK audit", nr("socket"), []uint64{afNetlink, 3, netlinkAudit}, einval},
		{"personality query", nr("personality"), []uint64{0xffffffff}, allow},
		{"personality PER_LINUX", nr("personality"), []uint64{0}, allow},
		{"personality other", nr("personality"), []uint64{1}, enosys},
		{"personality high bits", nr("personality"), []uint64{1 << 32}, enosys},
		{"unknown syscall", 9999, nil, enosys},
	} {
		if got := run(t, prog, auditArchAARCH64, tc.nr, tc.args...); got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
	if got := run(t, prog, 0xc000003e /* x86_64 */, nr("read")); got != retKillProcess {
		t.Errorf("foreign arch: %#x, want kill", got)
	}
}

// With the caps a rule includes, podman allows what it otherwise refuses.
func TestPodmanProfileCaps(t *testing.T) {
	prog, err := Podman("arm64", append(linuxCaps, "CAP_SYS_ADMIN"))
	if err != nil {
		t.Fatal(err)
	}
	if got := run(t, prog, auditArchAARCH64, sysnumARM64["sethostname"]); got != retAllow {
		t.Errorf("sethostname with CAP_SYS_ADMIN: %#x", got)
	}
}

func TestPodmanProfileFitsTheKernel(t *testing.T) {
	if n := len(podmanARM64(t)); n == 0 || n > maxInsns {
		t.Errorf("program has %d instructions", n)
	}
	if _, err := Podman("amd64", linuxCaps); err == nil {
		t.Error("compiled for an architecture without a syscall table")
	}
}

// Jumps are 8-bit: the assembler must refuse rather than wrap.
func TestAssemblerRefusesLongJumps(t *testing.T) {
	var a asm
	a.jeq(1, "far", "")
	for range 300 {
		a.ret(retAllow)
	}
	a.label("far")
	a.ret(retAllow)
	if _, err := a.resolve(); err == nil {
		t.Error("a 300-instruction jump assembled")
	}
}
