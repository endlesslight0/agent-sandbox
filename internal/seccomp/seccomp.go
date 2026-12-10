package seccomp

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
)

//go:embed podman-default.json
var podmanDefault []byte

// Instr is one classic BPF instruction (struct sock_filter).
type Instr struct {
	Code   uint16
	Jt, Jf uint8
	K      uint32
}

// The instructions Compile emits.
const (
	opLdAbs = 0x20 // BPF_LD | BPF_W | BPF_ABS
	opAnd   = 0x54 // BPF_ALU | BPF_AND | BPF_K
	opJeq   = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	opRet   = 0x06 // BPF_RET | BPF_K
)

// Return values and limits from linux/seccomp.h and linux/filter.h.
const (
	retKillProcess = 0x80000000
	retErrno       = 0x00050000
	retAllow       = 0x7fff0000

	auditArchAARCH64 = 0xc00000b7
	maxInsns         = 4096

	offNr   = 0
	offArch = 4
	offArgs = 16
)

type profile struct {
	DefaultAction   string    `json:"defaultAction"`
	DefaultErrnoRet *uint32   `json:"defaultErrnoRet"`
	Syscalls        []syscall `json:"syscalls"`
}

type syscall struct {
	Names    []string `json:"names"`
	Action   string   `json:"action"`
	ErrnoRet *uint32  `json:"errnoRet"`
	Args     []arg    `json:"args"`
	Includes filter   `json:"includes"`
	Excludes filter   `json:"excludes"`
}

type arg struct {
	Index    uint   `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo"`
	Op       string `json:"op"`
}

type filter struct {
	Arches []string `json:"arches"`
	Caps   []string `json:"caps"`
	// MinKernel is not used by this profile; a rule needing it is refused.
	MinKernel string `json:"minKernel"`
}

// SandboxCaps are the capabilities podman gives a Linux sandbox
// (--cap-add in internal/sandbox): podman evaluates its profile's includes
// and excludes against them, and so does the Apple sandbox's filter.
var SandboxCaps = []string{"CAP_NET_ADMIN", "CAP_SETUID", "CAP_SETGID"}

// rule is one profile entry that applies to a syscall on this arch with
// these caps: it returns ret when every condition holds.
type rule struct {
	ret   uint32
	conds []arg
}

// Podman compiles podman's default profile for goarch, with the includes
// and excludes evaluated against caps as podman does for a container with
// those capabilities. Only arm64 (Apple container's guests) is supported.
func Podman(goarch string, caps []string) ([]Instr, error) {
	if goarch != "arm64" {
		return nil, fmt.Errorf("seccomp: no syscall table for %s", goarch)
	}
	var p profile
	if err := json.Unmarshal(podmanDefault, &p); err != nil {
		return nil, fmt.Errorf("seccomp: parsing the profile: %w", err)
	}
	return compile(p, goarch, caps, sysnumARM64, auditArchAARCH64)
}

func compile(p profile, goarch string, caps []string, sysnum map[string]uint32, auditArch uint32) ([]Instr, error) {
	if p.DefaultAction != "SCMP_ACT_ERRNO" || p.DefaultErrnoRet == nil {
		return nil, fmt.Errorf("seccomp: unsupported default action %s", p.DefaultAction)
	}
	def := retErrno | *p.DefaultErrnoRet
	rules := map[uint32][]rule{}
	for _, s := range p.Syscalls {
		if s.Includes.MinKernel != "" || s.Excludes.MinKernel != "" {
			return nil, fmt.Errorf("seccomp: minKernel rules are not supported (%v)", s.Names)
		}
		if !applies(s, goarch, caps) {
			continue
		}
		var ret uint32
		switch s.Action {
		case "SCMP_ACT_ALLOW":
			ret = retAllow
		case "SCMP_ACT_ERRNO":
			if s.ErrnoRet == nil {
				return nil, fmt.Errorf("seccomp: %v: errno action without errnoRet", s.Names)
			}
			ret = retErrno | *s.ErrnoRet
		default:
			return nil, fmt.Errorf("seccomp: %v: unsupported action %s", s.Names, s.Action)
		}
		for _, a := range s.Args {
			if a.Index > 5 {
				return nil, fmt.Errorf("seccomp: %v: argument index %d", s.Names, a.Index)
			}
			switch a.Op {
			case "SCMP_CMP_EQ", "SCMP_CMP_NE", "SCMP_CMP_MASKED_EQ":
			default:
				return nil, fmt.Errorf("seccomp: %v: unsupported comparison %s", s.Names, a.Op)
			}
		}
		for _, name := range s.Names {
			// Names of other architectures' syscalls have no number here.
			if nr, ok := sysnum[name]; ok {
				rules[nr] = append(rules[nr], rule{ret: ret, conds: s.Args})
			}
		}
	}

	var a asm
	// A foreign architecture's syscall numbers mean other syscalls: kill,
	// as libseccomp's default bad-arch action does.
	a.ld(offArch)
	a.jeq(auditArch, "arch", "")
	a.ret(retKillProcess)
	a.label("arch")
	a.ld(offNr)
	nrs := make([]uint32, 0, len(rules))
	for nr := range rules {
		nrs = append(nrs, nr)
	}
	slices.Sort(nrs)
	for i, nr := range nrs {
		next := fmt.Sprintf("nr%d", i)
		a.jeq(nr, "", next)
		emitSyscall(&a, rules[nr], def, next)
		a.label(next)
	}
	a.ret(def)
	prog, err := a.resolve()
	if err != nil {
		return nil, err
	}
	if len(prog) > maxInsns {
		return nil, fmt.Errorf("seccomp: %d instructions, the kernel takes %d", len(prog), maxInsns)
	}
	return prog, nil
}

// applies evaluates a profile entry's arches and caps as podman does: every
// included cap must be present, and no excluded one.
func applies(s syscall, goarch string, caps []string) bool {
	if len(s.Includes.Arches) > 0 && !slices.Contains(s.Includes.Arches, goarch) {
		return false
	}
	if slices.Contains(s.Excludes.Arches, goarch) {
		return false
	}
	for _, c := range s.Includes.Caps {
		if !slices.Contains(caps, c) {
			return false
		}
	}
	for _, c := range s.Excludes.Caps {
		if slices.Contains(caps, c) {
			return false
		}
	}
	return true
}

// emitSyscall decides one syscall, the accumulator holding its number.
// Where rules overlap, the more restrictive wins, as in libseccomp: every
// errno rule is tried before any allow rule. Without a match, the default.
// Rules load arguments, so each ends in a return.
func emitSyscall(a *asm, rs []rule, def uint32, id string) {
	ordered := slices.Clone(rs)
	slices.SortStableFunc(ordered, func(x, y rule) int {
		return boolInt(x.ret == retAllow) - boolInt(y.ret == retAllow)
	})
	for i, r := range ordered {
		if len(r.conds) == 0 {
			a.ret(r.ret)
			return // later rules cannot match
		}
		fail := fmt.Sprintf("%s.r%d", id, i)
		for j, c := range r.conds {
			emitCond(a, c, fail, fmt.Sprintf("%s.c%d", fail, j))
		}
		a.ret(r.ret)
		a.label(fail)
	}
	a.ret(def)
}

// emitCond falls through when the 64-bit comparison holds and jumps to fail
// otherwise. ok labels the instruction after it.
func emitCond(a *asm, c arg, fail, ok string) {
	lo := offArgs + 8*uint32(c.Index)
	hi := lo + 4
	switch c.Op {
	case "SCMP_CMP_EQ":
		a.ld(hi)
		a.jeq(uint32(c.Value>>32), "", fail)
		a.ld(lo)
		a.jeq(uint32(c.Value), "", fail)
	case "SCMP_CMP_NE":
		a.ld(hi)
		a.jeq(uint32(c.Value>>32), "", ok)
		a.ld(lo)
		a.jeq(uint32(c.Value), fail, "")
		a.label(ok)
	case "SCMP_CMP_MASKED_EQ":
		a.ld(hi)
		a.and(uint32(c.Value >> 32))
		a.jeq(uint32(c.ValueTwo>>32), "", fail)
		a.ld(lo)
		a.and(uint32(c.Value))
		a.jeq(uint32(c.ValueTwo), "", fail)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// asm assembles instructions with labelled jump targets; "" is the next
// instruction.
type asm struct {
	ins    []Instr
	jt, jf []string
	labels map[string]int
}

func (a *asm) emit(in Instr, jt, jf string) {
	a.ins = append(a.ins, in)
	a.jt = append(a.jt, jt)
	a.jf = append(a.jf, jf)
}

func (a *asm) ld(off uint32)               { a.emit(Instr{Code: opLdAbs, K: off}, "", "") }
func (a *asm) and(k uint32)                { a.emit(Instr{Code: opAnd, K: k}, "", "") }
func (a *asm) ret(k uint32)                { a.emit(Instr{Code: opRet, K: k}, "", "") }
func (a *asm) jeq(k uint32, jt, jf string) { a.emit(Instr{Code: opJeq, K: k}, jt, jf) }

func (a *asm) label(name string) {
	if a.labels == nil {
		a.labels = map[string]int{}
	}
	a.labels[name] = len(a.ins)
}

func (a *asm) resolve() ([]Instr, error) {
	out := slices.Clone(a.ins)
	off := func(i int, name string) (uint8, error) {
		if name == "" {
			return 0, nil
		}
		target, ok := a.labels[name]
		if !ok {
			return 0, fmt.Errorf("seccomp: undefined label %s", name)
		}
		d := target - (i + 1)
		if d < 0 || d > 255 {
			return 0, fmt.Errorf("seccomp: jump from %d to %s (%d) out of range", i, name, target)
		}
		return uint8(d), nil
	}
	for i := range out {
		var err error
		if out[i].Jt, err = off(i, a.jt[i]); err != nil {
			return nil, err
		}
		if out[i].Jf, err = off(i, a.jf[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}
