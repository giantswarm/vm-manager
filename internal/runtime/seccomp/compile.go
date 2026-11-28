// Package seccomp is the filter vm-manager installs on itself when the pod
// runs without the container runtime's seccomp profile (--seccomp-filter):
// the runtime's default set (Docker's profile, which containerd's
// RuntimeDefault mirrors), resolved for the process' own capabilities and
// the running kernel, plus socket(AF_VSOCK), which that set leaves out and
// vm-manager needs for the guests' READY=1 and ssh. Every process vm-manager
// starts inherits it; QEMU stacks its -sandbox on top.
//
// The filter is compiled here into classic BPF for x86-64 alone: a syscall
// of another ABI (i386, x32) is refused. Rules are found by a binary search
// on the syscall number, so a call costs a handful of comparisons whatever
// its number: QEMU's vCPU and I/O threads pay it on every syscall.
package seccomp

import (
	"errors"
	"fmt"
	"slices"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Op is how a condition compares a syscall argument.
type Op int

const (
	// OpEqual matches when the argument equals Value.
	OpEqual Op = iota
	// OpLessThan matches when the argument is below Value (unsigned).
	OpLessThan
	// OpMaskedEqual matches when the argument ANDed with Mask equals Value.
	OpMaskedEqual
)

// Cond is one condition on a syscall argument; all of a rule's must hold.
type Cond struct {
	// Arg is the argument index, 0-5.
	Arg   uint
	Op    Op
	Value uint64
	Mask  uint64
}

// Rule decides the calls of one syscall that meet all its conditions. The
// rules of one syscall are tried in order; the first that matches decides.
type Rule struct {
	Nr     uint32
	Conds  []Cond
	Action uint32
}

// Actions.
const (
	// ActionAllow lets the call through.
	ActionAllow uint32 = unix.SECCOMP_RET_ALLOW
)

// ActionErrno fails the call with errno.
func ActionErrno(errno unix.Errno) uint32 {
	return unix.SECCOMP_RET_ERRNO | (uint32(errno) & unix.SECCOMP_RET_DATA) // #nosec G115 -- masked to the 16-bit errno
}

// Offsets into struct seccomp_data.
const (
	offNr   = 0
	offArch = 4
	offArgs = 16
	// x32Bit marks a syscall of the x32 ABI on x86-64.
	x32Bit = 0x40000000
	// maxInstructions is BPF_MAXINSNS.
	maxInstructions = 4096
)

// Compile builds the filter: the x86-64 check, then the rules, then def for
// every call no rule decides. A call of another architecture or of the x32
// ABI gets def too.
func Compile(rules []Rule, def uint32) ([]bpf.Instruction, error) {
	byNr := map[uint32][]Rule{}
	for _, r := range rules {
		if r.Nr >= x32Bit {
			return nil, fmt.Errorf("syscall %d is not an x86-64 number", r.Nr)
		}
		for _, c := range r.Conds {
			if c.Arg > 5 {
				return nil, fmt.Errorf("syscall %d: argument %d does not exist", r.Nr, c.Arg)
			}
		}
		byNr[r.Nr] = append(byNr[r.Nr], r)
	}
	nrs := make([]uint32, 0, len(byNr))
	for nr := range byNr {
		nrs = append(nrs, nr)
	}
	slices.Sort(nrs)

	a := &assembler{}
	deny := a.label()
	a.load(offArch)
	a.jumpUnless(bpf.JumpEqual, unix.AUDIT_ARCH_X86_64, deny)
	a.load(offNr)
	a.jumpIf(bpf.JumpGreaterOrEqual, x32Bit, deny)
	a.search(nrs, byNr, deny)
	a.mark(deny)
	a.ret(def)
	return a.assemble()
}

// search emits a binary search over nrs (sorted) with the syscall number in
// the accumulator; a number not in nrs goes to deny.
func (a *assembler) search(nrs []uint32, byNr map[uint32][]Rule, deny *label) {
	if len(nrs) <= 3 {
		for _, nr := range nrs {
			next := a.label()
			a.jumpUnless(bpf.JumpEqual, nr, next)
			a.rules(byNr[nr], deny)
			a.mark(next)
		}
		a.jump(deny)
		return
	}
	mid := len(nrs) / 2
	upper := a.label()
	a.jumpIf(bpf.JumpGreaterOrEqual, nrs[mid], upper)
	a.search(nrs[:mid], byNr, deny)
	a.mark(upper)
	a.search(nrs[mid:], byNr, deny)
}

// rules emits the rules of one syscall: each rule's conditions, falling to
// the next rule when one fails, the last to deny. The accumulator holds the
// syscall number on entry and is free afterwards.
func (a *assembler) rules(rules []Rule, deny *label) {
	for _, r := range rules {
		next := a.label()
		for _, c := range r.Conds {
			a.cond(c, next)
		}
		a.ret(r.Action)
		a.mark(next)
	}
	a.jump(deny)
}

// cond emits one 64-bit argument condition, jumping to fail when it does
// not hold. Arguments are little-endian: the low word first.
func (a *assembler) cond(c Cond, fail *label) {
	lo := uint32(offArgs + 8*c.Arg) // #nosec G115 -- Arg is 0-5, checked by Compile
	hi := lo + 4
	vlo, vhi := uint32(c.Value), uint32(c.Value>>32) // #nosec G115 -- the words of a 64-bit value
	switch c.Op {
	case OpEqual:
		a.load(hi)
		a.jumpUnless(bpf.JumpEqual, vhi, fail)
		a.load(lo)
		a.jumpUnless(bpf.JumpEqual, vlo, fail)
	case OpMaskedEqual:
		mlo, mhi := uint32(c.Mask), uint32(c.Mask>>32) // #nosec G115 -- the words of a 64-bit mask
		a.load(hi)
		a.and(mhi)
		a.jumpUnless(bpf.JumpEqual, vhi&mhi, fail)
		a.load(lo)
		a.and(mlo)
		a.jumpUnless(bpf.JumpEqual, vlo&mlo, fail)
	case OpLessThan:
		// arg < v: hi < vhi, or hi == vhi and lo < vlo.
		ok := a.label()
		a.load(hi)
		a.jumpIf(bpf.JumpGreaterThan, vhi, fail)
		a.jumpUnless(bpf.JumpEqual, vhi, ok)
		a.load(lo)
		a.jumpIf(bpf.JumpGreaterOrEqual, vlo, fail)
		a.mark(ok)
	default:
		a.err = errors.Join(a.err, fmt.Errorf("unknown comparison %d", c.Op))
	}
}

// assembler collects instructions with symbolic jump targets. A
// conditional jump is emitted as a skip over an unconditional one, which
// reaches any distance (the conditional skips are eight bits only).
type assembler struct {
	ins    []item
	labels []*label
	err    error
}

type label struct{ at int }

type item struct {
	ins    bpf.Instruction
	target *label // for a ja: where it goes
}

func (a *assembler) label() *label {
	l := &label{at: -1}
	a.labels = append(a.labels, l)
	return l
}

func (a *assembler) mark(l *label) { l.at = len(a.ins) }

func (a *assembler) emit(ins bpf.Instruction) { a.ins = append(a.ins, item{ins: ins}) }

func (a *assembler) load(off uint32) { a.emit(bpf.LoadAbsolute{Off: off, Size: 4}) }

func (a *assembler) and(mask uint32) { a.emit(bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: mask}) }

func (a *assembler) ret(action uint32) { a.emit(bpf.RetConstant{Val: action}) }

func (a *assembler) jump(to *label) { a.ins = append(a.ins, item{ins: bpf.Jump{}, target: to}) }

// jumpIf goes to `to` when the accumulator compared with val by cond holds.
func (a *assembler) jumpIf(cond bpf.JumpTest, val uint32, to *label) {
	a.emit(bpf.JumpIf{Cond: cond, Val: val, SkipTrue: 0, SkipFalse: 1})
	a.jump(to)
}

// jumpUnless goes to `to` when the comparison does not hold.
func (a *assembler) jumpUnless(cond bpf.JumpTest, val uint32, to *label) {
	a.emit(bpf.JumpIf{Cond: cond, Val: val, SkipTrue: 1, SkipFalse: 0})
	a.jump(to)
}

// assemble resolves the jumps.
func (a *assembler) assemble() ([]bpf.Instruction, error) {
	if a.err != nil {
		return nil, a.err
	}
	if len(a.ins) > maxInstructions {
		return nil, fmt.Errorf("filter of %d instructions exceeds the kernel's %d", len(a.ins), maxInstructions)
	}
	out := make([]bpf.Instruction, len(a.ins))
	for i, it := range a.ins {
		if it.target == nil {
			out[i] = it.ins
			continue
		}
		if it.target.at < 0 {
			return nil, errors.New("jump to an unplaced label")
		}
		skip := it.target.at - i - 1
		if skip < 0 {
			return nil, errors.New("backward jump")
		}
		out[i] = bpf.Jump{Skip: uint32(skip)} // #nosec G115 -- bounded by maxInstructions
	}
	return out, nil
}
