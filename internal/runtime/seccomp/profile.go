package seccomp

import (
	"fmt"

	"github.com/elastic/go-seccomp-bpf/arch"
	mobyseccomp "github.com/moby/profiles/seccomp"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

// Profile is a resolved filter: the rules and the action for every call no
// rule decides.
type Profile struct {
	Rules   []Rule
	Default uint32
	// Syscalls counts the syscalls the rules name, for the log.
	Syscalls int
}

// RuntimeDefault is the container runtime's default set for a process with
// caps (CAP_* names: rules the profile reserves for other capabilities are
// left out) on the running kernel, plus socket(AF_VSOCK). Names the x86-64
// table lacks belong to other ABIs and are skipped.
func RuntimeDefault(caps []string) (Profile, error) {
	spec := &specs.Spec{Process: &specs.Process{Capabilities: &specs.LinuxCapabilities{Bounding: caps, Effective: caps, Permitted: caps}}}
	resolved, err := mobyseccomp.GetDefaultProfile(spec)
	if err != nil {
		return Profile{}, fmt.Errorf("resolve the runtime's default seccomp profile: %w", err)
	}
	def, err := action(resolved.DefaultAction, resolved.DefaultErrnoRet)
	if err != nil {
		return Profile{}, err
	}
	p := Profile{Default: def}
	named := map[uint32]bool{}
	for _, s := range resolved.Syscalls {
		act, err := action(s.Action, s.ErrnoRet)
		if err != nil {
			return Profile{}, fmt.Errorf("%v: %w", s.Names, err)
		}
		conds := make([]Cond, 0, len(s.Args))
		for _, arg := range s.Args {
			c, err := cond(arg)
			if err != nil {
				return Profile{}, fmt.Errorf("%v: %w", s.Names, err)
			}
			conds = append(conds, c)
		}
		for _, name := range s.Names {
			nr, ok := arch.X86_64.SyscallNames[name]
			if !ok {
				continue
			}
			p.Rules = append(p.Rules, Rule{Nr: uint32(nr), Conds: conds, Action: act}) // #nosec G115 -- syscall numbers
			named[uint32(nr)] = true                                                   // #nosec G115 -- syscall numbers
		}
	}
	p.Rules = append(p.Rules, Rule{Nr: unix.SYS_SOCKET, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: unix.AF_VSOCK}}, Action: ActionAllow})
	p.Syscalls = len(named)
	return p, nil
}

func action(a specs.LinuxSeccompAction, errnoRet *uint) (uint32, error) {
	switch a {
	case specs.ActAllow:
		return ActionAllow, nil
	case specs.ActErrno:
		errno := unix.EPERM
		if errnoRet != nil {
			errno = unix.Errno(*errnoRet) // #nosec G115 -- an errno
		}
		return ActionErrno(errno), nil
	default:
		return 0, fmt.Errorf("seccomp action %s is not supported", a)
	}
}

func cond(a specs.LinuxSeccompArg) (Cond, error) {
	c := Cond{Arg: a.Index, Value: a.Value}
	switch a.Op {
	case specs.OpEqualTo:
		c.Op = OpEqual
	case specs.OpLessThan:
		c.Op = OpLessThan
	case specs.OpMaskedEqual:
		// libseccomp's SCMP_CMP_MASKED_EQ: value is the mask, valueTwo the
		// expected result.
		c.Op, c.Mask, c.Value = OpMaskedEqual, a.Value, a.ValueTwo
	default:
		return Cond{}, fmt.Errorf("seccomp comparison %s is not supported", a.Op)
	}
	return c, nil
}

// capNames are the capabilities by number (linux/capability.h).
var capNames = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
	"CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE",
	"CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
	"CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT",
	"CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME",
	"CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL",
	"CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
	"CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
}

// EffectiveCapabilities names the capabilities in the calling thread's
// effective set, what RuntimeDefault resolves the profile for.
func EffectiveCapabilities() ([]string, error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return nil, fmt.Errorf("read capabilities: %w", err)
	}
	eff := uint64(data[0].Effective) | uint64(data[1].Effective)<<32
	var names []string
	for i, name := range capNames {
		if eff&(1<<i) != 0 {
			names = append(names, name)
		}
	}
	return names, nil
}
