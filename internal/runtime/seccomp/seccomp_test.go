package seccomp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// caps is the capability set of vm-manager in the chart's pod.
var caps = []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_KILL", "CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP"}

// call is one syscall as the filter sees it.
type call struct {
	arch uint32
	nr   uint32
	args [6]uint64
}

// data renders struct seccomp_data for x/net/bpf's interpreter, which loads
// words big-endian: each 32-bit word is written that way, the low word of a
// 64-bit argument first, as the kernel lays it out on x86-64.
func (c call) data() []byte {
	b := make([]byte, 64)
	binary.BigEndian.PutUint32(b[offNr:], c.nr)
	binary.BigEndian.PutUint32(b[offArch:], c.arch)
	for i, a := range c.args {
		binary.BigEndian.PutUint32(b[offArgs+8*i:], uint32(a)) // #nosec G115 -- the low word
		binary.BigEndian.PutUint32(b[offArgs+8*i+4:], uint32(a>>32))
	}
	return b
}

// run evaluates the program for c.
func run(t *testing.T, prog []bpf.Instruction, c call) uint32 {
	t.Helper()
	vm, err := bpf.NewVM(prog)
	require.NoError(t, err)
	got, err := vm.Run(c.data())
	require.NoError(t, err)
	return uint32(got) // #nosec G115 -- the VM returns the 32-bit return value
}

// reference decides c from the rules directly, the way Compile promises.
func reference(p Profile, c call) uint32 {
	if c.arch != unix.AUDIT_ARCH_X86_64 || c.nr >= x32Bit {
		return p.Default
	}
	for _, r := range p.Rules {
		if r.Nr != c.nr {
			continue
		}
		ok := true
		for _, cd := range r.Conds {
			a := c.args[cd.Arg]
			switch cd.Op {
			case OpEqual:
				ok = ok && a == cd.Value
			case OpLessThan:
				ok = ok && a < cd.Value
			case OpMaskedEqual:
				ok = ok && a&cd.Mask == cd.Value&cd.Mask
			}
		}
		if ok {
			return r.Action
		}
	}
	return p.Default
}

func runtimeDefault(t *testing.T) (Profile, []bpf.Instruction) {
	t.Helper()
	p, err := RuntimeDefault(caps)
	require.NoError(t, err)
	prog, err := Compile(p.Rules, p.Default)
	require.NoError(t, err)
	return p, prog
}

func x86(nr uint32, args ...uint64) call {
	c := call{arch: unix.AUDIT_ARCH_X86_64, nr: nr}
	copy(c.args[:], args)
	return c
}

var (
	allow  = ActionAllow
	eperm  = ActionErrno(unix.EPERM)
	enosys = ActionErrno(unix.ENOSYS)
)

func TestRuntimeDefault(t *testing.T) {
	p, prog := runtimeDefault(t)
	t.Logf("%d syscalls, %d rules, %d instructions", p.Syscalls, len(p.Rules), len(prog))
	assert.Greater(t, p.Syscalls, 300, "the runtime's default set")
	assert.Equal(t, eperm, p.Default)

	for name, tc := range map[string]struct {
		c    call
		want uint32
	}{
		"getpid":                           {x86(unix.SYS_GETPID), allow},
		"ioctl, QEMU's KVM_RUN":            {x86(unix.SYS_IOCTL, 12, 0xae80), allow},
		"socket AF_INET":                   {x86(unix.SYS_SOCKET, unix.AF_INET), allow},
		"socket AF_UNIX":                   {x86(unix.SYS_SOCKET, unix.AF_UNIX), allow},
		"socket AF_VSOCK, the addition":    {x86(unix.SYS_SOCKET, unix.AF_VSOCK), allow},
		"socket AF_ALG":                    {x86(unix.SYS_SOCKET, unix.AF_ALG), eperm},
		"socket AF_VSOCK in the high word": {x86(unix.SYS_SOCKET, 1<<32|unix.AF_VSOCK), eperm},
		"keyctl":                           {x86(unix.SYS_KEYCTL), eperm},
		"bpf":                              {x86(unix.SYS_BPF), eperm},
		"mount":                            {x86(unix.SYS_MOUNT), eperm},
		"unshare":                          {x86(unix.SYS_UNSHARE, unix.CLONE_NEWUSER), eperm},
		"io_uring_setup":                   {x86(unix.SYS_IO_URING_SETUP), eperm},
		"clone, a thread":                  {x86(unix.SYS_CLONE, unix.CLONE_VM|unix.CLONE_THREAD|unix.CLONE_SIGHAND), allow},
		"clone, a user namespace":          {x86(unix.SYS_CLONE, unix.CLONE_NEWUSER|uint64(unix.SIGCHLD)), eperm},
		"clone3, so glibc falls back":      {x86(unix.SYS_CLONE3), enosys},
		"personality 0xffffffff (query)":   {x86(unix.SYS_PERSONALITY, 0xffffffff), allow},
		"personality 0x1234":               {x86(unix.SYS_PERSONALITY, 0x1234), eperm},
		"setuid, for the per-VM users":     {x86(unix.SYS_SETUID, 1879048192), allow},
		"seccomp, for QEMU's -sandbox":     {x86(unix.SYS_SECCOMP), allow},
		"no such syscall":                  {x86(999), eperm},
		"the x32 ABI":                      {x86(x32Bit | unix.SYS_GETPID), eperm},
		"the i386 ABI":                     {call{arch: unix.AUDIT_ARCH_I386, nr: 20}, eperm},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, run(t, prog, tc.c))
			assert.Equal(t, tc.want, reference(p, tc.c), "the reference agrees")
		})
	}
}

// TestCompileMatchesRules runs every syscall number with random and edge
// arguments through the program and the reference.
func TestCompileMatchesRules(t *testing.T) {
	p, prog := runtimeDefault(t)
	vm, err := bpf.NewVM(prog)
	require.NoError(t, err)
	rng := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- test inputs
	edges := []uint64{0, 1, 2, 3, 40, 0xffffffff, 1 << 32, 0x7e020000, ^uint64(0)}
	for nr := uint32(0); nr < 500; nr++ {
		for i := 0; i < 40; i++ {
			c := x86(nr)
			for a := range c.args {
				if rng.IntN(2) == 0 {
					c.args[a] = edges[rng.IntN(len(edges))]
				} else {
					c.args[a] = rng.Uint64()
				}
			}
			got, err := vm.Run(c.data())
			require.NoError(t, err)
			require.Equal(t, reference(p, c), uint32(got), "syscall %d args %#x", nr, c.args) // #nosec G115 -- 32-bit return
		}
	}
}

func TestCompileConditions(t *testing.T) {
	p := Profile{Default: eperm, Rules: []Rule{
		{Nr: 1, Conds: []Cond{{Arg: 2, Op: OpLessThan, Value: 1<<32 + 5}}, Action: allow},
		{Nr: 2, Conds: []Cond{{Arg: 5, Op: OpMaskedEqual, Mask: 0xff00000000ff, Value: 0x110000000022}}, Action: allow},
		{Nr: 2, Action: enosys},
	}}
	prog, err := Compile(p.Rules, p.Default)
	require.NoError(t, err)
	for _, c := range []call{
		x86(1, 0, 0, 4), x86(1, 0, 0, 1<<32+4), x86(1, 0, 0, 1<<32+5), x86(1, 0, 0, 2<<32),
		x86(2, 0, 0, 0, 0, 0, 0x110000000022), x86(2, 0, 0, 0, 0, 0, 0x11ab00cd0022), x86(2, 0, 0, 0, 0, 0, 0x120000000022),
	} {
		assert.Equal(t, reference(p, c), run(t, prog, c), "%#x", c.args)
	}

	_, err = Compile([]Rule{{Nr: 1, Conds: []Cond{{Arg: 6}}}}, eperm)
	require.ErrorContains(t, err, "argument 6")
	_, err = Compile([]Rule{{Nr: x32Bit}}, eperm)
	require.ErrorContains(t, err, "not an x86-64 number")
	_, err = Compile([]Rule{{Nr: 1, Conds: []Cond{{Op: Op(9)}}}}, eperm)
	require.ErrorContains(t, err, "unknown comparison")
}

// installHelperEnv makes TestInstallHelper the child that installs the
// runtime default filter and reports what it then sees.
const installHelperEnv = "VM_MANAGER_TEST_SECCOMP_HELPER"

func TestInstallHelper(t *testing.T) {
	if os.Getenv(installHelperEnv) != "1" {
		t.Skip("helper process for TestInstall")
	}
	_, prog := runtimeDefault(t)
	// Whether vsock is refused already, by a filter of the environment (a CI
	// container under its runtime's default profile refuses it).
	fmt.Println("vsock refused before:", vsockRefused())
	fmt.Println("keyctl before:", probe())
	require.NoError(t, Install(prog))
	fmt.Println("check:", Check())
	fmt.Println("vsock refused after:", vsockRefused())
	_, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
	fmt.Println("alg:", err)
	// Another thread, created before the filter, has it too (TSYNC).
	done := make(chan error)
	go func() {
		runtime.LockOSThread()
		done <- probe()
	}()
	fmt.Println("other thread keyctl:", <-done)
	fmt.Println("vsock check:", CheckVsock())
	// A filter around vm-manager that refuses vsock, as the container
	// runtime's default profile does: CheckVsock names it.
	refuse, err := Compile([]Rule{{Nr: unix.SYS_SOCKET, Conds: []Cond{{Arg: 0, Op: OpEqual, Value: unix.AF_VSOCK}}, Action: ActionErrno(unix.EPERM)}}, ActionAllow)
	require.NoError(t, err)
	require.NoError(t, Install(refuse))
	fmt.Println("vsock check under a refusing filter:", errors.Is(CheckVsock(), ErrVsockRefused))
	status, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "Seccomp:") {
			fmt.Println(strings.Join(strings.Fields(line), " "))
		}
	}
	os.Exit(0)
}

func TestInstall(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the filter is for x86-64")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestInstallHelper$") // #nosec G204 G702 -- the test binary itself
	cmd.Env = append(os.Environ(), installHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	assert.Contains(t, string(out), "check: <nil>", "keyctl is refused once the filter is in")
	before := strings.Contains(string(out), "vsock refused before: true")
	if before {
		t.Log("this environment refuses AF_VSOCK already: the filter is only shown to add no refusal")
	}
	assert.Contains(t, string(out), fmt.Sprintf("vsock refused after: %v", before), "AF_VSOCK is the addition: the filter refuses it no more than the environment does")
	assert.Contains(t, string(out), "alg: operation not permitted")
	assert.Contains(t, string(out), "other thread keyctl: operation not permitted")
	assert.Contains(t, string(out), "Seccomp: 2")
	assert.Contains(t, string(out), "vsock check under a refusing filter: true", "a filter around vm-manager that refuses vsock is named")
	if !before {
		assert.Contains(t, string(out), "vsock check: <nil>", "vm-manager's own filter leaves vsock open")
	}
	if strings.Contains(string(out), "keyctl before: <nil>") {
		t.Log("keyctl answered before the filter and is refused after it")
	} else {
		t.Log("this environment refuses keyctl already: the probe shows the filter adds that refusal only where nothing refused it before")
	}
}

// vsockRefused reports whether creating an AF_VSOCK socket fails with EPERM,
// a seccomp refusal; a socket created is closed again.
func vsockRefused() bool {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	return errors.Is(err, unix.EPERM)
}
