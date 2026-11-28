//go:build e2e

// Command execroutes tries the routes to executable memory that IPE's mmap
// and mprotect checks do not see, and prints one line per route:
// "<route>: refused: <error>" or "<route>: open". e2e/exec_routes_test.go
// runs it from a signed container layer in an unprivileged pod and as a host
// service on a cluster node, where every route must be refused
// (images/README.md, IPE). With the argument "hold" it then waits to be
// killed, so that the pod's layer stays mounted.
//
// Each route is tried on harmless targets: the probe writes back the byte it
// read, and maps its own executable, a file IPE lets it execute.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"syscall"
	"time"
)

const (
	// readImpliesExec is the personality flag under which the kernel makes
	// brk() memory executable without asking an LSM.
	readImpliesExec = 0x0400000
	// childArg makes the probe the child the ptrace route attaches to.
	childArg = "child"
	holdArg  = "hold"
)

// routes are tried in this order; the e2e test expects every name.
var routes = []struct {
	name string
	try  func() error
}{
	{"proc-self-mem", procSelfMem},
	{"mprotect-add-write", mprotectAddWrite},
	{"mprotect-add-exec", mprotectAddExec},
	{"personality", personality},
	{"ptrace", ptraceChild},
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == childArg {
		time.Sleep(time.Minute)
		return
	}
	for _, r := range routes {
		if err := r.try(); err != nil {
			fmt.Printf("%s: refused: %v\n", r.name, err)
		} else {
			fmt.Printf("%s: open\n", r.name)
		}
	}
	if len(os.Args) > 1 && os.Args[1] == holdArg {
		for {
			time.Sleep(time.Hour)
		}
	}
}

// procSelfMem writes a byte of the probe's own read-only text back through
// /proc/self/mem, which the kernel forces through page protections unless
// proc_mem.force_override=never.
func procSelfMem() error {
	f, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open /proc/self/mem: %w", err)
	}
	defer func() { _ = f.Close() }()
	addr := int64(reflect.ValueOf(procSelfMem).Pointer()) // #nosec G115 -- a user-space text address, below 2^47
	b := make([]byte, 1)
	if _, err := f.ReadAt(b, addr); err != nil {
		return fmt.Errorf("read own text at %#x: %w", addr, err)
	}
	if _, err := f.WriteAt(b, addr); err != nil {
		return fmt.Errorf("write own text at %#x: %w", addr, err)
	}
	return nil
}

// mapSelf maps the first page of the probe's own executable with prot.
func mapSelf(prot int) ([]byte, func(), error) {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, nil, fmt.Errorf("open /proc/self/exe: %w", err)
	}
	defer func() { _ = f.Close() }()
	m, err := syscall.Mmap(int(f.Fd()), 0, os.Getpagesize(), prot, syscall.MAP_PRIVATE) // #nosec G115 -- a file descriptor
	if err != nil {
		return nil, nil, fmt.Errorf("mmap own executable: %w", err)
	}
	return m, func() { _ = syscall.Munmap(m) }, nil
}

// mprotectAddWrite makes an executable mapping writable as well: IPE skips
// an mprotect of a mapping that is already executable.
func mprotectAddWrite() error {
	m, unmap, err := mapSelf(syscall.PROT_READ | syscall.PROT_EXEC)
	if err != nil {
		return err
	}
	defer unmap()
	if err := syscall.Mprotect(m, syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC); err != nil {
		return fmt.Errorf("mprotect an executable mapping writable: %w", err)
	}
	return nil
}

// mprotectAddExec makes a mapping executable that was mapped without: IPE
// allows it for a file of a signed dm-verity device, whatever the process
// wrote into its private copy meanwhile.
func mprotectAddExec() error {
	m, unmap, err := mapSelf(syscall.PROT_READ)
	if err != nil {
		return err
	}
	defer unmap()
	if err := syscall.Mprotect(m, syscall.PROT_READ|syscall.PROT_EXEC); err != nil {
		return fmt.Errorf("mprotect a read-only mapping executable: %w", err)
	}
	return nil
}

// personality switches from PER_LINUX to PER_LINUX|READ_IMPLIES_EXEC and
// back. It asks for the persona directly: a query is refused by some
// filters (systemd's LockPersonality=) that refuse the switch too.
func personality() error {
	prev, _, errno := syscall.Syscall(syscall.SYS_PERSONALITY, readImpliesExec, 0, 0)
	if errno != 0 {
		return fmt.Errorf("personality READ_IMPLIES_EXEC: %w", errno)
	}
	_, _, _ = syscall.Syscall(syscall.SYS_PERSONALITY, prev, 0, 0)
	return nil
}

// ptraceChild attaches to a child of the probe, which Yama's ptrace_scope 1
// allows any process: PTRACE_POKETEXT writes a tracee's executable pages.
func ptraceChild() error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("own executable: %w", err)
	}
	child := exec.Command(self, childArg) // #nosec G204 -- the probe itself
	if err := child.Start(); err != nil {
		return fmt.Errorf("start child: %w", err)
	}
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	}()
	// ptrace(2) binds the tracer to the calling thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pid := child.Process.Pid
	if err := syscall.PtraceAttach(pid); err != nil {
		return fmt.Errorf("ptrace attach to child %d: %w", pid, err)
	}
	var ws syscall.WaitStatus
	_, _ = syscall.Wait4(pid, &ws, 0, nil)
	_ = syscall.PtraceDetach(pid)
	return nil
}
