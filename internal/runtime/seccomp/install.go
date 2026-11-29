package seccomp

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Install loads the filter on every thread of the process (SECCOMP_FILTER_
// FLAG_TSYNC) after setting no_new_privs, which an unprivileged filter
// needs. Threads and processes created afterwards inherit it.
func Install(prog []bpf.Instruction) error {
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("the seccomp filter is compiled for x86-64, not %s", runtime.GOARCH)
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return fmt.Errorf("assemble seccomp filter: %w", err)
	}
	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} // #nosec G115 -- bounded by maxInstructions
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	// #nosec G103 -- the kernel reads the program during the call
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog))); errno != 0 {
		return fmt.Errorf("install seccomp filter on every thread: %w", errno)
	}
	runtime.KeepAlive(&fprog)
	runtime.KeepAlive(filter)
	return nil
}

// probe is a call the runtime's default set refuses and that is harmless
// when allowed: reading the id of the session keyring, without creating it.
func probe() error {
	ring := int32(unix.KEY_SPEC_SESSION_KEYRING)
	_, _, errno := unix.Syscall(unix.SYS_KEYCTL, unix.KEYCTL_GET_KEYRING_ID, uintptr(ring), 0) // #nosec G115 -- the kernel reads it as an int
	if errno == 0 {
		return nil
	}
	return errno
}

// ErrNotEnforced is a filter that let the probe through.
var ErrNotEnforced = errors.New("seccomp filter not enforced")

// Check proves the filter is in force: the probe call is refused with
// EPERM.
func Check() error {
	if err := probe(); !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("%w: keyctl answered %v, not EPERM", ErrNotEnforced, err)
	}
	return nil
}

// ErrVsockRefused is a filter around the process, not vm-manager's own, that
// refuses AF_VSOCK sockets: the container runtime's default profile does.
var ErrVsockRefused = errors.New("AF_VSOCK refused by a seccomp filter vm-manager did not install; run its container with seccompProfile Unconfined, vm-manager filters itself")

// CheckVsock proves that creating an AF_VSOCK socket is not refused by a
// seccomp filter (EPERM). A kernel without vsock answers otherwise and is not
// the filter's to judge.
func CheckVsock() error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err == nil {
		return unix.Close(fd)
	}
	if errors.Is(err, unix.EPERM) {
		return ErrVsockRefused
	}
	return nil
}
