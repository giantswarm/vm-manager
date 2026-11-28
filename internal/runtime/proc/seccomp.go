package proc

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ioUringDenyFilter is a seccomp program that fails io_uring_setup with
// EPERM, what a host with kernel.io_uring_disabled=2 answers, and allows
// every other system call. The processes it guards are native binaries, and
// io_uring_setup has the same number (425) on amd64, arm64 and their 32-bit
// compat ABIs, so the program needs no architecture check.
var ioUringDenyFilter = [...]unix.SockFilter{
	{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}, // seccomp_data.nr
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: unix.SYS_IO_URING_SETUP},
	{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
	{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
}

// init keeps the main goroutine on the main thread for good, so a restricted
// start never runs there. A restricted start's thread keeps the child's
// restrictions and ends with its goroutine, but the runtime cannot end the
// main thread and parks it instead: /proc/<pid>/status, which reads the main
// thread, would then show vm-manager with no_new_privs, an empty bounding set
// and the io_uring filter it never applied to itself.
func init() { runtime.LockOSThread() }

// restrictions are what startRestricted applies to the thread that forks a
// process, and so to the process. no_new_privs comes with either.
type restrictions struct {
	// dropCaps empties the capability bounding and inheritable sets. The
	// child switches to an unprivileged user before its execve (Cmd.User),
	// which clears the permitted, effective and ambient sets; with the
	// bounding set empty and no_new_privs, nothing the process runs gives a
	// capability back.
	dropCaps bool
	// noIOUring installs ioUringDenyFilter.
	noIOUring bool
}

// startRestricted starts cmd with r applied. Seccomp filters, no_new_privs
// and the capability sets belong to a thread and pass to the children it
// forks, so they go on a locked thread that forks cmd and then ends with its
// goroutine (no UnlockOSThread): no other goroutine ever runs under them, and
// the runtime creates new threads from its template thread, not this one.
func startRestricted(cmd *exec.Cmd, r restrictions) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := r.apply(); err != nil {
			errc <- err
			return
		}
		errc <- cmd.Start()
	}()
	return <-errc
}

func (r restrictions) apply() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	if r.dropCaps {
		if err := dropCapabilities(); err != nil {
			return err
		}
	}
	if r.noIOUring {
		return denyIOUring()
	}
	return nil
}

// dropCapabilities empties the calling thread's bounding and inheritable
// sets and keeps its permitted and effective ones, which the child of a
// fork still needs to change its user (CAP_SETUID, CAP_SETGID). Dropping
// from the bounding set needs CAP_SETPCAP: the caller is root.
func dropCapabilities() error {
	for c := 0; ; c++ {
		if _, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0); errors.Is(err, unix.EINVAL) {
			break // past CAP_LAST_CAP
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil {
			return fmt.Errorf("drop capability %d from the bounding set (vm-manager must be root to start a process as another user): %w", c, err)
		}
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("read capabilities: %w", err)
	}
	data[0].Inheritable, data[1].Inheritable = 0, 0
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("clear inheritable capabilities: %w", err)
	}
	return nil
}

func denyIOUring() error {
	prog := unix.SockFprog{Len: uint16(len(ioUringDenyFilter)), Filter: &ioUringDenyFilter[0]}
	// #nosec G103 -- the kernel reads the program during the call
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0); err != nil {
		return fmt.Errorf("install seccomp filter: %w", err)
	}
	runtime.KeepAlive(&prog)
	return nil
}
