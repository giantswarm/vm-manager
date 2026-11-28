package proc

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// Identity is the unprivileged user a process runs as (Cmd.User): QEMU and
// swtpm of one VM get one of their own when vm-manager runs as root, so a
// process that a guest took over reaches neither the host nor another VM.
type Identity struct {
	// UID and GID are the process' real, effective and saved user and
	// group ids.
	UID uint32
	GID uint32
	// Groups are its supplementary groups; none when empty.
	Groups []uint32
}

// VerifyPeer checks that the process serving the other end of a unix socket
// connection runs as the identity's user. A socket in a directory that user
// can write (QEMU's QMP socket, swtpm's control socket) may have been
// replaced by one somebody else serves, another VM's QMP for one; the
// kernel's record of the peer cannot be. A nil identity checks nothing.
func (id *Identity) VerifyPeer(conn net.Conn) error {
	if id == nil {
		return nil
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("peer check: %T is not a unix socket connection", conn)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("peer check: %w", err)
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) // #nosec G115 -- a descriptor
	}); err != nil {
		return fmt.Errorf("peer check: %w", err)
	}
	if credErr != nil {
		return fmt.Errorf("peer check: SO_PEERCRED: %w", credErr)
	}
	if cred.Uid != id.UID {
		return fmt.Errorf("%w: served by uid %d (pid %d), expected uid %d", ErrForeignPeer, cred.Uid, cred.Pid, id.UID)
	}
	return nil
}

// ErrForeignPeer is VerifyPeer's error for a socket another user serves.
var ErrForeignPeer = errors.New("socket served by another user")
