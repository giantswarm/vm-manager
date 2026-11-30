package qemu

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/giantswarm/vm-manager/internal/runtime/proc"
)

// Devices are the device nodes every QEMU opens: -accel kvm and the
// vhost-vsock-pci device.
var Devices = []string{"/dev/kvm", "/dev/vhost-vsock"}

// handOver gives the files QEMU writes to the VM's user: the per-VM files
// are created and owned by vm-manager, and QEMU, started as spec.User,
// opens them itself. The directory of the QMP socket becomes the user's
// (QEMU creates the socket there); everything in it may be replaced by a
// process of that user, which is why Instance checks who serves the socket
// it dials.
func handOver(spec Spec) error {
	u := spec.User
	uid, gid := int(u.UID), int(u.GID)
	qmpDir := filepath.Dir(spec.QMPSocket)
	if err := os.MkdirAll(qmpDir, 0o700); err != nil {
		return fmt.Errorf("QMP socket directory: %w", err)
	}
	if err := os.Lchown(qmpDir, uid, gid); err != nil {
		return fmt.Errorf("QMP socket directory: %w", err)
	}
	if err := os.Chmod(qmpDir, 0o700); err != nil { // #nosec G302 -- a directory: its user must enter it
		return fmt.Errorf("QMP socket directory: %w", err)
	}
	// QEMU truncates the serial log on open (-serial file:); it must exist
	// for the user to open it in a directory it cannot write.
	log, err := os.OpenFile(spec.SerialLog, os.O_WRONLY|os.O_CREATE, 0o600) // #nosec G304 -- the VM's own console path
	if err != nil {
		return fmt.Errorf("serial log: %w", err)
	}
	_ = log.Close()
	written := []string{spec.Target, spec.OVMFVars, spec.SerialLog}
	for _, d := range spec.ExtraDrives {
		if !d.ReadOnly {
			written = append(written, d.Path)
		}
	}
	for _, p := range written {
		if err := os.Chown(p, uid, gid); err != nil {
			return fmt.Errorf("hand %s to uid %d: %w", p, uid, err)
		}
	}
	return nil
}

// withDeviceGroups is u plus the group of every device that is not open to
// every user, so QEMU reaches /dev/kvm and /dev/vhost-vsock where a
// distribution makes them 0660 root:kvm. Group 0 is never added: membership
// in root's group reaches far more than a device. A device that is missing,
// or that only root may open, is left to QEMU's own error.
func withDeviceGroups(u *proc.Identity, devices []string) *proc.Identity {
	out := *u
	out.Groups = slices.Clone(u.Groups)
	for _, dev := range devices {
		st, err := os.Stat(dev)
		if err != nil || st.Mode().Perm()&0o006 == 0o006 {
			continue
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || sys.Gid == 0 || sys.Gid == out.GID || slices.Contains(out.Groups, sys.Gid) {
			continue
		}
		out.Groups = append(out.Groups, sys.Gid)
	}
	return &out
}

// errForeignQMP marks a QMP socket another user serves: retrying the dial
// does not change who serves it.
var errForeignQMP = errors.New("QMP socket is not served by the VM's user")
