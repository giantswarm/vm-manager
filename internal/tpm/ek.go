package tpm

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/giantswarm/vm-manager/internal/runtime/proc"
	"github.com/giantswarm/vm-manager/internal/tpmquote"
)

// Control channel commands besides cmdGetCapability (swtpm's tpm_ioctl.h).
// Each is a big-endian command code, its request after it, answered with a
// 4-byte TPM result.
const (
	cmdInit      = 2
	cmdShutdown  = 3
	cmdSetDataFD = 16
)

// DefaultEKTimeout bounds EndorsementKey: the control commands and the
// derivation of the RSA key from the endorsement seed.
const DefaultEKTimeout = 30 * time.Second

// maxTPMResponse bounds a response of the vTPM's data channel; the TPM 2.0
// command and response buffers are 4 KiB.
const maxTPMResponse = 4096

// EndorsementKey reads the public area of the endorsement key of the TPM
// behind cfg, marshalled as TPMT_PUBLIC, before anything else talks to it:
// it starts swtpm as Start does, hands it a data channel of its own
// (CMD_SET_DATAFD), initializes the TPM (CMD_INIT; a TPM state that does not
// exist yet is manufactured with its seeds now), derives the key from
// tpmquote.EKTemplate, shuts the TPM down in order (TPM2_Shutdown, CMD_SHUTDOWN) and
// waits for swtpm to end. The VM service calls it before the VM's first
// QEMU, so the key comes from the vTPM itself and from no guest.
func (m *Manager) EndorsementKey(ctx context.Context, cfg Config) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, DefaultEKTimeout)
	defer cancel()
	inst, err := m.Start(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ek, err := inst.endorsementKey(ctx)
	if stopErr := inst.Stop(ctx); err == nil && stopErr != nil {
		err = fmt.Errorf("stop swtpm: %w", stopErr)
	}
	if err != nil {
		return nil, fmt.Errorf("endorsement key of %s: %w: %s", cfg.StateDir, err, inst.Stderr())
	}
	return ek, nil
}

// endorsementKey runs the commands of EndorsementKey on a started swtpm.
func (i *Instance) endorsementKey(ctx context.Context) ([]byte, error) {
	ctrl, err := dialControl(ctx, i.socket, i.cfg.User)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ctrl.Close() }()
	data, err := setDataFD(ctrl)
	if err != nil {
		return nil, err
	}
	defer func() { _ = data.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = data.SetDeadline(deadline)
	}
	if err := control(ctrl, cmdInit, make([]byte, 4)); err != nil {
		return nil, err
	}
	tpm := conn{data}
	if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUClear}).Execute(tpm); err != nil {
		return nil, fmt.Errorf("startup: %w", err)
	}
	ek, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(tpmquote.EKTemplate)}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("create endorsement key: %w", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: ek.ObjectHandle}).Execute(tpm); err != nil {
		return nil, fmt.Errorf("flush endorsement key: %w", err)
	}
	if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUClear}).Execute(tpm); err != nil {
		return nil, fmt.Errorf("shutdown: %w", err)
	}
	if err := control(ctrl, cmdShutdown, nil); err != nil {
		return nil, err
	}
	return ek.OutPublic.Bytes(), nil
}

// dialControl connects to the control socket, which peer must serve
// (proc.Identity.VerifyPeer), with ctx's deadline on every read and write.
func dialControl(ctx context.Context, socket string, peer *proc.Identity) (*net.UnixConn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, fmt.Errorf("swtpm control socket: %w", err)
	}
	ctrl := c.(*net.UnixConn)
	if err := peer.VerifyPeer(ctrl); err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("swtpm control socket %s: %w", socket, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = ctrl.SetDeadline(deadline)
	}
	return ctrl, nil
}

// setDataFD hands swtpm one end of a new socket pair as its data channel
// (CMD_SET_DATAFD, the end passed as SCM_RIGHTS) and returns the other.
func setDataFD(ctrl *net.UnixConn) (net.Conn, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("data channel: %w", err)
	}
	local, remote := os.NewFile(uintptr(fds[0]), "tpm-data"), os.NewFile(uintptr(fds[1]), "tpm-data-swtpm")
	defer func() { _ = local.Close() }()
	cmd := binary.BigEndian.AppendUint32(nil, cmdSetDataFD)
	_, _, err = ctrl.WriteMsgUnix(cmd, syscall.UnixRights(int(remote.Fd())), nil)
	_ = remote.Close()
	if err != nil {
		return nil, fmt.Errorf("CMD_SET_DATAFD: %w", err)
	}
	if err := result(ctrl, cmdSetDataFD); err != nil {
		return nil, err
	}
	data, err := net.FileConn(local)
	if err != nil {
		return nil, fmt.Errorf("data channel: %w", err)
	}
	return data, nil
}

// control sends one control command with its request and reads the result.
func control(ctrl net.Conn, cmd uint32, req []byte) error {
	if _, err := ctrl.Write(append(binary.BigEndian.AppendUint32(nil, cmd), req...)); err != nil {
		return fmt.Errorf("control command %d: %w", cmd, err)
	}
	return result(ctrl, cmd)
}

// result reads the 4-byte TPM result of a control command; anything but 0
// is a failure.
func result(ctrl net.Conn, cmd uint32) error {
	var res [4]byte
	if _, err := io.ReadFull(ctrl, res[:]); err != nil {
		return fmt.Errorf("control command %d: no result: %w", cmd, err)
	}
	if rc := binary.BigEndian.Uint32(res[:]); rc != 0 {
		return fmt.Errorf("control command %d: TPM result 0x%x", cmd, rc)
	}
	return nil
}

// conn is a transport.TPM over the data channel: a command written, its
// response read whole, the length taken from the response header.
type conn struct{ net.Conn }

// tpmHeader is the size of a TPM 2.0 response header: tag, size, code.
const tpmHeader = 10

// Send implements transport.TPM.
func (c conn) Send(cmd []byte) ([]byte, error) {
	if _, err := c.Write(cmd); err != nil {
		return nil, err
	}
	header := make([]byte, tpmHeader)
	if _, err := io.ReadFull(c, header); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[2:6])
	if size < tpmHeader || size > maxTPMResponse {
		return nil, fmt.Errorf("tpm response of %d bytes", size)
	}
	rsp := make([]byte, size)
	copy(rsp, header)
	if _, err := io.ReadFull(c, rsp[tpmHeader:]); err != nil {
		return nil, err
	}
	return rsp, nil
}
