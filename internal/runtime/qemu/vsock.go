package qemu

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/giantswarm/vm-manager/internal/runtime/proc"
)

const (
	// VsockBinary is the vhost-user vsock backend each VM runs one of.
	VsockBinary = "vhost-device-vsock"
	// GuestCID is every guest's vsock context id. The address space is the
	// VM's own backend, not the host's, so all guests share it.
	GuestCID     = 3
	vhostSocket  = "vhost-vsock.sock"
	hybridSocket = "vsock.sock"
)

// VsockPath is the hybrid socket for host connections to the guest.
func VsockPath(runDir string) string { return filepath.Join(runDir, hybridSocket) }

// VsockConfig identifies one VM's private vsock transport.
type VsockConfig struct {
	ID, RunDir string
	User       *proc.Identity
}

// VsockDevice uses the same launcher and unprivileged identity as swtpm.
type VsockDevice struct {
	Exec   proc.Exec
	Logger *slog.Logger
}

// VsockInstance is one running backend with its notify listener.
type VsockInstance interface {
	Handle() proc.Handle
	Messages() <-chan Notification
	Detach()
	Stop() error
}

type vsockInstance struct {
	proc.Process
	*NotifyListener
}

func (v *vsockInstance) Detach() { v.Close() }

func (v *vsockInstance) Stop() error {
	v.Detach()
	return stopBackend(v.Process)
}

func stopBackend(p proc.Process) error {
	if err := p.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	<-p.Wait()
	return nil
}

// Start runs a backend for one QEMU run and listens for the guest's
// sd_notify messages; it returns once the vhost-user socket is bound.
func (d VsockDevice) Start(ctx context.Context, cfg VsockConfig) (VsockInstance, error) {
	dir := cfg.RunDir
	if err := prepareRunDir(dir, cfg.User); err != nil {
		return nil, err
	}
	vhost, uds := filepath.Join(dir, vhostSocket), VsockPath(dir)
	for _, path := range []string{vhost, uds} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	listener, err := ListenNotify(dir, cfg.User, d.Logger)
	if err != nil {
		return nil, err
	}
	// One device per process, so the flags need no --vm list, whose commas
	// and equals signs a path could carry.
	args := []string{"--guest-cid", strconv.Itoa(GuestCID), "--socket", vhost, "--uds-path", uds}
	tail := proc.NewTail(0)
	cmd := proc.Cmd{Path: VsockBinary, Args: args, Unit: proc.UnitName(cfg.ID, "vsock"), User: cfg.User, Stderr: tail}
	p, err := d.Exec.Start(ctx, cmd)
	if err != nil {
		listener.Close()
		return nil, err
	}
	v := &vsockInstance{p, listener}
	// A connection to the vhost socket is a VMM session. Leave its first
	// accept for QEMU and wait for bind without connecting to it.
	wait := p.Wait()
	start, cancel := context.WithTimeout(ctx, DefaultStartTimeout)
	defer cancel()
	poll := time.NewTicker(qmpPoll)
	defer poll.Stop()
	for {
		if st, err := os.Lstat(vhost); err == nil && st.Mode().Type() == os.ModeSocket {
			listener.log.Info("vsock backend started", "vm", cfg.ID, "pid", p.PID(), "unit", p.Handle().Unit)
			return v, nil
		}
		select {
		case status := <-wait:
			listener.Close()
			return nil, fmt.Errorf("%s exited (%s): %s", VsockBinary, status, tail)
		case <-start.Done():
			return nil, errors.Join(fmt.Errorf("waiting for %s: %w", vhost, start.Err()), v.Stop())
		case <-poll.C:
		}
	}
}

// Attach picks up the backend a previous vm-manager left running and binds
// the notify listener again.
func (d VsockDevice) Attach(ctx context.Context, cfg VsockConfig, h proc.Handle) (VsockInstance, error) {
	a, ok := d.Exec.(proc.Attacher)
	if !ok {
		return nil, proc.ErrNoReattach
	}
	p, err := a.Attach(ctx, h)
	if err != nil {
		return nil, err
	}
	l, err := ListenNotify(cfg.RunDir, cfg.User, d.Logger)
	if err != nil {
		return nil, errors.Join(err, stopBackend(p))
	}
	l.log.Info("vsock backend reattached", "vm", cfg.ID, "pid", p.PID(), "unit", h.Unit)
	return &vsockInstance{p, l}, nil
}

// DialVsock negotiates one stream to a guest port with the VM's backend.
func DialVsock(ctx context.Context, path string, port uint32, user *proc.Identity) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if err := user.VerifyPeer(c); err != nil {
		_ = c.Close()
		return nil, err
	}
	// A guest may never answer. Cancellation must also interrupt the
	// handshake after the unix connect has already succeeded.
	hctx, cancel := context.WithTimeout(ctx, DefaultStartTimeout)
	defer cancel()
	cancelled := make(chan struct{})
	stop := context.AfterFunc(hctx, func() { _ = c.Close(); close(cancelled) })
	reader := bufio.NewReaderSize(c, 64)
	err = connectGuest(c, reader, port)
	if !stop() {
		<-cancelled
		err = hctx.Err()
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	// The backend can deliver the SSH banner with the acknowledgement.
	return &bufferedConn{c, reader}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

func connectGuest(c io.Writer, reader *bufio.Reader, port uint32) error {
	if _, err := fmt.Fprintf(c, "CONNECT %d\n", port); err != nil {
		return err
	}
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("vsock CONNECT %d: %w", port, err)
	}
	number, ok := strings.CutPrefix(string(line[:len(line)-1]), "OK ")
	if _, err := strconv.ParseUint(number, 10, 32); !ok || err != nil {
		return fmt.Errorf("vsock CONNECT %d: invalid reply %q", port, line)
	}
	return nil
}
