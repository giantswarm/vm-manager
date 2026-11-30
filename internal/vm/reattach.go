package vm

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/runtime/proc"
	"github.com/giantswarm/vm-manager/internal/runtime/qemu"
	"github.com/giantswarm/vm-manager/internal/tpm"
)

// reattach picks the processes of a VM recorded live back up after a
// vm-manager restart, in the order a start would have created them: the
// target volume is reopened, the network lease looked up (QEMU reconnects
// its netdev by itself once its port on the network is back), swtpm, the vsock backend and QEMU
// are attached through the handles in the record, the notify listener
// is renewed for an installed boot, and the supervisor resumes, so a later
// exit is handled exactly as it would have been before the restart. A stop
// that was in flight is resumed. The record's state is left as it was.
//
// Load calls it before any request is served and before the entry is in
// use, so the record is read without the lock, up to the handover to the
// supervisor, which may settle it right away; the caller settles a
// failure.
func (s *Service) reattach(ctx context.Context, e *entry) (err error) {
	rec := &e.rec
	if rec.Processes == nil {
		return errors.New("no process handles recorded")
	}
	if err := s.openVolume(ctx, e); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			s.closeVolume(ctx, e)
		}
	}()
	nw, err := s.opts.Networks.Get(rec.Network)
	if err != nil {
		return fmt.Errorf("network %q: %w", rec.Network, err)
	}
	att, err := nw.Attach(ctx, rec.ID)
	if err != nil {
		return fmt.Errorf("attach network: %w", err)
	}
	if s.vmUser(rec) != nil {
		// The VM's port is new: let the VM's QEMU reconnect.
		if err := s.shareNetwork(att.SocketPath, rec.Network, rec.UID); err != nil {
			return err
		}
	}

	t, err := s.opts.TPM.Attach(ctx, s.tpmConfig(rec), rec.Processes.TPM)
	if err != nil {
		// QEMU runs on without its TPM; the guest sees a device that no
		// longer answers. Track the VM regardless. Known limitation: a
		// swtpm that is alive but whose unit could not be queried lands
		// here too and is then never stopped by vm-manager.
		s.log.Warn("swtpm not reattached", "id", rec.ID, "err", err)
		t = missingTPM{socket: filepath.Join(rec.Paths.TPMState, tpm.DefaultSocketName)}
	}
	var img images.Image
	if rec.Phase == qemu.PhaseInstall {
		img, _ = s.opts.Images.Get(rec.Image)
	}
	spec := s.qemuSpec(rec, rec.Phase, img, att.SocketPath, att.MAC, t.SocketPath())
	v, backendErr := s.opts.Backend.Attach(ctx, s.vsockConfig(rec), rec.Processes.Vsock)
	inst, err := s.opts.Runtime.Attach(ctx, spec, rec.Processes.QEMU)
	if err != nil {
		s.stopTPM(rec.ID, t)
		if v != nil {
			err = errors.Join(err, v.Stop())
		}
		return errors.Join(err, backendErr)
	}

	if backendErr != nil {
		// A VM needs its private backend for both readiness and guest access.
		err := inst.Kill()
		s.stopTPM(rec.ID, t)
		return errors.Join(fmt.Errorf("reattach vsock backend: %w", backendErr), err)
	}
	p := &process{vsock: v, phase: rec.Phase, tpm: t, inst: inst, wait: inst.Wait(), done: make(chan struct{})}
	if rec.Phase == qemu.PhaseBoot {
		p.notify = v.Messages()
	}
	s.log.Info("vm reattached", "id", rec.ID, "state", rec.State, "pid", inst.PID())
	id, stopping := rec.ID, rec.State == StateStopping
	s.mu.Lock()
	e.proc = p
	s.mu.Unlock()
	s.supervise(e, p)
	if stopping {
		go s.stopProcess(s.ctx, id, p)
	}
	return nil
}

// missingTPM stands in for a swtpm that was gone at reattach: there is
// nothing to stop, and no handle to persist.
type missingTPM struct{ socket string }

func (m missingTPM) SocketPath() string       { return m.socket }
func (missingTPM) Stop(context.Context) error { return nil }
func (missingTPM) Handle() proc.Handle        { return proc.Handle{} }
