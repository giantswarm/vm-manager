package qemu

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/apierr"
	"github.com/giantswarm/vm-manager/internal/runtime/proc"
	"github.com/giantswarm/vm-manager/internal/uefivars"
)

// qmpPathOf extracts the QMP socket path from a QEMU argument list, undoing
// the comma escaping Command applies.
func qmpPathOf(t *testing.T, args []string) string {
	t.Helper()
	for i, a := range args {
		if a == "-qmp" && i+1 < len(args) {
			p := strings.TrimSuffix(strings.TrimPrefix(args[i+1], "unix:"), ",server=on,wait=off")
			return strings.ReplaceAll(p, ",,", ",")
		}
	}
	t.Fatal("no -qmp argument")
	return ""
}

// harness is a Runtime on a FakeExec whose QEMU is a fakeQMP server.
type harness struct {
	rt       *Runtime
	exec     *proc.FakeExec
	spec     Spec
	template string
	cert     *x509.Certificate
	qmp      *fakeQMP
}

// variables reads the VM's variable store.
func (h *harness) variables(t *testing.T) *uefivars.Store {
	t.Helper()
	data, err := os.ReadFile(h.spec.OVMFVars)
	require.NoError(t, err)
	s, err := uefivars.Parse(data)
	require.NoError(t, err)
	return s
}

func newHarness(t *testing.T, opts Options) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{template: filepath.Join(dir, "OVMF_VARS.fd")}
	require.NoError(t, os.WriteFile(h.template, uefivars.Blank(), 0o600))
	h.spec = bootSpec()
	h.spec.UEFIDB, h.cert = writeTestCert(t, dir, "image")
	h.spec.OVMFVars = filepath.Join(dir, "vm", "vars.fd")
	h.spec.SerialLog = filepath.Join(dir, "vm", "log", "serial.log")
	h.spec.QMPSocket = filepath.Join(dir, "run", "qmp.sock")
	h.exec = &proc.FakeExec{Hook: func(cmd proc.Cmd, _ *proc.FakeProcess) error {
		h.qmp = startFakeQMP(t, qmpPathOf(t, cmd.Args))
		return nil
	}}
	opts.Exec = h.exec
	opts.Logger = quiet
	opts.OVMFVarsTemplate = h.template
	h.rt = New(opts)
	return h
}

func (h *harness) start(t *testing.T) (*Instance, *proc.FakeProcess) {
	t.Helper()
	inst, err := h.rt.Start(context.Background(), h.spec)
	require.NoError(t, err)
	t.Cleanup(func() { _ = inst.Kill() })
	return inst, h.exec.Processes()[0]
}

func exited(t *testing.T, inst *Instance) proc.ExitStatus {
	t.Helper()
	select {
	case st := <-inst.Wait():
		return st
	case <-time.After(5 * time.Second):
		t.Fatal("qemu did not exit")
		return proc.ExitStatus{}
	}
}

func TestRuntimeStart(t *testing.T) {
	ctx := context.Background()
	t.Run("starts qemu and connects QMP", func(t *testing.T) {
		h := newHarness(t, Options{Binary: "/opt/qemu"})
		inst, p := h.start(t)
		want, err := Command(h.spec)
		require.NoError(t, err)
		require.Len(t, h.exec.Started(), 1)
		assert.Equal(t, "/opt/qemu", h.exec.Started()[0].Path)
		assert.Equal(t, want, h.exec.Started()[0].Args)
		assert.True(t, h.exec.Started()[0].NoIOUring, "QEMU's main loop stays off io_uring")
		assert.Equal(t, p.PID(), inst.PID())
		assert.Equal(t, h.spec, inst.Spec())
		assert.False(t, inst.Exited())
		assert.Empty(t, inst.Stderr())
		pk, ok := h.variables(t).Get("PK", uefivars.GlobalVariable)
		require.True(t, ok, "vars store copied from the template, the image certificate enrolled")
		assert.Equal(t, uefivars.SignatureList(h.cert), pk.Data)
		assert.DirExists(t, filepath.Dir(h.spec.SerialLog))
		st, err := inst.QMP().QueryStatus(ctx)
		require.NoError(t, err)
		assert.True(t, st.Running)
		assert.Equal(t, []string{"qmp_capabilities", "query-status"}, h.qmp.received())
	})
	t.Run("keeps an existing vars store and removes a stale QMP socket", func(t *testing.T) {
		h := newHarness(t, Options{})
		old, err := uefivars.Parse(uefivars.Blank())
		require.NoError(t, err)
		require.NoError(t, old.Set("Boot0001", uefivars.GlobalVariable, uefivars.AttrDB, []byte("kept")))
		require.NoError(t, os.MkdirAll(filepath.Dir(h.spec.OVMFVars), 0o750))
		require.NoError(t, os.WriteFile(h.spec.OVMFVars, old.Bytes(), 0o600))
		require.NoError(t, os.MkdirAll(filepath.Dir(h.spec.QMPSocket), 0o750))
		require.NoError(t, os.WriteFile(h.spec.QMPSocket, []byte("stale"), 0o600))
		h.start(t)
		boot, ok := h.variables(t).Get("Boot0001", uefivars.GlobalVariable)
		require.True(t, ok, "the VM's own store is kept")
		assert.Equal(t, []byte("kept"), boot.Data)
		assert.Equal(t, DefaultBinary, h.exec.Started()[0].Path)
	})
	t.Run("invalid spec starts nothing", func(t *testing.T) {
		h := newHarness(t, Options{})
		h.spec.VsockCID = 1
		_, err := h.rt.Start(ctx, h.spec)
		assert.ErrorIs(t, err, apierr.ErrInvalid)
		assert.Empty(t, h.exec.Started())
	})
	t.Run("missing vars template", func(t *testing.T) {
		h := newHarness(t, Options{})
		require.NoError(t, os.Remove(h.template))
		_, err := h.rt.Start(ctx, h.spec)
		assert.ErrorContains(t, err, "OVMF vars")
		assert.Empty(t, h.exec.Started())
		assert.NoFileExists(t, h.spec.OVMFVars, "a failed copy leaves no partial store")
	})
	t.Run("exec failure", func(t *testing.T) {
		h := newHarness(t, Options{})
		h.exec.Hook = func(proc.Cmd, *proc.FakeProcess) error { return exec.ErrNotFound }
		_, err := h.rt.Start(ctx, h.spec)
		assert.ErrorIs(t, err, exec.ErrNotFound)
	})
	t.Run("qemu exits before QMP answers", func(t *testing.T) {
		h := newHarness(t, Options{})
		h.exec.Hook = func(cmd proc.Cmd, p *proc.FakeProcess) error {
			_, _ = cmd.Stderr.Write([]byte("qemu-system-x86_64: -device vhost-vsock-pci,id=vsock0,guest-cid=4001: vhost-vsock: unable to set guest cid: Address already in use\n"))
			p.Exit(1)
			return nil
		}
		_, err := h.rt.Start(ctx, h.spec)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exited during start (exit status 1)")
		assert.Contains(t, err.Error(), "Address already in use")
	})
	t.Run("QMP never answers", func(t *testing.T) {
		h := newHarness(t, Options{StartTimeout: 100 * time.Millisecond})
		h.exec.Hook = nil
		_, err := h.rt.Start(ctx, h.spec)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "did not answer within 100ms")
		p := h.exec.Processes()[0]
		assert.True(t, p.Exited())
		assert.Equal(t, []os.Signal{syscall.SIGKILL}, p.Signals())
	})
	t.Run("context cancelled while waiting for QMP", func(t *testing.T) {
		h := newHarness(t, Options{})
		cctx, cancel := context.WithCancel(ctx)
		h.exec.Hook = func(proc.Cmd, *proc.FakeProcess) error { cancel(); return nil }
		_, err := h.rt.Start(cctx, h.spec)
		assert.ErrorIs(t, err, context.Canceled)
		assert.True(t, h.exec.Processes()[0].Exited())
	})
}

func TestInstanceStop(t *testing.T) {
	ctx := context.Background()
	t.Run("guest powers down", func(t *testing.T) {
		h := newHarness(t, Options{})
		inst, p := h.start(t)
		h.qmp.onPowerdown = func() { p.Exit(0) }
		require.NoError(t, inst.Stop(ctx))
		assert.Empty(t, p.Signals())
		assert.Equal(t, 0, exited(t, inst).Code)
		assert.True(t, inst.Exited())
		select {
		case <-inst.QMP().Done():
		case <-time.After(5 * time.Second):
			t.Fatal("QMP not closed after exit")
		}
		require.NoError(t, inst.Stop(ctx), "stopping again is a no-op")
	})
	t.Run("guest ignores powerdown, SIGTERM works", func(t *testing.T) {
		h := newHarness(t, Options{})
		inst, p := h.start(t)
		p.ExitOnTerm = true
		sctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		require.NoError(t, inst.Stop(sctx))
		assert.Equal(t, []os.Signal{syscall.SIGTERM}, p.Signals())
		assert.Equal(t, 143, exited(t, inst).Code)
		assert.Contains(t, h.qmp.received(), "system_powerdown")
	})
	t.Run("default powerdown timeout then escalation to SIGKILL", func(t *testing.T) {
		h := newHarness(t, Options{PowerdownTimeout: 30 * time.Millisecond, StopGrace: 30 * time.Millisecond})
		inst, p := h.start(t)
		require.NoError(t, inst.Stop(ctx))
		assert.Equal(t, []os.Signal{syscall.SIGTERM, syscall.SIGKILL}, p.Signals())
		assert.Equal(t, -1, exited(t, inst).Code)
	})
	t.Run("QMP dead goes straight to SIGTERM", func(t *testing.T) {
		h := newHarness(t, Options{})
		inst, p := h.start(t)
		p.ExitOnTerm = true
		h.qmp.closeConns()
		select {
		case <-inst.QMP().Done():
		case <-time.After(5 * time.Second):
			t.Fatal("QMP did not notice the drop")
		}
		require.NoError(t, inst.Stop(ctx))
		assert.Equal(t, []os.Signal{syscall.SIGTERM}, p.Signals())
	})
	t.Run("kill", func(t *testing.T) {
		h := newHarness(t, Options{})
		inst, p := h.start(t)
		require.NoError(t, inst.Kill())
		assert.Equal(t, []os.Signal{syscall.SIGKILL}, p.Signals())
		assert.Equal(t, -1, exited(t, inst).Code)
		require.NoError(t, inst.Kill(), "killing again is a no-op")
	})
	t.Run("events reach the caller", func(t *testing.T) {
		h := newHarness(t, Options{})
		inst, _ := h.start(t)
		h.qmp.emit(Event{Name: EventShutdown, Data: json.RawMessage(`{"guest":true,"reason":"guest-reset"}`)})
		select {
		case ev := <-inst.QMP().Events():
			assert.Equal(t, EventShutdown, ev.Name)
		case <-time.After(5 * time.Second):
			t.Fatal("no event")
		}
	})
}

// writeTestCert writes a self-signed certificate as PEM and returns its path
// and the parsed certificate.
func writeTestCert(t *testing.T, dir, cn string) (string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	path := filepath.Join(dir, cn+".crt")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return path, c
}

// TestRuntimeSecureBoot: every start writes the image certificate as PK,
// KEK and db and removes what else a store may hold (dbx, the setup-mode
// switches), so a VM never boots with a trust anchor anyone but its image
// chose, and a store the certificate cannot be enrolled in starts nothing.
func TestRuntimeSecureBoot(t *testing.T) {
	keys := []struct {
		name string
		guid uefivars.GUID
	}{{"PK", uefivars.GlobalVariable}, {"KEK", uefivars.GlobalVariable}, {"db", uefivars.ImageSecurityDatabase}}
	h := newHarness(t, Options{})
	inst, _ := h.start(t)
	require.NoError(t, inst.Kill())
	exited(t, inst)
	s := h.variables(t)
	for _, k := range keys {
		got, ok := s.Get(k.name, k.guid)
		require.True(t, ok, k.name)
		assert.Equal(t, uefivars.SignatureList(h.cert), got.Data, "%s is the image certificate", k.name)
	}

	// A store changed outside vm-manager: another certificate in every key.
	_, other := writeTestCert(t, t.TempDir(), "other")
	for _, k := range keys {
		require.NoError(t, s.Set(k.name, k.guid, uefivars.AttrDB, uefivars.SignatureList(other)))
	}
	require.NoError(t, s.Set("dbx", uefivars.ImageSecurityDatabase, uefivars.AttrDB, uefivars.SignatureList(h.cert)))
	require.NoError(t, os.WriteFile(h.spec.OVMFVars, s.Bytes(), 0o600)) // #nosec G703 -- the test's temp file
	inst, err := h.rt.Start(context.Background(), h.spec)
	require.NoError(t, err)
	t.Cleanup(func() { _ = inst.Kill() })
	s = h.variables(t)
	for _, k := range keys {
		got, _ := s.Get(k.name, k.guid)
		assert.Equal(t, uefivars.SignatureList(h.cert), got.Data, "%s is the image certificate again", k.name)
	}
	_, ok := s.Get("dbx", uefivars.ImageSecurityDatabase)
	assert.False(t, ok, "dbx is removed")

	t.Run("an unreadable certificate starts nothing", func(t *testing.T) {
		h := newHarness(t, Options{})
		h.spec.UEFIDB = filepath.Join(t.TempDir(), "missing.crt")
		_, err := h.rt.Start(context.Background(), h.spec)
		assert.ErrorContains(t, err, "UEFI db certificate")
		assert.Empty(t, h.exec.Started())
	})
	t.Run("a store that is no variable store starts nothing", func(t *testing.T) {
		h := newHarness(t, Options{})
		require.NoError(t, os.WriteFile(h.template, []byte("VARS"), 0o600))
		_, err := h.rt.Start(context.Background(), h.spec)
		assert.ErrorContains(t, err, "OVMF vars")
		assert.Empty(t, h.exec.Started())
	})
}

// TestInstanceShutdownReason: the reason of QEMU's last SHUTDOWN event is
// there once the process exited, whether or not anyone read the events.
func TestInstanceShutdownReason(t *testing.T) {
	h := newHarness(t, Options{})
	inst, p := h.start(t)
	h.qmp.emit(Event{Name: EventShutdown, Data: json.RawMessage(`{"guest":true,"reason":"guest-reset"}`)})
	require.Eventually(t, func() bool { return inst.QMP().ShutdownReason() == ShutdownGuestReset }, 5*time.Second, 10*time.Millisecond)
	h.qmp.closeConns()
	p.Exit(0)
	exited(t, inst)
	assert.Equal(t, ShutdownGuestReset, inst.ShutdownReason())

	h = newHarness(t, Options{})
	inst, p = h.start(t)
	h.qmp.closeConns()
	p.Exit(0)
	exited(t, inst)
	assert.Empty(t, inst.ShutdownReason(), "no SHUTDOWN event")
}
