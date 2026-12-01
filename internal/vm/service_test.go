package vm_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/giantswarm/vm-manager/internal/apierr"
	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/imds/imdstest"
	"github.com/giantswarm/vm-manager/internal/network"
	"github.com/giantswarm/vm-manager/internal/runtime/qemu"
	"github.com/giantswarm/vm-manager/internal/storage"
	"github.com/giantswarm/vm-manager/internal/tpm"
	"github.com/giantswarm/vm-manager/internal/vm"
	"github.com/giantswarm/vm-manager/internal/vm/vmtest"
)

const (
	testNetwork  = "lan"
	testImageRef = "giantswarm-vm-base_0.1.0"
	waitEvery    = 2 * time.Millisecond
	waitAtMost   = 5 * time.Second
)

type harness struct {
	t        *testing.T
	ctx      context.Context
	svc      *vm.Service
	ev       *vmtest.Events
	clock    *vmtest.Clock
	rt       *vmtest.Runtime
	tpm      *vmtest.TPM
	store    *vmtest.Storage
	nets     *vmtest.Networks
	notify   *vmtest.Notifier
	vsock    *vmtest.Vsock
	stateDir string
	imageDir string
	imgs     *vmtest.Images
	metrics  *metricsRecorder
	// attestor is the Options.Attestor of the next start; newHarnessWith
	// sets an imdstest.Attestor.
	attestor imds.Attestor
	// detach is the Options.DetachOnClose of the next start.
	detach bool
	// logs, when set, receives the service log of the next start.
	logs *logBuffer
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// logBuffer collects a service log for assertions: the service writes it
// from its goroutines while the test reads it.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// metricsRecorder is the harness' vm.Metrics: it keeps what the service
// reports so the tests can assert the hooks fire on the right transitions.
type metricsRecorder struct {
	mu        sync.Mutex
	installs  []time.Duration
	boots     []time.Duration
	forgotten []string
	reports   map[string]json.RawMessage
	rejected  []string
}

func (m *metricsRecorder) RejectReport(_ context.Context, id, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rejected = append(m.rejected, id+"/"+reason)
}

func (m *metricsRecorder) StoreReport(_ context.Context, id string, raw json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reports == nil {
		m.reports = make(map[string]json.RawMessage)
	}
	m.reports[id] = raw
	return nil
}

func (m *metricsRecorder) ObserveInstall(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.installs = append(m.installs, d)
}

func (m *metricsRecorder) ObserveBootToReady(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.boots = append(m.boots, d)
}

func (m *metricsRecorder) ForgetVM(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forgotten = append(m.forgotten, id)
}

func (m *metricsRecorder) snapshot() (installs, boots []time.Duration, forgotten []string, reports map[string]json.RawMessage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]time.Duration(nil), m.installs...), append([]time.Duration(nil), m.boots...),
		append([]string(nil), m.forgotten...), m.reports
}

// newHarness wires a vm.Service to fakes with one network "lan".
// signedPolicy is the policy of the harness image: PCR 11 of both phases
// and signed for Secure Boot, which every VM boots with.
var signedPolicy = `{"pcr11":{"enter-initrd":"` + strings.Repeat("a", 64) + `","enter-initrd:leave-initrd:sysinit:ready":"` + strings.Repeat("a", 64) + `"},"secure_boot":true}`

// testCertPEM is a fresh self-signed certificate, the image's.
func testCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "image"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, nil)
}

// newHarnessWith is newHarness with a hook that may change the image (and
// the files in the image directory) before the service starts.
func newHarnessWith(t *testing.T, prepare func(imageDir string, img *images.Image)) *harness {
	t.Helper()
	h := &harness{t: t, ctx: context.Background(), stateDir: t.TempDir(), imageDir: t.TempDir(), metrics: &metricsRecorder{}, attestor: &imdstest.Attestor{}}
	d := vmtest.NewDeps(t.TempDir(), time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC))
	h.ev, h.clock, h.rt, h.tpm, h.store, h.nets, h.notify, h.vsock = d.Events, d.Clock, d.Runtime, d.TPM, d.Storage, d.Networks, d.Notifier, d.Vsock
	for _, f := range []string{"giantswarm-vm-base_0.1.0.efi", "giantswarm-vm-base_0.1.0.raw", "OVMF_CODE.fd", "OVMF_VARS.fd"} {
		require.NoError(t, os.WriteFile(filepath.Join(h.imageDir, f), []byte(f), 0o600))
	}
	img := images.Image{
		ID: "giantswarm-vm-base", Version: "0.1.0",
		UKI:                filepath.Join(h.imageDir, "giantswarm-vm-base_0.1.0.efi"),
		Disk:               filepath.Join(h.imageDir, "giantswarm-vm-base_0.1.0.raw"),
		Certificate:        filepath.Join(h.imageDir, "giantswarm-vm-base_0.1.0.crt"),
		Policy:             json.RawMessage(signedPolicy),
		KubernetesVersions: []string{"1.32.0", "1.31.2"},
		CNIVersions:        []string{"cilium-1.20.5", "cilium-1.19.4", "calico-3.31.0"},
	}
	require.NoError(t, os.WriteFile(img.Certificate, testCertPEM(t), 0o600))
	if prepare != nil {
		prepare(h.imageDir, &img)
	}
	h.imgs = vmtest.NewImages(h.imageDir, img)
	h.start()
	_, err := h.svc.CreateNetwork(h.ctx, network.Spec{Name: testNetwork, CIDR: "127.0.0.0/24"})
	require.NoError(t, err)
	return h
}

// start builds the vm.Service (again) on the harness' state and fakes.
func (h *harness) start() {
	h.t.Helper()
	logger := quiet()
	if h.logs != nil {
		logger = slog.New(slog.NewTextHandler(h.logs, nil))
	}
	svc, err := vm.New(vm.Options{
		StateDir:         h.stateDir,
		Images:           h.imgs,
		Storage:          h.store,
		TPM:              h.tpm,
		Runtime:          h.rt,
		Networks:         h.nets,
		Notify:           h.notify,
		Vsock:            h.vsock,
		Attestor:         h.attestor,
		DetachOnClose:    h.detach,
		OVMFCode:         filepath.Join(h.imageDir, "OVMF_CODE.fd"),
		OVMFVarsTemplate: filepath.Join(h.imageDir, "OVMF_VARS.fd"),
		Region:           "host1",
		Logger:           logger,
		Clock:            h.clock,
		Metrics:          h.metrics,
	})
	require.NoError(h.t, err)
	require.NoError(h.t, svc.Load(h.ctx))
	h.svc = svc
	h.t.Cleanup(func() { require.NoError(h.t, svc.Close(context.Background())) })
}

func (h *harness) spec(name string) vm.Spec {
	return vm.Spec{Name: name, CPUs: 2, MemoryMiB: 2048, DiskGiB: 10, Network: testNetwork,
		UserData: []byte(`{"ignition":{"version":"3.4.0"}}`),
		Metadata: map[string]string{"role": "control-plane"}}
}

func (h *harness) create(name string) *vm.VM {
	h.t.Helper()
	v, err := h.svc.Create(h.ctx, h.spec(name))
	require.NoError(h.t, err)
	return v
}

// waitState polls until the VM is in state want. A plain loop rather than
// Eventually so the failure can name the state it last saw: Eventually's
// message arguments are evaluated before the wait.
func (h *harness) waitState(id string, want vm.State) *vm.VM {
	h.t.Helper()
	deadline := time.Now().Add(waitAtMost)
	for {
		v, err := h.svc.Get(id)
		if err == nil && v.State == want {
			return v
		}
		if time.Now().After(deadline) {
			if err != nil {
				h.t.Fatalf("vm %s did not reach %s: %v", id, want, err)
			}
			h.t.Fatalf("vm %s did not reach %s: state %s, last error %q", id, want, v.State, v.LastError)
		}
		time.Sleep(waitEvery)
	}
}

func (h *harness) waitInstances(n int) *vmtest.Instance {
	h.t.Helper()
	require.Eventually(h.t, func() bool { return h.rt.Count() >= n }, waitAtMost, waitEvery, "waiting for qemu start #%d", n)
	return h.rt.At(n - 1)
}

// waitTimers blocks until n timers are armed on the fake clock, so that an
// Advance past a timeout reaches the supervisor that set it up.
func (h *harness) waitTimers(n int) {
	h.t.Helper()
	require.Eventually(h.t, func() bool { return h.clock.Timers() >= n }, waitAtMost, waitEvery, "waiting for %d timers", n)
}

// install ends the installer with exit 0 and waits for phase B.
func (h *harness) install(id string) *vmtest.Instance {
	h.t.Helper()
	h.waitInstances(1).Exit(0)
	h.waitState(id, vm.StateBooting)
	return h.waitInstances(2)
}

// ready attests the running boot as the guest's vm-agent does, with a
// verified initrd and ready-stage quote, and sends READY=1.
func (h *harness) ready(id string, cid uint32) *vm.VM {
	h.t.Helper()
	h.quote(id, imds.StageInitrd)
	h.quote(id, imds.StageReady)
	h.sendReady(cid)
	return h.waitState(id, vm.StateReady)
}

// sendReady delivers READY=1 from the guest with the given CID.
func (h *harness) sendReady(cid uint32) {
	h.t.Helper()
	require.Eventually(h.t, func() bool { return h.notify.Notify(cid, map[string]string{"READY": "1", "STATUS": "up"}) }, waitAtMost, waitEvery)
}

// quote posts a quote of the stage through the VM's IMDS attestor, as the
// guest's vm-agent does, once the VM boots from its disk; the harness'
// attestor judges it.
func (h *harness) quote(id string, stage imds.Stage) *vm.VM {
	h.t.Helper()
	var v *vm.VM
	require.Eventually(h.t, func() bool {
		var err error
		v, err = h.svc.Get(id)
		require.NoError(h.t, err)
		return v.State == vm.StateBooting || v.State == vm.StateAttesting || v.State == vm.StateRunning || v.State == vm.StateReady
	}, waitAtMost, waitEvery, "vm %s is not booting", id)
	a := h.svc.IMDSDeps(v.Network).Attestor
	nonce, err := imdstest.Nonce(h.ctx, a, id)
	require.NoError(h.t, err)
	_, err = a.SubmitQuote(h.ctx, id, imds.QuoteRequest{Stage: stage, Nonce: nonce, AKPub: imdstest.AKPub})
	require.NoError(h.t, err)
	v, err = h.svc.Get(id)
	require.NoError(h.t, err)
	return v
}

func (h *harness) lan() *vmtest.Network {
	n, err := h.nets.Get(testNetwork)
	require.NoError(h.t, err)
	return n.(*vmtest.Network)
}

func (h *harness) lockOp(id string) func() {
	h.t.Helper()
	unlock, err := h.svc.LockOp(id)
	require.NoError(h.t, err)
	return unlock
}

// closeAsync starts Close and returns once it has begun (the closing flag is
// set); the result arrives on the returned channel.
func (h *harness) closeAsync() <-chan error {
	h.t.Helper()
	done := make(chan error, 1)
	go func() { done <- h.svc.Close(h.ctx) }()
	require.Eventually(h.t, func() bool {
		return h.svc.Closing()
	}, waitAtMost, waitEvery, "Close did not begin")
	return done
}

// awaitClose fails when Close does not return in time. Close waits for every
// supervisor, so its return proves no goroutine is left behind.
func (h *harness) awaitClose(done <-chan error) {
	h.t.Helper()
	select {
	case err := <-done:
		require.NoError(h.t, err)
	case <-time.After(waitAtMost):
		// End whatever escaped so the Cleanup Close cannot hang as well.
		for i := 0; i < h.rt.Count(); i++ {
			h.rt.At(i).Exit(0)
		}
		h.t.Fatalf("Close did not return within %s: a Process escaped it", waitAtMost)
	}
}

func TestCreateValidation(t *testing.T) {
	h := newHarness(t)
	ok := h.spec("good")
	tests := []struct {
		name string
		mod  func(*vm.Spec)
		err  error
	}{
		{"bad name", func(s *vm.Spec) { s.Name = "Bad_Name" }, apierr.ErrInvalid},
		{"no cpus", func(s *vm.Spec) { s.CPUs = 0 }, apierr.ErrInvalid},
		{"tiny memory", func(s *vm.Spec) { s.MemoryMiB = 64 }, apierr.ErrInvalid},
		{"no disk", func(s *vm.Spec) { s.DiskGiB = 0 }, apierr.ErrInvalid},
		{"no network", func(s *vm.Spec) { s.Network = "" }, apierr.ErrInvalid},
		{"unknown network", func(s *vm.Spec) { s.Network = "nope" }, apierr.ErrInvalid},
		{"unknown image", func(s *vm.Spec) { s.Image = "nope" }, apierr.ErrInvalid},
		{"unknown kubernetes version", func(s *vm.Spec) { s.KubernetesVersion = "9.9.9" }, apierr.ErrInvalid},
		{"unknown cni version", func(s *vm.Spec) { s.CNIVersion = "cilium-0.0.1" }, apierr.ErrInvalid},
		{"bad waitFor", func(s *vm.Spec) { s.WaitFor = "soon" }, apierr.ErrInvalid},
		{"bad metadata key", func(s *vm.Spec) { s.Metadata = map[string]string{"a/b": "c"} }, apierr.ErrInvalid},
		{"layer certificate garbage", func(s *vm.Spec) { s.LayerCertificates = []string{"junk"} }, apierr.ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := ok
			tc.mod(&s)
			_, err := h.svc.Create(h.ctx, s)
			require.ErrorIs(t, err, tc.err)
		})
	}
	assert.Empty(t, h.svc.List(), "no record survives a rejected create")
	assert.Zero(t, h.rt.Count())

	v := h.create("good")
	_, err := h.svc.Create(h.ctx, h.spec("good"))
	require.ErrorIs(t, err, apierr.ErrConflict, "duplicate name")
	assert.Equal(t, testImageRef, v.Image, "image reference is pinned")
	assert.Equal(t, "1.32.0", v.KubernetesVersion, "highest kubernetes version is the default")
	assert.Equal(t, "cilium-1.20.5", v.CNIVersion, "newest cilium is the default cni")
	s := h.spec("cilium")
	s.CNIVersion = "calico-3.31.0"
	c, err := h.svc.Create(h.ctx, s)
	require.NoError(t, err)
	assert.Equal(t, "calico-3.31.0", c.CNIVersion, "a cni the image offers is kept")
	assert.Equal(t, "good", v.Hostname)
	assert.Equal(t, "host1", v.Region)
	assert.Equal(t, testNetwork, v.Zone)
}

func TestLifecycleInstallBootReady(t *testing.T) {
	h := newHarness(t)
	v := h.create("node1")
	require.Equal(t, vm.StateInstalling, v.State)
	assert.Equal(t, qemu.PhaseInstall, v.Phase)
	assert.GreaterOrEqual(t, v.CID, uint32(qemu.MinCID), "CID is in the vsock range")
	assert.Less(t, v.CID, uint32(qemu.MaxCID), "CID is in the vsock range")
	assert.Equal(t, "127.0.0.2", v.IP)
	assert.Len(t, v.MachineID, 32)
	assert.Contains(t, v.SSHPublicKey, "ssh-ed25519 ")
	assert.Equal(t, []string{"vm-" + v.ID + storage.VolumeSuffix}, h.store.Names())
	assert.FileExists(t, v.Paths.OVMFVars)
	assert.FileExists(t, v.Paths.SSHKey)
	assert.FileExists(t, v.Paths.UserData)
	assert.Equal(t, 1, h.tpm.Running())

	// Phase A spec.
	a := h.waitInstances(1).Spec()
	assert.Equal(t, qemu.PhaseInstall, a.Phase)
	assert.Equal(t, filepath.Join(h.imageDir, "giantswarm-vm-base_0.1.0.efi"), a.UKI)
	assert.Equal(t, filepath.Join(h.imageDir, "giantswarm-vm-base_0.1.0.raw"), a.Installer)
	assert.Equal(t, v.Paths.Volume, a.Target)
	assert.True(t, a.NoReboot)
	assert.Equal(t, qemu.SMBIOS{Manufacturer: "GiantSwarm", Product: "vm-manager", Serial: v.ID}, a.SMBIOS)
	assert.Equal(t, qemu.InstallTargetDevice, a.Credentials[qemu.CredentialInstallTarget])
	assert.Equal(t, "vsock-stream:2:4711", a.Credentials[qemu.CredentialNotifySocket])
	assert.Equal(t, v.MachineID, a.Credentials[qemu.CredentialMachineID])
	assert.Equal(t, "node1", a.Credentials[qemu.CredentialHostname])
	assert.Equal(t, v.SSHPublicKey+"\n", a.Credentials[qemu.CredentialSSHAuthorizedKeysRoot], "root's one key is vm-manager's")
	assert.Equal(t, []qemu.Netdev{{ID: "net0", Backend: "stream,addr.type=unix,addr.path=/run/lan/" + v.ID + ".sock,reconnect-ms=1000", MAC: v.MAC}}, a.Netdevs)
	assert.Equal(t, filepath.Join(v.Paths.TPMState, "swtpm.sock"), a.TPMSocket)
	assert.Equal(t, v.Paths.OVMFVars, a.OVMFVars)
	assert.Equal(t, v.CID, a.VsockCID)
	assert.Empty(t, a.KernelCmdlineExtra)
	assert.False(t, h.notify.Subscribed(v.CID), "phase A does not subscribe to notify")

	// Phase B.
	b := h.install(v.ID).Spec()
	v, _ = h.svc.Get(v.ID)
	assert.NotNil(t, v.InstalledAt)
	assert.NotNil(t, v.BootedAt)
	assert.Equal(t, qemu.PhaseBoot, v.Phase)
	assert.Equal(t, qemu.PhaseBoot, b.Phase)
	assert.Empty(t, b.UKI)
	assert.Empty(t, b.Installer)
	assert.True(t, b.NoReboot, "a guest's reboot ends QEMU, so the next boot starts from a store vm-manager wrote")
	assert.Equal(t, "ignition.firstboot", b.KernelCmdlineExtra)
	assert.Equal(t, a.Target, b.Target)
	assert.Equal(t, a.OVMFVars, b.OVMFVars)
	assert.Equal(t, a.Credentials[qemu.CredentialMachineID], b.Credentials[qemu.CredentialMachineID])
	assert.NotContains(t, b.Credentials, qemu.CredentialInstallTarget)
	assert.Equal(t, 1, h.tpm.Running(), "a fresh swtpm per phase, the installer's is gone")
	assert.False(t, v.Attestation.UserDataReleased, "gated until the initrd quote verifies")

	v = h.ready(v.ID, v.CID)
	assert.NotNil(t, v.ReadyAt)
	assert.True(t, v.Booted)
	assert.Equal(t, "up", v.Status)

	// Stop, then start again without ignition.firstboot.
	h.ev.Reset()
	v, err := h.svc.Stop(h.ctx, v.ID)
	require.NoError(t, err)
	assert.Equal(t, vm.StateStopped, v.State)
	assert.Equal(t, []string{"qemu.stop", "tpm.stop"}, h.ev.List())
	assert.Zero(t, h.tpm.Running())
	assert.False(t, h.notify.Subscribed(v.CID))
	_, err = h.svc.Stop(h.ctx, v.ID)
	require.ErrorIs(t, err, apierr.ErrConflict)

	v, err = h.svc.Start(h.ctx, v.ID)
	require.NoError(t, err)
	assert.Equal(t, vm.StateBooting, v.State)
	assert.Nil(t, v.ReadyAt)
	c := h.waitInstances(3).Spec()
	assert.Empty(t, c.KernelCmdlineExtra, "ignition.firstboot only on the first installed boot")
	_, err = h.svc.Start(h.ctx, v.ID)
	require.ErrorIs(t, err, apierr.ErrConflict)
	v = h.ready(v.ID, v.CID)

	// Reboot.
	v, err = h.svc.Reboot(h.ctx, v.ID)
	require.NoError(t, err)
	assert.Equal(t, vm.StateBooting, v.State)
	h.waitInstances(4)
	h.ready(v.ID, v.CID)

	// Delete: stop, swtpm, lease, volume, directory, in that order.
	h.ev.Reset()
	require.NoError(t, h.svc.Delete(h.ctx, v.ID))
	assert.Equal(t, []string{"qemu.stop", "tpm.stop", "net.detach", "storage.release", "storage.delete"}, h.ev.List())
	_, err = h.svc.Get(v.ID)
	require.ErrorIs(t, err, apierr.ErrNotFound)
	assert.Empty(t, h.store.Names())
	assert.Empty(t, h.lan().Leases())
	assert.NoDirExists(t, v.Paths.Dir)
	assert.Zero(t, h.tpm.Running())
	require.ErrorIs(t, h.svc.Delete(h.ctx, v.ID), apierr.ErrNotFound)

	// The metrics hooks saw one install, every READY=1 and the deletion.
	installs, boots, forgotten, _ := h.metrics.snapshot()
	assert.Len(t, installs, 1)
	assert.Len(t, boots, 3, "first boot, start and reboot each reached READY=1")
	assert.Equal(t, []string{v.ID}, forgotten)
}

func TestCreateWaitForReady(t *testing.T) {
	h := newHarness(t)
	type result struct {
		v   *vm.VM
		err error
	}
	done := make(chan result, 1)
	go func() {
		s := h.spec("wait")
		s.WaitFor = vm.WaitReady
		v, err := h.svc.Create(h.ctx, s)
		done <- result{v, err}
	}()
	h.waitInstances(1).Exit(0)
	inst := h.waitInstances(2)
	select {
	case r := <-done:
		t.Fatalf("Create returned before READY: %+v %v", r.v, r.err)
	case <-time.After(20 * time.Millisecond):
	}
	vms := h.svc.List()
	require.Len(t, vms, 1)
	h.quote(vms[0].ID, imds.StageInitrd)
	h.quote(vms[0].ID, imds.StageReady)
	h.sendReady(inst.Spec().VsockCID)
	select {
	case r := <-done:
		require.NoError(t, r.err)
		assert.Equal(t, vm.StateReady, r.v.State)
	case <-time.After(waitAtMost):
		t.Fatal("Create did not return after READY")
	}
}

func TestWaitForTimeoutAndFailure(t *testing.T) {
	h := newHarness(t)
	done := make(chan error, 1)
	var got *vm.VM
	go func() {
		s := h.spec("slow")
		s.WaitFor = vm.WaitInstalled
		var err error
		got, err = h.svc.Create(h.ctx, s)
		done <- err
	}()
	h.waitInstances(1)
	h.waitTimers(2) // supervisor install timer + waiter deadline
	h.clock.Advance(vm.DefaultInstallTimeout + vm.DefaultStopTimeout + time.Second)
	// Both the install timeout (kill -> failed) and the wait deadline fire;
	// either outcome must be reported with the record attached.
	select {
	case err := <-done:
		require.Error(t, err)
		assert.True(t, errors.Is(err, vm.ErrTimeout) || errors.Is(err, vm.ErrFailed), "got %v", err)
		require.NotNil(t, got)
	case <-time.After(waitAtMost):
		t.Fatal("Create did not return")
	}
	h.waitState(got.ID, vm.StateFailed)

	// A failure while waiting is vm.ErrFailed with the reason.
	go func() {
		s := h.spec("broken")
		s.WaitFor = vm.WaitReady
		var err error
		got, err = h.svc.Create(h.ctx, s)
		done <- err
	}()
	h.waitInstances(2).Exit(7)
	require.ErrorIs(t, <-done, vm.ErrFailed)
	require.NotNil(t, got)
	assert.Equal(t, vm.StateFailed, got.State)
	assert.Contains(t, got.LastError, "installer exited")
}

func TestInstallTimeoutKillsAndKeepsConsole(t *testing.T) {
	h := newHarness(t)
	v := h.create("stuck")
	var console strings.Builder
	for i := 1; i <= 50; i++ {
		console.WriteString("line " + string(rune('0'+i%10)) + "\n")
	}
	require.NoError(t, os.WriteFile(v.Paths.Console, []byte(console.String()), 0o600))
	h.waitInstances(1)
	h.waitTimers(1)
	h.clock.Advance(vm.DefaultInstallTimeout)
	v = h.waitState(v.ID, vm.StateFailed)
	assert.Contains(t, v.LastError, "installer did not finish within 5m0s")
	assert.Contains(t, v.LastError, "console:\n")
	assert.Equal(t, vm.ConsoleTailLines, strings.Count(v.LastError, "line "), "last 40 console lines")
	assert.Contains(t, h.ev.List(), "qemu.kill")
	assert.Zero(t, h.tpm.Running(), "swtpm stopped after the failure")
	assert.Len(t, h.store.Names(), 1, "the disk is kept for inspection")
	_, err := h.svc.Start(h.ctx, v.ID)
	require.ErrorIs(t, err, apierr.ErrConflict, "never installed")
	require.NoError(t, h.svc.Delete(h.ctx, v.ID))
	assert.Empty(t, h.store.Names())
}

// TestDeleteDuringInstall deletes a VM while its installer runs: the process
// is stopped and its exit awaited before anything else is released, no
// installed boot follows, and nothing of the VM remains.
func TestDeleteDuringInstall(t *testing.T) {
	h := newHarness(t)
	v := h.create("half-installed")
	h.waitInstances(1)
	h.waitTimers(1)
	require.Equal(t, 1, h.tpm.Running())
	h.ev.Reset()

	require.NoError(t, h.svc.Delete(h.ctx, v.ID))

	assert.Equal(t, []string{"qemu.stop", "tpm.stop", "net.detach", "storage.release", "storage.delete"}, h.ev.List(),
		"installer stopped and gone (swtpm stopped by its supervisor) before lease, volume and disk are released")
	assert.Equal(t, 1, h.rt.Count(), "the installer's exit did not start phase B")
	assert.Zero(t, h.tpm.Running())
	assert.Empty(t, h.store.Names())
	assert.Empty(t, h.lan().Leases())
	assert.NoDirExists(t, v.Paths.Dir)
	assert.Empty(t, h.svc.List())
	_, err := h.svc.Get(v.ID)
	require.ErrorIs(t, err, apierr.ErrNotFound)

	// The install timeout fires into nothing: no supervisor is left.
	h.clock.Advance(vm.DefaultInstallTimeout)
	h.awaitClose(h.closeAsync())
	assert.Equal(t, 1, h.rt.Count())
	assert.NotContains(t, h.ev.List(), "qemu.kill")
}

// TestCloseDuringInstallHandoff drives Close into the install-to-boot
// handoff. Once Close has begun, phase B is not started (pending handoff) or
// is stopped by Close like any other process (start already in flight), and
// Close returns.
func TestCloseDuringInstallHandoff(t *testing.T) {
	t.Run("handoff pending", func(t *testing.T) {
		h := newHarness(t)
		v := h.create("pending")
		inst := h.waitInstances(1)
		// Hold the handoff's lock: the installer's exit settles (installed,
		// no process) but boot() cannot start phase B before we let go.
		unlock := h.lockOp(v.ID)
		inst.Exit(0)
		require.Eventually(t, func() bool {
			v, err := h.svc.Get(v.ID)
			return err == nil && v.InstalledAt != nil
		}, waitAtMost, waitEvery, "installer exit not settled")
		assert.Zero(t, h.tpm.Running())

		done := h.closeAsync()
		unlock()
		h.awaitClose(done)

		assert.Equal(t, 1, h.rt.Count(), "phase B was not started once Close had begun")
		v, err := h.svc.Get(v.ID)
		require.NoError(t, err)
		assert.Equal(t, vm.StateStopped, v.State)
		assert.NotNil(t, v.InstalledAt, "the record stays startable")
		assert.Contains(t, v.LastError, "shut down before the installed boot started")
		_, err = h.svc.Start(h.ctx, v.ID)
		require.ErrorIs(t, err, apierr.ErrConflict, "no start after Close")
		_, err = h.svc.Create(h.ctx, h.spec("late"))
		require.ErrorIs(t, err, apierr.ErrConflict, "no create after Close")
	})

	t.Run("handoff in flight", func(t *testing.T) {
		h := newHarness(t)
		v := h.create("inflight")
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		h.rt.SetHold(func(spec qemu.Spec) {
			if spec.Phase == qemu.PhaseBoot {
				once.Do(func() { close(entered) })
				<-release
			}
		})
		h.waitInstances(1).Exit(0)
		select {
		case <-entered:
		case <-time.After(waitAtMost):
			t.Fatal("phase B start not Reached")
		}

		done := h.closeAsync()
		close(release)
		h.awaitClose(done)

		assert.Equal(t, 2, h.rt.Count(), "the start in flight completed")
		ev := h.ev.List()
		assert.Greater(t, lastIndex(ev, "qemu.stop"), lastIndex(ev, "qemu.start:boot"), "Close stopped the phase B it let start")
		v, err := h.svc.Get(v.ID)
		require.NoError(t, err)
		assert.Equal(t, vm.StateStopped, v.State)
		assert.Zero(t, h.tpm.Running())
		assert.False(t, h.notify.Subscribed(v.CID))
	})
}

func lastIndex(list []string, s string) int {
	for i := len(list) - 1; i >= 0; i-- {
		if list[i] == s {
			return i
		}
	}
	return -1
}

func TestQEMUStartFailureLeavesNothing(t *testing.T) {
	h := newHarness(t)
	h.rt.SetFailOn(func(qemu.Spec) error { return errors.New("qemu: no kvm") })
	_, err := h.svc.Create(h.ctx, h.spec("nokvm"))
	require.ErrorContains(t, err, "no kvm")
	assert.Empty(t, h.svc.List())
	assert.Zero(t, h.tpm.Running(), "swtpm stopped")
	assert.Empty(t, h.store.Names(), "volume deleted")
	assert.Empty(t, h.lan().Leases(), "lease released")
	dirs, _ := os.ReadDir(filepath.Join(h.stateDir, vm.VMsDir))
	assert.Empty(t, dirs, "state dir removed")
	assert.Equal(t, []string{"tpm.start", "qemu.start:install", "tpm.stop", "net.detach", "storage.release", "storage.delete"}, h.ev.List()[len(h.ev.List())-6:])

	h.tpm.StartErr = errors.New("swtpm missing")
	_, err = h.svc.Create(h.ctx, h.spec("notpm"))
	require.ErrorContains(t, err, "swtpm missing")
	assert.Empty(t, h.svc.List())
	assert.Empty(t, h.store.Names())
}

// TestUnresponsiveVTPM: a vTPM that stops answering is named in LastError,
// from the console during a run and from swtpm itself at a start.
func TestUnresponsiveVTPM(t *testing.T) {
	t.Run("firmware TPM calls fail, installer times out", func(t *testing.T) {
		h := newHarness(t)
		v := h.create("vtpm-stall")
		console := "BdsDxe: loading Boot0001\nEFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007\nWelcome\n"
		require.NoError(t, os.WriteFile(v.Paths.Console, []byte(console), 0o600))
		h.waitInstances(1)
		h.waitTimers(1)
		h.clock.Advance(vm.DefaultInstallTimeout)
		v = h.waitState(v.ID, vm.StateFailed)
		assert.True(t, strings.HasPrefix(v.LastError, "vtpm not responding: the guest's TPM calls failed (console: EFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007); installer did not finish within 5m0s\nconsole:\n"), v.LastError)
	})
	t.Run("healthy console keeps the plain message", func(t *testing.T) {
		h := newHarness(t)
		v := h.create("no-stall")
		require.NoError(t, os.WriteFile(v.Paths.Console, []byte("tpm_crb MSFT0101:00: ready\n"), 0o600))
		h.waitInstances(1).Exit(3)
		v = h.waitState(v.ID, vm.StateFailed)
		assert.True(t, strings.HasPrefix(v.LastError, "installer exited: exit status 3"), v.LastError)
	})
	t.Run("swtpm does not answer at the installed boot", func(t *testing.T) {
		h := newHarness(t)
		v := h.create("vtpm-silent")
		inst := h.waitInstances(1)
		h.tpm.StartErr = fmt.Errorf("%w: swtpm control socket did not answer within 5s", tpm.ErrUnresponsive)
		inst.Exit(0)
		v = h.waitState(v.ID, vm.StateFailed)
		assert.Contains(t, v.LastError, "start installed boot: start swtpm: vtpm not responding")
	})
}

// TestBootRefused: a boot is killed and the VM failed with the reason when a
// quote of any stage is rejected, when it reaches READY=1 without a verified
// ready-stage quote, and when it has none within the boot timeout; the next
// boot (Start) is judged anew.
func TestBootRefused(t *testing.T) {
	const mismatch = "pcr 11 mismatch for phase enter-initrd: expected c6bc2f42, got 00000000"
	boot := func(t *testing.T, reject, console string) (*harness, *vm.VM) {
		h := newHarness(t)
		h.attestor = &imdstest.Attestor{Reject: reject}
		h.restart()
		v, err := h.svc.Create(h.ctx, h.spec("refused"))
		require.NoError(t, err)
		h.install(v.ID)
		require.NoError(t, os.WriteFile(v.Paths.Console, []byte(console), 0o600))
		return h, v
	}
	refused := func(h *harness, v *vm.VM, want string) *vm.VM {
		h.t.Helper()
		v = h.waitState(v.ID, vm.StateFailed)
		assert.Equal(h.t, want, v.LastError)
		assert.Nil(h.t, v.ReadyAt, "never ready")
		assert.Contains(h.t, h.ev.List(), "qemu.kill", "the untrusted guest is killed, not asked to power down")
		assert.Zero(h.t, h.tpm.Running())
		return v
	}

	t.Run("rejected initrd quote after a firmware vTPM stall", func(t *testing.T) {
		h, v := boot(t, mismatch, "BdsDxe: loading Boot0001\nEFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007\ntpm_crb MSFT0101:00: ready\n")
		h.quote(v.ID, imds.StageInitrd)
		v = refused(h, v, "vtpm not responding: the guest's TPM calls failed (console: EFI stub: WARNING: Failed to measure data for event 1: 0x8000000000000007); initrd attestation rejected: "+mismatch)
		assert.False(t, v.Attestation.UserDataReleased)
		require.False(t, h.notify.Notify(v.CID, map[string]string{"READY": "1"}), "a READY=1 of the killed boot reaches nothing")
	})
	t.Run("rejected ready quote", func(t *testing.T) {
		h, v := boot(t, "", "")
		h.quote(v.ID, imds.StageInitrd)
		h.attestor.(*imdstest.Attestor).Reject = mismatch
		h.quote(v.ID, imds.StageReady)
		v = refused(h, v, "ready attestation rejected: "+mismatch)
		assert.True(t, v.Attestation.UserDataReleased, "the verified initrd quote released it")
		assert.Nil(t, v.UserDataConsumedAt, "a rejected ready quote consumes nothing")
	})
	t.Run("READY=1 without a ready quote", func(t *testing.T) {
		h, v := boot(t, "", "")
		h.quote(v.ID, imds.StageInitrd)
		h.sendReady(v.CID)
		v = refused(h, v, "READY=1 without a verified ready-stage attestation quote of this boot: the boot skipped attestation")

		// The next boot is judged anew: attested, it is ready.
		v, err := h.svc.Start(h.ctx, v.ID)
		require.NoError(t, err)
		assert.Empty(t, v.LastError)
		assert.Nil(t, v.Attestation.Ready, "the attestation is reset on every boot")
		v = h.ready(v.ID, v.CID)
		assert.Empty(t, v.LastError)
	})
	t.Run("READY=1 without any quote", func(t *testing.T) {
		h, v := boot(t, "", "")
		h.sendReady(v.CID)
		refused(h, v, "READY=1 without a verified ready-stage attestation quote of this boot: the boot skipped attestation")
	})
	t.Run("a ready quote without the initrd quote of the same boot", func(t *testing.T) {
		h, v := boot(t, "", "")
		h.quote(v.ID, imds.StageReady)
		h.sendReady(v.CID)
		refused(h, v, "READY=1 without a verified ready-stage attestation quote of this boot: the boot skipped attestation")
	})
	t.Run("a nonce of the previous boot", func(t *testing.T) {
		h, v := boot(t, "", "")
		v = h.ready(v.ID, v.CID)
		// The guest fetches a nonce and keeps it, with a quote of this boot's
		// PCRs, for the next boot.
		a := h.svc.IMDSDeps(testNetwork).Attestor
		kept, err := imdstest.Nonce(h.ctx, a, v.ID)
		require.NoError(t, err)
		_, err = h.svc.Stop(h.ctx, v.ID)
		require.NoError(t, err)
		h.waitState(v.ID, vm.StateStopped)
		_, err = h.svc.Start(h.ctx, v.ID)
		require.NoError(t, err)
		h.waitState(v.ID, vm.StateBooting)
		res, err := a.SubmitQuote(h.ctx, v.ID, imds.QuoteRequest{Stage: imds.StageInitrd, Nonce: kept, AKPub: imdstest.AKPub})
		require.NoError(t, err)
		assert.False(t, res.Verified, "the next boot starts without the nonces of the one before")
		refused(h, v, "initrd attestation rejected: unknown or expired nonce")
	})
	t.Run("no ready quote within the boot timeout", func(t *testing.T) {
		h, v := boot(t, "", "")
		h.quote(v.ID, imds.StageInitrd)
		h.waitTimers(1)
		h.clock.Advance(vm.DefaultBootTimeout)
		refused(h, v, "no verified ready-stage attestation quote within 4m0s: the boot did not attest")
	})
}

func TestPhaseBStartFailure(t *testing.T) {
	h := newHarness(t)
	h.rt.SetFailOn(func(s qemu.Spec) error {
		if s.Phase == qemu.PhaseBoot {
			return errors.New("boot: bad firmware")
		}
		return nil
	})
	v := h.create("b-fails")
	h.waitInstances(1).Exit(0)
	v = h.waitState(v.ID, vm.StateFailed)
	assert.Contains(t, v.LastError, "bad firmware")
	assert.NotNil(t, v.InstalledAt)
	assert.Zero(t, h.tpm.Running(), "swtpm of the failed start stopped")
	assert.False(t, h.notify.Subscribed(v.CID))
	assert.Len(t, h.store.Names(), 1, "the installed disk is kept")

	h.rt.SetFailOn(nil)
	v, err := h.svc.Start(h.ctx, v.ID)
	require.NoError(t, err)
	assert.Equal(t, vm.StateBooting, v.State)
	assert.Empty(t, v.LastError)
	assert.Equal(t, 1, h.tpm.Running())
}

func TestUnexpectedExitAndBootTimeout(t *testing.T) {
	h := newHarness(t)
	v := h.create("flaky")
	inst := h.install(v.ID)

	// Attested, but no READY within BootTimeout: degraded to running, still
	// up.
	h.quote(v.ID, imds.StageInitrd)
	h.quote(v.ID, imds.StageReady)
	h.waitTimers(1)
	h.clock.Advance(vm.DefaultBootTimeout)
	v = h.waitState(v.ID, vm.StateRunning)
	assert.Contains(t, v.LastError, "no READY=1 within 4m0s")
	h.sendReady(v.CID)
	v = h.waitState(v.ID, vm.StateReady)
	assert.Empty(t, v.LastError, "a late READY clears the note")

	// Guest powers itself off.
	inst.Exit(0)
	v = h.waitState(v.ID, vm.StateStopped)
	assert.Equal(t, "guest shut down", v.LastError)
	assert.Zero(t, h.tpm.Running())

	// Crash.
	_, err := h.svc.Start(h.ctx, v.ID)
	require.NoError(t, err)
	h.waitInstances(3).Exit(1)
	v = h.waitState(v.ID, vm.StateFailed)
	assert.Contains(t, v.LastError, "qemu exited: exit status 1")

	// Stop while still installing is allowed; the result cannot be started.
	w := h.create("half")
	_, err = h.svc.Stop(h.ctx, w.ID)
	require.NoError(t, err)
	w = h.waitState(w.ID, vm.StateStopped)
	assert.Nil(t, w.InstalledAt)
	_, err = h.svc.Start(h.ctx, w.ID)
	require.ErrorIs(t, err, apierr.ErrConflict)
	assert.Equal(t, 4, h.rt.Count(), "no phase B after a stopped installer")
}

func TestAttestationGating(t *testing.T) {
	h := newHarness(t)
	v, err := h.svc.Create(h.ctx, h.spec("attested"))
	require.NoError(t, err)
	h.install(v.ID)

	ip := netip.MustParseAddr(v.IP)
	inst, ok := h.lookup(ip)
	require.True(t, ok)
	assert.Equal(t, v.ID, inst.ID)
	assert.Equal(t, "attested", inst.Hostname)
	assert.Equal(t, "host1", inst.Region)
	assert.Equal(t, testNetwork, inst.Zone)
	assert.Equal(t, "1.32.0", inst.KubernetesVersion)
	assert.Equal(t, "cilium-1.20.5", inst.CNIVersion)
	assert.Equal(t, []string{v.SSHPublicKey}, inst.SSHAuthorizedKeys, "the IMDS serves vm-manager's key alone")
	assert.Equal(t, map[string]string{"role": "control-plane"}, inst.Metadata)
	assert.JSONEq(t, `{"ignition":{"version":"3.4.0"}}`, string(inst.UserData))
	assert.False(t, inst.UserDataReleased, "gated until the initrd quote verifies")
	_, ok = h.lookup(netip.MustParseAddr("127.0.0.99"))
	assert.False(t, ok)

	// Through the real handler on the network's IMDS listener, from the
	// VM's lease address.
	client := &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(v.IP)}}).DialContext}}
	get := func(key string) (int, string) {
		resp, err := client.Get("http://" + h.lan().IMDSAddr + imds.BasePath + key)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	quote := func(stage imds.Stage, nonce string) (int, imds.QuoteResult) {
		body, err := json.Marshal(imds.QuoteRequest{Stage: stage, Nonce: nonce, AKPub: imdstest.AKPub, Quote: []byte("q"),
			Signature: []byte("s"), PCRs: map[string]map[string]string{"sha256": {"11": "00"}}})
		require.NoError(t, err)
		resp, err := client.Post("http://"+h.lan().IMDSAddr+imds.BasePath+"/attest/quote", "application/json", bytes.NewReader(body))
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		var res imds.QuoteResult
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&res))
		return resp.StatusCode, res
	}
	code, body := get("/hostname")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "attested", body)
	code, _ = get("/user-data")
	assert.Equal(t, http.StatusServiceUnavailable, code, "gated user-data is retryable for Ignition")

	att := h.svc.IMDSDeps(testNetwork).Attestor
	nonce, err := imdstest.Nonce(h.ctx, att, v.ID)
	require.NoError(t, err)
	v = h.waitState(v.ID, vm.StateAttesting)
	assert.NotNil(t, v.Attestation.NonceIssuedAt)

	// A ready-stage quote never releases user-data.
	code, res := quote(imds.StageReady, nonce)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, res.Verified)
	assert.False(t, res.UserDataReleased)
	a, err := h.svc.Attestation(v.ID)
	require.NoError(t, err)
	assert.False(t, a.UserDataReleased)
	require.NotNil(t, a.Ready)
	assert.True(t, a.Ready.Verified)

	nonce, err = imdstest.Nonce(h.ctx, att, v.ID)
	require.NoError(t, err)
	code, res = quote(imds.StageInitrd, nonce)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, res.Verified)
	assert.True(t, res.UserDataReleased, "the handler applies imds.ReleasesUserData")
	a, _ = h.svc.Attestation(v.ID)
	assert.True(t, a.UserDataReleased)
	require.NotNil(t, a.Initrd)
	code, body = get("/user-data")
	assert.Equal(t, http.StatusOK, code)
	assert.JSONEq(t, `{"ignition":{"version":"3.4.0"}}`, body)

	v = h.ready(v.ID, v.CID)
	assert.True(t, v.Attestation.UserDataReleased)

	// A restart gates user-data again.
	_, err = h.svc.Reboot(h.ctx, v.ID)
	require.NoError(t, err)
	v, _ = h.svc.Get(v.ID)
	assert.False(t, v.Attestation.UserDataReleased)
	assert.Nil(t, v.Attestation.Initrd)
	assert.Equal(t, vm.StateBooting, v.State)

	// Reports land in memory, on disk and in the metrics registry.
	require.NoError(t, h.svc.StoreReport(h.ctx, v.ID, json.RawMessage(`{"cpu":1}`)))
	rep, err := h.svc.Report(v.ID)
	require.NoError(t, err)
	assert.JSONEq(t, `{"cpu":1}`, string(rep))
	assert.FileExists(t, v.Paths.Report)
	_, _, _, reports := h.metrics.snapshot()
	assert.JSONEq(t, `{"cpu":1}`, string(reports[v.ID]))
}

func TestPersistenceRoundTripAndLoad(t *testing.T) {
	h := newHarness(t)
	v := h.create("persist")
	h.install(v.ID)
	before := h.ready(v.ID, v.CID)
	require.NoError(t, h.svc.StoreReport(h.ctx, v.ID, json.RawMessage(`{"a":1}`)))

	// The record on disk is the snapshot.
	var onDisk vm.VM
	data, err := os.ReadFile(filepath.Join(v.Paths.Dir, vm.RecordFile))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &onDisk))
	assert.Equal(t, *before, onDisk)
	var states []network.State
	data, err = os.ReadFile(filepath.Join(h.stateDir, vm.NetworksFile))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &states))
	require.Len(t, states, 1)
	assert.True(t, states[0].Spec.EnableIMDS)
	assert.Equal(t, map[string]string{v.ID: v.IP}, states[0].Leases)

	// A new process on the same state dir: the QEMU is gone with the old
	// one, the network comes back with its leases.
	require.NoError(t, h.svc.Close(h.ctx))
	// Close stopped the VM cleanly; put the ready record back to simulate a
	// crash that left QEMU recorded as running.
	require.NoError(t, vm.WriteJSON(filepath.Join(v.Paths.Dir, vm.RecordFile), onDisk))
	h.nets = vmtest.NewNetworks(h.ev)
	h.start()
	require.Len(t, h.nets.Restored, 1)
	assert.Equal(t, states, h.nets.Restored[0])
	nets := h.svc.ListNetworks()
	require.Len(t, nets, 1)
	assert.Equal(t, v.IP, nets[0].Leases[0].IP.String())

	after, err := h.svc.Get(v.ID)
	require.NoError(t, err)
	assert.Equal(t, vm.StateStopped, after.State)
	assert.Contains(t, after.LastError, "vm-manager restarted while the VM was ready")
	assert.Equal(t, before.IP, after.IP)
	assert.Equal(t, before.MAC, after.MAC)
	assert.Equal(t, before.CID, after.CID)
	assert.Equal(t, before.MachineID, after.MachineID)
	assert.Equal(t, before.InstalledAt, after.InstalledAt)
	assert.True(t, after.Booted)
	rep, _ := h.svc.Report(v.ID)
	assert.JSONEq(t, `{"a":1}`, string(rep))
	inst, ok := h.lookup(netip.MustParseAddr(v.IP))
	require.True(t, ok)
	assert.True(t, inst.UserDataConsumed, "consumed by the boot that reached READY=1")
	assert.Empty(t, inst.UserData, "not reloaded once consumed")
	assert.Equal(t, before.UserDataConsumedAt, after.UserDataConsumedAt)

	// Start reopens the volume and boots phase B without ignition.firstboot.
	h.ev.Reset()
	after, err = h.svc.Start(h.ctx, v.ID)
	require.NoError(t, err)
	assert.Equal(t, vm.StateBooting, after.State)
	assert.Contains(t, h.ev.List(), "storage.acquire:open")
	assert.Empty(t, h.waitInstances(3).Spec().KernelCmdlineExtra)
	assert.Equal(t, v.CID+1, h.create("second").CID, "CID allocation skips the restored VM")
}

func TestLoadMarksInterruptedRecords(t *testing.T) {
	h := newHarness(t)
	require.NoError(t, h.svc.Close(h.ctx))
	for id, st := range map[string]vm.State{"aaaa0001": vm.StateCreating, "aaaa0002": vm.StateDeleting, "aaaa0003": vm.StateFailed} {
		dir := filepath.Join(h.stateDir, vm.VMsDir, id)
		require.NoError(t, os.MkdirAll(dir, 0o700))
		rec := vm.VM{ID: id, Spec: vm.Spec{Name: "n" + id, Network: testNetwork}, State: st, CID: 3}
		data, _ := json.Marshal(rec)
		require.NoError(t, os.WriteFile(filepath.Join(dir, vm.RecordFile), data, 0o600))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(h.stateDir, vm.VMsDir, "garbage"), 0o700))
	h.nets = vmtest.NewNetworks(h.ev)
	h.start()
	list := h.svc.List()
	require.Len(t, list, 3)
	for _, v := range list {
		assert.Equal(t, vm.StateFailed, v.State, v.ID)
		if v.ID != "aaaa0003" {
			assert.Contains(t, v.LastError, "vm-manager restarted while the VM was")
		}
	}
}

func TestNetworks(t *testing.T) {
	h := newHarness(t)
	n, err := h.svc.GetNetwork(testNetwork)
	require.NoError(t, err)
	assert.True(t, n.Spec.EnableIMDS, "IMDS is forced on")
	assert.Equal(t, "127.0.0.1", n.Gateway)
	_, err = h.svc.GetNetwork("nope")
	require.ErrorIs(t, err, apierr.ErrNotFound)

	_, err = h.svc.CreateNetwork(h.ctx, network.Spec{Name: "alpha", CIDR: "127.0.1.0/24"})
	require.NoError(t, err)
	_, err = h.svc.CreateNetwork(h.ctx, network.Spec{Name: "alpha", CIDR: "127.0.1.0/24"})
	require.ErrorIs(t, err, apierr.ErrConflict)
	names := []string{}
	for _, n := range h.svc.ListNetworks() {
		names = append(names, n.Spec.Name)
	}
	assert.Equal(t, []string{"alpha", testNetwork}, names)
	assert.NotEmpty(t, h.lan().IMDSAddr, "IMDS served")

	v := h.create("user")
	err = h.svc.DeleteNetwork(h.ctx, testNetwork)
	require.ErrorIs(t, err, apierr.ErrConflict)
	assert.Contains(t, err.Error(), "user")
	require.NoError(t, h.svc.Delete(h.ctx, v.ID))
	require.NoError(t, h.svc.DeleteNetwork(h.ctx, testNetwork))
	require.NoError(t, h.svc.DeleteNetwork(h.ctx, "alpha"))
	require.ErrorIs(t, h.svc.DeleteNetwork(h.ctx, "alpha"), apierr.ErrNotFound)
	data, err := os.ReadFile(filepath.Join(h.stateDir, vm.NetworksFile))
	require.NoError(t, err)
	assert.JSONEq(t, "[]", string(data))
}

func TestConsoleAndForward(t *testing.T) {
	h := newHarness(t)
	v := h.create("console")
	out, err := h.svc.Console(v.ID, 10)
	require.NoError(t, err)
	assert.Empty(t, out, "no console yet")
	require.NoError(t, os.WriteFile(v.Paths.Console, []byte("one\ntwo\nthree\nfour\n"), 0o600))
	out, err = h.svc.Console(v.ID, 2)
	require.NoError(t, err)
	assert.Equal(t, "three\nfour", out)
	out, err = h.svc.Console(v.ID, 0)
	require.NoError(t, err)
	assert.Equal(t, "one\ntwo\nthree\nfour", out)
	_, err = h.svc.Console("nope", 1)
	require.ErrorIs(t, err, apierr.ErrNotFound)

	addr, err := h.svc.Forward(h.ctx, v.ID, 6443)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(addr, "127.0.0.1:"), addr)
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	_ = conn.Close()
	_, err = h.svc.Forward(h.ctx, v.ID, 0)
	require.ErrorIs(t, err, apierr.ErrInvalid)

	require.NoError(t, h.svc.Delete(h.ctx, v.ID))
	_, err = net.Dial("tcp", addr)
	require.Error(t, err, "forward closed with the VM")
}

// sshServer serves one exec per connection over a loopback pair, accepting
// the authorized key only.
func sshServer(t *testing.T, authorized string, hostKey ssh.Signer, run func(cmd string) (string, uint32)) func(context.Context, uint32, uint32) (net.Conn, error) {
	t.Helper()
	allowed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorized))
	require.NoError(t, err)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() == "root" && bytes.Equal(key.Marshal(), allowed.Marshal()) {
			return &ssh.Permissions{}, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(hostKey)
	serve := func(c net.Conn) {
		defer func() { _ = c.Close() }()
		sconn, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			ch, requests, err := nc.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = ch.Close() }()
				for req := range requests {
					if req.Type != "exec" {
						_ = req.Reply(false, nil)
						continue
					}
					var payload struct{ Command string }
					_ = ssh.Unmarshal(req.Payload, &payload)
					_ = req.Reply(true, nil)
					out, code := run(payload.Command)
					_, _ = io.WriteString(ch, out)
					_, _ = io.WriteString(ch.Stderr(), "warn\n")
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
					return
				}
			}()
		}
		_ = sconn.Wait()
	}
	return func(_ context.Context, _, _ uint32) (net.Conn, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		// Close the listener only once the connection has been accepted:
		// closing it while the dial still sits in the backlog resets that
		// connection and the client's handshake fails at random.
		accepted := make(chan struct{})
		go func() {
			c, err := ln.Accept()
			close(accepted)
			if err == nil {
				serve(c)
			}
		}()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		<-accepted
		_ = ln.Close()
		return conn, nil
	}
}

func TestExecOverSSH(t *testing.T) {
	h := newHarness(t)
	v := h.create("ssh")
	_, err := h.svc.Exec(h.ctx, v.ID, nil)
	require.ErrorIs(t, err, apierr.ErrInvalid)

	hostKey := newSigner(t)
	var got string
	h.vsock.Dialer = sshServer(t, v.SSHPublicKey, hostKey, func(cmd string) (string, uint32) {
		got = cmd
		return "hello\n", 3
	})
	res, err := h.svc.Exec(h.ctx, v.ID, []string{"echo", "it's here", "$HOME"})
	require.NoError(t, err)
	assert.Equal(t, `'echo' 'it'\''s here' '$HOME'`, got)
	// The guest's sshd on its vsock CID, port 22; the network carries no ssh.
	assert.Equal(t, []string{fmt.Sprintf("vsock/%d:22", v.CID)}, h.vsock.Dialed())
	assert.Equal(t, vm.ExecResult{Stdout: "hello\n", Stderr: "warn\n", ExitCode: 3}, res)
	pinned, err := os.ReadFile(filepath.Join(v.Paths.Dir, vm.HostKeyFile))
	require.NoError(t, err)
	assert.Equal(t, ssh.MarshalAuthorizedKey(hostKey.PublicKey()), pinned)

	// The same host key is accepted again, another one is not.
	res, err = h.svc.Exec(h.ctx, v.ID, []string{"true"})
	require.NoError(t, err)
	assert.Equal(t, 3, res.ExitCode)
	h.vsock.Dialer = sshServer(t, v.SSHPublicKey, newSigner(t), func(string) (string, uint32) { return "", 0 })
	_, err = h.svc.Exec(h.ctx, v.ID, []string{"true"})
	require.ErrorContains(t, err, "host key of vm")

	// A key that is not vm-manager's is rejected by the guest.
	h.vsock.Dialer = sshServer(t, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb1vUmB8Uf9DR6vHCEwe8aSU2LLyOc0vHwwmN9Gpz1Y other", hostKey, nil)
	_, err = h.svc.Exec(h.ctx, v.ID, []string{"true"})
	require.ErrorContains(t, err, "ssh ")

	_, err = h.svc.Stop(h.ctx, v.ID)
	require.NoError(t, err)
	_, err = h.svc.Exec(h.ctx, v.ID, []string{"true"})
	require.ErrorIs(t, err, apierr.ErrConflict, "not running")
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	dir := t.TempDir()
	_, err := vm.GenerateSSHKey(filepath.Join(dir, "key"), "test")
	require.NoError(t, err)
	signer, err := vm.LoadSigner(filepath.Join(dir, "key"))
	require.NoError(t, err)
	return signer
}

func TestOptionsDefaults(t *testing.T) {
	_, err := vm.New(vm.Options{})
	require.ErrorContains(t, err, "Attestor, Images, Networks, Notify, Runtime, StateDir, Storage, TPM")
}

// vsock CIDs are host-global: when QEMU reports the guest CID in use by a VM
// another vm-manager owns, the start is retried with the next free CID and
// the record keeps the one that worked.
func TestCreateRetriesWhenTheVsockCIDIsTaken(t *testing.T) {
	h := newHarness(t)
	var (
		first    uint32
		attempts atomic.Int32
	)
	h.rt.SetFailOn(func(spec qemu.Spec) error {
		attempts.Add(1)
		if first == 0 {
			first = spec.VsockCID
		}
		if spec.VsockCID == first {
			return errors.New("qemu-system-x86_64: -device vhost-vsock-pci,id=vsock0,guest-cid=" +
				strconv.FormatUint(uint64(spec.VsockCID), 10) + ": vhost-vsock: unable to set guest cid: Address already in use")
		}
		return nil
	})
	v := h.create("cid-taken")
	got := h.waitState(v.ID, vm.StateInstalling)
	assert.NotEqual(t, first, got.CID, "the record holds the CID that started")
	assert.Equal(t, first+1, got.CID, "the next free CID is tried")
	assert.Equal(t, int32(2), attempts.Load(), "exactly one retry")
	assert.Equal(t, 1, h.rt.Count(), "one instance running")
	assert.Equal(t, 1, h.tpm.Running(), "one swtpm for the VM")

	stored, err := h.svc.Get(v.ID)
	require.NoError(t, err)
	assert.Equal(t, got.CID, stored.CID)
}

// TestCreateKeepsTheImageCertificate: the VM keeps a copy of the image's
// signing certificate, and every QEMU start of it, installer and installed
// boot, asks the runtime to write it into the variable store as PK, KEK and
// db (qemu.Spec.UEFIDB): the firmware runs only what it signed, and the
// guest kernel trusts it for the image's verity signatures and IPE policy. A
// certificate that does not parse fails the create and leaves nothing
// behind.
func TestCreateKeepsTheImageCertificate(t *testing.T) {
	h := newHarness(t)
	img, err := h.imgs.Default()
	require.NoError(t, err)
	certPEM, err := os.ReadFile(img.Certificate)
	require.NoError(t, err)
	v := h.create("node1")
	assert.True(t, v.SecureBoot)
	require.NotEmpty(t, v.Paths.UEFIDB)
	assert.Equal(t, v.Paths.Dir, filepath.Dir(v.Paths.UEFIDB), "a copy in the VM's directory")
	kept, err := os.ReadFile(v.Paths.UEFIDB)
	require.NoError(t, err)
	assert.Equal(t, certPEM, kept)
	assert.Equal(t, v.Paths.UEFIDB, h.waitInstances(1).Spec().UEFIDB, "installer boot")
	assert.Equal(t, v.Paths.UEFIDB, h.install(v.ID).Spec().UEFIDB, "installed boot")

	// The catalog's file changing later does not change the VM's trust.
	require.NoError(t, os.WriteFile(img.Certificate, []byte("another image"), 0o600))
	kept, err = os.ReadFile(v.Paths.UEFIDB)
	require.NoError(t, err)
	assert.Equal(t, certPEM, kept)

	// A start after a restart of vm-manager enrolls the same copy.
	h.restart()
	got, err := h.svc.Get(v.ID)
	require.NoError(t, err)
	assert.Equal(t, v.Paths.UEFIDB, got.Paths.UEFIDB, "the record names the copy again after a restart")
	_, err = h.svc.Start(h.ctx, v.ID)
	require.NoError(t, err)
	assert.Equal(t, v.Paths.UEFIDB, h.waitInstances(3).Spec().UEFIDB, "a boot after the restart")

	_, err = h.svc.Create(h.ctx, h.spec("node2"))
	require.ErrorContains(t, err, "certificate")
	assert.Len(t, h.svc.List(), 1, "node2 left nothing behind")
}

// TestCreateNeedsAnImageSignedForSecureBoot: every VM boots with Secure
// Boot, so create_vm refuses an image without a certificate or without
// secure_boot in its policy, and a VM installed from such an image before
// does not start.
func TestCreateNeedsAnImageSignedForSecureBoot(t *testing.T) {
	for name, prepare := range map[string]func(dir string, img *images.Image){
		"no certificate": func(_ string, img *images.Image) { img.Certificate = "" },
		"not signed": func(_ string, img *images.Image) {
			img.Policy = json.RawMessage(strings.Replace(signedPolicy, `,"secure_boot":true`, "", 1))
		},
		"no policy": func(_ string, img *images.Image) { img.Policy = nil },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarnessWith(t, prepare)
			_, err := h.svc.Create(h.ctx, h.spec("node"))
			require.ErrorIs(t, err, apierr.ErrInvalid)
			assert.ErrorContains(t, err, "Secure Boot")
			assert.Empty(t, h.svc.List())
		})
	}

	t.Run("a VM installed from an image not signed for Secure Boot", func(t *testing.T) {
		h := newHarness(t)
		v := h.create("old")
		h.install(v.ID)
		_, err := h.svc.Stop(h.ctx, v.ID)
		require.NoError(t, err)
		record := filepath.Join(v.Paths.Dir, "vm.json")
		data, err := os.ReadFile(record) // #nosec G304 -- the test's VM record
		require.NoError(t, err)
		var raw map[string]any
		require.NoError(t, json.Unmarshal(data, &raw))
		delete(raw, "secureBoot")
		data, err = json.Marshal(raw)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(record, data, 0o600))
		h.restart()
		started := h.rt.Count()
		_, err = h.svc.Start(h.ctx, v.ID)
		require.ErrorIs(t, err, apierr.ErrInvalid)
		assert.ErrorContains(t, err, "not signed for Secure Boot")
		assert.Equal(t, started, h.rt.Count(), "no QEMU started")
	})
}

// TestGuestRebootStartsANewBoot: QEMU of the installed boot ends on the
// guest's reboot (-no-reboot, SHUTDOWN reason guest-reset); vm-manager
// starts the next boot as a new QEMU process, whose start writes the
// variable store again, and the VM goes through booting to ready. A
// power-off stays a stop.
func TestGuestRebootStartsANewBoot(t *testing.T) {
	h := newHarness(t)
	v := h.create("node1")
	b := h.install(v.ID)
	h.ready(v.ID, v.CID)

	b.Reboot()
	next := h.waitInstances(3)
	assert.Equal(t, qemu.PhaseBoot, next.Spec().Phase)
	assert.True(t, next.Spec().NoReboot)
	assert.Empty(t, next.Spec().KernelCmdlineExtra, "ignition.firstboot only on the first boot")
	got := h.waitState(v.ID, vm.StateBooting)
	assert.Nil(t, got.ReadyAt)
	assert.Empty(t, got.LastError)
	got = h.ready(v.ID, v.CID)
	assert.NotNil(t, got.ReadyAt)

	next.Exit(0)
	got = h.waitState(v.ID, vm.StateStopped)
	assert.Equal(t, "guest shut down", got.LastError)
	assert.Equal(t, 3, h.rt.Count(), "a power-off starts nothing")
}
