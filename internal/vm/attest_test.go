package vm_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/apierr"
	"github.com/giantswarm/vm-manager/internal/attest"
	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/imds/imdstest"
	"github.com/giantswarm/vm-manager/internal/layercert/layercerttest"
	"github.com/giantswarm/vm-manager/internal/vm"
	"github.com/giantswarm/vm-manager/internal/vm/vmtest"
)

// detailedAttestor is what attest.Verifier looks like to the VM service: an
// Attestor that also keeps a Result per stage and forgets VMs.
type detailedAttestor struct {
	imdstest.Attestor
	results map[string]attest.Result
	forgot  []string
	pins    map[string]string
}

func (a *detailedAttestor) Pin(vmID, ak string) {
	if a.pins == nil {
		a.pins = map[string]string{}
	}
	a.pins[vmID] = ak
}

func (a *detailedAttestor) Result(vmID string, stage imds.Stage) (attest.Result, bool) {
	r, ok := a.results[vmID+"/"+string(stage)]
	return r, ok
}

func (a *detailedAttestor) Forget(vmID string) { a.forgot = append(a.forgot, vmID) }

// restart closes the service and starts a new one on the same state dir,
// as a new process would: the network manager comes back fresh.
func (h *harness) restart() {
	h.t.Helper()
	require.NoError(h.t, h.svc.Close(h.ctx))
	h.nets = vmtest.NewNetworks(h.ev)
	h.start()
}

// restartWithPolicy restarts the service on a catalog whose image carries
// the given policy.json.
func (h *harness) restartWithPolicy(policy string) {
	h.t.Helper()
	img, err := h.imgs.Default()
	require.NoError(h.t, err)
	img.Policy = json.RawMessage(policy)
	h.imgs = vmtest.NewImages(h.imageDir, img)
	h.restart()
}

func TestPolicyFor(t *testing.T) {
	h := newHarness(t)
	v := h.create("plain")
	hexA, hexB := strings.Repeat("a", 64), strings.Repeat("b", 64)

	p, err := h.svc.PolicyFor(h.ctx, v.ID)
	require.NoError(t, err)
	assert.True(t, p.SecureBoot, "the harness image's policy")
	_, err = h.svc.PolicyFor(h.ctx, "nope")
	assert.ErrorIs(t, err, apierr.ErrNotFound)

	h.restartWithPolicy(`{"image_id":"giantswarm-vm-base","image_version":"0.1.0",
		"pcr11":{"enter-initrd":"` + hexA + `","enter-initrd:leave-initrd:sysinit:ready":"` + hexB + `"},
		"pcr13":{"1.32.0":"` + hexB + `"},
		"golden":{"sha256":{"4":"` + hexA + `"}}}`)
	p, err = h.svc.PolicyFor(h.ctx, v.ID)
	require.NoError(t, err)
	assert.Equal(t, hexA, p.PCR11[attest.PhaseInitrd])
	assert.Equal(t, hexB, p.PCR11[attest.PhaseReady])
	assert.Equal(t, map[int]string{4: hexA}, p.Golden[attest.Bank])
	assert.Equal(t, map[string]string{"1.32.0": hexB}, p.PCR13)
	assert.Equal(t, "1.32.0", v.KubernetesVersion, "the harness image's highest version")
	assert.Equal(t, v.KubernetesVersion, p.KubernetesVersion, "the VM's version selects the pcr13 entry")

	h.restartWithPolicy(`{"pcr11":{"enter-initrd":"` + hexA + `"}}`)
	_, err = h.svc.PolicyFor(h.ctx, v.ID)
	assert.ErrorIs(t, err, attest.ErrNoPolicy, "an invalid policy is no policy")
	assert.ErrorContains(t, err, "lacks phase")
}

func TestPolicyForKernelCmdlineExtra(t *testing.T) {
	h := newHarness(t)
	hexA := strings.Repeat("a", 64)
	h.restartWithPolicy(`{"pcr11":{"enter-initrd":"` + hexA + `","enter-initrd:leave-initrd:sysinit:ready":"` + hexA + `"},"secure_boot":true}`)
	v := h.create("cmdline")
	extra := func() string {
		t.Helper()
		p, err := h.svc.PolicyFor(h.ctx, v.ID)
		require.NoError(t, err)
		return p.KernelCmdlineExtra
	}
	h.waitState(v.ID, vm.StateInstalling)
	assert.Empty(t, extra(), "the installer boot passes none")
	b := h.install(v.ID)
	assert.Equal(t, "ignition.firstboot", b.Spec().KernelCmdlineExtra)
	assert.Equal(t, "ignition.firstboot", extra(), "what the first installed boot passed")
	v = h.ready(v.ID, v.CID)
	assert.True(t, v.Booted)
	assert.Equal(t, "ignition.firstboot", extra(), "a quote after READY=1 is still one of the first boot")
	assert.Equal(t, "ignition.firstboot", v.KernelCmdlineExtra, "get_vm shows it")

	h.restart()
	assert.Equal(t, "ignition.firstboot", extra(), "kept with the record across a restart of vm-manager")

	// The harness's runtime does not reattach, so the VM is stopped now.
	_, err := h.svc.Start(h.ctx, v.ID)
	require.NoError(t, err)
	assert.Empty(t, extra(), "every later boot passes none")
}

func TestQuoteDetailsRecordedAndForgotten(t *testing.T) {
	h := newHarness(t)
	att := &detailedAttestor{results: map[string]attest.Result{}}
	h.attestor = att
	h.restart()

	v, err := h.svc.Create(h.ctx, h.spec("detailed"))
	require.NoError(t, err)
	h.install(v.ID)

	a := h.svc.IMDSDeps(testNetwork).Attestor
	nonce, err := imdstest.Nonce(h.ctx, a, v.ID)
	require.NoError(t, err)
	att.results[v.ID+"/initrd"] = attest.Result{Verified: true, AKFingerprint: "ak-fp", PCRs: map[int]string{11: "ff", 0: "00"}}
	res, err := a.SubmitQuote(h.ctx, v.ID, imds.QuoteRequest{Stage: imds.StageInitrd, Nonce: nonce, AKPub: imdstest.AKPub})
	require.NoError(t, err)
	require.True(t, res.Verified)

	check := func() {
		t.Helper()
		got, err := h.svc.Attestation(v.ID)
		require.NoError(t, err)
		require.NotNil(t, got.Initrd)
		assert.True(t, got.Initrd.Verified)
		assert.Equal(t, "ak-fp", got.Initrd.AKFingerprint)
		assert.Equal(t, map[int]string{11: "ff", 0: "00"}, got.Initrd.PCRs)
		assert.True(t, got.UserDataReleased)
		// A stage the attestor has no details for keeps the plain verdict.
		require.NotNil(t, got.Ready)
		assert.True(t, got.Ready.Verified)
		assert.Empty(t, got.Ready.AKFingerprint)
		assert.Nil(t, got.Ready.PCRs)
	}
	nonce, err = imdstest.Nonce(h.ctx, a, v.ID)
	require.NoError(t, err)
	_, err = a.SubmitQuote(h.ctx, v.ID, imds.QuoteRequest{Stage: imds.StageReady, Nonce: nonce, AKPub: imdstest.AKPub})
	require.NoError(t, err)
	check()

	assert.Empty(t, att.pins, "nothing to restore while the attestor holds the pin")

	// The details are persisted with the record and survive a restart; the
	// key the initrd quote was signed with is pinned again.
	h.restart()
	check()
	assert.Equal(t, map[string]string{v.ID: "ak-fp"}, att.pins)
	got, _ := h.svc.Attestation(v.ID)

	data, err := json.Marshal(got.Initrd)
	require.NoError(t, err)
	assert.JSONEq(t, `{"verified":true,"message":"nonce matched (test attestor)","at":"`+got.Initrd.At.Format("2006-01-02T15:04:05Z07:00")+`","akFingerprint":"ak-fp","pcrs":{"0":"00","11":"ff"}}`, string(data))

	require.NoError(t, h.svc.Delete(h.ctx, v.ID))
	assert.Equal(t, []string{v.ID}, att.forgot)
}

func TestLayerCertificatesServedAndRequired(t *testing.T) {
	h := newHarness(t)
	a, b := layercerttest.New(t, "a"), layercerttest.New(t, "b")
	s := h.spec("certs")
	s.LayerCertificates = []string{strings.ReplaceAll(b.PEM, "\n", "\r\n"), "\n" + a.PEM}
	v, err := h.svc.Create(h.ctx, s)
	require.NoError(t, err)
	assert.Equal(t, []string{b.PEM, a.PEM}, v.LayerCertificates, "canonical PEM in the caller's order")

	check := func() {
		t.Helper()
		got, err := h.svc.Get(v.ID)
		require.NoError(t, err)
		assert.Equal(t, []string{b.PEM, a.PEM}, got.LayerCertificates)
		inst, ok := h.lookup(netip.MustParseAddr(got.IP))
		require.True(t, ok)
		assert.Equal(t, []string{b.PEM, a.PEM}, inst.LayerCertificates, "served to the guest in order")
	}
	check()

	h.restartWithPolicy(`{"pcr11":{"enter-initrd":"` + strings.Repeat("a", 64) + `","enter-initrd:leave-initrd:sysinit:ready":"` + strings.Repeat("b", 64) + `"},"pcr15":"layer-certificates","secure_boot":true}`)
	check()
	p, err := h.svc.PolicyFor(h.ctx, v.ID)
	require.NoError(t, err)
	assert.True(t, p.MeasuresLayerCertificates(), "pcr15 comes from the image's policy.json")
	assert.Equal(t, []string{b.Digest, a.Digest}, p.LayerCertificates, "what pcr 15 must measure")

	plain := h.create("plain")
	p, err = h.svc.PolicyFor(h.ctx, plain.ID)
	require.NoError(t, err)
	assert.Empty(t, p.LayerCertificates, "none served, none measured")

	_, err = h.svc.Create(h.ctx, func() vm.Spec { s := h.spec("dup"); s.LayerCertificates = []string{a.PEM, a.PEM}; return s }())
	assert.ErrorIs(t, err, apierr.ErrInvalid)
	assert.ErrorContains(t, err, "repeats certificate 0")
}

func TestReadyQuoteRecordsLayerCertificates(t *testing.T) {
	h := newHarness(t)
	att := &detailedAttestor{results: map[string]attest.Result{}}
	h.attestor = att
	h.restart()
	v := h.create("ready")

	a := h.svc.IMDSDeps(testNetwork).Attestor
	nonce, err := imdstest.Nonce(h.ctx, a, v.ID)
	require.NoError(t, err)
	att.results[v.ID+"/ready"] = attest.Result{LayerCertificates: []string{"aa", "bb"}}
	_, err = a.SubmitQuote(h.ctx, v.ID, imds.QuoteRequest{Stage: imds.StageReady, Nonce: nonce, AKPub: imdstest.AKPub})
	require.NoError(t, err)

	got, err := h.svc.Attestation(v.ID)
	require.NoError(t, err)
	require.NotNil(t, got.Ready)
	assert.Equal(t, []string{"aa", "bb"}, got.Ready.LayerCertificates)
}

// TestEndorsementKeyReadBeforeTheGuest: the VM's record gets the
// endorsement key of its vTPM before the installer's QEMU starts, read once
// for the VM's life, and the verifier is handed it (EndorsementKey); a
// record from before gets it on its next start, before that start's QEMU,
// and a vTPM whose key cannot be read starts no QEMU.
func TestEndorsementKeyReadBeforeTheGuest(t *testing.T) {
	h := newHarness(t)
	v := h.create("ek")
	ek := vmtest.EK(v.Paths.TPMState)
	assert.Equal(t, ek, v.EndorsementKey)
	events := h.ev.List()
	read, start := slices.Index(events, "tpm.ek"), slices.Index(events, "tpm.start")
	require.GreaterOrEqual(t, read, 0)
	assert.Less(t, read, start, "the key is read before the first swtpm a guest talks to")
	got, err := h.svc.EndorsementKey(h.ctx, v.ID)
	require.NoError(t, err)
	assert.Equal(t, ek, got)

	h.install(v.ID)
	h.ready(v.ID, v.CID)
	assert.Equal(t, 1, h.tpm.EKReads(v.Paths.TPMState), "read once: the install and the boot keep it")

	_, err = h.svc.EndorsementKey(h.ctx, "unknown")
	require.ErrorIs(t, err, apierr.ErrNotFound)

	t.Run("a record from before", func(t *testing.T) {
		_, err := h.svc.Stop(h.ctx, v.ID)
		require.NoError(t, err)
		h.waitState(v.ID, vm.StateStopped)
		record := filepath.Join(v.Paths.Dir, "vm.json")
		data, err := os.ReadFile(record) // #nosec G304 -- the test's VM record
		require.NoError(t, err)
		var raw map[string]any
		require.NoError(t, json.Unmarshal(data, &raw))
		delete(raw, "endorsementKey")
		data, err = json.Marshal(raw)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(record, data, 0o600))
		h.restart()
		_, err = h.svc.EndorsementKey(h.ctx, v.ID)
		require.ErrorContains(t, err, "no endorsement key on record", "nothing to certify a key against: the challenge fails")

		h.tpm.EKErr = errors.New("swtpm: no state")
		started := h.rt.Count()
		_, err = h.svc.Start(h.ctx, v.ID)
		require.ErrorContains(t, err, "read the vtpm's endorsement key: swtpm: no state")
		assert.Equal(t, started, h.rt.Count(), "no QEMU started")

		h.tpm.EKErr = nil
		_, err = h.svc.Start(h.ctx, v.ID)
		require.NoError(t, err)
		got, err := h.svc.EndorsementKey(h.ctx, v.ID)
		require.NoError(t, err)
		assert.Equal(t, ek, got, "the next start reads it")
		assert.Equal(t, 2, h.tpm.EKReads(v.Paths.TPMState))
	})
}

// TestBootConfigRecorded: the boot configuration of a VM's first verified
// initrd quote is kept in its record, survives a restart and is the policy
// every later quote is judged against; a later boot's does not replace it,
// nor does a quote that failed.
func TestBootConfigRecorded(t *testing.T) {
	h := newHarness(t)
	att := &detailedAttestor{results: map[string]attest.Result{}}
	h.attestor = att
	h.restart()
	v := h.create("bootconfig")
	h.install(v.ID)
	first := []string{"BootOrder=00", "Boot0001=01", "loader.conf=02"}

	att.Reject = "golden mismatch"
	att.results[v.ID+"/initrd"] = attest.Result{BootConfig: []string{"BootOrder=ff"}}
	h.quote(v.ID, imds.StageInitrd)
	v = h.waitState(v.ID, vm.StateFailed)
	assert.Empty(t, v.BootConfig, "a rejected quote records nothing")

	att.Reject = ""
	_, err := h.svc.Start(h.ctx, v.ID)
	require.NoError(t, err)
	att.results[v.ID+"/initrd"] = attest.Result{Verified: true, BootConfig: first}
	att.results[v.ID+"/ready"] = attest.Result{Verified: true, BootConfig: first}
	v = h.ready(v.ID, v.CID)
	assert.Equal(t, first, v.BootConfig)
	a, err := h.svc.Attestation(v.ID)
	require.NoError(t, err)
	assert.Equal(t, first, a.Initrd.BootConfig, "get_vm_attestation shows what each quote measured")

	att.results[v.ID+"/initrd"] = attest.Result{Verified: true, BootConfig: []string{"BootOrder=ff"}}
	_, err = h.svc.Stop(h.ctx, v.ID)
	require.NoError(t, err)
	h.waitState(v.ID, vm.StateStopped)
	_, err = h.svc.Start(h.ctx, v.ID)
	require.NoError(t, err)
	h.waitState(v.ID, vm.StateBooting)
	h.quote(v.ID, imds.StageInitrd)
	got, err := h.svc.Get(v.ID)
	require.NoError(t, err)
	assert.Equal(t, first, got.BootConfig, "a later boot does not replace the first verified boot's")

	h.restart()
	got, err = h.svc.Get(v.ID)
	require.NoError(t, err)
	assert.Equal(t, first, got.BootConfig, "kept in the record")
	h.restartWithPolicy(`{"image_id":"giantswarm-vm-base","image_version":"0.1.0","pcr11":{"enter-initrd":"` + strings.Repeat("a", 64) + `","enter-initrd:leave-initrd:sysinit:ready":"` + strings.Repeat("b", 64) + `"},"secure_boot":true}`)
	p, err := h.svc.PolicyFor(h.ctx, v.ID)
	require.NoError(t, err)
	assert.Equal(t, first, p.BootConfig, "what pcrs 1 and 5 must measure")
}
