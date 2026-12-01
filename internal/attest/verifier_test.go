package attest_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/agent/quote"
	"github.com/giantswarm/vm-manager/internal/apierr"
	"github.com/giantswarm/vm-manager/internal/attest"
	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/layercert"
	"github.com/giantswarm/vm-manager/internal/tpmquote"
	"github.com/giantswarm/vm-manager/internal/tpmquote/quotetest"
)

const vmID = "vm-1"

// env is a simulated guest booted to the initrd stage next to a verifier
// whose policy was computed for exactly that guest: PCR 11 values predicted
// in software for both phase paths, golden values read from the TPM.
type env struct {
	t      *testing.T
	ctx    context.Context
	sim    *quotetest.Sim
	ak     *quotetest.AK
	policy attest.Policy
	// policyErr, when set, is what the provider returns instead.
	policyErr error
	// ek is the endorsement key the verifier is handed for the VM: the
	// simulator's (quotetest.Sim.EK) unless a test swaps it; ekErr, when
	// set, is what the provider returns instead.
	ek    []byte
	ekErr error
	now   time.Time
	v     *attest.Verifier
	// records is systemd's userspace measurement log, one record per
	// element, posted with every quote.
	records [][]byte
	// firmware is the firmware event log's events of PCR 12, posted with
	// every quote after boot (logFirmware).
	firmware []tpmquote.Event
	// boot is the firmware event log's events of PCRs 1 and 5, the boot
	// configuration of an installed VM of the image
	// (quotetest.BootConfig), extended when the env is made.
	boot []tpmquote.Event
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvBooted(t, quotetest.BootConfig("giantswarm-vm-base_0.1.0"))
}

// newEnvBooted is newEnv for a VM whose firmware measured boot into PCRs 1
// and 5.
func newEnvBooted(t *testing.T, boot []tpmquote.Event) *env {
	t.Helper()
	e := &env{t: t, ctx: context.Background(), sim: quotetest.Open(t), now: time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)}
	e.ak = e.sim.NewAK(tpmquote.AKTemplate)
	e.boot = boot
	for _, ev := range e.boot {
		e.sim.ExtendDigest(ev.PCR, ev.Digests[tpm2.TPMAlgSHA256])
	}
	e.sim.Extend(0, "firmware")
	e.sim.Extend(4, "systemd-boot")
	e.sim.Extend(7, "secure boot db")
	e.sim.Extend(11, "uki")
	e.sim.Extend(11, "enter-initrd")
	values := e.sim.ReadPCRs(attest.RequiredPCRs(imds.StageInitrd)...)

	ready := values[11]
	for _, phase := range []string{"leave-initrd", "sysinit", "ready"} {
		ready = quotetest.Extended(ready, phase)
	}
	e.policy = attest.Policy{
		ImageID:      "giantswarm-vm-base",
		ImageVersion: "0.1.0",
		PCR11:        map[string]string{attest.PhaseInitrd: hex.EncodeToString(values[11]), attest.PhaseReady: hex.EncodeToString(ready)},
		PCR15:        attest.PCR15LayerCertificates,
		Golden:       map[string]map[int]string{attest.Bank: {}},
	}
	for i := 0; i <= 7; i++ {
		e.policy.Golden[attest.Bank][i] = hex.EncodeToString(values[i])
	}
	require.NoError(t, e.policy.Validate())
	e.ek = e.sim.EK()
	e.newVerifier(nil)
	return e
}

// endorsementKeys hands the verifier e.ek.
func (e *env) endorsementKeys() attest.EndorsementKeyProvider {
	return attest.EndorsementKeyFunc(func(_ context.Context, id string) ([]byte, error) {
		require.Equal(e.t, vmID, id)
		return e.ek, e.ekErr
	})
}

// newVerifier replaces the verifier; firmware is the build it is told VMs
// boot with.
func (e *env) newVerifier(firmware *attest.Firmware) {
	e.t.Helper()
	var err error
	e.v, err = attest.New(attest.Options{
		Policies: attest.PolicyProviderFunc(func(_ context.Context, id string) (attest.Policy, error) {
			require.Equal(e.t, vmID, id)
			if e.policyErr != nil {
				return attest.Policy{}, e.policyErr
			}
			return e.policy, nil
		}),
		EndorsementKeys: e.endorsementKeys(),
		Firmware:        firmware,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:             func() time.Time { return e.now },
	})
	require.NoError(e.t, err)
}

// newRecorder replaces the verifier with the Recorder of a reference boot;
// e.v is its Verifier.
func (e *env) newRecorder() {
	e.t.Helper()
	r, err := attest.NewRecorder(attest.Options{
		Policies:        attest.PolicyProviderFunc(func(_ context.Context, _ string) (attest.Policy, error) { return e.policy, nil }),
		EndorsementKeys: e.endorsementKeys(),
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:             func() time.Time { return e.now },
	})
	require.NoError(e.t, err)
	e.v = r.Verifier
}

// toReady moves the guest on: the remaining phases into PCR 11, the
// initrd's os-separator into PCR 13, as a VM without Kubernetes.
func (e *env) toReady() {
	for _, phase := range []string{"leave-initrd", "sysinit", "ready"} {
		e.sim.Extend(11, phase)
	}
	e.sim.Extend(13, attest.OSSeparator)
}

// nonce asks the verifier for a challenge for ak and recovers its nonce
// with the simulator's EK, as the guest's TPM does.
func (e *env) nonce(ak *quotetest.AK) string {
	e.t.Helper()
	ch, err := e.v.Challenge(e.ctx, vmID, ak.PubBytes)
	require.NoError(e.t, err)
	raw, err := e.sim.Activate(ak, ch.CredentialBlob, ch.EncryptedSecret)
	require.NoError(e.t, err)
	return hex.EncodeToString(raw)
}

// request builds what the agent posts: the nonce of a challenge for ak, a
// quote over the stage's PCRs (by default those the agent quotes,
// quote.Selection) with ak and the PCR values read from the TPM.
func (e *env) request(ak *quotetest.AK, stage imds.Stage, pcrs ...int) imds.QuoteRequest {
	e.t.Helper()
	return e.requestOver(e.nonce(ak), ak, stage, pcrs...)
}

// requestOver is request over a given nonce.
func (e *env) requestOver(nonce string, ak *quotetest.AK, stage imds.Stage, pcrs ...int) imds.QuoteRequest {
	e.t.Helper()
	if len(pcrs) == 0 {
		sel, err := quote.Selection(stage)
		require.NoError(e.t, err)
		for _, i := range sel {
			pcrs = append(pcrs, int(i)) // #nosec G115 -- PCR indexes are small.
		}
	}
	raw, err := hex.DecodeString(nonce)
	require.NoError(e.t, err)
	quote, sig := e.sim.Quote(ak, raw, pcrs...)
	bank := map[string]string{}
	for i, v := range e.sim.ReadPCRs(pcrs...) {
		bank[fmt.Sprint(i)] = hex.EncodeToString(v)
	}
	req := imds.QuoteRequest{Stage: stage, Nonce: nonce, AKPub: ak.PubBytes, Quote: quote, Signature: sig,
		PCRs: map[string]map[string]string{attest.Bank: bank}, UserspaceLog: bytes.Join(e.records, nil)}
	req.EventLog = quotetest.EncodeEventLog(append(append([]tpmquote.Event(nil), e.boot...), e.firmware...)...)
	return req
}

// measure extends PCR 15 with each word the way systemd-pcrextend does and
// logs it like systemd.
func (e *env) measure(words ...string) {
	for _, w := range words {
		e.sim.Extend(attest.PCRSystemIdentity, w)
		e.records = append(e.records, logRecord(w, w))
	}
}

// logRecord is a record of systemd's userspace measurement log claiming
// word, with the sha256 digest of extended.
func logRecord(word, extended string) []byte {
	return rawRecord("systemd", fmt.Sprintf(`{"string":%q,"eventType":"phase"}`, word), extended)
}

// rawRecord is a PCR 15 record of the userspace log with the given content
// type and content (JSON), with the sha256 digest of extended.
func rawRecord(contentType, content, extended string) []byte {
	sum := sha256.Sum256([]byte(extended))
	return fmt.Appendf(nil, "\x1e{\"pcr\":%d,\"digests\":[{\"hashAlg\":\"sha256\",\"digest\":%q}],\"content_type\":%q,\"content\":%s}\n",
		attest.PCRSystemIdentity, hex.EncodeToString(sum[:]), contentType, content)
}

func (e *env) submit(req imds.QuoteRequest) imds.QuoteResult {
	e.t.Helper()
	res, err := e.v.SubmitQuote(e.ctx, vmID, req)
	require.NoError(e.t, err)
	return res
}

func TestVerifierAcceptsInitrdAndReady(t *testing.T) {
	e := newEnv(t)

	res := e.submit(e.request(e.ak, imds.StageInitrd))
	assert.True(t, res.Verified, res.Message)
	assert.Contains(t, res.Message, "verified: ak "+tpmquote.Fingerprint(&e.ak.Public)[:16]+" certified against the vm's ek, ")
	assert.Contains(t, res.Message, "phase enter-initrd")

	r, ok := e.v.Result(vmID, imds.StageInitrd)
	require.True(t, ok)
	assert.True(t, r.Verified)
	assert.Equal(t, tpmquote.Fingerprint(&e.ak.Public), r.AKFingerprint)
	assert.Len(t, r.PCRs, 11)
	assert.Equal(t, e.policy.PCR11[attest.PhaseInitrd], r.PCRs[11])
	assert.Equal(t, e.now, r.At)

	// Ready: a VM without Kubernetes has the os-separator alone in PCR 13,
	// computed from the policy, never golden.
	e.toReady()
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.True(t, res.Verified, res.Message)
	assert.Contains(t, res.Message, ", pcr 13 no Kubernetes")
	r, ok = e.v.Result(vmID, imds.StageReady)
	require.True(t, ok)
	assert.Equal(t, attest.SysextPCR(), r.PCRs[13])
	assert.Len(t, r.PCRs, 12)
	assert.Empty(t, r.LayerCertificates, "none served, none measured")
	assert.Equal(t, e.policy.PCR11[attest.PhaseReady], r.PCRs[11], "software-predicted phase path matches the TPM")
	// A golden 13 an older recording kept is ignored.
	e.policy.Golden[attest.Bank][13] = e.policy.Golden[attest.Bank][0]
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.True(t, res.Verified, res.Message)
	delete(e.policy.Golden[attest.Bank], 13)

	// A pcr13 entry for the VM's Kubernetes version is compared; a version
	// without an entry is rejected.
	e.policy.PCR13 = map[string]string{"1.36.4": r.PCRs[13]}
	e.policy.KubernetesVersion = "1.36.4"
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.True(t, res.Verified, res.Message)
	assert.Contains(t, res.Message, ", pcr 13 kubernetes 1.36.4")
	e.policy.PCR13["1.36.4"] = e.policy.Golden[attest.Bank][0]
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.False(t, res.Verified)
	assert.Contains(t, res.Message, "golden mismatch: pcr 13 expected "+e.policy.Golden[attest.Bank][0]+" for kubernetes 1.36.4, got "+r.PCRs[13])
	e.policy.KubernetesVersion = "1.35.0"
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.False(t, res.Verified)
	assert.Equal(t, "no pcr 13 value for kubernetes 1.35.0 in the image policy: its sysexts entries lack them", res.Message)

	// Without Kubernetes, anything but the os-separator alone is rejected.
	e.policy.PCR13, e.policy.KubernetesVersion = nil, ""
	e.sim.Extend(13, "an extension nobody asked for")
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.False(t, res.Verified)
	assert.Contains(t, res.Message, "golden mismatch: pcr 13 expected "+attest.SysextPCR()+" for no Kubernetes")

	results := e.v.Results(vmID)
	assert.Len(t, results, 2)
	assert.True(t, results[imds.StageInitrd].Verified)
	assert.False(t, results[imds.StageReady].Verified)

	// The wire shape of a result, what get_vm_attestation carries.
	data, err := json.Marshal(results[imds.StageInitrd])
	require.NoError(t, err)
	var shape map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &shape))
	for _, key := range []string{"verified", "message", "at", "akFingerprint", "pcrs"} {
		assert.Contains(t, shape, key)
	}
	var pcrs map[string]string
	require.NoError(t, json.Unmarshal(shape["pcrs"], &pcrs))
	assert.Len(t, pcrs["11"], 64)
	readyGolden := attest.GoldenFromPCRs(r.PCRs)
	assert.Len(t, readyGolden, 6, "pcrs 0, 2-4, 6 and 7")
	assert.Equal(t, attest.GoldenFromPCRs(results[imds.StageInitrd].PCRs), readyGolden, "the golden firmware pcrs do not move between the stages")
}

func TestVerifierRejectsPolicyMismatch(t *testing.T) {
	t.Run("pcr 11", func(t *testing.T) {
		e := newEnv(t)
		want := e.policy.PCR11[attest.PhaseReady]
		e.policy.PCR11[attest.PhaseInitrd] = want
		res := e.submit(e.request(e.ak, imds.StageInitrd))
		assert.False(t, res.Verified)
		assert.Contains(t, res.Message, "pcr 11 mismatch for phase enter-initrd: expected "+want+", got ")
	})

	t.Run("golden", func(t *testing.T) {
		e := newEnv(t)
		e.policy.Golden[attest.Bank][4] = e.policy.Golden[attest.Bank][1]
		res := e.submit(e.request(e.ak, imds.StageInitrd))
		assert.False(t, res.Verified)
		assert.Contains(t, res.Message, "golden mismatch: pcr 4 expected "+e.policy.Golden[attest.Bank][1]+", got ")
		assert.NotContains(t, res.Message, "pcr 5")
	})

	t.Run("golden firmware", func(t *testing.T) {
		recorded := &attest.Firmware{SHA256: strings.Repeat("ab", 32), Package: "ovmf-generic", Version: "2025.11-3ubuntu7"}
		other := &attest.Firmware{SHA256: strings.Repeat("cd", 32), Package: "ovmf-generic", Version: "2025.11-3ubuntu7.2"}
		for _, tt := range []struct {
			name     string
			recorded *attest.Firmware
			booted   *attest.Firmware
			pcr      int
			want     string
		}{
			{name: "recorded for another build", recorded: recorded, booted: other, pcr: 0,
				want: "; the golden values were recorded for firmware ovmf-generic 2025.11-3ubuntu7 (sha256 abababababababab), this server boots ovmf-generic 2025.11-3ubuntu7.2 (sha256 cdcdcdcdcdcdcdcd): record them again for this firmware"},
			{name: "same build", recorded: recorded, booted: &attest.Firmware{SHA256: strings.ToUpper(recorded.SHA256)}, pcr: 7,
				want: "; the firmware is the build the golden values were recorded for (sha256 ABABABABABABABAB)"},
			{name: "values older than the firmware record", booted: other, pcr: 0},
			{name: "booted build unknown", recorded: recorded, pcr: 0},
		} {
			t.Run(tt.name, func(t *testing.T) {
				e := newEnv(t)
				e.policy.GoldenFirmware = tt.recorded
				e.newVerifier(tt.booted)
				e.policy.Golden[attest.Bank][tt.pcr] = e.policy.Golden[attest.Bank][1]
				res := e.submit(e.request(e.ak, imds.StageInitrd))
				assert.False(t, res.Verified)
				prefix := fmt.Sprintf("golden mismatch: pcr %d expected %s, got ", tt.pcr, e.policy.Golden[attest.Bank][1])
				require.True(t, strings.HasPrefix(res.Message, prefix), res.Message)
				assert.Equal(t, tt.want, res.Message[len(prefix)+64:])
			})
		}

		// A PCR 13 mismatch alone says nothing about the firmware.
		e := newEnv(t)
		e.policy.GoldenFirmware = recorded
		e.newVerifier(other)
		require.True(t, e.submit(e.request(e.ak, imds.StageInitrd)).Verified)
		e.toReady()
		e.sim.Extend(13, "an extension nobody asked for")
		res := e.submit(e.request(e.ak, imds.StageReady))
		assert.False(t, res.Verified)
		assert.Contains(t, res.Message, "golden mismatch: pcr 13 expected ")
		assert.NotContains(t, res.Message, "firmware")
	})

	t.Run("golden missing", func(t *testing.T) {
		e := newEnv(t)
		delete(e.policy.Golden[attest.Bank], 0)
		delete(e.policy.Golden[attest.Bank], 7)
		res := e.submit(e.request(e.ak, imds.StageInitrd))
		assert.False(t, res.Verified)
		assert.Contains(t, res.Message, "no golden value for pcr 0,7 in the image policy")
		assert.Contains(t, res.Message, "the build and release pipeline records them (vm-manager image golden)")
		r, _ := e.v.Result(vmID, imds.StageInitrd)
		assert.Len(t, r.PCRs, 11, "observed values are kept even on rejection")
	})

	t.Run("no policy", func(t *testing.T) {
		e := newEnv(t)
		e.policyErr = fmt.Errorf("%w: image x has no policy.json", attest.ErrNoPolicy)
		res := e.submit(e.request(e.ak, imds.StageInitrd))
		assert.False(t, res.Verified)
		assert.Equal(t, "no attestation policy: image x has no policy.json", res.Message)

		e.policyErr = errors.New("catalog offline")
		_, err := e.v.SubmitQuote(e.ctx, vmID, e.request(e.ak, imds.StageInitrd))
		assert.ErrorContains(t, err, "catalog offline")
	})
}

func TestRecorder(t *testing.T) {
	e := newEnv(t)
	golden := e.policy.Golden[attest.Bank]
	e.policy.Golden = nil
	e.newRecorder()

	res := e.submit(e.request(e.ak, imds.StageInitrd))
	assert.True(t, res.Verified, res.Message)
	assert.Contains(t, res.Message, "recorded: ak ")
	e.toReady()
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.True(t, res.Verified, res.Message)
	r, _ := e.v.Result(vmID, imds.StageReady)
	recorded := attest.GoldenFromPCRs(r.PCRs)
	assert.Len(t, recorded, len(attest.GoldenIndexes), "everything image golden needs")
	for _, i := range attest.GoldenIndexes {
		assert.Equal(t, golden[i], recorded[i], "pcr %d", i)
	}

}

// TestRecorderChecksPCR11 and TestRecorderPinsTheKey: the reference boot is
// checked as every boot is, but for its golden values. (One simulator per
// test: it is a process-wide singleton.)
// TestVerifierResetNonces: a nonce issued before the VM's boot started is
// unknown after it, the quote over it rejected.
func TestVerifierResetNonces(t *testing.T) {
	e := newEnv(t)
	kept := e.request(e.ak, imds.StageInitrd)
	e.v.ResetNonces(vmID)
	res := e.submit(kept)
	assert.False(t, res.Verified)
	assert.Equal(t, "unknown or expired nonce", res.Message)
	assert.True(t, e.submit(e.request(e.ak, imds.StageInitrd)).Verified, "a nonce of the new boot")
}

func TestRecorderChecksPCR11(t *testing.T) {
	e := newEnv(t)
	e.policy.Golden = nil
	e.policy.PCR11[attest.PhaseInitrd] = strings.Repeat("0", 64)
	e.newRecorder()
	res := e.submit(e.request(e.ak, imds.StageInitrd))
	assert.False(t, res.Verified)
	assert.Contains(t, res.Message, "pcr 11 mismatch for phase enter-initrd")
}

// TestVerifierPin: a key restored from the VM's record after a restart of
// vm-manager is the pin its next quotes must match, the ready quote of a
// boot that straddles the restart included.
func TestVerifierPin(t *testing.T) {
	e := newEnv(t)
	other := e.sim.NewAK(tpmquote.AKTemplate)
	e.v.Pin(vmID, tpmquote.Fingerprint(&e.ak.Public))
	e.v.Pin(vmID, tpmquote.Fingerprint(&other.Public))
	e.toReady()
	res := e.submit(e.request(e.ak, imds.StageReady))
	assert.True(t, res.Verified, res.Message)
	res = e.submit(e.request(other, imds.StageReady))
	assert.False(t, res.Verified, "the first pin stands")
	assert.Contains(t, res.Message, "not the key enrolled")
}

func TestRecorderPinsTheKey(t *testing.T) {
	e := newEnv(t)
	e.newRecorder()
	require.True(t, e.submit(e.request(e.ak, imds.StageInitrd)).Verified)
	res := e.submit(e.request(e.sim.NewAK(tpmquote.AKTemplate), imds.StageInitrd))
	assert.False(t, res.Verified)
	assert.Contains(t, res.Message, "not the key enrolled")
}

func TestVerifierPinsAK(t *testing.T) {
	e := newEnv(t)
	other := e.sim.NewAK(tpmquote.AKTemplate)
	fp, otherFP := tpmquote.Fingerprint(&e.ak.Public), tpmquote.Fingerprint(&other.Public)
	require.NotEqual(t, fp, otherFP)

	// The guest is up, without Kubernetes (the os-separator alone in PCR
	// 13, which an initrd may hold too); this test is about keys, so let
	// both stages accept the ready phase path in PCR 11.
	for _, phase := range []string{"leave-initrd", "sysinit", "ready"} {
		e.sim.Extend(11, phase)
	}
	e.policy.PCR11[attest.PhaseInitrd] = e.policy.PCR11[attest.PhaseReady]
	e.sim.Extend(13, attest.OSSeparator)

	// Ready before any initrd quote: nothing is pinned yet, so nothing is trusted.
	res := e.submit(e.request(e.ak, imds.StageReady))
	assert.False(t, res.Verified)
	assert.Equal(t, "no ak enrolled for this vm: an initrd-stage quote must verify first", res.Message)

	// A failed initrd quote does not enroll its key.
	golden := e.policy.Golden[attest.Bank]
	golden[0], golden[1] = golden[1], golden[0]
	res = e.submit(e.request(other, imds.StageInitrd))
	assert.False(t, res.Verified)
	assert.Contains(t, res.Message, "golden mismatch")
	golden[0], golden[1] = golden[1], golden[0]
	res = e.submit(e.request(other, imds.StageReady))
	assert.Contains(t, res.Message, "no ak enrolled")

	// The first verified initrd quote enrolls; from then on only that key.
	res = e.submit(e.request(e.ak, imds.StageInitrd))
	assert.True(t, res.Verified, res.Message)
	res = e.submit(e.request(other, imds.StageInitrd))
	assert.False(t, res.Verified)
	assert.Equal(t, fmt.Sprintf("ak %s is not the key enrolled for this vm (%s)", otherFP[:16], fp[:16]), res.Message)
	res = e.submit(e.request(other, imds.StageReady))
	assert.False(t, res.Verified)
	assert.Contains(t, res.Message, "not the key enrolled")
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.True(t, res.Verified, res.Message)
	r, _ := e.v.Result(vmID, imds.StageInitrd)
	assert.False(t, r.Verified, "the last initrd verdict is the impostor's rejection")
	assert.Equal(t, otherFP, r.AKFingerprint)

	// Forget clears the pin; the VM is a stranger again.
	e.v.Forget(vmID)
	assert.Nil(t, e.v.Results(vmID))
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.Contains(t, res.Message, "no ak enrolled")
}

func TestVerifierRejectsBadQuotes(t *testing.T) {
	e := newEnv(t)

	t.Run("nonce replay and binding", func(t *testing.T) {
		req := e.request(e.ak, imds.StageInitrd)
		assert.True(t, e.submit(req).Verified)
		res := e.submit(req)
		assert.False(t, res.Verified)
		assert.Equal(t, "unknown or expired nonce", res.Message)

		req = e.request(e.ak, imds.StageInitrd)
		res, err := e.v.SubmitQuote(e.ctx, "vm-2", req)
		require.NoError(t, err)
		assert.Equal(t, "unknown or expired nonce", res.Message, "nonce is bound to the VM")

		req = e.request(e.ak, imds.StageInitrd)
		e.now = e.now.Add(imds.NonceTTL + time.Second)
		assert.Equal(t, "unknown or expired nonce", e.submit(req).Message)
	})

	t.Run("nonce not in quote", func(t *testing.T) {
		req := e.request(e.ak, imds.StageInitrd)
		other := e.request(e.ak, imds.StageInitrd)
		req.Quote, req.Signature = other.Quote, other.Signature
		res := e.submit(req)
		assert.False(t, res.Verified)
		assert.Equal(t, "nonce: quote qualifying data does not match the nonce", res.Message)
	})

	t.Run("pcr value tampered", func(t *testing.T) {
		req := e.request(e.ak, imds.StageInitrd)
		req.PCRs[attest.Bank]["4"] = req.PCRs[attest.Bank]["0"]
		res := e.submit(req)
		assert.Contains(t, res.Message, "pcr digest: pcr digest mismatch")
	})

	t.Run("pcr value missing", func(t *testing.T) {
		req := e.request(e.ak, imds.StageInitrd)
		delete(req.PCRs[attest.Bank], "11")
		assert.Equal(t, "pcrs.sha256 lacks index 11 which the quote covers", e.submit(req).Message)
		req = e.request(e.ak, imds.StageInitrd)
		req.PCRs = map[string]map[string]string{"sha1": {}}
		assert.Contains(t, e.submit(req).Message, "pcrs.sha256 lacks index 0")
	})

	t.Run("coverage", func(t *testing.T) {
		req := e.request(e.ak, imds.StageInitrd, 0, 1, 2, 3, 4, 5, 6, 7)
		assert.Equal(t, "quote covers pcrs 0,1,2,3,4,5,6,7 but stage initrd also needs 11,12,13", e.submit(req).Message)
		req = e.request(e.ak, imds.StageInitrd, 0, 1, 2, 3, 4, 5, 6, 7, 11)
		assert.Equal(t, "quote covers pcrs 0,1,2,3,4,5,6,7,11 but stage initrd also needs 12,13 (the image's vm-agent predates this attestation of pcr 12 and 13, boot a guest image of this release)", e.submit(req).Message, "an agent of 0.29.6 or earlier")
		req = e.request(e.ak, imds.StageInitrd, 0, 1, 2, 3, 4, 5, 6, 7, 11, 12)
		assert.Equal(t, "quote covers pcrs 0,1,2,3,4,5,6,7,11,12 but stage initrd also needs 13 (the image's vm-agent predates this attestation of pcr 12 and 13, boot a guest image of this release)", e.submit(req).Message, "an agent of 0.29.7")
	})

	t.Run("signature", func(t *testing.T) {
		req := e.request(e.ak, imds.StageInitrd)
		req.Signature[len(req.Signature)-1] ^= 1
		assert.Equal(t, "signature: signature does not verify", e.submit(req).Message)
	})

	t.Run("unrestricted ak", func(t *testing.T) {
		// The challenge refuses the key (TestVerifierChallenge); a quote by
		// it over another key's nonce is refused on the key itself.
		ak := e.sim.NewAK(quotetest.Unrestricted())
		defer e.sim.Flush(ak)
		res := e.submit(e.requestOver(e.nonce(e.ak), ak, imds.StageInitrd))
		assert.Contains(t, res.Message, "quote: attestation key attributes: [restricted] not set")
	})

	t.Run("garbage", func(t *testing.T) {
		req := e.request(e.ak, imds.StageInitrd)
		req.Quote = []byte("not a quote")
		assert.Contains(t, e.submit(req).Message, "quote: quote magic is not TPM_GENERATED_VALUE")
	})

	t.Run("stage", func(t *testing.T) {
		req := e.request(e.ak, imds.StageInitrd)
		req.Stage = "boot"
		assert.Equal(t, `unknown stage "boot"`, e.submit(req).Message)
	})
}

// TestVerifierAcceptsAgentQuotes drives the guest agent's own quote builder
// (internal/agent/quote, what vm-agent attest posts) against the verifier:
// the two halves of the protocol meet on one simulator.
func TestVerifierAcceptsAgentQuotes(t *testing.T) {
	e := newEnv(t)
	// The firmware log is the env's boot configuration, not the host's,
	// which is not the guest's and may be unreadable; no userspace log.
	dir := t.TempDir()
	firmware := filepath.Join(dir, "binary_bios_measurements")
	require.NoError(t, os.WriteFile(firmware, quotetest.EncodeEventLog(e.boot...), 0o600))
	agent, err := quote.OpenSession(quote.Options{TPM: e.sim.Transport(), FirmwareLog: firmware, UserspaceLog: filepath.Join(dir, "absent")})
	require.NoError(t, err)
	t.Cleanup(func() { _ = agent.Close() })
	build := func(stage imds.Stage) imds.QuoteRequest {
		t.Helper()
		ch, err := e.v.Challenge(e.ctx, vmID, agent.AKPublic())
		require.NoError(t, err)
		nonce, err := agent.Activate(ch)
		require.NoError(t, err)
		req, err := agent.Quote(stage, nonce)
		require.NoError(t, err)
		return req
	}

	res := e.submit(build(imds.StageInitrd))
	assert.True(t, res.Verified, res.Message)
	r, ok := e.v.Result(vmID, imds.StageInitrd)
	require.True(t, ok)
	assert.Len(t, r.AKFingerprint, 64)
	assert.Len(t, r.PCRs, 11)

	// The persistent AK is the same key on the next quote, so the pin holds.
	e.toReady()
	res = e.submit(build(imds.StageReady))
	assert.True(t, res.Verified, res.Message)
	ready, _ := e.v.Result(vmID, imds.StageReady)
	assert.Equal(t, r.AKFingerprint, ready.AKFingerprint)

	// The verifier's own test key is a different AK and is turned away.
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.False(t, res.Verified)
	assert.Contains(t, res.Message, "not the key enrolled")
}

func TestNewRequiresPolicies(t *testing.T) {
	_, err := attest.New(attest.Options{})
	assert.ErrorContains(t, err, "Policies")
	_, err = attest.New(attest.Options{Policies: attest.PolicyProviderFunc(func(context.Context, string) (attest.Policy, error) {
		return attest.Policy{}, nil
	})})
	assert.ErrorContains(t, err, "EndorsementKeys")
}

// TestVerifierRejectsUncertifiedAK: a quote counts only when its AK is
// certified against the VM's endorsement key, the very first quote of the
// VM included. A key of another TPM never recovers a nonce; a key of the
// VM's own TPM that the nonce was not sealed for is rejected; neither
// enrolls.
func TestVerifierRejectsUncertifiedAK(t *testing.T) {
	t.Run("a quote by another key than the nonce was sealed for", func(t *testing.T) {
		e := newEnv(t)
		other := e.sim.NewAK(tpmquote.AKTemplate)
		// The guest activates the credential for its AK and quotes with
		// another key over the nonce, on the VM's first quote.
		res := e.submit(e.requestOver(e.nonce(e.ak), other, imds.StageInitrd))
		assert.False(t, res.Verified)
		assert.Equal(t, fmt.Sprintf("ak %s is not certified against this vm's endorsement key: its nonce was sealed for ak %s",
			tpmquote.Fingerprint(&other.Public)[:16], tpmquote.Fingerprint(&e.ak.Public)[:16]), res.Message)
		r, ok := e.v.Result(vmID, imds.StageInitrd)
		require.True(t, ok)
		assert.Equal(t, tpmquote.Fingerprint(&other.Public), r.AKFingerprint, "the verdict names the key that signed")

		res = e.submit(e.request(e.ak, imds.StageInitrd))
		assert.True(t, res.Verified, "nothing was enrolled: %s", res.Message)
	})

	t.Run("a key of another TPM never learns a nonce", func(t *testing.T) {
		e := newEnv(t)
		// The VM's record holds another vTPM's endorsement key than the
		// simulator's, as for a quote from another VM's TPM.
		e.ek = otherEK(t)
		ch, err := e.v.Challenge(e.ctx, vmID, e.ak.PubBytes)
		require.NoError(t, err)
		_, err = e.sim.Activate(e.ak, ch.CredentialBlob, ch.EncryptedSecret)
		require.Error(t, err, "the credential is sealed under the vm's ek, which this tpm does not hold")

		// What it can still post, a quote over a nonce of its choosing, is
		// rejected: on the VM's first quote, and nothing enrolls.
		res := e.submit(e.requestOver(strings.Repeat("ab", 32), e.ak, imds.StageInitrd))
		assert.False(t, res.Verified)
		assert.Equal(t, "unknown or expired nonce", res.Message)
		e.ek = e.sim.EK()
		res = e.submit(e.request(e.ak, imds.StageInitrd))
		assert.True(t, res.Verified, res.Message)
	})

	t.Run("the reference boot certifies its key too", func(t *testing.T) {
		e := newEnv(t)
		e.newRecorder()
		other := e.sim.NewAK(tpmquote.AKTemplate)
		res := e.submit(e.requestOver(e.nonce(e.ak), other, imds.StageInitrd))
		assert.False(t, res.Verified)
		assert.Contains(t, res.Message, "is not certified against this vm's endorsement key")
	})
}

// otherEK is the endorsement key of a TPM that is not the simulator: an RSA
// key from the EK template with a public modulus of its own.
func otherEK(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ek := tpmquote.EKTemplate
	ek.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: key.N.Bytes()})
	return tpm2.Marshal(&ek)
}

// TestVerifierChallenge refuses to seal a nonce for a key that is no
// attestation key, and fails without the VM's endorsement key.
func TestVerifierChallenge(t *testing.T) {
	e := newEnv(t)
	unrestricted := e.sim.NewAK(quotetest.Unrestricted())
	_, err := e.v.Challenge(e.ctx, vmID, unrestricted.PubBytes)
	require.ErrorIs(t, err, apierr.ErrInvalid)
	assert.ErrorContains(t, err, "restricted")
	_, err = e.v.Challenge(e.ctx, vmID, []byte("not a key"))
	require.ErrorIs(t, err, apierr.ErrInvalid)

	e.ekErr = errors.New("vm vm-1 has no endorsement key on record")
	_, err = e.v.Challenge(e.ctx, vmID, e.ak.PubBytes)
	require.Error(t, err)
	assert.NotErrorIs(t, err, apierr.ErrInvalid)
	assert.ErrorContains(t, err, "no endorsement key on record")
}

func TestVerifierComparesLayerCertificates(t *testing.T) {
	digest := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	a, b := digest("certificate a"), digest("certificate b")
	wa, wb := layercert.Word(a), layercert.Word(b)
	const machineID = "machine-id:0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name   string
		served []string
		words  []string
		// log rewrites the records posted, nil posts them as measured.
		log  func(records [][]byte) [][]byte
		want string // "" verifies
		// recorded is what the result shows the node measured.
		recorded []string
	}{
		{name: "matching set", served: []string{a, b}, words: []string{machineID, wa, wb}, recorded: []string{a, b}},
		{name: "none served, none measured", words: []string{machineID}},
		{name: "nothing in pcr 15", served: nil},
		{name: "missing", served: []string{a, b}, words: []string{wa}, want: "missing " + b, recorded: []string{a}},
		{name: "extra", served: []string{a}, words: []string{wa, wb}, want: "not served " + b, recorded: []string{a, b}},
		{name: "measured though none served", words: []string{machineID, wa}, want: "not served " + a, recorded: []string{a}},
		{name: "none measured though served", served: []string{a}, words: []string{machineID}, want: "missing " + a},
		{name: "reordered", served: []string{a, b}, words: []string{wb, wa}, want: "measured in the order " + b + ", " + a, recorded: []string{b, a}},
		{
			name: "log lacks a record", served: []string{a}, words: []string{machineID, wa},
			log:  func(r [][]byte) [][]byte { return r[:1] },
			want: "pcr 15: the 1 pcr 15 records of the userspace log replay to",
		},
		{
			name: "no log", served: []string{a}, words: []string{wa},
			log:  func([][]byte) [][]byte { return nil },
			want: "pcr 15: the 0 pcr 15 records",
		},
		{
			name: "record claims another word", served: []string{b}, words: []string{wa},
			log:  func([][]byte) [][]byte { return [][]byte{logRecord(wb, wa)} },
			want: "its sha256 digest is not the digest of",
		},
		{
			name: "records after the quote", served: []string{a}, words: []string{wa},
			log:      func(r [][]byte) [][]byte { return append(r, logRecord(wb, wb)) },
			recorded: []string{a},
		},
		{
			name: "malformed digest", words: []string{layercert.WordPrefix + strings.ToUpper(a)},
			want: "is not layer-certificate:<lowercase hex sha256>",
		},
		{
			name: "extra certificate relabelled", served: []string{a}, words: []string{wa, wb},
			log:  func(r [][]byte) [][]byte { return [][]byte{r[0], logRecord(machineID, wb)} },
			want: `userspace log record 2: its sha256 digest is not the digest of "machine-id:`,
		},
		{
			name: "not a systemd record", words: []string{wa},
			log:  func([][]byte) [][]byte { return [][]byte{rawRecord("pcrlock", fmt.Sprintf(`{"string":%q}`, wa), wa)} },
			want: "not a systemd record with a string content",
		},
		{
			name: "record without a string", words: []string{wa},
			log:  func([][]byte) [][]byte { return [][]byte{rawRecord("systemd", `{"eventType":"phase"}`, wa)} },
			want: "not a systemd record with a string content",
		},
		{
			name: "unknown measurement", words: []string{machineID, "cryptsetup:root:00000000-0000-0000-0000-000000000001"},
			want: `userspace log record 2: "cryptsetup:root:00000000-0000-0000-0000-000000000001" is not a pcr 15 measurement of the image (machine-id:, file-system:, layer-certificate:)`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.policy.LayerCertificates = tc.served
			require.True(t, e.submit(e.request(e.ak, imds.StageInitrd)).Verified)
			e.toReady()
			e.measure(tc.words...)
			if tc.log != nil {
				e.records = tc.log(e.records)
			}

			res := e.submit(e.request(e.ak, imds.StageReady))
			r, ok := e.v.Result(vmID, imds.StageReady)
			require.True(t, ok)
			assert.Equal(t, tc.recorded, nilIfEmpty(r.LayerCertificates))
			if tc.want == "" {
				assert.True(t, res.Verified, res.Message)
				if len(tc.recorded) > 0 {
					assert.Contains(t, res.Message, fmt.Sprintf("pcr 15 %d layer certificates", len(tc.recorded)))
				}
				return
			}
			assert.False(t, res.Verified)
			assert.Contains(t, res.Message, tc.want)
		})
	}
}

// TestVerifierPCR15FollowsThePolicy covers the ready quote of an image that
// measures layer certificates (policy pcr15) and of one that predates them.
func TestVerifierPCR15FollowsThePolicy(t *testing.T) {
	withoutPCR15 := append([]int(nil), attest.RequiredPCRs(imds.StageReady)...)
	require.NotContains(t, withoutPCR15, attest.PCRSystemIdentity)
	cert := strings.Repeat("a", 64)

	for _, tc := range []struct {
		name   string
		legacy bool // the policy lacks pcr15
		served []string
		words  []string
		pcrs   []int // nil quotes what the agent quotes, PCR 15 included
		want   string
		// verified is part of the message of an accepted quote.
		verified string
	}{
		{name: "measuring image without pcr 15", pcrs: withoutPCR15, want: `stage ready also needs 15 (pcr 15: the image's policy has pcr15 "layer-certificates")`},
		{name: "measuring image, none served, none measured", verified: "verified: ak"},
		{name: "measuring image, none served, one measured", words: []string{layercert.Word(cert)}, want: "not served " + cert},
		{name: "legacy image without pcr 15", legacy: true, pcrs: withoutPCR15, verified: "pcr 15 not quoted (the image predates layer certificates)"},
		{name: "legacy image quoting pcr 15", legacy: true, verified: "verified: ak"},
		{name: "legacy image quoting a measured certificate", legacy: true, words: []string{layercert.Word(cert)}, want: "not served " + cert},
		{name: "legacy image served certificates", legacy: true, served: []string{cert}, pcrs: withoutPCR15, want: `the vm is served 1 layer certificates, but its image does not measure them (its policy.json lacks pcr15 "layer-certificates")`},
		{name: "legacy image served certificates it measured", legacy: true, served: []string{cert}, words: []string{layercert.Word(cert)}, want: "its image does not measure them"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if tc.legacy {
				e.policy.PCR15 = ""
			}
			e.policy.LayerCertificates = tc.served
			require.True(t, e.submit(e.request(e.ak, imds.StageInitrd)).Verified)
			e.toReady()
			e.measure(tc.words...)

			res := e.submit(e.request(e.ak, imds.StageReady, tc.pcrs...))
			r, ok := e.v.Result(vmID, imds.StageReady)
			require.True(t, ok)
			if tc.want != "" {
				assert.False(t, res.Verified)
				assert.Contains(t, res.Message, tc.want)
				return
			}
			assert.True(t, res.Verified, res.Message)
			assert.Contains(t, res.Message, tc.verified)
			assert.Empty(t, r.LayerCertificates)
			_, has15 := r.PCRs[attest.PCRSystemIdentity]
			assert.Equal(t, tc.pcrs == nil, has15, "the record shows whether pcr 15 was quoted")
			if tc.pcrs == nil {
				assert.NotContains(t, res.Message, "pcr 15 not quoted")
			}
		})
	}
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// TestVerifierBootConfig: the boot configuration a VM's first verified boot
// measured into PCRs 1 and 5 (its boot variables and loader.conf) is in the
// result for the VM service to keep; a later boot that measures another one,
// or a partition table the image's disk does not have, is rejected.
func TestVerifierBootConfig(t *testing.T) {
	const image = "giantswarm-vm-base_0.1.0"
	// What the env's boot measured of its configuration: the boot
	// variables and loader.conf, each with its digest.
	var recorded []string
	for _, ev := range quotetest.BootConfig(image) {
		name := ""
		switch ev.Type {
		case tpmquote.EventEFIVariableBoot:
			v, err := tpmquote.ParseVariable(ev.Data)
			require.NoError(t, err)
			name = v.Name
		case tpmquote.EventTag:
			if ev.PCR == attest.PCRBootLoaderConfig {
				name = attest.LoaderConf
			}
		}
		if name != "" {
			recorded = append(recorded, name+"="+hex.EncodeToString(ev.Digests[tpm2.TPMAlgSHA256]))
		}
	}
	require.Len(t, recorded, 4)
	t.Run("the first verified boot", func(t *testing.T) {
		e := newEnv(t)
		res := e.submit(e.request(e.ak, imds.StageInitrd))
		require.True(t, res.Verified, res.Message)
		assert.Contains(t, res.Message, ", pcr 1 and 5 boot configuration recorded, gpt of 8 partitions")
		r, ok := e.v.Result(vmID, imds.StageInitrd)
		require.True(t, ok)
		assert.Equal(t, recorded, r.BootConfig, "the boot variables and loader.conf, in log order")
		assert.True(t, strings.HasPrefix(r.BootConfig[0], "BootOrder="), r.BootConfig[0])

		e.policy.BootConfig = recorded
		res = e.submit(e.request(e.ak, imds.StageInitrd))
		require.True(t, res.Verified, res.Message)
		assert.Contains(t, res.Message, ", pcr 1 and 5 boot configuration as on the first verified boot, gpt of 8 partitions")
	})

	for name, tc := range map[string]struct {
		boot []tpmquote.Event
		want string
		// same says the boot measured the recorded configuration.
		same bool
	}{
		"a boot option changed": {
			boot: replaceEvent(quotetest.BootConfig(image), 4, quotetest.BootVariable("Boot0001", []byte("Linux Boot Managex"))),
			want: "pcr 1 and 5: the boot configuration changed since the vm's first verified boot: Boot0001 changed",
		},
		"loader.conf changed": {
			boot: replaceEvent(quotetest.BootConfig(image), 11, quotetest.Tagged(5, quotetest.TagLoaderConf, "loader.conf", []byte("editor yes\n"))),
			want: "pcr 1 and 5: the boot configuration changed since the vm's first verified boot: loader.conf changed",
		},
		"a partition added": {
			boot: replaceEvent(quotetest.BootConfig(image), 10, quotetest.GPTEvent(append(quotetest.InstalledDisk(image),
				tpmquote.Partition{Type: "0fc63daf-8483-4772-8e79-3d69d8477de4", Name: "data"})...)),
			want: `pcr 5: the partition table holds a partition of type 0fc63daf-8483-4772-8e79-3d69d8477de4 ("data"), which the image does not define`,
			same: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnvBooted(t, tc.boot)
			e.policy.BootConfig = recorded
			res := e.submit(e.request(e.ak, imds.StageInitrd))
			assert.False(t, res.Verified)
			assert.Equal(t, tc.want, res.Message)
			r, ok := e.v.Result(vmID, imds.StageInitrd)
			require.True(t, ok)
			assert.Equal(t, tc.same, slices.Equal(recorded, r.BootConfig), "the result names what the boot measured: %v", r.BootConfig)
		})
	}

	t.Run("the reference boot judges the partition table too", func(t *testing.T) {
		e := newEnvBooted(t, replaceEvent(quotetest.BootConfig(image), 10, quotetest.GPTEvent(quotetest.InstalledDisk("giantswarm-vm-base_0.0.9")...)))
		e.newRecorder()
		res := e.submit(e.request(e.ak, imds.StageInitrd))
		assert.False(t, res.Verified)
		assert.Contains(t, res.Message, `pcr 5: a root partition is labelled "giantswarm-vm-base_0.0.9"`)
	})
}

// replaceEvent is events with the one at i replaced by ev.
func replaceEvent(events []tpmquote.Event, i int, ev tpmquote.Event) []tpmquote.Event {
	events[i] = ev
	return events
}
