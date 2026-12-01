package quote

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/tpmquote"
)

// newSimulator starts the Microsoft reference TPM. It needs cgo; without it
// (the architect CI image builds with CGO_ENABLED=0) the tests skip and
// name the reason. The simulator is a process-global singleton, so these
// tests must not run in parallel.
func newSimulator(t *testing.T) *simulator.Simulator {
	t.Helper()
	sim, err := simulator.Get()
	if err != nil {
		if strings.Contains(err.Error(), "CGO") {
			t.Skipf("tpm simulator unavailable: %v", err)
		}
		t.Fatalf("tpm simulator: %v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })
	return sim
}

const nonce = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// build opens a session on the TPM of opts, quotes stage over nonce and
// closes it again.
func build(opts Options, stage imds.Stage, nonce string) (imds.QuoteRequest, error) {
	s, err := OpenSession(opts)
	if err != nil {
		return imds.QuoteRequest{}, err
	}
	defer func() { _ = s.Close() }()
	return s.Quote(stage, nonce)
}

// endorsementKey derives the EK of the session's TPM the way vm-manager
// reads it from a VM's vTPM, and returns its TPMT_PUBLIC.
func endorsementKey(t *testing.T, s *Session, template tpm2.TPMTPublic) []byte {
	t.Helper()
	ek, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(template)}.Execute(s.tpm)
	require.NoError(t, err)
	flush(s.tpm, ek.ObjectHandle)
	return ek.OutPublic.Bytes()
}

func TestEnsureAKIsIdempotentAcrossReboots(t *testing.T) {
	sim := newSimulator(t)
	tpm := transport.FromReadWriter(sim)

	first, err := EnsureAK(tpm)
	require.NoError(t, err)
	assert.Equal(t, AKHandle, first.Handle)
	assert.Equal(t, tpm2.TPMAlgECC, first.Public.Type)
	assert.True(t, first.Public.ObjectAttributes.Restricted)
	assert.True(t, first.Public.ObjectAttributes.SignEncrypt)
	assert.True(t, first.Public.ObjectAttributes.FixedTPM)

	// A reboot drops transient objects but keeps persistent ones.
	require.NoError(t, sim.Reset())

	second, err := EnsureAK(tpm)
	require.NoError(t, err)
	assert.Equal(t, first.Handle, second.Handle)
	assert.Equal(t, first.PublicBytes, second.PublicBytes)
	assert.Equal(t, first.Name, second.Name)

	// Nothing transient is left behind: the SRK and the loaded AK were flushed.
	caps, err := tpm2.GetCapability{
		Capability: tpm2.TPMCapHandles, Property: uint32(tpm2.TPMHTTransient) << 24, PropertyCount: 8,
	}.Execute(tpm)
	require.NoError(t, err)
	handles, err := caps.CapabilityData.Data.Handles()
	require.NoError(t, err)
	assert.Empty(t, handles.Handle)
}

func TestBuildQuoteVerifiesLocally(t *testing.T) {
	sim := newSimulator(t)
	tpm := transport.FromReadWriter(sim)

	dir := t.TempDir()
	fwLog := filepath.Join(dir, "binary_bios_measurements")
	require.NoError(t, os.WriteFile(fwLog, []byte("firmware-log"), 0o600))
	opts := Options{TPM: tpm, FirmwareLog: fwLog, UserspaceLog: filepath.Join(dir, "missing")}

	var seen = map[imds.Stage]imds.QuoteRequest{}
	for _, stage := range []imds.Stage{imds.StageInitrd, imds.StageReady} {
		t.Run(string(stage), func(t *testing.T) {
			req, err := build(opts, stage, nonce)
			require.NoError(t, err)
			seen[stage] = req

			assert.Equal(t, stage, req.Stage)
			assert.Equal(t, nonce, req.Nonce)
			assert.Equal(t, []byte("firmware-log"), req.EventLog, "firmware log attached")
			assert.Nil(t, req.UserspaceLog, "missing userspace log is skipped")

			want, _ := Selection(stage)
			values := req.PCRs[Bank]
			require.Len(t, req.PCRs, 1)
			require.Len(t, values, len(want))
			for _, idx := range want {
				assert.Len(t, values[strconv.Itoa(int(idx))], 2*sha256.Size, "pcr %d", idx)
			}
			verifyQuote(t, req, want)
		})
	}

	// The two selections differ only in PCR 15, and the AK does not change
	// between stages.
	for _, idx := range []string{"15"} {
		_, initrdHas := seen[imds.StageInitrd].PCRs[Bank][idx]
		_, readyHas := seen[imds.StageReady].PCRs[Bank][idx]
		assert.False(t, initrdHas, "initrd quotes pcr %s", idx)
		assert.True(t, readyHas, "ready quotes pcr %s", idx)
	}
	assert.Equal(t, seen[imds.StageInitrd].AKPub, seen[imds.StageReady].AKPub)
}

// TestBuildAttachesUserspaceLog posts systemd's measurement log as read:
// the verifier replays its PCR 15 records against the ready quote.
func TestBuildAttachesUserspaceLog(t *testing.T) {
	tpm := transport.FromReadWriter(newSimulator(t))
	dir := t.TempDir()
	log := filepath.Join(dir, "tpm2-measure.log")
	record := "\x1e{\"pcr\":15,\"content_type\":\"systemd\",\"content\":{\"string\":\"layer-certificate:00\"}}\n"
	require.NoError(t, os.WriteFile(log, []byte(record), 0o600))

	req, err := build(Options{TPM: tpm, FirmwareLog: filepath.Join(dir, "missing"), UserspaceLog: log}, imds.StageReady, nonce)
	require.NoError(t, err)
	assert.Equal(t, []byte(record), req.UserspaceLog)
	assert.Contains(t, req.PCRs[Bank], "15")
}

// verifyQuote does what the host verifier will do with the wire fields:
// decode TPMS_ATTEST, check magic, type and nonce, recompute the PCR digest
// from the reported values and verify the ECDSA signature with ak_pub.
func verifyQuote(t *testing.T, req imds.QuoteRequest, want []uint) {
	t.Helper()

	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](req.Quote)
	require.NoError(t, err)
	assert.Equal(t, tpm2.TPMGeneratedValue, attest.Magic)
	assert.Equal(t, tpm2.TPMSTAttestQuote, attest.Type)
	wantNonce, _ := hex.DecodeString(req.Nonce)
	assert.Equal(t, wantNonce, attest.ExtraData.Buffer, "nonce is the qualifying data")

	info, err := attest.Attested.Quote()
	require.NoError(t, err)
	assert.Equal(t, want, selected(info.PCRSelect, tpm2.TPMAlgSHA256))
	h := sha256.New()
	for _, idx := range want {
		v, err := hex.DecodeString(req.PCRs[Bank][strconv.Itoa(int(idx))])
		require.NoError(t, err)
		h.Write(v)
	}
	assert.Equal(t, h.Sum(nil), info.PCRDigest.Buffer, "digest over the reported PCRs in selection order")

	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](req.AKPub)
	require.NoError(t, err)
	point, err := pub.Unique.ECC()
	require.NoError(t, err)
	uncompressed := append(append([]byte{0x04}, point.X.Buffer...), point.Y.Buffer...)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	require.NoError(t, err)
	sig, err := tpm2.Unmarshal[tpm2.TPMTSignature](req.Signature)
	require.NoError(t, err)
	assert.Equal(t, tpm2.TPMAlgECDSA, sig.SigAlg)
	ecc, err := sig.Signature.ECDSA()
	require.NoError(t, err)
	assert.Equal(t, tpm2.TPMAlgSHA256, ecc.Hash)
	digest := sha256.Sum256(req.Quote)
	assert.True(t, ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(ecc.SignatureR.Buffer), new(big.Int).SetBytes(ecc.SignatureS.Buffer)),
		"signature over TPMS_ATTEST verifies with ak_pub")
}

func TestQuoteRejectsBadInput(t *testing.T) {
	// No case touches the TPM, so no simulator is needed.
	s := &Session{}
	_, err := s.Quote("boot", nonce)
	assert.ErrorContains(t, err, `unknown stage "boot"`)
	_, err = s.Quote(imds.StageInitrd, "xyz")
	assert.ErrorContains(t, err, "nonce is not hex")
	_, err = s.Quote(imds.StageInitrd, "")
	assert.ErrorContains(t, err, "empty nonce")
}

// TestActivate recovers the nonce of a challenge sealed for the session's
// AK under its TPM's EK, and nothing sealed for another key or under
// another EK.
func TestActivate(t *testing.T) {
	sim := newSimulator(t)
	s, err := OpenSession(Options{TPM: transport.FromReadWriter(sim)})
	require.NoError(t, err)
	raw, _ := hex.DecodeString(nonce)
	ek := endorsementKey(t, s, tpmquote.EKTemplate)

	blob, secret, err := tpmquote.MakeCredential(ek, &s.ak.Public, raw)
	require.NoError(t, err)
	got, err := s.Activate(imds.Challenge{CredentialBlob: blob, EncryptedSecret: secret})
	require.NoError(t, err)
	assert.Equal(t, nonce, got, "the nonce, hex as the quote carries it")

	other := tpmquote.AKTemplate
	other.Unique = s.ak.Public.Unique
	other.ObjectAttributes.NoDA = false // another name
	blob, secret, err = tpmquote.MakeCredential(ek, &other, raw)
	require.NoError(t, err)
	_, err = s.Activate(imds.Challenge{CredentialBlob: blob, EncryptedSecret: secret})
	assert.ErrorContains(t, err, "activate credential", "sealed for another key")

	foreign := endorsementKey(t, s, tpm2.ECCEKTemplate)
	blob, secret, err = tpmquote.MakeCredential(foreign, &s.ak.Public, raw)
	require.NoError(t, err)
	_, err = s.Activate(imds.Challenge{CredentialBlob: blob, EncryptedSecret: secret})
	assert.ErrorContains(t, err, "activate credential", "sealed under another endorsement key")

	// Nothing transient is left behind: the EK of each activation was flushed.
	caps, err := tpm2.GetCapability{
		Capability: tpm2.TPMCapHandles, Property: uint32(tpm2.TPMHTTransient) << 24, PropertyCount: 8,
	}.Execute(s.tpm)
	require.NoError(t, err)
	handles, err := caps.CapabilityData.Data.Handles()
	require.NoError(t, err)
	assert.Empty(t, handles.Handle)
}

func TestReadPCRsAllBanksAndRounds(t *testing.T) {
	sim := newSimulator(t)
	tpm := transport.FromReadWriter(sim)

	// Reading all 24 takes several TPM2_PCR_Read rounds (8 per answer in
	// the reference implementation).
	values, err := ReadPCRs(tpm, tpm2.TPMAlgSHA256, AllPCRs())
	require.NoError(t, err)
	require.Len(t, values, PCRCount)
	for idx, v := range values {
		assert.Len(t, v, sha256.Size, "pcr %d", idx)
	}
	assert.Equal(t, make([]byte, sha256.Size), values[0], "unextended pcr is zero")

	// An extend shows up in the next read.
	_, err = tpm2.PCRExtend{
		PCRHandle: tpm2.TPMHandle(16),
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{
			HashAlg: tpm2.TPMAlgSHA256, Digest: make([]byte, sha256.Size),
		}}},
	}.Execute(tpm)
	require.NoError(t, err)
	after, err := ReadPCRs(tpm, tpm2.TPMAlgSHA256, []uint{16})
	require.NoError(t, err)
	assert.NotEqual(t, values[16], after[16])

	sha1Values, err := ReadPCRs(tpm, tpm2.TPMAlgSHA1, []uint{0, 7})
	require.NoError(t, err)
	assert.Len(t, sha1Values[7], 20)
}

func TestSelectionAndBank(t *testing.T) {
	initrd, err := Selection(imds.StageInitrd)
	require.NoError(t, err)
	assert.Equal(t, []uint{0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13}, initrd)
	ready, err := Selection(imds.StageReady)
	require.NoError(t, err)
	assert.Equal(t, []uint{0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 15}, ready)
	_, err = Selection("boot")
	assert.Error(t, err)

	alg, err := BankAlg("sha384")
	require.NoError(t, err)
	assert.Equal(t, tpm2.TPMAlgSHA384, alg)
	_, err = BankAlg("md5")
	assert.Error(t, err)

	assert.Equal(t, []uint{0, 7, 11}, selected(selection(tpm2.TPMAlgSHA256, []uint{11, 0, 7}), tpm2.TPMAlgSHA256))
	assert.Empty(t, selected(selection(tpm2.TPMAlgSHA256, []uint{0}), tpm2.TPMAlgSHA1))
}

func TestOpenMissingDevice(t *testing.T) {
	_, err := Open(Options{Device: filepath.Join(t.TempDir(), "tpmrm0")})
	assert.ErrorContains(t, err, "open tpm")
	_, err = OpenSession(Options{Device: filepath.Join(t.TempDir(), "tpmrm0")})
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// A key at AKHandle that was not created from tpmquote.AKTemplate must not be adopted.
func TestEnsureAKRefusesForeignKey(t *testing.T) {
	sim := transport.FromReadWriter(newSimulator(t))
	srk, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(sim)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = tpm2.FlushContext{FlushHandle: srk.ObjectHandle}.Execute(sim) })

	foreign := tpmquote.AKTemplate
	foreign.ObjectAttributes.Restricted = false // an unrestricted signing key
	created, err := tpm2.Create{
		ParentHandle: tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name},
		InPublic:     tpm2.New2B(foreign),
	}.Execute(sim)
	require.NoError(t, err)
	loaded, err := tpm2.Load{
		ParentHandle: tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name},
		InPrivate:    created.OutPrivate,
		InPublic:     created.OutPublic,
	}.Execute(sim)
	require.NoError(t, err)
	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     tpm2.NamedHandle{Handle: loaded.ObjectHandle, Name: loaded.Name},
		PersistentHandle: AKHandle,
	}.Execute(sim)
	require.NoError(t, err)

	_, err = EnsureAK(sim)
	require.ErrorIs(t, err, ErrForeignAK)
	assert.ErrorContains(t, err, "attributes")
}

func TestReadOptionalBoundsTheEventLog(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big")
	require.NoError(t, os.WriteFile(big, make([]byte, maxEventLogBytes+1), 0o600))
	_, err := readOptional(big)
	require.ErrorContains(t, err, "larger than")

	small := filepath.Join(dir, "small")
	require.NoError(t, os.WriteFile(small, []byte("log"), 0o600))
	data, err := readOptional(small)
	require.NoError(t, err)
	assert.Equal(t, []byte("log"), data)

	data, err = readOptional(filepath.Join(dir, "missing"))
	require.NoError(t, err)
	assert.Nil(t, data)
}
