// Package attest is the imds.Attestor that verifies guest TPM quotes: it
// seals a nonce for each attestation key a guest names under the VM's
// endorsement key (internal/nonce, tpmquote.MakeCredential), checks each
// quote cryptographically with internal/tpmquote, pins the attestation key
// of a VM on its first verified initrd quote and compares the PCRs against
// the image's policy.
//
// # Certified attestation key
//
// A quote counts only when its attestation key (AK) is certified against
// the VM's own endorsement key (EK), the first quote of the VM's first boot
// included. Challenge seals a fresh nonce for the AK the guest names under
// the EK vm-manager read from the VM's vTPM before the guest first ran
// (EndorsementKeyProvider): only that vTPM recovers the nonce, through
// TPM2_ActivateCredential, and only while that AK is loaded in it. A quote
// over the nonce signed by that AK therefore comes from the VM's own vTPM;
// a key of another TPM, another VM's included, or of software never learns
// a nonce it could quote over.
//
// # Verification order
//
// SubmitQuote rejects at the first failing step and says which one in
// QuoteResult.Message (expected and observed values included, nothing
// secret):
//
//  1. the nonce was issued to this VM (Challenge), is unexpired and unused;
//  2. the VM's image has a policy (PolicyProvider);
//  3. quote, signature and ak_pub parse; the AK is a fixed, restricted
//     signing key (tpmquote.Parse) and the key the nonce was sealed for,
//     certified against the VM's EK;
//  4. the signature verifies with ak_pub, the qualifying data is the nonce,
//     the sha256 bank sent reproduces the quoted PCR digest and covers the
//     PCRs the stage needs (0-7, 11, 12, 13; plus 15 at ready when the
//     image's policy says it measures layer certificates,
//     Policy.RequiredPCRs);
//  5. the AK equals the one pinned for this VM (the first verified initrd
//     quote, certified as every quote is, enrolls it; a ready quote without
//     an enrolled AK is rejected);
//  6. PCR 11 equals the policy's value for the stage's phase path;
//  7. PCRs 0, 2-4, 6 and 7 equal the golden values (PCR 1 and 5 differ per
//     VM, see goldenFirmwarePCRs, and are judged in step 8); PCR 13 is
//     compared at the ready stage against the value
//     computed from the policy's sysexts entries of the VM's Kubernetes and
//     CNI versions (or the pcr13 entry of a VM without CNI), or the
//     os-separator alone for a VM without Kubernetes; it is never golden. A
//     PCR the policy has no value for is rejected: golden
//     values come from the build and release pipeline's reference boot
//     (Recorder), never from the boot they judge. A mismatch of a firmware
//     PCR names the firmware build the values were recorded under next to
//     the one this server boots (Policy.GoldenFirmware, Options.Firmware),
//     which tells a firmware change apart from a boot that differs on the
//     same firmware;
//  8. the PCR 12 events of the firmware event log (QuoteRequest.EventLog)
//     and then the PCR 12 records of the userspace log replay to the quoted
//     PCR 12, every one of them bound to what it claims (a command line
//     whose sha256 digest is that of its UTF-16 text, the os-separator word;
//     an archive of credentials or configuration extensions from the ESP, a
//     tagged event such as an add-on or UKI profile, or anything else,
//     rejects the logs), and the command lines measured are exactly the one
//     vm-manager passed to systemd-stub in this boot
//     (Policy.KernelCmdlineExtra) or none: a loader entry's options, or any
//     other command line that replaced or extended the UKI's own, is
//     rejected and quoted in the message; at the initrd stage PCR 13 holds
//     nothing but the os-separator (InitrdSysextPCRs), so an extension image
//     from the ESP fails the quote that releases user-data; the PCR 1 and 5
//     events of the firmware event log replay to the quoted PCR 1 and 5,
//     every one an event of a boot vm-manager starts and bound to what it
//     claims where the log carries it (replayBootConfig), the boot disk's
//     partition table holds the partitions of the image's installed disk and
//     nothing else (checkPartitionTable), and the boot configuration the
//     guest can change, the firmware's boot variables and systemd-boot's
//     loader.conf, is the one the VM's first verified boot measured
//     (Policy.BootConfig);
//  9. at the ready stage, an image whose policy does not measure layer
//     certificates (Policy.PCR15) cannot be served any; when the quote
//     covers PCR 15 (always for an image that measures them, step 4; an
//     older image may leave it out, which the message records), the PCR 15
//     records of the userspace log
//     (QuoteRequest.UserspaceLog) replay to the quoted PCR 15, every one of
//     them bound to its content (a systemd string record whose sha256 digest
//     is the sha256 of its word, the word a machine-id:, file-system: or
//     layer-certificate: measurement; anything else rejects the log), and
//     the layer certificate words among them name exactly the certificates
//     the IMDS serves the VM (Policy.LayerCertificates), in that order; none
//     served means none measured. Result.LayerCertificates records what the
//     node measured, also when the comparison fails.
//
// Every verdict is kept per VM and stage (Results) for get_vm_attestation.
//
// # Recording golden values
//
// A Recorder is the attestor of the reference boot `vm-manager image golden`
// runs in the build and release pipeline: it takes every step above but the
// golden comparison (7) and keeps the PCRs the boot measured, which the
// command writes into the image's policy.json. serve never builds one.
package attest

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/giantswarm/vm-manager/internal/apierr"
	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/nonce"
	"github.com/giantswarm/vm-manager/internal/tpmquote"
)

// PolicyProvider hands the verifier the policy of the image a VM runs.
// Wrap ErrNoPolicy when the image has none: the quote is then rejected
// with the reason; any other error fails the request.
type PolicyProvider interface {
	PolicyFor(ctx context.Context, vmID string) (Policy, error)
}

// PolicyProviderFunc adapts a function to PolicyProvider.
type PolicyProviderFunc func(ctx context.Context, vmID string) (Policy, error)

// PolicyFor implements PolicyProvider.
func (f PolicyProviderFunc) PolicyFor(ctx context.Context, vmID string) (Policy, error) {
	return f(ctx, vmID)
}

// EndorsementKeyProvider hands the verifier a VM's endorsement key, the
// TPMT_PUBLIC vm-manager read from the VM's vTPM before the guest first ran
// (internal/tpm Manager.EndorsementKey). An error fails the challenge.
type EndorsementKeyProvider interface {
	EndorsementKey(ctx context.Context, vmID string) ([]byte, error)
}

// EndorsementKeyFunc adapts a function to EndorsementKeyProvider.
type EndorsementKeyFunc func(ctx context.Context, vmID string) ([]byte, error)

// EndorsementKey implements EndorsementKeyProvider.
func (f EndorsementKeyFunc) EndorsementKey(ctx context.Context, vmID string) ([]byte, error) {
	return f(ctx, vmID)
}

// Options configure a Verifier; Policies and EndorsementKeys are required.
type Options struct {
	Policies        PolicyProvider
	EndorsementKeys EndorsementKeyProvider
	// Firmware is the build of the firmware code image VMs boot with, named
	// in a golden mismatch against the policy's GoldenFirmware; nil when
	// unknown.
	Firmware *Firmware
	// Logger for verdicts and AK enrolment; nil uses slog.Default().
	Logger *slog.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Result is the verifier's verdict on one stage of one VM.
type Result struct {
	Verified bool      `json:"verified"`
	Message  string    `json:"message,omitempty"`
	At       time.Time `json:"at"`
	// AKFingerprint identifies the key that signed the quote
	// (tpmquote.Fingerprint), set once the quote parsed.
	AKFingerprint string `json:"akFingerprint,omitempty"`
	// PCRs are the quoted sha256 values by index, set once the PCR digest
	// verified; the image golden command reads a Recorder's from the ready
	// stage.
	PCRs map[int]string `json:"pcrs,omitempty"`
	// LayerCertificates are the sha256 digests of the layer certificates
	// the ready quote's PCR 15 measured, in order, set once the userspace
	// log replayed to the quoted value.
	LayerCertificates []string `json:"layerCertificates,omitempty"`
	// BootConfig is the boot configuration PCRs 1 and 5 measured, the
	// firmware's boot variables and loader.conf as "<name>=<sha256>", set
	// once the firmware log replayed to the quoted values; the VM service
	// records the first verified boot's (Policy.BootConfig).
	BootConfig []string `json:"bootConfig,omitempty"`
}

// pinMismatch is the rejection for a quote signed by another key than the
// one enrolled for the VM.
const pinMismatch = "ak %s is not the key enrolled for this vm (%s)"

// Certified follows the AK in the verdict of every quote that passed: the
// key was certified against the VM's endorsement key.
const Certified = "certified against the vm's ek"

// uncertified is the rejection for a quote signed by another key than the
// one its nonce was sealed for.
const uncertified = "ak %s is not certified against this vm's endorsement key: its nonce was sealed for ak %s"

// Verifier implements imds.Attestor.
type Verifier struct {
	opts   Options
	log    *slog.Logger
	nonces *nonce.Store
	// recording skips the golden comparison and keeps the PCRs instead; set
	// by NewRecorder only.
	recording bool

	mu  sync.Mutex
	vms map[string]*vmState
}

type vmState struct {
	// ak is the pinned AK fingerprint, empty until an initrd quote verified.
	ak      string
	results map[imds.Stage]Result
}

// New builds a Verifier.
func New(opts Options) (*Verifier, error) {
	if opts.Policies == nil {
		return nil, errors.New("attest: Options.Policies is required")
	}
	if opts.EndorsementKeys == nil {
		return nil, errors.New("attest: Options.EndorsementKeys is required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Verifier{opts: opts, log: opts.Logger, nonces: nonce.New(nonce.WithClock(opts.Now)), vms: make(map[string]*vmState)}, nil
}

// Recorder implements imds.Attestor for the reference boot of an image whose
// golden values the build and release pipeline records (`vm-manager image
// golden`): it checks a quote as the Verifier does but for the golden
// comparison, and its Result keeps the PCRs the boot measured. The command
// creates the VMs it attests without user-data; serve never builds one.
type Recorder struct {
	*Verifier
}

// NewRecorder builds a Recorder.
func NewRecorder(opts Options) (*Recorder, error) {
	v, err := New(opts)
	if err != nil {
		return nil, err
	}
	v.recording = true
	return &Recorder{Verifier: v}, nil
}

// Challenge implements imds.Attestor: a fresh nonce issued for the AK
// akPub, sealed for it under the VM's EK (tpmquote.MakeCredential). A key
// that is no attestation key (tpmquote.ParseAK) is refused with
// apierr.ErrInvalid; a VM without an EK fails the challenge.
func (v *Verifier) Challenge(ctx context.Context, vmID string, akPub []byte) (imds.Challenge, error) {
	ak, err := tpmquote.ParseAK(akPub)
	if err != nil {
		return imds.Challenge{}, fmt.Errorf("%w: ak_pub: %v", apierr.ErrInvalid, err)
	}
	ek, err := v.opts.EndorsementKeys.EndorsementKey(ctx, vmID)
	if err != nil {
		return imds.Challenge{}, fmt.Errorf("endorsement key of vm %s: %w", vmID, err)
	}
	nonce, err := v.nonces.Issue(vmID, tpmquote.Fingerprint(ak))
	if err != nil {
		return imds.Challenge{}, err
	}
	secret, err := hex.DecodeString(nonce)
	if err != nil {
		return imds.Challenge{}, err
	}
	blob, encrypted, err := tpmquote.MakeCredential(ek, ak, secret)
	if err != nil {
		return imds.Challenge{}, fmt.Errorf("credential for vm %s: %w", vmID, err)
	}
	return imds.Challenge{CredentialBlob: blob, EncryptedSecret: encrypted}, nil
}

// SubmitQuote implements imds.Attestor; see the package documentation for
// the order of checks. A rejected quote is a QuoteResult with Verified
// false; only a failing PolicyProvider returns an error.
func (v *Verifier) SubmitQuote(ctx context.Context, vmID string, req imds.QuoteRequest) (imds.QuoteResult, error) {
	res := Result{At: v.opts.Now()}
	reject := func(format string, args ...any) (imds.QuoteResult, error) {
		res.Message = fmt.Sprintf(format, args...)
		v.store(vmID, req.Stage, res)
		v.log.Warn("attestation rejected", "vm", vmID, "stage", req.Stage, "ak", short(res.AKFingerprint), "reason", res.Message)
		return imds.QuoteResult{Message: res.Message}, nil
	}

	certified, ok := v.nonces.Consume(vmID, req.Nonce)
	if !ok {
		return reject("unknown or expired nonce")
	}
	if !req.Stage.Valid() {
		return reject("unknown stage %q", req.Stage)
	}
	policy, err := v.opts.Policies.PolicyFor(ctx, vmID)
	if err != nil {
		if errors.Is(err, ErrNoPolicy) {
			return reject("%v", err)
		}
		return imds.QuoteResult{}, fmt.Errorf("attestation policy for vm %s: %w", vmID, err)
	}

	q, err := tpmquote.Parse(req.Quote, req.Signature, req.AKPub)
	if err != nil {
		return reject("quote: %v", err)
	}
	res.AKFingerprint = q.AKFingerprint
	if q.AKFingerprint != certified {
		return reject(uncertified, short(q.AKFingerprint), short(certified))
	}
	if err := tpmquote.VerifySignature(q); err != nil {
		return reject("signature: %v", err)
	}
	if err := tpmquote.VerifyNonce(q.ExtraData, req.Nonce); err != nil {
		return reject("nonce: quote qualifying data does not match the nonce")
	}
	if q.Bank != Bank {
		return reject("quote selects pcr bank %s, want %s", q.Bank, Bank)
	}
	values, err := decodePCRs(req.PCRs[Bank], q.PCRs)
	if err != nil {
		return reject("%v", err)
	}
	if err := tpmquote.VerifyPCRs(q, values); err != nil {
		return reject("pcr digest: %v", err)
	}
	res.PCRs = hexPCRs(values)
	if missing := missingPCRs(q.PCRs, policy.RequiredPCRs(req.Stage)); len(missing) > 0 {
		reason := ""
		switch {
		case slices.Contains(missing, PCRSystemIdentity):
			reason = fmt.Sprintf(" (pcr 15: the image's policy has pcr15 %q)", policy.PCR15)
		case !slices.ContainsFunc(missing, func(i int) bool { return i != PCRKernelConfig && i != PCRSysext }):
			reason = " (the image's vm-agent predates this attestation of pcr 12 and 13, boot a guest image of this release)"
		}
		return reject("quote covers pcrs %s but stage %s also needs %s%s", indexList(q.PCRs), req.Stage, indexList(missing), reason)
	}

	if pinned, ok := v.pinned(vmID); ok && pinned != q.AKFingerprint {
		return reject(pinMismatch, short(q.AKFingerprint), short(pinned))
	}

	phase := PhaseFor(req.Stage)
	if want, got := strings.ToLower(policy.PCR11[phase]), res.PCRs[PCRUKI]; want != got {
		return reject("pcr 11 mismatch for phase %s: expected %s, got %s", phase, want, got)
	}
	var mismatched, unknown []string
	sysext, noSysext := "", ""
	firmwareMismatch := false
	compare := func(index int) {
		got := res.PCRs[index]
		want, sysexts, ok := policy.expected(index)
		switch {
		case v.recording:
		case !ok && index == PCRSysext:
			noSysext = sysexts
		case !ok:
			unknown = append(unknown, fmt.Sprint(index))
		case want != got && sysexts != "":
			mismatched = append(mismatched, fmt.Sprintf("pcr %d expected %s for %s, got %s", index, want, sysexts, got))
		case want != got:
			mismatched = append(mismatched, fmt.Sprintf("pcr %d expected %s, got %s", index, want, got))
			firmwareMismatch = firmwareMismatch || index != PCRSysext
		case sysexts != "":
			sysext = sysexts
		}
	}
	for _, i := range goldenFirmwarePCRs {
		compare(i)
	}
	if req.Stage == imds.StageReady {
		compare(PCRSysext)
	}
	if len(mismatched) > 0 {
		msg := "golden mismatch: " + strings.Join(mismatched, "; ")
		if firmwareMismatch {
			msg += v.firmwareVerdict(policy.GoldenFirmware)
		}
		return reject("%s", msg)
	}
	if noSysext != "" {
		return reject("no pcr 13 value for %s in the image policy: its sysexts entries lack them", noSysext)
	}
	if len(unknown) > 0 {
		return reject("no golden value for pcr %s in the image policy: the build and release pipeline records them (vm-manager image golden)", strings.Join(unknown, ","))
	}
	kc, err := replayKernelConfig(req.EventLog, req.UserspaceLog, values[PCRKernelConfig])
	if err != nil {
		return reject("pcr 12: %v", err)
	}
	if err := kc.check(policy.KernelCmdlineExtra); err != nil {
		return reject("%v", err)
	}
	bc, err := replayBootConfig(req.EventLog, req.UserspaceLog, values)
	if err != nil {
		return reject("%v", err)
	}
	res.BootConfig = bc.entries
	if err := bc.check(policy); err != nil {
		return reject("%v", err)
	}
	if got := res.PCRs[PCRSysext]; req.Stage == imds.StageInitrd && !slices.Contains(InitrdSysextPCRs(), got) {
		return reject("pcr 13 at the initrd stage is %s, not %s: an extension image extended the initrd%s",
			got, strings.Join(InitrdSysextPCRs(), " or "), loggedSysexts(req.EventLog))
	}
	_, quoted15 := values[PCRSystemIdentity]
	if n := len(policy.LayerCertificates); req.Stage == imds.StageReady && n > 0 && !policy.MeasuresLayerCertificates() {
		return reject("the vm is served %d layer certificates, but its image does not measure them (its policy.json lacks pcr15 %q) and cannot have enrolled them", n, PCR15LayerCertificates)
	}
	if req.Stage == imds.StageReady && quoted15 {
		measured, err := measuredLayerCertificates(req.UserspaceLog, values[PCRSystemIdentity])
		if err != nil {
			return reject("pcr 15: %v", err)
		}
		res.LayerCertificates = measured
		if err := compareLayerCertificates(policy.LayerCertificates, measured); err != nil {
			return reject("%v", err)
		}
	}

	res.Verified = true
	verdict := "verified"
	if v.recording {
		verdict = "recorded"
	}
	res.Message = fmt.Sprintf("%s: ak %s %s, pcr 11 phase %s", verdict, short(q.AKFingerprint), Certified, phase)
	res.Message += ", " + kc.summary() + ", " + bc.summary(policy)
	if sysext != "" {
		res.Message += ", pcr 13 " + sysext
	}
	switch n := len(res.LayerCertificates); {
	case req.Stage == imds.StageReady && !quoted15:
		res.Message += ", pcr 15 not quoted (the image predates layer certificates)"
	case n > 0:
		res.Message += fmt.Sprintf(", pcr 15 %d layer certificates", n)
	}
	if !v.enroll(vmID, req.Stage, q.AKFingerprint) {
		res.Verified = false
		if pinned, ok := v.pinned(vmID); ok {
			return reject(pinMismatch, short(q.AKFingerprint), short(pinned))
		}
		return reject("no ak enrolled for this vm: an initrd-stage quote must verify first")
	}
	v.store(vmID, req.Stage, res)
	return imds.QuoteResult{Verified: true, Message: res.Message}, nil
}

// firmwareVerdict is the suffix of a golden mismatch of a firmware PCR:
// whether this server boots the firmware build the values were recorded
// under. Empty when either build is unknown.
func (v *Verifier) firmwareVerdict(recorded *Firmware) string {
	booted := v.opts.Firmware
	if recorded == nil || booted == nil {
		return ""
	}
	if !recorded.SameBuild(*booted) {
		return fmt.Sprintf("; the golden values were recorded for firmware %s, this server boots %s: record them again for this firmware", recorded, booted)
	}
	return fmt.Sprintf("; the firmware is the build the golden values were recorded for (%s)", booted)
}

// Results returns the last verdict per stage for a VM, nil when none.
func (v *Verifier) Results(vmID string) map[imds.Stage]Result {
	v.mu.Lock()
	defer v.mu.Unlock()
	st, ok := v.vms[vmID]
	if !ok {
		return nil
	}
	out := make(map[imds.Stage]Result, len(st.results))
	for stage, r := range st.results {
		out[stage] = r.clone()
	}
	return out
}

// Result returns the last verdict for one stage of a VM.
func (v *Verifier) Result(vmID string, stage imds.Stage) (Result, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	st, ok := v.vms[vmID]
	if !ok {
		return Result{}, false
	}
	r, ok := st.results[stage]
	return r.clone(), ok
}

// ResetNonces drops the nonces issued to a VM so far; the VM service calls
// it before every boot of the VM, so a quote taken in an earlier boot (over
// a nonce it fetched but did not post) cannot stand in for the new one.
func (v *Verifier) ResetNonces(vmID string) {
	v.nonces.Forget(vmID)
}

// Forget drops the pinned AK, results and nonces of a VM; the VM service
// calls it when the VM is deleted.
func (v *Verifier) Forget(vmID string) {
	v.mu.Lock()
	delete(v.vms, vmID)
	v.mu.Unlock()
	v.nonces.Forget(vmID)
}

// Pin restores the attestation key a VM enrolled under an earlier
// vm-manager, from the fingerprint its record kept of the last verified
// initrd quote; a VM with a pin already keeps it.
func (v *Verifier) Pin(vmID, akFingerprint string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if st := v.stateLocked(vmID); st.ak == "" {
		st.ak = akFingerprint
		v.log.Info("attestation key restored from the vm record", "vm", vmID, "ak", akFingerprint)
	}
}

func (v *Verifier) pinned(vmID string) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	st, ok := v.vms[vmID]
	return st.fingerprint(), ok && st.ak != ""
}

// enroll checks the pin under the lock a verified quote is recorded under:
// an initrd quote enrolls the first AK, certified as every AK is, and every
// quote must match the pin.
func (v *Verifier) enroll(vmID string, stage imds.Stage, fingerprint string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	st := v.stateLocked(vmID)
	switch {
	case st.ak == "" && stage == imds.StageInitrd:
		st.ak = fingerprint
		v.log.Info("attestation key enrolled", "vm", vmID, "ak", fingerprint)
		return true
	case st.ak == "":
		return false
	default:
		return st.ak == fingerprint
	}
}

func (v *Verifier) store(vmID string, stage imds.Stage, r Result) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.stateLocked(vmID).results[stage] = r
}

func (v *Verifier) stateLocked(vmID string) *vmState {
	st, ok := v.vms[vmID]
	if !ok {
		st = &vmState{results: make(map[imds.Stage]Result)}
		v.vms[vmID] = st
	}
	return st
}

func (st *vmState) fingerprint() string {
	if st == nil {
		return ""
	}
	return st.ak
}

func (r Result) clone() Result {
	if r.PCRs != nil {
		pcrs := make(map[int]string, len(r.PCRs))
		for k, v := range r.PCRs {
			pcrs[k] = v
		}
		r.PCRs = pcrs
	}
	r.LayerCertificates = append([]string(nil), r.LayerCertificates...)
	r.BootConfig = append([]string(nil), r.BootConfig...)
	return r
}

// decodePCRs turns the request's sha256 bank into bytes for the indexes
// the quote selects; every selected index must be present.
func decodePCRs(bank map[string]string, selected []int) (map[int][]byte, error) {
	values := make(map[int][]byte, len(selected))
	for _, i := range selected {
		hexValue, ok := bank[fmt.Sprint(i)]
		if !ok {
			return nil, fmt.Errorf("pcrs.%s lacks index %d which the quote covers", Bank, i)
		}
		b, err := hex.DecodeString(hexValue)
		if err != nil {
			return nil, fmt.Errorf("pcrs.%s[%d] is not hex", Bank, i)
		}
		values[i] = b
	}
	return values, nil
}

func hexPCRs(values map[int][]byte) map[int]string {
	out := make(map[int]string, len(values))
	for i, b := range values {
		out[i] = hex.EncodeToString(b)
	}
	return out
}

func missingPCRs(have, need []int) []int {
	set := make(map[int]bool, len(have))
	for _, i := range have {
		set[i] = true
	}
	var missing []int
	for _, i := range need {
		if !set[i] {
			missing = append(missing, i)
		}
	}
	sort.Ints(missing)
	return missing
}

// short abbreviates a fingerprint for messages and logs.
func short(fingerprint string) string {
	if len(fingerprint) > 16 {
		return fingerprint[:16]
	}
	return fingerprint
}
