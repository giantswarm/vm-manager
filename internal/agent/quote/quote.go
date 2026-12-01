// Package quote builds the TPM 2.0 quote the guest agent posts to the IMDS
// (docs/design.md "Attestation protocol"). It is the guest half of the
// contract whose host half is imds.QuoteRequest: every field the verifier
// reads is produced here, so the verifier's tests can drive this package
// against a TPM simulator instead of hand-crafting quotes.
//
// # Keys
//
// The attestation key is an ECC P-256 restricted signing key
// (tpmquote.AKTemplate, shared with the verifier so both sides agree on it)
// created once under the storage hierarchy's SRK (tpm2.ECCSRKTemplate) and
// made persistent at AKHandle. The vTPM state of a VM survives the installer
// boot, the installed boots and every reboot, so all quotes of one VM carry
// the same AK. The verifier certifies the AK against the VM's endorsement key
// on every quote: the IMDS answers the AK's public area with a nonce sealed
// for the AK under the EK vm-manager read from the vTPM before the guest
// first ran (imds.Challenge), and Session.Activate recovers it with
// TPM2_ActivateCredential and the EK, derived from tpmquote.EKTemplate in
// the endorsement hierarchy each time. The quote is taken over that nonce.
//
// The vTPM has no hierarchy auth values set, so every command uses an empty
// password session, the EK's policy (PolicySecret of the endorsement
// hierarchy) included.
//
// # Measurements
//
// Stage initrd quotes PCRs 0-7, 11 (phase enter-initrd), 12 (the kernel
// command lines systemd-boot and systemd-stub measured, which the verifier
// replays from the firmware event log) and 13 (an extension image loaded
// from the ESP would be there); stage ready adds PCR 15 for the layer
// certificates the initrd enrolled, whose words the verifier reads from the
// userspace log, and PCR 13 then carries the merged system extensions. Only the sha256 bank is quoted. The firmware event
// log and systemd's userspace measurement log are attached when present; the
// initrd may not have the userspace log yet, which is not an error.
package quote

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"

	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/tpmquote"
)

// Defaults for Options.
const (
	// DefaultDevice is the in-kernel resource manager of the vTPM.
	DefaultDevice = "/dev/tpmrm0"
	// DefaultFirmwareLog is the TCG event log the kernel exposes.
	DefaultFirmwareLog = "/sys/kernel/security/tpm0/binary_bios_measurements"
	// DefaultUserspaceLog is systemd's measurement log (pcrphase, pcrextend).
	DefaultUserspaceLog = "/run/log/systemd/tpm2-measure.log"
)

// Bank is the only PCR bank quoted; it keys imds.QuoteRequest.PCRs.
const Bank = "sha256"

// bankAlg is Bank as a TPM algorithm.
const bankAlg = tpm2.TPMAlgSHA256

// Options select the TPM and the logs. The zero value opens DefaultDevice
// and reads the default logs.
type Options struct {
	// TPM is an open transport; nil opens Device. Tests inject a simulator.
	TPM transport.TPM
	// Device is the TPM character device; empty means DefaultDevice.
	Device string
	// FirmwareLog is the firmware event log path; empty means
	// DefaultFirmwareLog. A missing file is skipped.
	FirmwareLog string
	// UserspaceLog is the systemd measurement log path; empty means
	// DefaultUserspaceLog. A missing file is skipped.
	UserspaceLog string
}

// Selection returns the PCR indexes quoted at stage, in ascending order.
func Selection(stage imds.Stage) ([]uint, error) {
	switch stage {
	case imds.StageInitrd:
		return []uint{0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13}, nil
	case imds.StageReady:
		return []uint{0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 15}, nil
	default:
		return nil, fmt.Errorf("unknown stage %q", stage)
	}
}

// Session is the guest's TPM for one attestation: the TPM of its Options,
// open until Close, and the persistent AK, ensured when it opened.
type Session struct {
	opts Options
	tpm  transport.TPMCloser
	ak   *AK
}

// OpenSession opens the TPM of opts and ensures the persistent AK.
func OpenSession(opts Options) (*Session, error) {
	tpm, err := Open(opts)
	if err != nil {
		return nil, err
	}
	ak, err := EnsureAK(tpm)
	if err != nil {
		_ = tpm.Close()
		return nil, fmt.Errorf("attestation key: %w", err)
	}
	return &Session{opts: opts, tpm: tpm, ak: ak}, nil
}

// Close closes the TPM.
func (s *Session) Close() error { return s.tpm.Close() }

// AKPublic is the AK's TPMT_PUBLIC, the ak_pub of the challenge and of the
// quote.
func (s *Session) AKPublic() []byte { return s.ak.PublicBytes }

// Activate recovers the nonce a challenge sealed for the AK under the VM's
// endorsement key (TPM2_ActivateCredential with the EK derived from
// tpmquote.EKTemplate) and returns it hex-encoded, the quote's nonce. It
// fails for a challenge sealed under another TPM's EK or for another key.
func (s *Session) Activate(c imds.Challenge) (string, error) {
	ek, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(tpmquote.EKTemplate)}.Execute(s.tpm)
	if err != nil {
		return "", fmt.Errorf("create endorsement key: %w", err)
	}
	defer flush(s.tpm, ek.ObjectHandle)
	rsp, err := tpm2.ActivateCredential{
		ActivateHandle: tpm2.NamedHandle{Handle: s.ak.Handle, Name: s.ak.Name},
		KeyHandle:      tpm2.AuthHandle{Handle: ek.ObjectHandle, Name: ek.Name, Auth: tpm2.Policy(tpm2.TPMAlgSHA256, 16, ekPolicy)},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: c.CredentialBlob},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: c.EncryptedSecret},
	}.Execute(s.tpm)
	if err != nil {
		return "", fmt.Errorf("activate credential: %w", err)
	}
	return hex.EncodeToString(rsp.CertInfo.Buffer), nil
}

// ekPolicy satisfies the policy of the TCG EK templates: PolicySecret of the
// endorsement hierarchy, whose auth is empty.
func ekPolicy(tpm transport.TPM, handle tpm2.TPMISHPolicy, nonceTPM tpm2.TPM2BNonce) error {
	_, err := tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: handle, NonceTPM: nonceTPM}.Execute(tpm)
	return err
}

// Quote produces the request for stage with nonce (hex, as Activate returns
// it) as qualifying data: it reads the PCRs of Selection, quotes them with
// the AK and attaches the event logs.
func (s *Session) Quote(stage imds.Stage, nonce string) (imds.QuoteRequest, error) {
	pcrs, err := Selection(stage)
	if err != nil {
		return imds.QuoteRequest{}, err
	}
	qualifying, err := DecodeNonce(nonce)
	if err != nil {
		return imds.QuoteRequest{}, err
	}
	values, err := ReadPCRs(s.tpm, bankAlg, pcrs)
	if err != nil {
		return imds.QuoteRequest{}, fmt.Errorf("read pcrs: %w", err)
	}
	attest, sig, err := s.ak.Quote(s.tpm, bankAlg, pcrs, qualifying)
	if err != nil {
		return imds.QuoteRequest{}, fmt.Errorf("quote: %w", err)
	}

	req := imds.QuoteRequest{
		Stage:     stage,
		Nonce:     nonce,
		AKPub:     s.ak.PublicBytes,
		Quote:     attest,
		Signature: sig,
		PCRs:      map[string]map[string]string{Bank: hexPCRs(values)},
	}
	opts := s.opts
	if isSocket(orDefault(opts.Device, DefaultDevice)) {
		// A socket is a swtpm on a development host; the host's own event
		// logs describe a different TPM and are left out.
		return req, nil
	}
	if req.EventLog, err = readOptional(orDefault(opts.FirmwareLog, DefaultFirmwareLog)); err != nil {
		return imds.QuoteRequest{}, err
	}
	if req.UserspaceLog, err = readOptional(orDefault(opts.UserspaceLog, DefaultUserspaceLog)); err != nil {
		return imds.QuoteRequest{}, err
	}
	return req, nil
}

// Open returns the TPM of opts: the injected transport, or the device opened
// for the caller to close. Device may also be the unix socket of a
// `swtpm socket --tpm2 --server type=unixio,path=...`, which is how the
// agent is exercised on a development host without a TPM device.
func Open(opts Options) (transport.TPMCloser, error) {
	if opts.TPM != nil {
		return nopCloser{opts.TPM}, nil
	}
	dev := orDefault(opts.Device, DefaultDevice)
	openDev := linuxtpm.Open
	if isSocket(dev) {
		openDev = linuxudstpm.Open
	}
	tpm, err := openDev(dev)
	if err != nil {
		return nil, fmt.Errorf("open tpm %s: %w", dev, err)
	}
	return tpm, nil
}

// isSocket reports whether path exists and is a unix socket.
func isSocket(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

// nopCloser lets an injected transport be used where a closer is expected
// without taking ownership of it.
type nopCloser struct{ transport.TPM }

func (nopCloser) Close() error { return nil }

// readOptional returns the file's bytes, or nil when it does not exist.
// maxEventLogBytes bounds one event log; real logs are tens of kilobytes,
// and the initrd has little memory to spare for a pathological one.
const maxEventLogBytes = 4 << 20

func readOptional(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- fixed kernel/systemd log paths, overridden only by tests
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read event log %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxEventLogBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read event log %s: %w", path, err)
	}
	if len(data) > maxEventLogBytes {
		return nil, fmt.Errorf("read event log %s: larger than %d bytes", path, maxEventLogBytes)
	}
	return data, nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
