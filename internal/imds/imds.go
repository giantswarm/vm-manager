package imds

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/netip"
	"path"

	"github.com/giantswarm/vm-manager/internal/nonce"
)

// Instance is what the Resolver knows about the VM behind a client address.
// It is a plain value so the VM service can build it from its own state
// without importing anything from this package but the type.
type Instance struct {
	// ID is vm-manager's VM ID, served as /instance-id and used to address
	// the Attestor and the ReportSink.
	ID string
	// Name is the VM name; it stands in for Hostname when that is empty.
	Name string
	// Hostname is served as /hostname.
	Hostname string
	// Region is the host name, served as /region.
	Region string
	// Zone is the network name, served as /zone.
	Zone string
	// SSHAuthorizedKeys are served as /public-keys/<n>; key 0 becomes the
	// guest's root authorized key.
	SSHAuthorizedKeys []string
	// KubernetesVersion is served as /kubernetes-version.
	KubernetesVersion string
	// CNIVersion is served as /cni-version.
	CNIVersion string
	// LayerCertificates are the installation's layer certificates, one PEM
	// certificate per element, served concatenated in this order as
	// /layer-certificates.
	LayerCertificates []string
	// Metadata is served as /metadata/<k>.
	Metadata map[string]string
	// UserData is the CAPI bootstrap data (Ignition JSON), served as
	// /user-data once released.
	UserData []byte
	// UserDataReleased is set by the VM service once an initrd-stage quote
	// verified (see ReleasesUserData).
	UserDataReleased bool
	// UserDataConsumed is set by the VM service once the boot that applied
	// the user-data is past Ignition; UserData is empty from then on and
	// /user-data answers 410.
	UserDataConsumed bool
}

// Resolver maps the caller of a request to its VM on the network the Handler
// serves. ctx is the request's context, which carries what the server's
// ConnContext learnt about the connection: the VM service resolves the VM
// the network named for it and checks it against ip, the client address.
// Networks may share a CIDR, so a Resolver knows one network's VMs only and
// every network gets its own Handler.
type Resolver interface {
	LookupByIP(ctx context.Context, ip netip.Addr) (Instance, bool)
}

// Stage is the boot phase a quote is taken in.
type Stage string

// Stages the guest agent quotes at.
const (
	// StageInitrd is quoted from the initrd before user-data is fetched; it
	// is the only stage that releases /user-data.
	StageInitrd Stage = "initrd"
	// StageReady is quoted once the system is up and is recorded for
	// get_vm_attestation.
	StageReady Stage = "ready"
)

// Valid reports whether s is a stage the contract knows.
func (s Stage) Valid() bool {
	return s == StageInitrd || s == StageReady
}

// ChallengeRequest is the body of POST /attest/challenge: the attestation
// key the guest will quote with, its TPMT_PUBLIC (base64 in JSON).
type ChallengeRequest struct {
	AKPub []byte `json:"ak_pub"`
}

// Challenge is the answer to a ChallengeRequest: a fresh nonce sealed for
// the attestation key under the VM's endorsement key, which vm-manager read
// from the VM's vTPM before the guest first ran (TPM2_MakeCredential). Only
// that vTPM recovers the nonce, and only while the key is loaded in it
// (TPM2_ActivateCredential), so a quote over the nonce signed by the key
// certifies that the key lives in the VM's own vTPM. Binary fields are
// base64 in JSON; they are the TPM2B_ID_OBJECT and TPM2B_ENCRYPTED_SECRET
// buffers ActivateCredential takes.
type Challenge struct {
	CredentialBlob  []byte `json:"credential_blob"`
	EncryptedSecret []byte `json:"encrypted_secret"`
}

// QuoteRequest is the body of POST /attest/quote. Binary fields are base64
// in JSON; PCRs is bank -> index -> hex digest, e.g. pcrs.sha256["11"].
// Nonce is the hex of the nonce the guest recovered from its Challenge, and
// AKPub the key that Challenge was issued for.
type QuoteRequest struct {
	Stage        Stage                        `json:"stage"`
	Nonce        string                       `json:"nonce"`
	AKPub        []byte                       `json:"ak_pub"`
	Quote        []byte                       `json:"quote"`
	Signature    []byte                       `json:"signature"`
	PCRs         map[string]map[string]string `json:"pcrs"`
	EventLog     []byte                       `json:"event_log,omitempty"`
	UserspaceLog []byte                       `json:"userspace_log,omitempty"`
}

// QuoteResult is the body of the POST /attest/quote response. Verified says
// whether the Attestor accepted the quote; UserDataReleased whether that, per
// ReleasesUserData, unlocked /user-data.
type QuoteResult struct {
	Stage            Stage  `json:"stage"`
	Verified         bool   `json:"verified"`
	UserDataReleased bool   `json:"user_data_released"`
	Message          string `json:"message,omitempty"`
}

// ReleasesUserData is the gating rule: only a verified initrd-stage quote
// unlocks /user-data. The handler reports it in QuoteResult and the VM
// service applies it when it persists Instance.UserDataReleased.
func ReleasesUserData(stage Stage, verified bool) bool {
	return verified && stage == StageInitrd
}

// Attestor issues challenges and judges quotes. A rejected quote is a
// QuoteResult with Verified false, not an error; errors wrapping
// apierr.ErrInvalid answer 400, apierr.ErrNotFound 404, anything else 500.
// Implementations fill Verified and Message; the handler sets Stage and
// UserDataReleased (ReleasesUserData) so every Attestor answers by the same
// rule.
type Attestor interface {
	// Challenge issues a nonce for the attestation key akPub (its
	// TPMT_PUBLIC), sealed under the VM's endorsement key.
	Challenge(ctx context.Context, vmID string, akPub []byte) (Challenge, error)
	SubmitQuote(ctx context.Context, vmID string, req QuoteRequest) (QuoteResult, error)
}

// ReportSink stores what systemd-report upload POSTs to /report.
type ReportSink interface {
	StoreReport(ctx context.Context, vmID string, report json.RawMessage) error
}

// Reasons a /report upload is refused before it reaches the ReportSink.
const (
	// ReportTooLarge is a body beyond MaxReportBody.
	ReportTooLarge = "too_large"
	// ReportInvalid is a body that is not JSON.
	ReportInvalid = "invalid"
)

// ReportRejecter is implemented by a ReportSink that counts the uploads the
// handler refused (ReportTooLarge, ReportInvalid), so a guest's excess shows
// up in its metrics instead of vanishing.
type ReportRejecter interface {
	RejectReport(ctx context.Context, vmID, reason string)
}

// ArtifactSource backs /sysupdate/<component>/<name>. Open returns
// fs.ErrNotExist (or fs.ErrInvalid) for anything that is not a regular file
// the guest may fetch; the handler turns that into 404.
type ArtifactSource interface {
	Open(component, name string) (fs.File, error)
}

// FSArtifacts serves component directories below one fs.FS, typically
// os.DirFS of the host's sysupdate tree: <root>/<component>/<name>.
type FSArtifacts struct {
	FS fs.FS
}

// Open implements ArtifactSource.
func (a FSArtifacts) Open(component, name string) (fs.File, error) {
	return a.FS.Open(path.Join(component, name))
}

// NonceTTL is how long the nonce of a /attest/challenge stays valid: the
// Attestor keeps its nonces in a nonce.Store with the defaults.
const NonceTTL = nonce.DefaultTTL
