package vm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/giantswarm/vm-manager/internal/attest"
	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/layercert"
	"github.com/giantswarm/vm-manager/internal/network"
)

const imdsHeaderTimeout = 10 * time.Second

// networkResolver is the imds.Resolver of one network's IMDS. The caller is
// the VM the network's listener named for the connection (network.CallerVM),
// the VM whose switch port the connection came through; it must be a VM of
// this network holding the client address. Networks are separate L2
// segments and may share a CIDR, so neither the address alone nor a VM of
// another network ever resolves.
type networkResolver struct {
	s       *Service
	network string
}

// LookupByIP implements imds.Resolver: the guest behind the request's
// connection, cross-checked against ip.
func (r networkResolver) LookupByIP(ctx context.Context, ip netip.Addr) (imds.Instance, bool) {
	vmID, ok := network.CallerVM(ctx)
	if !ok {
		return imds.Instance{}, false
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	e, ok := r.s.vms[vmID]
	if !ok || e.rec.Network != r.network || e.rec.IP != ip.Unmap().String() || e.rec.State == StateDeleting {
		return imds.Instance{}, false
	}
	return instanceOf(e), true
}

func instanceOf(e *entry) imds.Instance {
	rec := e.rec.clone()
	return imds.Instance{
		ID:                rec.ID,
		Name:              rec.Name,
		Hostname:          rec.Hostname,
		Region:            rec.Region,
		Zone:              rec.Zone,
		SSHAuthorizedKeys: []string{rec.SSHPublicKey},
		KubernetesVersion: rec.KubernetesVersion,
		CNIVersion:        rec.CNIVersion,
		LayerCertificates: rec.LayerCertificates,
		Metadata:          rec.Metadata,
		UserData:          e.userData,
		UserDataReleased:  rec.Attestation.UserDataReleased,
		UserDataConsumed:  rec.UserDataConsumedAt != nil,
	}
}

// StoreReport implements imds.ReportSink: the last upload is kept in memory
// and as report.json, then handed to the metrics registry. A report the
// registry cannot parse is still stored, so GET /vms/{id}/report shows what
// the guest sent.
func (s *Service) StoreReport(ctx context.Context, vmID string, report json.RawMessage) error {
	s.mu.Lock()
	e, err := s.lookup(vmID)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	e.report = append([]byte(nil), report...)
	err = writeAtomic(e.rec.Paths.Report, e.report, 0o600)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := s.opts.Metrics.StoreReport(ctx, vmID, report); err != nil {
		s.log.Warn("guest report not exported as metrics", "id", vmID, "err", err)
	}
	return nil
}

// RejectReport implements imds.ReportRejecter: an upload the IMDS refused
// (too large, not JSON) is counted against the VM in the metrics registry.
func (s *Service) RejectReport(ctx context.Context, vmID, reason string) {
	s.opts.Metrics.RejectReport(ctx, vmID, reason)
}

// PolicyFor implements attest.PolicyProvider: the policy of the image the
// VM was created from, with the VM's Kubernetes version selecting the PCR
// 13 entry, the digests of the layer certificates the IMDS serves it as
// what PCR 15 must measure, the command line its current boot passed to
// systemd-stub as what PCR 12 must and the boot configuration of its first
// verified boot as what PCRs 1 and 5 must. Errors wrap attest.ErrNoPolicy
// when the image or its policy is missing or invalid, apierr.ErrNotFound
// for an unknown VM.
func (s *Service) PolicyFor(_ context.Context, vmID string) (attest.Policy, error) {
	v, err := s.Get(vmID)
	if err != nil {
		return attest.Policy{}, err
	}
	img, err := s.opts.Images.Get(v.Image)
	if err != nil {
		return attest.Policy{}, fmt.Errorf("%w: image %s of vm %s: %v", attest.ErrNoPolicy, v.Image, vmID, err)
	}
	if img.Policy == nil {
		return attest.Policy{}, fmt.Errorf("%w: image %s has no policy.json", attest.ErrNoPolicy, img.Ref())
	}
	p, err := attest.ParsePolicy(img.Policy)
	if err != nil {
		return attest.Policy{}, fmt.Errorf("%w: image %s: %v", attest.ErrNoPolicy, img.Ref(), err)
	}
	p.KubernetesVersion = v.KubernetesVersion
	p.CNIVersion = v.CNIVersion
	p.KernelCmdlineExtra = v.KernelCmdlineExtra
	p.BootConfig = v.BootConfig
	if p.LayerCertificates, err = layercert.Digests(v.LayerCertificates); err != nil {
		return attest.Policy{}, fmt.Errorf("%w: vm %s: %v", attest.ErrNoPolicy, vmID, err)
	}
	return p, nil
}

// EndorsementKey implements attest.EndorsementKeyProvider: the key the VM's
// record holds (VM.EndorsementKey), read from the VM's vTPM before its
// first QEMU. A VM without one fails the challenge.
func (s *Service) EndorsementKey(_ context.Context, vmID string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.lookup(vmID)
	if err != nil {
		return nil, err
	}
	if len(e.rec.EndorsementKey) == 0 {
		return nil, fmt.Errorf("vm %s has no endorsement key on record", vmID)
	}
	return append([]byte(nil), e.rec.EndorsementKey...), nil
}

// ResultSource is implemented by attestors that keep more than the verdict
// of a quote (attest.Verifier); the record copies the details.
type ResultSource interface {
	Result(vmID string, stage imds.Stage) (attest.Result, bool)
}

// Pinner is implemented by attestors that pin a VM's attestation key
// (attest.Verifier); Load restores the pin from the VM's record.
type Pinner interface {
	Pin(vmID, akFingerprint string)
}

// NonceResetter is implemented by attestors that issue nonces
// (attest.Verifier); every installed boot starts without the VM's earlier
// nonces (startBoot).
type NonceResetter interface {
	ResetNonces(vmID string)
}

// Forgetter is implemented by attestors that hold per-VM state
// (attest.Verifier: the pinned key, verdicts, nonces); Delete calls it.
type Forgetter interface {
	Forget(vmID string)
}

// recordingAttestor wraps the configured Attestor and writes its verdicts
// into the VM record: the first challenge moves a booting VM to attesting, a
// verified initrd quote releases user-data (imds.ReleasesUserData). The
// QuoteResult passes through; the IMDS handler fills in UserDataReleased.
type recordingAttestor struct {
	s     *Service
	inner imds.Attestor
}

func (a recordingAttestor) Challenge(ctx context.Context, vmID string, akPub []byte) (imds.Challenge, error) {
	ch, err := a.inner.Challenge(ctx, vmID, akPub)
	if err != nil {
		return imds.Challenge{}, err
	}
	a.s.onNonce(vmID)
	return ch, nil
}

func (a recordingAttestor) SubmitQuote(ctx context.Context, vmID string, req imds.QuoteRequest) (imds.QuoteResult, error) {
	res, err := a.inner.SubmitQuote(ctx, vmID, req)
	if err != nil {
		return res, err
	}
	q := &Quote{Verified: res.Verified, Message: res.Message, At: a.s.clock.Now()}
	if src, ok := a.inner.(ResultSource); ok {
		if r, ok := src.Result(vmID, req.Stage); ok {
			q.AKFingerprint, q.PCRs, q.LayerCertificates, q.BootConfig = r.AKFingerprint, r.PCRs, r.LayerCertificates, r.BootConfig
		}
	}
	a.s.recordQuote(vmID, req.Stage, q)
	return res, nil
}

func (s *Service) onNonce(vmID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.lookup(vmID)
	if err != nil {
		return
	}
	if e.rec.Attestation.NonceIssuedAt == nil {
		e.rec.Attestation.NonceIssuedAt = s.now()
	}
	if e.rec.State == StateBooting {
		e.rec.State = StateAttesting
	}
	s.save(e)
	s.broadcastLocked()
}

// recordQuote stores the verdict of the running boot's quote, releases
// user-data on a verified initrd quote (imds.ReleasesUserData), consumes it
// on a verified ready-stage quote of a boot it was released to (that boot is
// past Ignition) and refuses the boot on a rejected quote of any stage: its
// QEMU is killed and the VM fails with the verdict (refuseLocked). The boot
// configuration of the VM's first verified initrd quote is kept
// (VM.BootConfig). A quote of a boot that is gone or already refused is
// dropped.
func (s *Service) recordQuote(vmID string, stage imds.Stage, q *Quote) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.lookup(vmID)
	if err != nil || e.proc == nil || e.proc.refused != "" {
		return
	}
	switch stage {
	case imds.StageInitrd:
		e.rec.Attestation.Initrd = q
	case imds.StageReady:
		e.rec.Attestation.Ready = q
	}
	if !q.Verified {
		// A vTPM that stalled in the firmware loses the measurements the
		// quote is checked against (pcr 11 all zeros): the stall the run's
		// console shows is named in front of the verdict.
		s.refuseLocked(e, withVTPMFailure(e.rec.Paths.Console, fmt.Sprintf("%s attestation rejected: %s", stage, q.Message)))
	}
	if imds.ReleasesUserData(stage, q.Verified) {
		e.rec.Attestation.UserDataReleased = true
	}
	if stage == imds.StageInitrd && q.Verified && len(e.rec.BootConfig) == 0 && len(q.BootConfig) > 0 {
		e.rec.BootConfig = slices.Clone(q.BootConfig)
		s.log.Info("boot configuration recorded", "id", vmID, "entries", len(q.BootConfig))
	}
	if stage == imds.StageReady && q.Verified && e.rec.Attestation.UserDataReleased {
		s.consumeUserDataLocked(e)
	}
	s.save(e)
	s.broadcastLocked()
	s.log.Info("attestation quote", "id", vmID, "stage", stage, "verified", q.Verified, "ak", q.AKFingerprint, "userDataReleased", e.rec.Attestation.UserDataReleased)
}

// consumeUserDataLocked drops the user-data of a VM whose boot is past
// Ignition: the record names the moment and is persisted first, then the
// copy in memory and the file go, so a restart in between finds the record
// consumed and removes the file on Load (loadEntry). A VM without user-data
// or one that consumed it already is left alone. The caller holds s.mu.
func (s *Service) consumeUserDataLocked(e *entry) {
	if e.rec.UserDataConsumedAt != nil || len(e.userData) == 0 {
		return
	}
	e.rec.UserDataConsumedAt = s.now()
	e.userData = nil
	s.save(e)
	s.removeUserData(e)
	s.log.Info("user-data consumed", "id", e.rec.ID)
}

// removeUserData removes the user-data file of a VM that consumed it.
func (s *Service) removeUserData(e *entry) {
	if err := os.Remove(e.rec.Paths.UserData); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Error("removing consumed user-data", "id", e.rec.ID, "err", err)
	}
}

// IMDSDeps is the imds.Handler wiring of the named network's IMDS: a
// resolver that knows that network's leases only, the recording attestor,
// the report sink and the sysupdate tree of the image directory. Every
// network gets its own handler, so the VM ID a request resolves to, and
// with it every nonce, quote and report it addresses, is that of the VM
// holding the caller's address on the network the request arrived on.
func (s *Service) IMDSDeps(networkName string) imds.Deps {
	return imds.Deps{
		Resolver:  networkResolver{s: s, network: networkName},
		Attestor:  recordingAttestor{s: s, inner: s.opts.Attestor},
		Reports:   s,
		Artifacts: imds.FSArtifacts{FS: os.DirFS(s.opts.Images.SysupdateDir())},
		Log:       s.log.With("network", networkName),
	}
}

// ServeIMDS serves the metadata service inside the named network. It is
// idempotent and must run before a guest on that network boots; Load and
// CreateNetwork call it.
func (s *Service) ServeIMDS(_ context.Context, name string) error {
	s.mu.Lock()
	_, running := s.imds[name]
	s.mu.Unlock()
	if running {
		return nil
	}
	nw, err := s.opts.Networks.Get(name)
	if err != nil {
		return err
	}
	ln, err := nw.ListenIMDS()
	if err != nil {
		return fmt.Errorf("listen imds on %s: %w", name, err)
	}
	srv := &http.Server{Handler: imds.Handler(s.IMDSDeps(name)), ConnContext: network.ConnContext, ReadHeaderTimeout: imdsHeaderTimeout}

	s.mu.Lock()
	if _, running := s.imds[name]; running {
		s.mu.Unlock()
		return ln.Close()
	}
	s.imds[name] = &imdsServer{srv: srv, ln: ln}
	s.mu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Warn("imds server stopped", "network", name, "err", err)
		}
	}()
	s.log.Info("imds serving", "network", name)
	return nil
}

func (i *imdsServer) close(ctx context.Context) error {
	sctx, cancel := context.WithTimeout(ctx, imdsHeaderTimeout)
	defer cancel()
	if err := i.srv.Shutdown(sctx); err != nil {
		_ = i.srv.Close()
		return err
	}
	return nil
}
