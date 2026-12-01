package vm

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/giantswarm/vm-manager/internal/apierr"
	"github.com/giantswarm/vm-manager/internal/layercert"
	"github.com/giantswarm/vm-manager/internal/network"
	"github.com/giantswarm/vm-manager/internal/runtime/proc"
	"github.com/giantswarm/vm-manager/internal/runtime/qemu"
)

// State is where a VM is in its lifecycle; see the package documentation for
// the transitions.
type State string

const (
	StateCreating   State = "creating"
	StateInstalling State = "installing"
	StateBooting    State = "booting"
	StateAttesting  State = "attesting"
	StateReady      State = "ready"
	StateRunning    State = "running"
	StateStopping   State = "stopping"
	StateStopped    State = "stopped"
	StateFailed     State = "failed"
	StateDeleting   State = "deleting"
)

// Live reports whether a QEMU process belongs to this state.
func (s State) Live() bool {
	switch s {
	case StateInstalling, StateBooting, StateAttesting, StateReady, StateRunning, StateStopping:
		return true
	default:
		return false
	}
}

// WaitFor is the milestone Create blocks on before returning.
type WaitFor string

const (
	// WaitNone returns as soon as the installer boot has started.
	WaitNone WaitFor = "none"
	// WaitInstalled returns once the installer exited and the VM boots from its disk.
	WaitInstalled WaitFor = "installed"
	// WaitAttested returns once user-data is released: after a verified initrd
	// quote.
	WaitAttested WaitFor = "attested"
	// WaitReady returns once the guest sent READY=1 after a verified
	// ready-stage quote of the same boot.
	WaitReady WaitFor = "ready"
)

// Valid reports whether w is a known milestone; the empty string means WaitNone.
func (w WaitFor) Valid() bool {
	switch w {
	case "", WaitNone, WaitInstalled, WaitAttested, WaitReady:
		return true
	default:
		return false
	}
}

// Errors Create's wait and the lifecycle methods return besides the apierr
// sentinels. The VM record is returned alongside so the caller can report it.
var (
	// ErrTimeout is a WaitFor milestone that was not reached in time; the VM
	// keeps running.
	ErrTimeout = errors.New("timeout")
	// ErrFailed is a VM that reached StateFailed (or stopped) before the
	// awaited milestone; LastError has the details.
	ErrFailed = errors.New("vm failed")
)

// Spec is what a caller asks for in create_vm.
type Spec struct {
	// Name is the VM name, a DNS label; it is also the default hostname.
	Name string `json:"name"`
	// Image is an image reference ("giantswarm-vm-base" or
	// "giantswarm-vm-base_0.1.0"); empty picks the catalog default. The VM
	// record carries the resolved reference.
	Image string `json:"image"`
	// KubernetesVersion is served as /kubernetes-version; empty picks the
	// highest version the image offers, none when it offers none.
	KubernetesVersion string `json:"kubernetesVersion,omitempty"`
	// CNIVersion is served as /cni-version, the CNI sysext ("<cni>-<release>")
	// merged next to the Kubernetes one; empty picks the image's default CNI
	// when the VM has a Kubernetes version, none otherwise.
	CNIVersion string `json:"cniVersion,omitempty"`
	CPUs       int    `json:"cpus"`
	MemoryMiB  int    `json:"memoryMiB"`
	DiskGiB    int    `json:"diskGiB"`
	// Network names the network the VM attaches to.
	Network string `json:"network"`
	// UserData is the CAPI bootstrap data (Ignition JSON) served as /user-data
	// once released; kept in its own file, never in vm.json.
	UserData []byte `json:"-"`
	// Hostname defaults to Name.
	Hostname string `json:"hostname,omitempty"`
	// Metadata is served as /metadata/<key>.
	Metadata map[string]string `json:"metadata,omitempty"`
	// Region and Zone default to Options.Region (the host name) and the
	// network name.
	Region string `json:"region,omitempty"`
	Zone   string `json:"zone,omitempty"`
	// LayerCertificates are the installation's layer certificates, one
	// canonical PEM certificate per element in the caller's order
	// (layercert.Normalize), served as /layer-certificates; the ready quote
	// must measure exactly these into PCR 15.
	LayerCertificates []string `json:"layerCertificates,omitempty"`
	// WaitFor makes Create block until the milestone is reached.
	WaitFor WaitFor `json:"-"`
}

// Quote is the recorded outcome of one attestation stage. AKFingerprint,
// PCRs and LayerCertificates are filled from the Attestor's result when it
// keeps one (internal/attest): the sha256 fingerprint of the key that signed
// the quote, the quoted sha256 PCR values by index and the layer
// certificates measured.
type Quote struct {
	Verified      bool           `json:"verified"`
	Message       string         `json:"message,omitempty"`
	At            time.Time      `json:"at"`
	AKFingerprint string         `json:"akFingerprint,omitempty"`
	PCRs          map[int]string `json:"pcrs,omitempty"`
	// LayerCertificates are the sha256 digests of the layer certificates
	// the ready quote measured into PCR 15, in order.
	LayerCertificates []string `json:"layerCertificates,omitempty"`
	// BootConfig is the boot configuration the quote's PCRs 1 and 5
	// measured: the firmware's boot variables and systemd-boot's
	// loader.conf, each as "<name>=<sha256>".
	BootConfig []string `json:"bootConfig,omitempty"`
}

// Attestation summarizes the current boot's attestation; it is reset on every
// installed boot so user-data is gated again and the boot is judged anew.
type Attestation struct {
	// UserDataReleased says whether /user-data is served.
	UserDataReleased bool `json:"userDataReleased"`
	// NonceIssuedAt is when the guest first asked for a challenge (its
	// nonce) in this boot.
	NonceIssuedAt *time.Time `json:"nonceIssuedAt,omitempty"`
	// Initrd is the quote that gates user-data, Ready the one taken once the
	// system is up (PCR 13 included).
	Initrd *Quote `json:"initrd,omitempty"`
	Ready  *Quote `json:"ready,omitempty"`
}

// Paths are the files of one VM below <state>/vms/<id>.
type Paths struct {
	Dir       string `json:"dir"`
	Volume    string `json:"volume"`
	Console   string `json:"console"`
	TPMState  string `json:"tpmState"`
	OVMFVars  string `json:"ovmfVars"`
	QMPSocket string `json:"qmpSocket"`
	SSHKey    string `json:"sshKey"`
	UserData  string `json:"userData"`
	Report    string `json:"report"`
	// QEMULog is QEMU's own stdout/stderr (not the serial console); the
	// swtpm log (tpm.LogName) sits next to it in Dir.
	QEMULog string `json:"qemuLog"`
	// UEFIDB is the VM's copy of the certificate of the image it was
	// created from, which every QEMU start writes into OVMFVars as PK, KEK and db
	// (qemu.Spec.UEFIDB).
	UEFIDB string `json:"uefiDB,omitempty"`
}

// Processes are the host processes of the VM's current run, persisted so
// that a restarted vm-manager can reattach to them (Load); nil while no
// process runs. Unit is empty under the plain process launcher, whose
// processes cannot be reattached.
type Processes struct {
	QEMU proc.Handle `json:"qemu"`
	TPM  proc.Handle `json:"swtpm"`
}

// VM is the persisted record of one VM (<state>/vms/<id>/vm.json).
type VM struct {
	ID string `json:"id"`
	Spec
	State State `json:"state"`
	// Phase is the boot phase of the current (or last) QEMU process.
	Phase qemu.Phase `json:"phase,omitempty"`
	// IP and MAC are the VM's lease on its network, CID its vsock context id.
	IP  string `json:"ip,omitempty"`
	MAC string `json:"mac,omitempty"`
	CID uint32 `json:"cid"`
	// UID is the user, and group, the VM's QEMU and swtpm run as when
	// vm-manager runs as root (Options.UIDBase, isolation.go); 0 otherwise,
	// and on a record from before per-VM users until its next start.
	UID uint32 `json:"uid,omitempty"`
	// MachineID seeds /etc/machine-id; it must not change between phases.
	MachineID string `json:"machineID"`
	// Booted is set once an installed boot reached READY=1; only the first
	// installed boot gets ignition.firstboot.
	Booted bool `json:"booted"`
	// SecureBoot is set on every VM created from an image signed for Secure
	// Boot, which Create requires: every start enrolls the image's
	// certificate as PK, KEK and db (qemu.Spec.UEFIDB). A VM installed from
	// an older image has it unset and does not start.
	SecureBoot bool `json:"secureBoot,omitempty"`
	// UserDataConsumedAt is when the boot the user-data was released to was
	// past Ignition, told by its verified ready-stage quote or its READY=1,
	// whichever came first. The user-data was dropped from memory and from the state
	// directory at that moment; the IMDS answers 410 for it from then on and
	// no later boot runs Ignition. Unset for a VM without user-data.
	UserDataConsumedAt *time.Time `json:"userDataConsumedAt,omitempty"`
	// KernelCmdlineExtra is the command line the current (or last)
	// installed boot passed to systemd-stub through the SMBIOS string
	// io.systemd.stub.kernel-cmdline-extra: ignition.firstboot on a boot
	// that runs Ignition (the first installed boot, until the user-data is
	// consumed), empty otherwise. PCR 12 of that boot measures it
	// (attest.Policy.KernelCmdlineExtra).
	KernelCmdlineExtra string `json:"kernelCmdlineExtra,omitempty"`
	// Status is the last STATUS= the guest sent over the notify socket.
	Status string `json:"status,omitempty"`
	// EndorsementKey is the public area (TPMT_PUBLIC) of the endorsement key
	// of the VM's vTPM, which vm-manager read from the vTPM itself before
	// the VM's first QEMU (tpm.Manager.EndorsementKey); every attestation
	// key the VM quotes with is certified against it (attest, "Certified
	// attestation key"). A record from before has none until its next
	// start reads it, before that start's QEMU.
	EndorsementKey []byte `json:"endorsementKey,omitempty"`
	// BootConfig is the boot configuration the VM's first verified boot
	// measured into PCRs 1 and 5 (Quote.BootConfig), kept from its first
	// verified initrd quote on: every later boot must measure it again, so
	// a boot variable or loader.conf changed in the guest fails the next
	// boot (attest.Policy.BootConfig). A record from before has none until
	// its next verified boot.
	BootConfig []string `json:"bootConfig,omitempty"`
	// SSHPublicKey is vm-manager's per-VM key, the first root authorized key.
	SSHPublicKey string      `json:"sshPublicKey"`
	Attestation  Attestation `json:"attestation"`

	CreatedAt   time.Time  `json:"createdAt"`
	InstalledAt *time.Time `json:"installedAt,omitempty"`
	// BootedAt is when the current installed boot started, ReadyAt when it
	// sent READY=1.
	BootedAt *time.Time `json:"bootedAt,omitempty"`
	ReadyAt  *time.Time `json:"readyAt,omitempty"`
	// LastError explains a failed, stopped or degraded state.
	LastError string `json:"lastError,omitempty"`
	// Processes are the live QEMU and swtpm, for reattaching after a
	// vm-manager restart; nil when none runs.
	Processes *Processes `json:"processes,omitempty"`
	Paths     Paths      `json:"paths"`
}

// clone returns a copy the caller may hand out.
func (v *VM) clone() *VM {
	c := *v
	c.LayerCertificates = append([]string(nil), v.LayerCertificates...)
	c.BootConfig = append([]string(nil), v.BootConfig...)
	if v.Metadata != nil {
		c.Metadata = make(map[string]string, len(v.Metadata))
		for k, val := range v.Metadata {
			c.Metadata[k] = val
		}
	}
	if v.Processes != nil {
		p := *v.Processes
		c.Processes = &p
	}
	c.UserData = nil
	return &c
}

// ExecResult is the outcome of a command run over ssh.
type ExecResult struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exitCode"`
}

// NetworkInfo is a network as the API reports it.
type NetworkInfo struct {
	Spec    network.Spec    `json:"spec"`
	Gateway string          `json:"gateway"`
	Leases  []network.Lease `json:"leases"`
}

// Limits on Spec.
const (
	MaxCPUs      = 256
	MinMemoryMiB = 256
	MaxDiskGiB   = 4096
	MaxNameLen   = 63
)

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// validate checks the caller-controlled fields; defaults are applied first.
// Layer certificates are kept in their canonical form (layercert.Normalize).
func (s *Spec) validate() error {
	var problems []string
	if len(s.Name) > MaxNameLen || !labelRE.MatchString(s.Name) {
		problems = append(problems, "name must be a DNS label (lowercase letters, digits, dashes)")
	}
	if len(s.Hostname) > MaxNameLen || !labelRE.MatchString(s.Hostname) {
		problems = append(problems, "hostname must be a DNS label")
	}
	if s.CPUs < 1 || s.CPUs > MaxCPUs {
		problems = append(problems, fmt.Sprintf("cpus must be 1..%d", MaxCPUs))
	}
	if s.MemoryMiB < MinMemoryMiB {
		problems = append(problems, fmt.Sprintf("memoryMiB must be at least %d", MinMemoryMiB))
	}
	if s.DiskGiB < 1 || s.DiskGiB > MaxDiskGiB {
		problems = append(problems, fmt.Sprintf("diskGiB must be 1..%d", MaxDiskGiB))
	}
	if s.Network == "" {
		problems = append(problems, "network is required")
	}
	if !s.WaitFor.Valid() {
		problems = append(problems, "waitFor must be none, installed, attested or ready")
	}
	for k := range s.Metadata {
		if k == "" || strings.ContainsAny(k, "/ \t\n") {
			problems = append(problems, fmt.Sprintf("metadata key %q must not be empty or contain slashes or spaces", k))
		}
	}
	if certs, err := layercert.Normalize(s.LayerCertificates); err != nil {
		problems = append(problems, err.Error())
	} else {
		s.LayerCertificates = certs
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", apierr.ErrInvalid, strings.Join(problems, "; "))
	}
	return nil
}
