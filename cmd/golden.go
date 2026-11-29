package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/attest"
	"github.com/giantswarm/vm-manager/internal/host"
	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/metrics"
	"github.com/giantswarm/vm-manager/internal/runtime/proc"
	"github.com/giantswarm/vm-manager/internal/vm"
)

// goldenConsoleLines is how much of a failed reference boot's console the
// command quotes.
const goldenConsoleLines = 40

// imageGoldenOptions are the flags of `vm-manager image golden`.
type imageGoldenOptions struct {
	imageDirOptions
	workDir        string
	ovmfCode       string
	ovmfVars       string
	launcher       string
	networkSubnet  string
	installTimeout time.Duration
	bootTimeout    time.Duration
	stopTimeout    time.Duration
	vmUIDBase      uint32
	attempts       int
}

func newImageGoldenCmd() *cobra.Command {
	o := &imageGoldenOptions{}
	cmd := &cobra.Command{
		Use:   "golden <image-ref>",
		Short: "Record an image's golden PCR values from a reference boot, as the build and release pipeline does",
		Long: `Boot the image once in this process, on the firmware, QEMU and swtpm a server of
this build boots VMs with, and write the PCRs 0, 2-4, 6 and 7 its ready-stage
quote measured as the golden values into the image's policy.json, with the firmware
build as golden_firmware. Then boot a fresh VM against the recorded values with the
verifier serve runs; the command fails unless both of its quotes verify.

This is where golden values come from: the build and release pipeline runs it for the
release's guest image with the release's container image (hack/guest-image-golden.sh),
and a local build records its values the same way. serve has no mode that accepts a
PCR without a golden value: a VM of an image without them is refused at its first
quote.

The reference boot is checked as every boot is (the quote's signature, nonce, PCR
digest, PCR 11 against the image's own policy, the PCR 12 command line, PCR 15),
except for the golden comparison, and gets no user-data. The VMs run below
--work-dir, which is removed afterwards, on a network of their own; the host needs
what serve needs (/dev/kvm, AF_VSOCK, swtpm, QEMU).`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runImageGolden(cmd.Context(), o, args[0], cmd.OutOrStdout())
		},
	}
	f := cmd.Flags()
	o.addFlags(f)
	f.StringVar(&o.workDir, "work-dir", "", "Empty or missing directory the reference VMs' state is written to and removed from afterwards; default: a new directory below $TMPDIR. Keep it short: unix socket paths below it are limited")
	f.StringVar(&o.ovmfCode, "ovmf-code", envOr("VM_MANAGER_OVMF_CODE", vm.DefaultOVMFCode), "Code image of the OVMF firmware, the one the server boots VMs with (firmware/README.md; VM_MANAGER_OVMF_CODE)")
	f.StringVar(&o.ovmfVars, "ovmf-vars", envOr("VM_MANAGER_OVMF_VARS", vm.DefaultOVMFVarsTemplate), "Variable store template of the OVMF firmware, the server's (VM_MANAGER_OVMF_VARS)")
	f.StringVar(&o.launcher, "launcher", string(proc.LauncherProcess), "How QEMU and swtpm are started, as serve's --launcher; process ends them with this command")
	f.StringVar(&o.networkSubnet, "network-subnet", "192.168.127.0/24", "CIDR of the reference VMs' network")
	f.DurationVar(&o.installTimeout, "install-timeout", vm.DefaultInstallTimeout, "How long the installer boot of a reference VM may take")
	f.DurationVar(&o.bootTimeout, "boot-timeout", vm.DefaultBootTimeout, "How long the installed boot of a reference VM may take to attest and send READY=1")
	f.DurationVar(&o.stopTimeout, "stop-timeout", vm.DefaultStopTimeout, "How long a reference VM gets to power down before it is killed")
	f.Uint32Var(&o.vmUIDBase, "vm-uid-base", vm.DefaultUIDBase, "First of the user ids the reference VMs' QEMU and swtpm run as when this runs as root, as serve's --vm-uid-base; must not overlap a server's on the same host")
	f.IntVar(&o.attempts, "attempts", 3, "Reference boots tried, a fresh VM each, before the recording or the verification fails")
	return cmd
}

func runImageGolden(ctx context.Context, o *imageGoldenOptions, ref string, out io.Writer) (err error) {
	log := slog.Default()
	bridgeLogrus(log)
	if o.attempts < 1 {
		return fmt.Errorf("--attempts: %d is less than 1", o.attempts)
	}
	imageDir := o.dir()
	catalog, err := images.Load(imageDir, log)
	if err != nil {
		return fmt.Errorf("load images: %w", err)
	}
	img, err := catalog.Get(ref)
	if err != nil {
		return err
	}
	if img.Policy == nil {
		return fmt.Errorf("image %s has no policy.json in %s; run make image-verify and copy build/policy.json next to the image", img.Ref(), imageDir)
	}
	path := catalog.PolicyPath(img)
	fw, err := host.New(host.Options{OVMFCode: o.ovmfCode, Logger: log}).Firmware(ctx)
	if err != nil {
		return fmt.Errorf("firmware code image %s, which the golden values belong to: %w", o.ovmfCode, err)
	}
	firmware := &attest.Firmware{SHA256: fw.SHA256, Package: fw.Package, Version: fw.Version}

	work := o.workDir
	if work == "" {
		if work, err = os.MkdirTemp("", "vm-manager-golden-"); err != nil {
			return err
		}
	} else if err := emptyDir(work); err != nil {
		return fmt.Errorf("--work-dir: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(work)) }()
	so := &serveOptions{
		stateDir:       work,
		imageDir:       imageDir,
		networkSubnet:  o.networkSubnet,
		defaultNetwork: api.DefaultNetwork,
		installTimeout: o.installTimeout,
		bootTimeout:    o.bootTimeout,
		stopTimeout:    o.stopTimeout,
		ovmfCode:       o.ovmfCode,
		ovmfVars:       o.ovmfVars,
		launcher:       o.launcher,
		vmUIDBase:      o.vmUIDBase,
	}
	if err := so.complete(); err != nil {
		return err
	}
	g := goldenBoots{opts: so, ref: img.Ref(), attempts: o.attempts, firmware: firmware, log: log, out: out}

	_, _ = fmt.Fprintf(out, "recording the golden PCR values of %s on firmware %s\n", img.Ref(), firmware)
	recorded, err := g.boot(ctx, "golden-record", func(opts attest.Options) (imds.Attestor, error) {
		return attest.NewRecorder(opts)
	})
	if err != nil {
		return fmt.Errorf("record: %w", err)
	}
	golden := attest.GoldenFromPCRs(recorded.Ready.PCRs)
	if len(golden) != len(attest.GoldenIndexes) {
		return fmt.Errorf("the reference boot's ready quote carries %d of the %d golden PCRs", len(golden), len(attest.GoldenIndexes))
	}
	if err := writeGolden(path, golden, firmware); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "recorded golden sha256 PCRs %s (ak %s) into %s\n", indexes(golden), recorded.Ready.AKFingerprint, path)

	// newComponents loads the catalog again, with the values just written.
	if _, err := g.boot(ctx, "golden-verify", verifier); err != nil {
		return fmt.Errorf("verify the recorded values: %w", err)
	}
	_, _ = fmt.Fprintf(out, "verified a fresh VM of %s against the recorded values\n", img.Ref())
	return nil
}

// goldenBoots runs the reference boots of `vm-manager image golden`.
type goldenBoots struct {
	opts     *serveOptions
	ref      string
	attempts int
	firmware *attest.Firmware
	log      *slog.Logger
	out      io.Writer
}

// boot builds the VM service with the attestor attestorFor makes and boots a
// fresh VM of the image to ready, up to attempts times; it returns the
// attestation of the first boot whose initrd and ready quotes both verified.
// Every VM is deleted and the service closed before it returns.
func (g goldenBoots) boot(ctx context.Context, name string, attestorFor newAttestor) (_ vm.Attestation, err error) {
	reg := metrics.New(metrics.Options{Version: build.Version, Commit: build.Commit, States: vm.StateNames(), MaxGuestSeries: metrics.DefaultMaxGuestSeries, Logger: g.log})
	c, err := newComponents(ctx, g.opts, g.firmware, attestorFor, reg, g.log)
	if err != nil {
		return vm.Attestation{}, err
	}
	defer func() { err = errors.Join(err, c.close(g.log)) }()
	var failures []error
	for attempt := 1; attempt <= g.attempts; attempt++ {
		v, err := c.vm.Create(ctx, vm.Spec{
			Name:      fmt.Sprintf("%s-%d", name, attempt),
			Image:     g.ref,
			CPUs:      api.DefaultCPUs,
			MemoryMiB: api.DefaultMemoryMiB,
			DiskGiB:   api.DefaultDiskGiB,
			Network:   g.opts.defaultNetwork,
			WaitFor:   vm.WaitReady,
		})
		if v == nil {
			return vm.Attestation{}, err
		}
		att := v.Attestation
		if err == nil && v.State == vm.StateReady && verified(att.Initrd) && verified(att.Ready) {
			_, _ = fmt.Fprintf(g.out, "%s: initrd %s\n%s: ready %s\n", v.Name, att.Initrd.Message, v.Name, att.Ready.Message)
			return att, c.vm.Delete(ctx, v.ID)
		}
		console, _ := c.vm.Console(v.ID, goldenConsoleLines)
		failure := fmt.Errorf("%s is %s (%v): %s", v.Name, v.State, err, v.LastError)
		failures = append(failures, failure)
		_, _ = fmt.Fprintf(g.out, "attempt %d of %d failed: %v\nconsole:\n%s\n", attempt, g.attempts, failure, console)
		if err := c.vm.Delete(ctx, v.ID); err != nil {
			return vm.Attestation{}, errors.Join(append(failures, err)...)
		}
	}
	return vm.Attestation{}, errors.Join(failures...)
}

func verified(q *vm.Quote) bool {
	return q != nil && q.Verified
}

// emptyDir creates dir, or accepts it when it exists and is empty: the
// command removes it afterwards and must not take anything else with it.
func emptyDir(dir string) error {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return os.MkdirAll(dir, 0o750)
	case err != nil:
		return err
	case len(entries) > 0:
		return fmt.Errorf("%s is not empty", dir)
	}
	return nil
}
