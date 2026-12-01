package attest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"

	"github.com/giantswarm/vm-manager/internal/attest"
	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/tpmquote"
	"github.com/giantswarm/vm-manager/internal/tpmquote/quotetest"
)

// logFirmware extends PCR 12 with each event's sha256 digest and logs it
// in the firmware event log, as systemd-boot and systemd-stub do.
func (e *env) logFirmware(events ...tpmquote.Event) {
	for _, ev := range events {
		e.sim.ExtendDigest(ev.PCR, ev.Digests[tpm2.TPMAlgSHA256])
		e.firmware = append(e.firmware, ev)
	}
}

// osSeparator is what the initrd's systemd-pcrosseparator.service measures
// into PCR 12 and logs.
func (e *env) osSeparator() {
	e.sim.Extend(attest.PCRKernelConfig, attest.OSSeparator)
	sum := sha256.Sum256([]byte(attest.OSSeparator))
	e.records = append(e.records, fmt.Appendf(nil, "\x1e{\"pcr\":%d,\"digests\":[{\"hashAlg\":\"sha256\",\"digest\":%q}],\"content_type\":\"systemd\",\"content\":{\"string\":%q}}\n",
		attest.PCRKernelConfig, hex.EncodeToString(sum[:]), attest.OSSeparator))
}

// commandLine is a kernel command line as systemd-boot and systemd-stub
// measure it into PCR 12.
func commandLine(text string) tpmquote.Event {
	data := quotetest.UTF16(text)
	sum := sha256.Sum256(data)
	return tpmquote.Event{PCR: attest.PCRKernelConfig, Type: tpmquote.EventIPL, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: sum[:]}, Data: data}
}

// archive is a cpio archive of files from the ESP as systemd-boot measures
// a Type #1 entry's extra files: the digest covers the archive, the
// description (label) names it.
func archive(pcr int, label, content string) tpmquote.Event {
	sum := sha256.Sum256([]byte(content))
	return tpmquote.Event{PCR: pcr, Type: tpmquote.EventIPL, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: sum[:]}, Data: quotetest.UTF16(label)}
}

func TestVerifierKernelCommandLine(t *testing.T) {
	// The first installed boot: the extra command line vm-manager passes
	// over SMBIOS.
	e := newEnv(t)
	e.logFirmware(commandLine("ignition.firstboot"))
	e.policy.KernelCmdlineExtra = "ignition.firstboot"

	res := e.submit(e.request(e.ak, imds.StageInitrd))
	assert.True(t, res.Verified, res.Message)
	assert.Contains(t, res.Message, `pcr 11 phase enter-initrd, pcr 12 command line "ignition.firstboot"`)
	r, _ := e.v.Result(vmID, imds.StageInitrd)
	assert.Len(t, r.PCRs[attest.PCRKernelConfig], 64, "pcr 12 is recorded")
	assert.Len(t, r.PCRs[attest.PCRSysext], 64, "pcr 13 is recorded at the initrd stage")

	e.osSeparator()
	res = e.submit(e.request(e.ak, imds.StageInitrd))
	assert.True(t, res.Verified, "after the os-separator: %s", res.Message)
	e.toReady()
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.True(t, res.Verified, res.Message)
	assert.Contains(t, res.Message, `pcr 12 command line "ignition.firstboot"`)

	// The same measurements in a boot vm-manager started without the extra
	// command line.
	e.policy.KernelCmdlineExtra = ""
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.False(t, res.Verified)
	assert.Equal(t, `pcr 12: the boot ran with a kernel command line vm-manager did not pass: "ignition.firstboot" (vm-manager passed none)`, res.Message)
}

func TestVerifierRejectsLoaderEntryOptions(t *testing.T) {
	// A reboot after root appended `options <command line> ipe.enforce=0`
	// to the loader entry: systemd-boot measures the options it passes,
	// systemd-stub (without Secure Boot) the command line it was passed and
	// uses instead of the UKI's.
	options := "roothash=0123 console=ttyS0,115200 lsm=landlock,lockdown,yama,integrity,ipe,bpf ipe.enforce=0"
	e := newEnv(t)
	e.logFirmware(commandLine(options), commandLine(options))
	e.osSeparator()

	res := e.submit(e.request(e.ak, imds.StageInitrd))
	assert.False(t, res.Verified)
	assert.Equal(t, `pcr 12: the boot ran with a kernel command line vm-manager did not pass: "`+options+`" (vm-manager passed none)`, res.Message)
	r, _ := e.v.Result(vmID, imds.StageInitrd)
	assert.False(t, r.Verified)
	assert.NotEmpty(t, r.PCRs[attest.PCRKernelConfig], "the quoted value is recorded with the rejection")

	// A log that leaves the options out does not replay to the quote.
	e.firmware = e.firmware[:1]
	res = e.submit(e.request(e.ak, imds.StageInitrd))
	assert.False(t, res.Verified)
	assert.Contains(t, res.Message, "pcr 12: the 2 pcr 12 events of the firmware and userspace logs replay to ")

	// Nor does one that relabels them as an archive of the ESP's.
	relabelled := archive(attest.PCRKernelConfig, "Entry credentials initrd", "")
	relabelled.Digests = commandLine(options).Digests
	e.firmware = []tpmquote.Event{relabelled, relabelled}
	res = e.submit(e.request(e.ak, imds.StageInitrd))
	assert.False(t, res.Verified)
	assert.Equal(t, `pcr 12: firmware event 15: a credential archive loaded from the ESP ("Entry credentials initrd"), which no boot vm-manager starts has`, res.Message)
}

func TestVerifierRejectsESPArchives(t *testing.T) {
	// Subtests: one simulator at a time (quotetest.Open).
	t.Run("a credential archive", func(t *testing.T) {
		// A credential root sealed with the VM's TPM and added to the entry.
		e := newEnv(t)
		e.logFirmware(archive(attest.PCRKernelConfig, "Entry credentials initrd", "systemd.unit-dropin.ipe.service"))
		e.osSeparator()
		res := e.submit(e.request(e.ak, imds.StageInitrd))
		assert.False(t, res.Verified)
		assert.Equal(t, `pcr 12: firmware event 15: a credential archive loaded from the ESP ("Entry credentials initrd"), which no boot vm-manager starts has`, res.Message)
	})

	t.Run("an extension image", func(t *testing.T) {
		// It extends the initrd and lands in PCR 13, which the initrd quote
		// covers too.
		e := newEnv(t)
		e.logFirmware(archive(attest.PCRSysext, "Entry system extension initrd", "sysext"))
		e.osSeparator()
		e.sim.Extend(attest.PCRSysext, attest.OSSeparator)
		res := e.submit(e.request(e.ak, imds.StageInitrd))
		assert.False(t, res.Verified)
		assert.Contains(t, res.Message, "pcr 13 at the initrd stage is ")
		assert.Contains(t, res.Message, ", not "+strings.Repeat("0", 64)+" or "+attest.SysextPCR()+`: an extension image extended the initrd (the firmware event log names "Entry system extension initrd")`)
	})

	t.Run("the os-separator alone", func(t *testing.T) {
		e := newEnv(t)
		e.osSeparator()
		e.sim.Extend(attest.PCRSysext, attest.OSSeparator)
		res := e.submit(e.request(e.ak, imds.StageInitrd))
		assert.True(t, res.Verified, res.Message)
		assert.Contains(t, res.Message, "pcr 12 no command line")
	})
}
