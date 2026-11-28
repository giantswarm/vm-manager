package attest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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

// credentials is a credential cpio archive as systemd-boot measures a Type
// #1 entry's extra credentials: the digest covers the archive, the
// description names it.
func credentials(archive string) tpmquote.Event {
	sum := sha256.Sum256([]byte(archive))
	return tpmquote.Event{PCR: attest.PCRKernelConfig, Type: tpmquote.EventIPL, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: sum[:]}, Data: quotetest.UTF16("Entry credentials initrd")}
}

func TestVerifierKernelCommandLine(t *testing.T) {
	// The first installed boot: the entry's credentials, then the extra
	// command line vm-manager passes over SMBIOS.
	e := newEnv(t, false)
	e.logFirmware(credentials("sealed credentials"), commandLine("ignition.firstboot"))
	e.policy.KernelCmdlineExtra = "ignition.firstboot"

	res := e.submit(e.request(e.ak, imds.StageInitrd))
	assert.True(t, res.Verified, res.Message)
	assert.Contains(t, res.Message, `pcr 11 phase enter-initrd, pcr 12 command line "ignition.firstboot" and 1 credential archive`)
	r, _ := e.v.Result(vmID, imds.StageInitrd)
	assert.Len(t, r.PCRs[attest.PCRKernelConfig], 64, "pcr 12 is recorded")

	e.osSeparator()
	e.toReady()
	res = e.submit(e.request(e.ak, imds.StageReady))
	assert.True(t, res.Verified, res.Message)
	assert.Contains(t, res.Message, `pcr 12 command line "ignition.firstboot" and 1 credential archive`)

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
	// systemd-stub the command line it was passed and uses instead of the
	// UKI's.
	options := "roothash=0123 console=ttyS0,115200 lsm=landlock,lockdown,yama,integrity,ipe,bpf ipe.enforce=0"
	e := newEnv(t, false)
	e.logFirmware(credentials("sealed credentials"), commandLine(options), commandLine(options))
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

	// Nor does one that relabels them as credential archives.
	e.firmware = []tpmquote.Event{credentials("sealed credentials"), credentials(options), credentials(options)}
	for i := range e.firmware[1:] {
		e.firmware[1+i].Digests = commandLine(options).Digests
	}
	res = e.submit(e.request(e.ak, imds.StageInitrd))
	assert.False(t, res.Verified)
	assert.Equal(t, `pcr 12: firmware event 2: a second "Entry credentials initrd"`, res.Message)
}
