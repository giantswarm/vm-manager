package attest

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/tpmquote"
	"github.com/giantswarm/vm-manager/internal/tpmquote/quotetest"
)

// bootLogs are the firmware and userspace logs and the PCR 12 value one VM
// of the 0.29.1 release had at its ready stage (../tpmquote/testdata,
// testdata/pcr12): its first installed boot (Entry credentials, the stub's
// ignition.firstboot), a reboot (Entry and Global credentials) and a reboot
// after root appended `options <command line> ipe.enforce=0` to the loader
// entry, which systemd-boot and systemd-stub both measured.
func bootLogs(t *testing.T, boot string) (firmware, userspace, pcr12 []byte) {
	t.Helper()
	firmware, err := os.ReadFile("../tpmquote/testdata/eventlog-" + boot + ".bin") // #nosec G304 -- fixed test fixtures
	require.NoError(t, err)
	userspace, err = os.ReadFile("testdata/pcr12/" + boot + "-tpm2-measure.log") // #nosec G304 -- fixed test fixtures
	require.NoError(t, err)
	value, err := os.ReadFile("testdata/pcr12/" + boot + "-pcr12.hex") // #nosec G304 -- fixed test fixtures
	require.NoError(t, err)
	pcr12, err = hex.DecodeString(strings.TrimSpace(string(value)))
	require.NoError(t, err)
	return firmware, userspace, pcr12
}

func TestReplayKernelConfigReleasedBoots(t *testing.T) {
	firmware, userspace, quoted := bootLogs(t, "firstboot")
	kc, err := replayKernelConfig(firmware, userspace, quoted)
	require.NoError(t, err)
	assert.Equal(t, []string{"ignition.firstboot"}, kc.commandLines)
	assert.Equal(t, []string{"Entry credentials initrd"}, kc.archives)
	assert.NoError(t, kc.check("ignition.firstboot"))
	assert.EqualError(t, kc.check(""), `pcr 12: the boot ran with a kernel command line vm-manager did not pass: "ignition.firstboot" (vm-manager passed none)`)
	assert.Equal(t, `pcr 12 command line "ignition.firstboot" and 1 credential archive`, kc.summary())

	firmware, userspace, quoted = bootLogs(t, "reboot")
	kc, err = replayKernelConfig(firmware, userspace, quoted)
	require.NoError(t, err)
	assert.Empty(t, kc.commandLines)
	assert.Equal(t, []string{"Entry credentials initrd", "Global credentials initrd"}, kc.archives)
	assert.NoError(t, kc.check(""))
	assert.EqualError(t, kc.check("ignition.firstboot"), `pcr 12: the boot did not measure the kernel command line vm-manager passed ("ignition.firstboot")`)
	assert.Equal(t, "pcr 12 2 credential archives", kc.summary())

	firmware, userspace, quoted = bootLogs(t, "tampered")
	kc, err = replayKernelConfig(firmware, userspace, quoted)
	require.NoError(t, err)
	require.Len(t, kc.commandLines, 2, "systemd-boot and systemd-stub")
	assert.Equal(t, kc.commandLines[0], kc.commandLines[1])
	assert.True(t, strings.HasSuffix(kc.commandLines[0], " ipe.enforce=0"))
	err = kc.check("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `pcr 12: the boot ran with a kernel command line vm-manager did not pass: "roothash=3c8143d8`)
	assert.Contains(t, err.Error(), `module.sig_enforce=1 sysctl.kernel.kexec_load_disabled=1 ipe.enforce=0" (vm-manager passed none)`)
	assert.Equal(t, 1, strings.Count(err.Error(), "roothash="), "the same command line is quoted once")

	// The initrd quote may be taken before systemd-pcrosseparator: the
	// firmware events alone reproduce it.
	firmware, _, _ = bootLogs(t, "reboot")
	pcr := make([]byte, sha256.Size)
	events, err := tpmquote.ParseEventLog(firmware)
	require.NoError(t, err)
	for _, ev := range events {
		if ev.PCR == PCRKernelConfig {
			pcr = extendedWith(pcr, ev.Digests[tpm2.TPMAlgSHA256])
		}
	}
	kc, err = replayKernelConfig(firmware, nil, pcr)
	require.NoError(t, err)
	assert.Len(t, kc.archives, 2)

	// Another boot's value does not replay.
	_, err = replayKernelConfig(firmware, userspace, quoted)
	assert.ErrorContains(t, err, "the 3 pcr 12 events of the firmware and userspace logs replay to ")
}

func TestReplayKernelConfigBindsEvents(t *testing.T) {
	ipl := func(text string) tpmquote.Event {
		data := quotetest.UTF16(text)
		sum := sha256.Sum256(data)
		return tpmquote.Event{PCR: PCRKernelConfig, Type: tpmquote.EventIPL, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: sum[:]}, Data: data}
	}
	archive := func(label, content string) tpmquote.Event {
		ev := ipl(label)
		sum := sha256.Sum256([]byte(content))
		ev.Digests[tpm2.TPMAlgSHA256] = sum[:]
		return ev
	}
	replay := func(events []tpmquote.Event, words ...string) (kernelConfig, error) {
		pcr := make([]byte, sha256.Size)
		for _, ev := range events {
			if ev.PCR == PCRKernelConfig && ev.Type != tpmquote.EventNoAction {
				pcr = extendedWith(pcr, ev.Digests[tpm2.TPMAlgSHA256])
			}
		}
		var log []byte
		for _, w := range words {
			sum := sha256.Sum256([]byte(w))
			pcr = extendedWith(pcr, sum[:])
			log = append(log, userspaceRecord(PCRKernelConfig, w, w)...)
		}
		var firmware []byte
		if events != nil {
			firmware = quotetest.EncodeEventLog(events...)
		}
		return replayKernelConfig(firmware, log, pcr)
	}

	t.Run("installer boot", func(t *testing.T) {
		kc, err := replay(nil, OSSeparator)
		require.NoError(t, err)
		assert.NoError(t, kc.check(""))
		assert.Equal(t, "pcr 12 no command line", kc.summary())
		kc, err = replay(nil)
		require.NoError(t, err, "pcr 12 still zero")
		assert.NoError(t, kc.check(""))
	})

	t.Run("other pcrs and no-action events are skipped", func(t *testing.T) {
		other := ipl("not pcr 12")
		other.PCR = 11
		noAction := ipl("StartupLocality")
		noAction.Type = tpmquote.EventNoAction
		kc, err := replay([]tpmquote.Event{other, noAction, ipl(" ignition.firstboot")}, OSSeparator)
		require.NoError(t, err)
		assert.Equal(t, []string{" ignition.firstboot"}, kc.commandLines)
		assert.Error(t, kc.check("ignition.firstboot"), "systemd-stub measures the mangled string, leading space dropped")
	})

	t.Run("smbios command line is mangled like systemd-stub", func(t *testing.T) {
		kc, err := replay([]tpmquote.Event{ipl("a b")})
		require.NoError(t, err)
		assert.NoError(t, kc.check(" a\tb\n"))
	})

	t.Run("command line not bound to its digest", func(t *testing.T) {
		ev := ipl("ignition.firstboot")
		sum := sha256.Sum256([]byte("ipe.enforce=0"))
		ev.Digests[tpm2.TPMAlgSHA256] = sum[:]
		_, err := replay([]tpmquote.Event{ev})
		assert.EqualError(t, err, `firmware event 1: its sha256 digest is not the digest of the command line "ignition.firstboot"`)
	})

	t.Run("second archive of a kind", func(t *testing.T) {
		_, err := replay([]tpmquote.Event{archive("Entry credentials initrd", "a"), archive("Entry credentials initrd", "b")})
		assert.EqualError(t, err, `firmware event 2: a second "Entry credentials initrd"`)
	})

	t.Run("every archive kind", func(t *testing.T) {
		kc, err := replay([]tpmquote.Event{archive("Entry credentials initrd", "a"), archive("Credentials initrd", "b"), archive("Global credentials initrd", "c")}, OSSeparator)
		require.NoError(t, err)
		assert.NoError(t, kc.check(""))
		assert.Equal(t, "pcr 12 3 credential archives", kc.summary())
	})

	t.Run("configuration extension", func(t *testing.T) {
		_, err := replay([]tpmquote.Event{archive("Entry configuration extension initrd", "confext")})
		assert.EqualError(t, err, `firmware event 1: a configuration extension archive ("Entry configuration extension initrd"), which no boot vm-manager starts loads`)
		_, err = replay([]tpmquote.Event{archive("System extension initrd", "sysext")})
		assert.EqualError(t, err, `firmware event 1: its sha256 digest is not the digest of the command line "System extension initrd"`, "any other description is a command line, bound to its text")
	})

	t.Run("tagged events", func(t *testing.T) {
		for tag, name := range map[uint32]string{0x13aed6db: "UKI profile", 0x49dffe0f: "initrd add-on", 0x12345678: "unknown"} {
			data := binary.LittleEndian.AppendUint32(nil, tag)
			sum := sha256.Sum256(data)
			ev := tpmquote.Event{PCR: PCRKernelConfig, Type: tpmquote.EventTag, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: sum[:]}, Data: data}
			_, err := replay([]tpmquote.Event{ev})
			assert.EqualError(t, err, fmt.Sprintf("firmware event 1: a tagged event 0x%08x (%s), which no boot vm-manager starts measures", tag, name))
		}
	})

	t.Run("other event types and malformed data", func(t *testing.T) {
		ev := ipl("x")
		ev.Type = 0x04
		_, err := replay([]tpmquote.Event{ev})
		assert.EqualError(t, err, "firmware event 1: event type 0x4, which systemd-boot and systemd-stub do not measure into pcr 12")
		ev = ipl("x")
		ev.Data = []byte("x\x00")
		_, err = replay([]tpmquote.Event{ev})
		assert.EqualError(t, err, "firmware event 1: an EV_IPL event whose data is not a NUL-terminated UTF-16 string")
		ev.Data = append(quotetest.UTF16("a"), quotetest.UTF16("b")...)
		_, err = replay([]tpmquote.Event{ev})
		assert.ErrorContains(t, err, "not a NUL-terminated UTF-16 string", "an inner NUL")
		ev = ipl("x")
		delete(ev.Digests, tpm2.TPMAlgSHA256)
		ev.Digests[tpm2.TPMAlgSHA1] = make([]byte, 20)
		_, err = tpmquote.ParseEventLog(quotetest.EncodeEventLog(ev))
		require.NoError(t, err)
		_, err = replayKernelConfig(quotetest.EncodeEventLog(ev), nil, make([]byte, sha256.Size))
		assert.EqualError(t, err, "firmware event 1: no sha256 digest")
	})

	t.Run("userspace records", func(t *testing.T) {
		_, err := replay(nil, "confext:etc")
		assert.EqualError(t, err, `userspace log record 1: "confext:etc" is not a pcr 12 measurement of the image (os-separator)`)
		log := userspaceRecord(PCRKernelConfig, OSSeparator, "something else")
		sum := sha256.Sum256([]byte("something else"))
		_, err = replayKernelConfig(nil, log, extendedWith(make([]byte, sha256.Size), sum[:]))
		assert.EqualError(t, err, `userspace log record 1: its sha256 digest is not the digest of "os-separator"`)
		_, err = replayKernelConfig(nil, nil, sum[:])
		assert.EqualError(t, err, "the request has no firmware event log, and the 0 pcr 12 records of the userspace log replay to "+strings.Repeat("00", 32)+", the quote has "+hex.EncodeToString(sum[:]))
		_, err = replayKernelConfig([]byte("garbage"), nil, sum[:])
		assert.ErrorIs(t, err, tpmquote.ErrEventLog)
	})
}

func TestQuoteCommandLine(t *testing.T) {
	assert.Equal(t, `"a b"`, quoteCommandLine("a b"))
	long := strings.Repeat("x", 300) + " ipe.enforce=0"
	q := quoteCommandLine(long)
	assert.True(t, strings.HasPrefix(q, `"`+strings.Repeat("x", 64)+`"..."`))
	assert.True(t, strings.HasSuffix(q, ` ipe.enforce=0"`))
	assert.Less(t, len(q), maxCommandLineInMessage+10)
}

func extendedWith(pcr, digest []byte) []byte {
	sum := sha256.Sum256(append(append([]byte(nil), pcr...), digest...))
	return sum[:]
}

// userspaceRecord is a record of systemd's userspace measurement log of pcr
// claiming word, with the sha256 digest of extended.
func userspaceRecord(pcr int, word, extended string) []byte {
	sum := sha256.Sum256([]byte(extended))
	return fmt.Appendf(nil, "\x1e{\"pcr\":%d,\"digests\":[{\"hashAlg\":\"sha256\",\"digest\":%q}],\"content_type\":\"systemd\",\"content\":{\"string\":%q,\"eventType\":\"phase\"}}\n",
		pcr, hex.EncodeToString(sum[:]), word)
}
