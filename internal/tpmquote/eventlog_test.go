package tpmquote_test

import (
	"crypto/sha256"
	"os"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/tpmquote"
	"github.com/giantswarm/vm-manager/internal/tpmquote/quotetest"
)

// testdata/eventlog-<boot>.bin are /sys/kernel/security/tpm0/binary_bios_measurements
// of one VM of the 0.29.1 release (Ubuntu OVMF 2025.11, systemd-boot and
// systemd-stub 262.2): its first installed boot, a reboot, and a reboot
// after root appended `options <command line> ipe.enforce=0` to the loader
// entry (giantswarm/vm-manager#293).
func readLog(t *testing.T, boot string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/eventlog-" + boot + ".bin") // #nosec G304 -- fixed test fixtures
	require.NoError(t, err)
	return raw
}

func TestParseEventLogOVMF(t *testing.T) {
	events, err := tpmquote.ParseEventLog(readLog(t, "firstboot"))
	require.NoError(t, err)
	require.Len(t, events, 55)
	for i, ev := range events {
		assert.Equal(t, i+1, ev.Seq)
		assert.Len(t, ev.Digests, 4, "OVMF logs sha1, sha256, sha384 and sha512")
		assert.Len(t, ev.Digests[tpm2.TPMAlgSHA256], sha256.Size)
		assert.Len(t, ev.Digests[tpm2.TPMAlgSHA384], 48)
	}
	assert.Equal(t, tpmquote.Event{Seq: 1, PCR: 0, Type: 0x08}, tpmquote.Event{Seq: events[0].Seq, PCR: events[0].PCR, Type: events[0].Type}, "EV_S_CRTM_VERSION")

	var pcr12 []tpmquote.Event
	for _, ev := range events {
		if ev.PCR == 12 {
			pcr12 = append(pcr12, ev)
		}
	}
	require.Len(t, pcr12, 2)
	assert.Equal(t, tpmquote.EventIPL, pcr12[0].Type)
	assert.Equal(t, quotetest.UTF16("Entry credentials initrd"), pcr12[0].Data)
	assert.Equal(t, quotetest.UTF16("ignition.firstboot"), pcr12[1].Data)
	sum := sha256.Sum256(pcr12[1].Data)
	assert.Equal(t, sum[:], pcr12[1].Digests[tpm2.TPMAlgSHA256], "systemd-stub measures the command line as logged, NUL included")

	for _, boot := range []string{"reboot", "tampered"} {
		_, err := tpmquote.ParseEventLog(readLog(t, boot))
		assert.NoError(t, err, boot)
	}
}

func TestEncodeEventLogRoundTrip(t *testing.T) {
	sha := sha256.Sum256([]byte("x"))
	want := []tpmquote.Event{
		{Seq: 1, PCR: 12, Type: tpmquote.EventIPL, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: sha[:]}, Data: quotetest.UTF16("a")},
		{Seq: 2, PCR: 4, Type: 0x80000003, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: sha[:]}, Data: []byte{}},
	}
	got, err := tpmquote.ParseEventLog(quotetest.EncodeEventLog(want...))
	require.NoError(t, err)
	assert.Equal(t, want, got)

	got, err = tpmquote.ParseEventLog(quotetest.EncodeEventLog())
	require.NoError(t, err)
	assert.Empty(t, got, "a header alone is an empty log")
}

func TestParseEventLogRejectsMalformed(t *testing.T) {
	sha := sha256.Sum256([]byte("x"))
	valid := quotetest.EncodeEventLog(tpmquote.Event{PCR: 12, Type: tpmquote.EventIPL, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: sha[:]}, Data: quotetest.UTF16("a")})
	header := len(quotetest.EncodeEventLog(tpmquote.Event{Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: sha[:]}})) - 4 - 4 - 4 - 2 - 32 - 4

	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"empty":            {nil, "event 0: header truncated"},
		"header size":      {append(make([]byte, 28), 0xff, 0xff, 0, 0), "event 0: header data truncated"},
		"no spec id":       {append(append(make([]byte, 28), 16, 0, 0, 0), make([]byte, 16)...), "the first record is not a crypto-agile Spec ID event"},
		"truncated event":  {valid[:len(valid)-3], "event 1: event data truncated"},
		"truncated digest": {valid[:header+4+4+4+2+10], "event 1: digest truncated"},
		"unknown algorithm": {func() []byte {
			b := append([]byte(nil), valid...)
			b[header+12] = 0x0c // sha384, which the header does not list
			return b
		}(), "event 1 has a digest of algorithm 0x000c, which the header does not list"},
		"too many digests": {func() []byte {
			b := append([]byte(nil), valid...)
			b[header+8] = 0xff
			return b
		}(), "event 1 has 255 digests"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := tpmquote.ParseEventLog(tc.raw)
			require.ErrorIs(t, err, tpmquote.ErrEventLog)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}
