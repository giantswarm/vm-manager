package attest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/google/go-tpm/tpm2"

	"github.com/giantswarm/vm-manager/internal/tpmquote"
)

// PCRKernelConfig is PCR 12, systemd's kernel-config PCR: systemd-boot and
// systemd-stub measure every kernel command line they pass and the
// credential and configuration extension archives they load from the ESP
// into it, the initrd's systemd-pcrosseparator.service OSSeparator. Quoted
// at both stages; its value is not golden, the verifier replays the firmware
// and userspace logs against it (systemd's docs/TPM2_PCR_MEASUREMENTS.md).
const PCRKernelConfig = 12

// espArchives are the descriptions of the EV_IPL events of PCR 12 whose
// digest covers a cpio archive of files from the ESP, by kind: systemd-boot's
// archives of a Type #1 entry's `extra` files, systemd-stub's of
// `<uki>.efi.extra.d/` and `/loader/credentials/` or `/loader/extensions/`.
// An installed system of this repository's images keeps none there
// (vm-manager passes its credentials over SMBIOS on every boot), so every
// one is rejected: what an archive holds is not something the host can
// predict, and its description is not bound to its digest.
var espArchives = map[string]string{
	"Entry credentials initrd":              "credential",
	"Credentials initrd":                    "credential",
	"Global credentials initrd":             "credential",
	"Entry configuration extension initrd":  "configuration extension",
	"Configuration extension initrd":        "configuration extension",
	"Global configuration extension initrd": "configuration extension",
}

// eventTags names the EV_EVENT_TAG tags systemd-boot and systemd-stub log
// into PCR 12 (src/fundamental/tpm2-pcr.h); none of them is part of a boot
// vm-manager starts.
var eventTags = map[uint32]string{
	0x13aed6db: "UKI profile",
	0x6c46f751: "devicetree add-on",
	0x49dffe0f: "initrd add-on",
	0xdac08e1a: "ucode add-on",
}

// maxCommandLineInMessage bounds a command line quoted in a verdict; a
// longer one keeps its start and its end, where an appended option is.
const maxCommandLineInMessage = 256

// kernelConfig is what the PCR 12 events of a boot carried.
type kernelConfig struct {
	// commandLines are the kernel command lines systemd-boot and
	// systemd-stub measured, in order; each one bound to its digest.
	commandLines []string
}

// replayKernelConfig replays the PCR 12 events of the firmware event log
// and then the PCR 12 records of the userspace log in the sha256 bank from
// zero, and returns what they carried once the replay reproduces the quoted
// value. The firmware events precede the operating system and are all
// replayed; the userspace records stop at the first that reproduces the
// quote (records appended after the quote was taken are not covered by it).
//
// Every event is bound to what it claims before its digest is replayed: an
// EV_IPL event is a command line whose sha256 digest is that of its UTF-16
// description; a userspace record is a systemd string record of
// OSSeparator. An archive of files from the ESP (espArchives), a tagged
// event and any other event type or record reject the logs.
func replayKernelConfig(firmwareLog, userspaceLog, quoted []byte) (kernelConfig, error) {
	var kc kernelConfig
	pcr := make([]byte, sha256.Size)
	extend := func(digest []byte) {
		h := sha256.New()
		h.Write(pcr)
		h.Write(digest)
		pcr = h.Sum(nil)
	}
	n := 0
	if len(firmwareLog) > 0 {
		events, err := tpmquote.ParseEventLog(firmwareLog)
		if err != nil {
			return kernelConfig{}, err
		}
		for _, ev := range events {
			if ev.PCR != PCRKernelConfig || ev.Type == tpmquote.EventNoAction {
				continue
			}
			n++
			digest, err := kc.add(ev)
			if err != nil {
				return kernelConfig{}, fmt.Errorf("firmware event %d: %v", ev.Seq, err)
			}
			extend(digest)
		}
	}
	if bytes.Equal(pcr, quoted) {
		return kc, nil
	}
	for rec, err := range userspaceRecords(userspaceLog, PCRKernelConfig) {
		if err != nil {
			return kernelConfig{}, err
		}
		n++
		digest, word, err := rec.bound(PCRKernelConfig)
		if err != nil {
			return kernelConfig{}, fmt.Errorf("userspace log record %d: %v", rec.index, err)
		}
		if word != OSSeparator {
			return kernelConfig{}, fmt.Errorf("userspace log record %d: %s is not a pcr 12 measurement of the image (%s)", rec.index, quoteWord(word), OSSeparator)
		}
		extend(digest)
		if bytes.Equal(pcr, quoted) {
			return kc, nil
		}
	}
	if len(firmwareLog) == 0 {
		return kernelConfig{}, fmt.Errorf("the request has no firmware event log, and the %d pcr 12 records of the userspace log replay to %x, the quote has %x", n, pcr, quoted)
	}
	return kernelConfig{}, fmt.Errorf("the %d pcr 12 events of the firmware and userspace logs replay to %x, the quote has %x", n, pcr, quoted)
}

// add binds one firmware event of PCR 12 to what it claims, records it and
// returns its sha256 digest.
func (kc *kernelConfig) add(ev tpmquote.Event) ([]byte, error) {
	digest, ok := ev.Digests[tpm2.TPMAlgSHA256]
	if !ok {
		return nil, fmt.Errorf("no %s digest", Bank)
	}
	switch ev.Type {
	case tpmquote.EventIPL:
		text, ok := utf16String(ev.Data)
		if !ok {
			return nil, errors.New("an EV_IPL event whose data is not a NUL-terminated UTF-16 string")
		}
		if kind, ok := espArchives[text]; ok {
			return nil, fmt.Errorf("a %s archive loaded from the ESP (%q), which no boot vm-manager starts has", kind, text)
		}
		if sum := sha256.Sum256(ev.Data); !bytes.Equal(sum[:], digest) {
			return nil, fmt.Errorf("its sha256 digest is not the digest of the command line %s", quoteCommandLine(text))
		}
		kc.commandLines = append(kc.commandLines, text)
		return digest, nil
	case tpmquote.EventTag:
		if len(ev.Data) < 4 {
			return nil, errors.New("an EV_EVENT_TAG event without a tag")
		}
		tag := binary.LittleEndian.Uint32(ev.Data)
		name, ok := eventTags[tag]
		if !ok {
			name = "unknown"
		}
		return nil, fmt.Errorf("a tagged event 0x%08x (%s), which no boot vm-manager starts measures", tag, name)
	default:
		return nil, fmt.Errorf("event type 0x%x, which systemd-boot and systemd-stub do not measure into pcr 12", ev.Type)
	}
}

// check requires the command lines measured to be exactly what vm-manager
// passed: the extra command line systemd-stub appends from the SMBIOS
// string io.systemd.stub.kernel-cmdline-extra, once, or none. Any other
// command line (a loader entry's options, an EFI shell's or boot entry's
// load options, a command-line add-on) replaced or extended the UKI's own.
func (kc kernelConfig) check(extra string) error {
	var want []string
	if extra = stubCommandLine(extra); extra != "" {
		want = []string{extra}
	}
	if slices.Equal(kc.commandLines, want) {
		return nil
	}
	var other []string
	for _, cl := range kc.commandLines {
		if i := slices.Index(want, cl); i >= 0 {
			want = slices.Delete(want, i, i+1)
			continue
		}
		if q := quoteCommandLine(cl); !slices.Contains(other, q) {
			other = append(other, q)
		}
	}
	passed := "none"
	if extra != "" {
		passed = strconv.Quote(extra)
	}
	switch {
	case len(other) > 0:
		return fmt.Errorf("pcr 12: the boot ran with a kernel command line vm-manager did not pass: %s (vm-manager passed %s)", strings.Join(other, ", "), passed)
	default:
		return fmt.Errorf("pcr 12: the boot did not measure the kernel command line vm-manager passed (%s)", passed)
	}
}

// summary describes a verified PCR 12 for the verdict.
func (kc kernelConfig) summary() string {
	if len(kc.commandLines) == 0 {
		return "pcr 12 no command line"
	}
	return "pcr 12 command line " + quoteCommandLine(kc.commandLines[0])
}

// stubCommandLine is s as systemd-stub measures an SMBIOS command line
// (mangle_stub_cmdline): leading and trailing whitespace and control
// characters dropped, inner ones turned into spaces.
func stubCommandLine(s string) string {
	isSpace := func(r rune) bool { return r <= 0x20 || r == 0x7f }
	s = strings.TrimFunc(s, isSpace)
	return strings.Map(func(r rune) rune {
		if isSpace(r) {
			return ' '
		}
		return r
	}, s)
}

// utf16String decodes a description as systemd-boot and systemd-stub log
// it: UTF-16LE with exactly one terminating NUL.
func utf16String(data []byte) (string, bool) {
	if len(data) < 2 || len(data)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(data[2*i:])
	}
	if units[len(units)-1] != 0 || slices.Contains(units[:len(units)-1], 0) {
		return "", false
	}
	return string(utf16.Decode(units[:len(units)-1])), true
}

// quoteCommandLine quotes a guest-measured command line for a verdict; a
// long one keeps its start and its end.
func quoteCommandLine(s string) string {
	if len(s) <= maxCommandLineInMessage {
		return strconv.Quote(s)
	}
	head, tail := maxCommandLineInMessage/4, maxCommandLineInMessage*3/4
	return strconv.Quote(s[:head]) + "..." + strconv.Quote(s[len(s)-tail:])
}

// loggedSysexts names the PCR 13 events of a firmware event log for a
// rejection: the extension image archives systemd-boot and systemd-stub
// claim to have loaded. The log is the guest's word, so the names explain a
// rejection and never decide one.
func loggedSysexts(firmwareLog []byte) string {
	events, err := tpmquote.ParseEventLog(firmwareLog)
	if err != nil {
		return ""
	}
	var names []string
	for _, ev := range events {
		if ev.PCR != PCRSysext || ev.Type != tpmquote.EventIPL {
			continue
		}
		if text, ok := utf16String(ev.Data); ok {
			names = append(names, strconv.Quote(text))
		}
	}
	if len(names) == 0 {
		return ""
	}
	return " (the firmware event log names " + strings.Join(names, ", ") + ")"
}
