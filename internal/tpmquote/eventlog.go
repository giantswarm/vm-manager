package tpmquote

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
)

// Event types of the TCG PC Client Platform Firmware Profile the verifier
// tells apart.
const (
	// EventNoAction is EV_NO_ACTION: logged, never extended into a PCR.
	EventNoAction uint32 = 0x03
	// EventSeparator is EV_SEPARATOR: the end of the pre-OS measurements of
	// a PCR, the digest of four zero bytes (four 0xff bytes after an error).
	EventSeparator uint32 = 0x04
	// EventTag is EV_EVENT_TAG: a TCG_PCClientTaggedEvent, the 32-bit tag,
	// the size and the data; systemd's newer measurements use it.
	EventTag uint32 = 0x06
	// EventPlatformConfigFlags is EV_PLATFORM_CONFIG_FLAGS; EDK2 logs the
	// ACPI tables QEMU hands it as "ACPI DATA".
	EventPlatformConfigFlags uint32 = 0x0a
	// EventIPL is EV_IPL: data of the loaded OS, which systemd-boot and
	// systemd-stub log with a UTF-16 description.
	EventIPL uint32 = 0x0d
	// EventEFIVariableBoot is EV_EFI_VARIABLE_BOOT: a UEFI_VARIABLE_DATA
	// (Variable) of BootOrder or a Boot#### option, its digest that of the
	// variable's data.
	EventEFIVariableBoot uint32 = 0x80000002
	// EventEFIGPT is EV_EFI_GPT_EVENT: the partition table of the boot disk
	// (GPT), its digest that of the event data.
	EventEFIGPT uint32 = 0x80000006
	// EventEFIAction is EV_EFI_ACTION: an ASCII string, its digest that of
	// the string.
	EventEFIAction uint32 = 0x80000007
	// EventEFIHandoffTables is EV_EFI_HANDOFF_TABLES: the pointer to the
	// SMBIOS tables, its digest that of the tables.
	EventEFIHandoffTables uint32 = 0x80000009
	// EventEFIHandoffTables2 is EV_EFI_HANDOFF_TABLES2, the same with a
	// description.
	EventEFIHandoffTables2 uint32 = 0x8000000b
	// EventEFIVariableBoot2 is EV_EFI_VARIABLE_BOOT2: like
	// EventEFIVariableBoot, its digest that of the whole event data.
	EventEFIVariableBoot2 uint32 = 0x8000000c
)

// ErrEventLog is a firmware event log that does not parse.
var ErrEventLog = errors.New("malformed firmware event log")

// Event is one record of a firmware event log in the crypto-agile format
// (TCG_PCR_EVENT2), what the kernel exposes as
// /sys/kernel/security/tpm0/binary_bios_measurements.
type Event struct {
	// Seq is the record's position in the log; the Spec ID header is 0.
	Seq int
	// PCR is the index the event was extended into.
	PCR int
	// Type is the event type (EventIPL, EventTag, ...).
	Type uint32
	// Digests are the logged digests by bank.
	Digests map[tpm2.TPMAlgID][]byte
	// Data is the event data, the description the firmware or boot loader
	// logged; what was measured may be other data (a file, an archive).
	Data []byte
}

// Limits on a log, far above what a boot logs (tens of kilobytes and about a
// hundred events): a malformed size field fails instead of allocating.
const (
	maxEvents       = 1 << 14
	maxEventData    = 1 << 20
	maxAlgorithms   = 16
	maxDigestLength = 64
)

// specIDSignature starts the data of the log's first record in the
// crypto-agile format (TCG_EfiSpecIDEvent).
var specIDSignature = []byte("Spec ID Event03\x00")

// ParseEventLog decodes a crypto-agile firmware event log: the SHA-1 format
// Spec ID header, which lists the banks and their digest sizes, and every
// TCG_PCR_EVENT2 after it. Events are returned in log order, the header
// excluded. A log in the legacy SHA-1 only format is rejected.
func ParseEventLog(raw []byte) ([]Event, error) {
	r := &logReader{buf: raw}
	sizes, err := r.specID()
	if err != nil {
		return nil, err
	}
	var events []Event
	for seq := 1; r.off < len(r.buf); seq++ {
		if seq > maxEvents {
			return nil, fmt.Errorf("%w: more than %d events", ErrEventLog, maxEvents)
		}
		ev, err := r.event(seq, sizes)
		if err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, nil
}

type logReader struct {
	buf []byte
	off int
}

func (r *logReader) take(n int, what string, seq int) ([]byte, error) {
	if n < 0 || n > len(r.buf)-r.off {
		return nil, fmt.Errorf("%w: event %d: %s truncated at byte %d", ErrEventLog, seq, what, r.off)
	}
	b := r.buf[r.off : r.off+n]
	r.off += n
	return b, nil
}

func (r *logReader) uint32(what string, seq int) (uint32, error) {
	b, err := r.take(4, what, seq)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *logReader) uint16(what string, seq int) (uint16, error) {
	b, err := r.take(2, what, seq)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

// specID reads the header record (TCG_PCR_EVENT with a TCG_EfiSpecIDEvent)
// and returns the digest size of every bank it lists.
func (r *logReader) specID() (map[tpm2.TPMAlgID]int, error) {
	// PCRIndex, EventType and the SHA-1 digest of the header; then its data.
	if _, err := r.take(4+4+20, "header", 0); err != nil {
		return nil, err
	}
	size, err := r.uint32("header size", 0)
	if err != nil {
		return nil, err
	}
	data, err := r.take(int(size), "header data", 0) // #nosec G115 -- bounded by take
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(data, specIDSignature) {
		return nil, fmt.Errorf("%w: the first record is not a crypto-agile Spec ID event", ErrEventLog)
	}
	// signature[16], platformClass, specVersion minor/major, errata,
	// uintnSize, numberOfAlgorithms, then the algorithms.
	h := &logReader{buf: data, off: 16 + 4 + 4}
	n, err := h.uint32("number of algorithms", 0)
	if err != nil {
		return nil, err
	}
	if n == 0 || n > maxAlgorithms {
		return nil, fmt.Errorf("%w: the header lists %d algorithms", ErrEventLog, n)
	}
	sizes := make(map[tpm2.TPMAlgID]int, n)
	for range n {
		alg, err := h.uint16("algorithm", 0)
		if err != nil {
			return nil, err
		}
		size, err := h.uint16("digest size", 0)
		if err != nil {
			return nil, err
		}
		if size == 0 || size > maxDigestLength {
			return nil, fmt.Errorf("%w: algorithm 0x%04x has a digest size of %d", ErrEventLog, alg, size)
		}
		sizes[tpm2.TPMAlgID(alg)] = int(size)
	}
	return sizes, nil
}

// event reads one TCG_PCR_EVENT2.
func (r *logReader) event(seq int, sizes map[tpm2.TPMAlgID]int) (Event, error) {
	pcr, err := r.uint32("pcr index", seq)
	if err != nil {
		return Event{}, err
	}
	typ, err := r.uint32("event type", seq)
	if err != nil {
		return Event{}, err
	}
	count, err := r.uint32("digest count", seq)
	if err != nil {
		return Event{}, err
	}
	if count > maxAlgorithms {
		return Event{}, fmt.Errorf("%w: event %d has %d digests", ErrEventLog, seq, count)
	}
	ev := Event{Seq: seq, PCR: int(pcr), Type: typ, Digests: make(map[tpm2.TPMAlgID][]byte, count)}
	for range count {
		alg, err := r.uint16("digest algorithm", seq)
		if err != nil {
			return Event{}, err
		}
		size, ok := sizes[tpm2.TPMAlgID(alg)]
		if !ok {
			return Event{}, fmt.Errorf("%w: event %d has a digest of algorithm 0x%04x, which the header does not list", ErrEventLog, seq, alg)
		}
		d, err := r.take(size, "digest", seq)
		if err != nil {
			return Event{}, err
		}
		ev.Digests[tpm2.TPMAlgID(alg)] = d
	}
	size, err := r.uint32("event size", seq)
	if err != nil {
		return Event{}, err
	}
	if size > maxEventData {
		return Event{}, fmt.Errorf("%w: event %d has %d bytes of data", ErrEventLog, seq, size)
	}
	if ev.Data, err = r.take(int(size), "event data", seq); err != nil {
		return Event{}, err
	}
	return ev, nil
}
