package tpmquote

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"

	"github.com/google/uuid"
)

// Variable is a UEFI_VARIABLE_DATA, the data of an EV_EFI_VARIABLE_* event:
// the variable's vendor GUID, its name and the data measured.
type Variable struct {
	GUID string
	Name string
	Data []byte
}

// EFIGlobalVariable is the vendor GUID of BootOrder and the Boot####
// options.
const EFIGlobalVariable = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

// ParseVariable decodes a UEFI_VARIABLE_DATA: VariableName (a GUID),
// UnicodeNameLength and VariableDataLength (64 bits each), the UTF-16 name
// without a terminator, then the data.
func ParseVariable(data []byte) (Variable, error) {
	const header = 16 + 8 + 8
	if len(data) < header {
		return Variable{}, fmt.Errorf("%w: a variable event of %d bytes", ErrEventLog, len(data))
	}
	nameLen, dataLen := binary.LittleEndian.Uint64(data[16:]), binary.LittleEndian.Uint64(data[24:])
	rest := uint64(len(data)) - header // #nosec G115 -- a length is not negative
	if nameLen > rest/2 || dataLen != rest-2*nameLen {
		return Variable{}, fmt.Errorf("%w: a variable event of %d bytes names %d characters and %d bytes of data", ErrEventLog, len(data), nameLen, dataLen)
	}
	name := make([]uint16, nameLen)
	for i := range name {
		name[i] = binary.LittleEndian.Uint16(data[header+2*i:])
	}
	return Variable{
		GUID: guid(data[:16]),
		Name: strings.TrimRight(string(utf16.Decode(name)), "\x00"),
		Data: data[header+2*nameLen:],
	}, nil
}

// GPT is the data of an EV_EFI_GPT_EVENT (UEFI_GPT_DATA): the boot disk's
// GPT header and its partitions, the entries whose type is not zero, in
// the order of the partition table.
type GPT struct {
	DiskGUID   string
	Partitions []Partition
}

// Partition is one GPT partition entry.
type Partition struct {
	// Type and GUID are the partition type and the partition's own GUID,
	// lowercase.
	Type, GUID string
	// FirstLBA and LastLBA bound the partition on the disk.
	FirstLBA, LastLBA uint64
	// Attributes are the 64 attribute bits.
	Attributes uint64
	// Name is the partition label.
	Name string
}

// gptSignature starts a GPT header.
var gptSignature = []byte("EFI PART")

// ParseGPT decodes UEFI_GPT_DATA: the EFI_PARTITION_TABLE_HEADER (its
// HeaderSize bytes), NumberOfPartitions (64 bits) and that many entries of
// the header's SizeOfPartitionEntry.
func ParseGPT(data []byte) (GPT, error) {
	const minHeader = 92
	if len(data) < minHeader || string(data[:8]) != string(gptSignature) {
		return GPT{}, fmt.Errorf("%w: a gpt event without a gpt header", ErrEventLog)
	}
	headerSize := binary.LittleEndian.Uint32(data[12:])
	entrySize := binary.LittleEndian.Uint32(data[84:])
	if headerSize < minHeader || uint64(headerSize)+8 > uint64(len(data)) || entrySize < 128 {
		return GPT{}, fmt.Errorf("%w: a gpt header of %d bytes with entries of %d bytes", ErrEventLog, headerSize, entrySize)
	}
	n := binary.LittleEndian.Uint64(data[headerSize:])
	entries := data[headerSize+8:]
	if n > uint64(len(entries))/uint64(entrySize) || uint64(len(entries)) != n*uint64(entrySize) {
		return GPT{}, fmt.Errorf("%w: a gpt event of %d bytes with %d partitions of %d bytes", ErrEventLog, len(data), n, entrySize)
	}
	g := GPT{DiskGUID: guid(data[56:72])}
	for i := range n {
		e := entries[i*uint64(entrySize):]
		name := make([]uint16, 36)
		for j := range name {
			name[j] = binary.LittleEndian.Uint16(e[56+2*j:])
		}
		g.Partitions = append(g.Partitions, Partition{
			Type:       guid(e[0:16]),
			GUID:       guid(e[16:32]),
			FirstLBA:   binary.LittleEndian.Uint64(e[32:]),
			LastLBA:    binary.LittleEndian.Uint64(e[40:]),
			Attributes: binary.LittleEndian.Uint64(e[48:]),
			Name:       strings.TrimRight(string(utf16.Decode(name)), "\x00"),
		})
	}
	return g, nil
}

// guid formats an EFI GUID, whose first three fields are little-endian, as
// a lowercase string.
func guid(b []byte) string {
	var u uuid.UUID
	copy(u[:], b[:16])
	u[0], u[1], u[2], u[3] = u[3], u[2], u[1], u[0]
	u[4], u[5] = u[5], u[4]
	u[6], u[7] = u[7], u[6]
	return u.String()
}
