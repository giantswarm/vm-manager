package quotetest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"unicode/utf16"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/uuid"

	"github.com/giantswarm/vm-manager/internal/tpmquote"
)

// Tags of systemd's EV_EVENT_TAG events in PCRs 1 and 5
// (src/fundamental/tpm2-pcr.h).
const (
	TagLoaderConf   uint32 = 0xf5bc582a
	TagSMBIOSType1  uint32 = 0xd5cb7cbc
	TagSMBIOSType11 uint32 = 0xc0b3bd23
)

// Partition types and attribute bits of the disk vm-manager installs.
const (
	TypeESP           = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
	TypeRoot          = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709"
	TypeRootVerity    = "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5"
	TypeRootVeritySig = "41092b05-9fc8-4523-994f-2def0408b176"
	TypeVar           = "4d21b016-b534-45c2-a9fb-5c16e091fd2d"
	ReadOnly          = uint64(1) << 60
	GrowFS            = uint64(1) << 59
)

// event is an event of pcr whose sha256 digest is that of content.
func event(pcr int, typ uint32, data, content []byte) tpmquote.Event {
	sum := sha256.Sum256(content)
	return tpmquote.Event{PCR: pcr, Type: typ, Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: sum[:]}, Data: data}
}

// Separator is the EV_SEPARATOR of pcr.
func Separator(pcr int) tpmquote.Event {
	return event(pcr, tpmquote.EventSeparator, []byte{0, 0, 0, 0}, []byte{0, 0, 0, 0})
}

// ACPI is an EV_PLATFORM_CONFIG_FLAGS event of ACPI tables EDK2 logs into
// PCR 1, its digest that of tables.
func ACPI(tables string) tpmquote.Event {
	return event(1, tpmquote.EventPlatformConfigFlags, []byte("ACPI DATA"), []byte(tables))
}

// SMBIOS is the EV_EFI_HANDOFF_TABLES event of the SMBIOS tables, its
// digest that of tables.
func SMBIOS(tables string) tpmquote.Event {
	return event(1, tpmquote.EventEFIHandoffTables, make([]byte, 32), []byte(tables))
}

// BootVariable is an EV_EFI_VARIABLE_BOOT event of the EFI global variable
// name holding data, its digest that of data.
func BootVariable(name string, data []byte) tpmquote.Event {
	return event(1, tpmquote.EventEFIVariableBoot, Variable(tpmquote.EFIGlobalVariable, name, data), data)
}

// Variable encodes a UEFI_VARIABLE_DATA.
func Variable(guid, name string, data []byte) []byte {
	var b bytes.Buffer
	b.Write(efiGUID(guid))
	units := utf16.Encode([]rune(name))
	le(&b, uint64(len(units)))
	le(&b, uint64(len(data)))
	for _, u := range units {
		le(&b, u)
	}
	b.Write(data)
	return b.Bytes()
}

// Tagged is an EV_EVENT_TAG event of pcr as systemd logs one: the tag, the
// size of the description and the UTF-16 description; its digest that of
// content.
func Tagged(pcr int, tag uint32, description string, content []byte) tpmquote.Event {
	desc := UTF16(description)
	var b bytes.Buffer
	le(&b, tag)
	le(&b, uint32(len(desc))) // #nosec G115 -- short descriptions
	b.Write(desc)
	return event(pcr, tpmquote.EventTag, b.Bytes(), content)
}

// Action is an EV_EFI_ACTION event of PCR 5.
func Action(s string) tpmquote.Event {
	return event(5, tpmquote.EventEFIAction, []byte(s), []byte(s))
}

// GPTEvent is the EV_EFI_GPT_EVENT of a disk with the given partitions.
func GPTEvent(partitions ...tpmquote.Partition) tpmquote.Event {
	data := EncodeGPT(partitions...)
	return event(5, tpmquote.EventEFIGPT, data, data)
}

// EncodeGPT writes a UEFI_GPT_DATA: a 92-byte header, the number of
// partitions and one 128-byte entry each.
func EncodeGPT(partitions ...tpmquote.Partition) []byte {
	header := make([]byte, 92)
	copy(header, "EFI PART")
	binary.LittleEndian.PutUint32(header[8:], 0x00010000)
	binary.LittleEndian.PutUint32(header[12:], 92)
	copy(header[56:], efiGUID("d30bbac5-6b03-4550-a5a6-5b87a72ea5b6"))
	binary.LittleEndian.PutUint32(header[80:], 128)
	binary.LittleEndian.PutUint32(header[84:], 128)
	var b bytes.Buffer
	b.Write(header)
	le(&b, uint64(len(partitions)))
	for _, p := range partitions {
		entry := make([]byte, 128)
		copy(entry[0:], efiGUID(p.Type))
		copy(entry[16:], efiGUID(p.GUID))
		binary.LittleEndian.PutUint64(entry[32:], p.FirstLBA)
		binary.LittleEndian.PutUint64(entry[40:], p.LastLBA)
		binary.LittleEndian.PutUint64(entry[48:], p.Attributes)
		for i, u := range utf16.Encode([]rune(p.Name)) {
			binary.LittleEndian.PutUint16(entry[56+2*i:], u)
		}
		b.Write(entry)
	}
	return b.Bytes()
}

// InstalledDisk is the partition table of a disk vm-manager installed
// image (<id>_<version>) on: the ESP, the image's slot A, the empty slot B
// and var.
func InstalledDisk(image string) []tpmquote.Partition {
	parts := []tpmquote.Partition{
		{Type: TypeESP, Name: "esp"},
		{Type: TypeRoot, Name: image, Attributes: ReadOnly},
		{Type: TypeRootVerity, Name: image + "_verity", Attributes: ReadOnly},
		{Type: TypeRootVeritySig, Name: image + "_verity_sig", Attributes: ReadOnly},
		{Type: TypeRoot, Name: "_empty", Attributes: GrowFS},
		{Type: TypeRootVerity, Name: "_empty", Attributes: ReadOnly},
		{Type: TypeRootVeritySig, Name: "_empty", Attributes: ReadOnly},
		{Type: TypeVar, Name: "var", Attributes: GrowFS},
	}
	for i := range parts {
		parts[i].GUID = uuid.NewSHA1(uuid.NameSpaceOID, []byte(image+parts[i].Name+string(rune('a'+i)))).String()
		parts[i].FirstLBA, parts[i].LastLBA = uint64(2048*(i+1)), uint64(2048*(i+2)-1) // #nosec G115 -- small test indexes
	}
	return parts
}

// LoaderConf is the loader.conf bootctl installs.
const LoaderConf = "#timeout 3\n#console-mode keep\n"

// BootConfig is what EDK2, systemd-boot and systemd-stub log into PCRs 1
// and 5 when an installed VM of image boots: the ACPI and SMBIOS tables,
// BootOrder and two boot options, the SMBIOS structures, the separators,
// the disk's partition table, loader.conf and ExitBootServices.
func BootConfig(image string) []tpmquote.Event {
	return []tpmquote.Event{
		ACPI("dsdt"), ACPI("facp"),
		SMBIOS("smbios"),
		BootVariable("BootOrder", []byte{1, 0, 0, 0}),
		BootVariable("Boot0001", []byte("Linux Boot Manager")),
		BootVariable("Boot0000", []byte("UiApp")),
		Separator(1),
		Tagged(1, TagSMBIOSType1, "smbios:type1", []byte("type1")),
		Tagged(1, TagSMBIOSType11, "smbios:type11", []byte("type11")),
		Separator(5),
		GPTEvent(InstalledDisk(image)...),
		Tagged(5, TagLoaderConf, "loader.conf", []byte(LoaderConf)),
		Action("Exit Boot Services Invocation"),
		Action("Exit Boot Services Returned with Success"),
	}
}

// efiGUID encodes a GUID string as EFI stores it: the first three fields
// little-endian; an empty string is the zero GUID.
func efiGUID(s string) []byte {
	if s == "" {
		return make([]byte, 16)
	}
	u := uuid.MustParse(s)
	b := u[:]
	return []byte{b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]}
}
