package attest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/google/go-tpm/tpm2"

	"github.com/giantswarm/vm-manager/internal/tpmquote"
)

// PCRs the firmware measures the platform and boot configuration into
// (TCG PC Client Platform Firmware Profile). Their values differ per VM, so
// they are not golden: the verifier replays the firmware event log against
// them (replayBootConfig).
const (
	// PCRPlatformConfig is PCR 1: the ACPI tables and the SMBIOS tables QEMU
	// hands the firmware, the firmware's boot variables (BootOrder and the
	// Boot#### options it measures), and the SMBIOS structures
	// systemd-boot and systemd-stub measure.
	PCRPlatformConfig = 1
	// PCRBootLoaderConfig is PCR 5: the boot disk's partition table (GPT),
	// systemd-boot's loader.conf and ExitBootServices.
	PCRBootLoaderConfig = 5
)

// Tags of the EV_EVENT_TAG events systemd-boot and systemd-stub log into
// PCRs 1 and 5 (src/fundamental/tpm2-pcr.h).
const (
	tagLoaderConf   uint32 = 0xf5bc582a
	tagSMBIOSType1  uint32 = 0xd5cb7cbc
	tagSMBIOSType2  uint32 = 0xe0d47bc8
	tagSMBIOSType11 uint32 = 0xc0b3bd23
)

// LoaderConf names systemd-boot's loader.conf in a boot configuration.
const LoaderConf = "loader.conf"

// exitBootServices are the EV_EFI_ACTION strings the firmware logs into PCR
// 5 around each ExitBootServices call. The kernel's EFI stub calls it again
// when the first call fails on a memory map that changed in between, which
// logs a failure before the success.
var exitBootServices = []string{"Exit Boot Services Invocation", "Exit Boot Services Returned with Failure", "Exit Boot Services Returned with Success"}

// bootVariable is the name of a boot variable the firmware measures into
// PCR 1.
var bootVariable = regexp.MustCompile(`^(BootOrder|Boot[0-9A-F]{4})$`)

// bootConfig is what PCRs 1 and 5 of a boot measured: the configuration
// the guest can change, the firmware's boot variables (in its variable
// store) and systemd-boot's loader.conf (on the ESP), each as
// "<name>=<sha256 of its content>" in log order; and the boot disk's
// partition table.
type bootConfig struct {
	entries []string
	gpt     tpmquote.GPT
}

// replayBootConfig replays the PCR 1 and PCR 5 events of the firmware event
// log and then the records of the userspace log in the sha256 bank from
// zero, and returns what they measured once both replays reproduce the
// quoted values; the userspace records stop at the first that reproduces
// the quote, as for PCR 12 (replayKernelConfig). Every event is one the
// firmware, systemd-boot and systemd-stub log into these PCRs in a boot
// vm-manager starts, and is bound to what it claims where its data carries
// it:
//
//   - PCR 1: the ACPI tables ("ACPI DATA") and the SMBIOS tables
//     (EV_EFI_HANDOFF_TABLES) QEMU builds from vm-manager's arguments and the
//     SMBIOS structures systemd-boot and systemd-stub measure, none of which
//     the guest can write; BootOrder and the Boot#### options, whose digest
//     is that of the variable's data in the event; the separator.
//   - PCR 5: the separator; the partition table, whose digest is that of
//     the event; loader.conf (its content is not in the log, its digest is
//     kept); the ExitBootServices actions, whose digest is that of the
//     string.
//   - the userspace log: the initrd's OSSeparator, which
//     systemd-pcrosseparator.service measures into PCRs 1 and 5 too.
//
// Any other event or record rejects the logs.
func replayBootConfig(firmwareLog, userspaceLog []byte, quoted map[int][]byte) (bootConfig, error) {
	if len(firmwareLog) == 0 {
		return bootConfig{}, errors.New("pcr 1 and 5: the request has no firmware event log")
	}
	events, err := tpmquote.ParseEventLog(firmwareLog)
	if err != nil {
		return bootConfig{}, fmt.Errorf("pcr 1 and 5: %w", err)
	}
	var bc bootConfig
	gpts := 0
	for _, index := range []int{PCRPlatformConfig, PCRBootLoaderConfig} {
		pcr := make([]byte, sha256.Size)
		n := 0
		for _, ev := range events {
			if ev.PCR != index || ev.Type == tpmquote.EventNoAction {
				continue
			}
			n++
			digest, ok := ev.Digests[tpm2.TPMAlgSHA256]
			if !ok {
				return bootConfig{}, fmt.Errorf("pcr %d: firmware event %d has no %s digest", index, ev.Seq, Bank)
			}
			if err := bc.add(index, ev, digest); err != nil {
				return bootConfig{}, fmt.Errorf("pcr %d: firmware event %d: %v", index, ev.Seq, err)
			}
			if ev.Type == tpmquote.EventEFIGPT {
				gpts++
			}
			sum := sha256.Sum256(append(append([]byte(nil), pcr...), digest...))
			pcr = sum[:]
		}
		if err := replayOSSeparator(userspaceLog, index, pcr, quoted[index], n); err != nil {
			return bootConfig{}, err
		}
	}
	if gpts != 1 {
		return bootConfig{}, fmt.Errorf("pcr 5: the firmware event log has %d partition tables, a boot from the vm's disk one", gpts)
	}
	return bc, nil
}

// replayOSSeparator goes on from pcr, what the n firmware events of PCR
// index replayed to, with the PCR's records of the userspace log, each the
// initrd's OSSeparator, until the replay reproduces quoted.
func replayOSSeparator(userspaceLog []byte, index int, pcr, quoted []byte, n int) error {
	for rec, err := range userspaceRecords(userspaceLog, index) {
		if bytes.Equal(pcr, quoted) {
			return nil
		}
		if err != nil {
			return err
		}
		n++
		digest, word, err := rec.bound(index)
		if err != nil {
			return fmt.Errorf("pcr %d: userspace log record %d: %v", index, rec.index, err)
		}
		if word != OSSeparator {
			return fmt.Errorf("pcr %d: userspace log record %d: %s is not a pcr %d measurement of the image (%s)", index, rec.index, quoteWord(word), index, OSSeparator)
		}
		sum := sha256.Sum256(append(append([]byte(nil), pcr...), digest...))
		pcr = sum[:]
	}
	if !bytes.Equal(pcr, quoted) {
		return fmt.Errorf("pcr %d: the %d pcr %d events of the firmware and userspace logs replay to %x, the quote has %x", index, n, index, pcr, quoted)
	}
	return nil
}

// add binds one firmware event of PCR index to what it claims and records
// what the guest can change.
func (bc *bootConfig) add(index int, ev tpmquote.Event, digest []byte) error {
	sum := sha256.Sum256(ev.Data)
	bound := bytes.Equal(sum[:], digest)
	switch {
	case ev.Type == tpmquote.EventSeparator:
		if !bound || !bytes.Equal(ev.Data, []byte{0, 0, 0, 0}) {
			return fmt.Errorf("a separator that is not the digest of four zero bytes (%x): the firmware reported an error", ev.Data)
		}
	case index == PCRPlatformConfig && ev.Type == tpmquote.EventPlatformConfigFlags:
		if string(ev.Data) != "ACPI DATA" {
			return fmt.Errorf("platform configuration %q, which the firmware does not measure in a boot vm-manager starts", ev.Data)
		}
	case index == PCRPlatformConfig && (ev.Type == tpmquote.EventEFIHandoffTables || ev.Type == tpmquote.EventEFIHandoffTables2):
	case index == PCRPlatformConfig && (ev.Type == tpmquote.EventEFIVariableBoot || ev.Type == tpmquote.EventEFIVariableBoot2):
		v, err := tpmquote.ParseVariable(ev.Data)
		if err != nil {
			return err
		}
		if v.GUID != tpmquote.EFIGlobalVariable || !bootVariable.MatchString(v.Name) {
			return fmt.Errorf("the variable %s-%s, which is not a boot variable", v.Name, v.GUID)
		}
		if data := sha256.Sum256(v.Data); ev.Type == tpmquote.EventEFIVariableBoot && !bytes.Equal(data[:], digest) || ev.Type == tpmquote.EventEFIVariableBoot2 && !bound {
			return fmt.Errorf("its sha256 digest is not the digest of the variable %s it logs", v.Name)
		}
		bc.entries = append(bc.entries, v.Name+"="+hex.EncodeToString(digest))
	case index == PCRPlatformConfig && ev.Type == tpmquote.EventTag:
		switch tag := eventTag(ev.Data); tag {
		case tagSMBIOSType1, tagSMBIOSType2, tagSMBIOSType11:
		default:
			return fmt.Errorf("a tagged event 0x%08x, which no boot vm-manager starts measures into pcr 1", tag)
		}
	case index == PCRBootLoaderConfig && ev.Type == tpmquote.EventEFIGPT:
		if !bound {
			return errors.New("its sha256 digest is not the digest of the partition table it logs")
		}
		gpt, err := tpmquote.ParseGPT(ev.Data)
		if err != nil {
			return err
		}
		bc.gpt = gpt
	case index == PCRBootLoaderConfig && ev.Type == tpmquote.EventTag:
		if tag := eventTag(ev.Data); tag != tagLoaderConf {
			return fmt.Errorf("a tagged event 0x%08x, which no boot vm-manager starts measures into pcr 5", tag)
		}
		bc.entries = append(bc.entries, LoaderConf+"="+hex.EncodeToString(digest))
	case index == PCRBootLoaderConfig && ev.Type == tpmquote.EventEFIAction:
		if !bound || !slices.Contains(exitBootServices, string(ev.Data)) {
			return fmt.Errorf("the action %q, which a boot vm-manager starts does not measure into pcr 5", ev.Data)
		}
	default:
		return fmt.Errorf("event type 0x%x, which the firmware does not measure into pcr %d in a boot vm-manager starts", ev.Type, index)
	}
	return nil
}

// eventTag is the tag of an EV_EVENT_TAG event, 0 without one.
func eventTag(data []byte) uint32 {
	if len(data) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(data)
}

// check judges the boot configuration against the image's installed disk
// (checkPartitionTable) and against recorded, the configuration the VM's
// first verified boot measured (Policy.BootConfig): the firmware's boot
// variables and loader.conf may not change. Without a record nothing is
// compared; the caller keeps this boot's (BootConfig).
func (bc bootConfig) check(policy Policy) error {
	if err := checkPartitionTable(bc.gpt, policy); err != nil {
		return err
	}
	if len(policy.BootConfig) == 0 || slices.Equal(bc.entries, policy.BootConfig) {
		return nil
	}
	return fmt.Errorf("pcr 1 and 5: the boot configuration changed since the vm's first verified boot: %s", diffConfig(policy.BootConfig, bc.entries))
}

// summary describes a verified PCR 1 and 5 for the verdict.
func (bc bootConfig) summary(policy Policy) string {
	recorded := "recorded"
	if len(policy.BootConfig) > 0 {
		recorded = "as on the first verified boot"
	}
	return fmt.Sprintf("pcr 1 and 5 boot configuration %s, gpt of %d partitions", recorded, len(bc.gpt.Partitions))
}

// diffConfig names what changed between two boot configurations: an entry
// added, removed or with another content.
func diffConfig(was, is []string) string {
	split := func(entries []string) ([]string, map[string]string) {
		names, digests := make([]string, 0, len(entries)), make(map[string]string, len(entries))
		for _, e := range entries {
			name, digest, _ := strings.Cut(e, "=")
			names, digests[name] = append(names, name), digest
		}
		return names, digests
	}
	wasNames, wasDigests := split(was)
	isNames, isDigests := split(is)
	var out []string
	for _, name := range isNames {
		switch d, ok := wasDigests[name]; {
		case !ok:
			out = append(out, name+" added")
		case d != isDigests[name]:
			out = append(out, name+" changed")
		}
	}
	for _, name := range wasNames {
		if _, ok := isDigests[name]; !ok {
			out = append(out, name+" removed")
		}
	}
	if len(out) == 0 {
		out = append(out, "the order of "+strings.Join(isNames, ", "))
	}
	return strings.Join(out, ", ")
}

// Attribute bits of a GPT partition entry (the Discoverable Partitions
// Specification) the image's partitions carry.
const (
	gptReadOnly uint64 = 1 << 60
	gptGrowFS   uint64 = 1 << 59
)

// emptyLabel is the label of a partition slot sysupdate has not filled yet.
const emptyLabel = "_empty"

// partitionKind is one kind of partition of the disk systemd-sysinstall
// installs from an image of this repository.
type partitionKind struct {
	// name is the repart type name, typ the GPT partition type.
	name, typ string
	// labels are the labels a partition of the kind may carry; %M_%A
	// stands for the image's id and version (repart's specifiers), the
	// label of a slot holding this image's file system.
	labels []string
	// max is how many partitions of the kind the disk holds.
	max int
	// attributes are the attribute bits a partition of the kind may carry.
	attributes uint64
}

// installedDisk is the disk an installed VM boots from: what
// images/mkosi.images/base/mkosi.extra/usr/lib/repart.sysinstall.d lays out
// (the ESP, the image's root, verity and verity signature partitions as slot
// A, the empty B slots sysupdate fills, var) and repart.d completes on a
// disk installed before. TestInstalledDiskMatchesRepart keeps them equal.
var installedDisk = []partitionKind{
	{name: "esp", typ: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", labels: []string{"esp"}, max: 1},
	{name: "root", typ: "4f68bce3-e8cd-4db1-96e7-fbcaf984b709", labels: []string{"%M_%A", emptyLabel}, max: 2, attributes: gptReadOnly | gptGrowFS},
	{name: "root-verity", typ: "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5", labels: []string{"%M_%A_verity", emptyLabel}, max: 2, attributes: gptReadOnly | gptGrowFS},
	{name: "root-verity-sig", typ: "41092b05-9fc8-4523-994f-2def0408b176", labels: []string{"%M_%A_verity_sig", emptyLabel}, max: 2, attributes: gptReadOnly | gptGrowFS},
	{name: "var", typ: "4d21b016-b534-45c2-a9fb-5c16e091fd2d", labels: []string{"var"}, max: 1, attributes: gptGrowFS},
}

// checkPartitionTable requires the boot disk's partitions to be those of
// installedDisk for the image of the policy: every partition of a kind the
// disk has, labelled as that kind may be, with no attribute it may not
// carry, no kind more often than the disk has it and no label but
// emptyLabel twice. A partition added, retyped, relabelled or given another
// attribute (no-auto, say) fails the boot.
func checkPartitionTable(gpt tpmquote.GPT, policy Policy) error {
	if policy.ImageID == "" || policy.ImageVersion == "" {
		return errors.New("pcr 5: the image policy names no image id and version, which the labels of its partitions carry")
	}
	image := policy.ImageID + "_" + policy.ImageVersion
	count := map[string]int{}
	seen := map[string]bool{}
	for _, p := range gpt.Partitions {
		i := slices.IndexFunc(installedDisk, func(k partitionKind) bool { return k.typ == p.Type })
		if i < 0 {
			return fmt.Errorf("pcr 5: the partition table holds a partition of type %s (%q), which the image does not define", p.Type, p.Name)
		}
		kind := installedDisk[i]
		var labels []string
		for _, l := range kind.labels {
			labels = append(labels, strings.ReplaceAll(l, "%M_%A", image))
		}
		if !slices.Contains(labels, p.Name) {
			return fmt.Errorf("pcr 5: a %s partition is labelled %q, the image's are labelled %s", kind.name, p.Name, strings.Join(quoteAll(labels), " or "))
		}
		if extra := p.Attributes &^ kind.attributes; extra != 0 {
			return fmt.Errorf("pcr 5: the %s partition %q carries the gpt attributes 0x%016x, which the image's do not", kind.name, p.Name, extra)
		}
		if count[kind.name]++; count[kind.name] > kind.max {
			return fmt.Errorf("pcr 5: the partition table holds %d %s partitions, the image's disk %d", count[kind.name], kind.name, kind.max)
		}
		if p.Name != emptyLabel && seen[p.Name] {
			return fmt.Errorf("pcr 5: two partitions are labelled %q", p.Name)
		}
		seen[p.Name] = true
	}
	return nil
}

// quoteAll quotes each string.
func quoteAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}
