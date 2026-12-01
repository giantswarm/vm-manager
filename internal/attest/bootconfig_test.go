package attest

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/tpmquote"
	"github.com/giantswarm/vm-manager/internal/tpmquote/quotetest"
)

// testImage is the image the boot configuration fixtures were installed
// from.
var testImage = Policy{ImageID: "giantswarm-vm-base", ImageVersion: "0.1.0"}

// bootConfigLog is the firmware and userspace logs and the PCR 1 and 5
// values one VM of the 0.29.1 release had at its ready stage
// (../tpmquote/testdata, testdata/pcr12, testdata/pcr1-5): its first
// installed boot and a reboot.
func bootConfigLog(t *testing.T, boot string) ([]byte, []byte, map[int][]byte) {
	t.Helper()
	firmware, userspace, _ := bootLogs(t, boot)
	quoted := map[int][]byte{}
	for _, index := range []int{PCRPlatformConfig, PCRBootLoaderConfig} {
		value, err := os.ReadFile(filepath.Join("testdata", "pcr1-5", fmt.Sprintf("%s-pcr%d.hex", boot, index))) // #nosec G304 -- fixed test fixtures
		require.NoError(t, err)
		quoted[index], err = hex.DecodeString(strings.TrimSpace(string(value)))
		require.NoError(t, err)
	}
	return firmware, userspace, quoted
}

// TestReplayBootConfigReleasedBoots: a node's first installed boot and its
// reboot replay to their quoted PCR 1 and 5, measure the same boot
// configuration and hold the image's disk, the first boot's before
// systemd-repart added the empty B slots.
func TestReplayBootConfigReleasedBoots(t *testing.T) {
	first, err := replayBootConfig(bootConfigLog(t, "firstboot"))
	require.NoError(t, err)
	reboot, err := replayBootConfig(bootConfigLog(t, "reboot"))
	require.NoError(t, err)
	tampered, err := replayBootConfig(bootConfigLog(t, "tampered"))
	require.NoError(t, err)
	assert.Equal(t, reboot, tampered, "a loader entry's options are not boot configuration: pcr 12 judges them")

	var names []string
	for _, e := range first.entries {
		name, digest, _ := strings.Cut(e, "=")
		names = append(names, name)
		assert.Len(t, digest, 64)
	}
	assert.Equal(t, []string{"BootOrder", "Boot0002", "Boot0004", "Boot0000", "Boot0001", "Boot0005", LoaderConf}, names)
	assert.Equal(t, first.entries, reboot.entries, "a reboot measures the boot configuration of the first boot")
	assert.Len(t, first.gpt.Partitions, 5)
	assert.Len(t, reboot.gpt.Partitions, 8)
	assert.Equal(t, first.gpt.DiskGUID, reboot.gpt.DiskGUID)
	assert.Equal(t, tpmquote.Partition{
		Type: quotetest.TypeRoot, GUID: "3c8143d8-9097-3c35-a47d-254740c6c8d8", FirstLBA: 1050624, LastLBA: 5244927,
		Attributes: quotetest.ReadOnly, Name: "giantswarm-vm-base_0.1.0",
	}, first.gpt.Partitions[1])

	require.NoError(t, first.check(testImage))
	recorded := testImage
	recorded.BootConfig = first.entries
	require.NoError(t, reboot.check(recorded), "the reboot verifies against the first boot's configuration")
	assert.Equal(t, "pcr 1 and 5 boot configuration as on the first verified boot, gpt of 8 partitions", reboot.summary(recorded))
	assert.Equal(t, "pcr 1 and 5 boot configuration recorded, gpt of 5 partitions", first.summary(testImage))

	firmware, userspace, quoted := bootConfigLog(t, "reboot")
	quoted[PCRBootLoaderConfig] = quoted[PCRPlatformConfig]
	_, err = replayBootConfig(firmware, userspace, quoted)
	assert.ErrorContains(t, err, "pcr 5: the 6 pcr 5 events of the firmware and userspace logs replay to ")
	_, err = replayBootConfig(firmware, nil, quoted)
	assert.ErrorContains(t, err, "pcr 1: the 14 pcr 1 events of the firmware and userspace logs replay to ", "the initrd's os-separator is in the quote")
}

// replay replays events as the firmware log of a boot whose PCRs hold
// exactly them.
func replay(events ...tpmquote.Event) (bootConfig, error) {
	quoted := map[int][]byte{PCRPlatformConfig: make([]byte, sha256.Size), PCRBootLoaderConfig: make([]byte, sha256.Size)}
	for _, ev := range events {
		if _, ok := quoted[ev.PCR]; ok {
			sum := sha256.Sum256(append(quoted[ev.PCR], ev.Digests[tpm2.TPMAlgSHA256]...))
			quoted[ev.PCR] = sum[:]
		}
	}
	return replayBootConfig(quotetest.EncodeEventLog(events...), nil, quoted)
}

// with is the boot configuration of the test image with the event at i
// replaced by ev, or ev appended when i is negative.
func with(i int, ev tpmquote.Event) []tpmquote.Event {
	events := quotetest.BootConfig("giantswarm-vm-base_0.1.0")
	if i < 0 {
		return append(events, ev)
	}
	events[i] = ev
	return events
}

func TestReplayBootConfigBindsEvents(t *testing.T) {
	bc, err := replay(quotetest.BootConfig("giantswarm-vm-base_0.1.0")...)
	require.NoError(t, err)
	require.NoError(t, bc.check(testImage))
	retried, err := replay(append(quotetest.BootConfig("giantswarm-vm-base_0.1.0"),
		quotetest.Action("Exit Boot Services Invocation"), quotetest.Action("Exit Boot Services Returned with Failure"),
		quotetest.Action("Exit Boot Services Invocation"), quotetest.Action("Exit Boot Services Returned with Success"))...)
	require.NoError(t, err, "the kernel's EFI stub calls ExitBootServices again after a failure")
	assert.Equal(t, bc.entries, retried.entries)
	loaderConf := sha256.Sum256([]byte(quotetest.LoaderConf))
	assert.Equal(t, LoaderConf+"="+hex.EncodeToString(loaderConf[:]), bc.entries[len(bc.entries)-1])

	unbound := func(ev tpmquote.Event) tpmquote.Event {
		ev.Digests = map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: make([]byte, sha256.Size)}
		return ev
	}
	errorSeparator := quotetest.Separator(1)
	errorSeparator.Data = []byte{0xff, 0xff, 0xff, 0xff}
	notBootVariable := quotetest.BootVariable("SecureBoot", []byte{1})
	notBootVariable.Data = quotetest.Variable("8be4df61-93ca-11d2-aa0d-00e098032b8c", "SecureBoot", []byte{1})
	for name, tc := range map[string]struct {
		events []tpmquote.Event
		want   string
	}{
		"a boot variable not bound to its data": {with(4, unbound(quotetest.BootVariable("Boot0001", []byte("x")))),
			"pcr 1: firmware event 5: its sha256 digest is not the digest of the variable Boot0001 it logs"},
		"another variable":               {with(-1, notBootVariable), "pcr 1: firmware event 15: the variable SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c, which is not a boot variable"},
		"a separator reporting an error": {with(6, errorSeparator), "pcr 1: firmware event 7: a separator that is not the digest of four zero bytes (ffffffff): the firmware reported an error"},
		"other platform configuration":   {with(0, quotetest.Tagged(1, 0x13aed6db, "UKI profile", nil)), "pcr 1: firmware event 1: a tagged event 0x13aed6db, which no boot vm-manager starts measures into pcr 1"},
		"an unknown pcr 1 event": {with(0, tpmquote.Event{PCR: 1, Type: tpmquote.EventIPL, Digests: quotetest.Separator(1).Digests}),
			"pcr 1: firmware event 1: event type 0xd, which the firmware does not measure into pcr 1 in a boot vm-manager starts"},
		"a partition table not bound to its data": {with(10, unbound(quotetest.GPTEvent())), "pcr 5: firmware event 11: its sha256 digest is not the digest of the partition table it logs"},
		"a second partition table":                {with(-1, quotetest.GPTEvent()), "pcr 5: the firmware event log has 2 partition tables, a boot from the vm's disk one"},
		"no partition table":                      {with(10, quotetest.Action("Exit Boot Services Invocation")), "pcr 5: the firmware event log has 0 partition tables, a boot from the vm's disk one"},
		"another pcr 5 tag":                       {with(11, quotetest.Tagged(5, quotetest.TagSMBIOSType1, "smbios:type1", nil)), "pcr 5: firmware event 12: a tagged event 0xd5cb7cbc, which no boot vm-manager starts measures into pcr 5"},
		"another action":                          {with(13, quotetest.Action("Calling EFI Application from Boot Option")), `pcr 5: firmware event 14: the action "Calling EFI Application from Boot Option", which a boot vm-manager starts does not measure into pcr 5`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := replay(tc.events...)
			assert.EqualError(t, err, tc.want)
		})
	}

	_, err = replayBootConfig(nil, nil, nil)
	assert.EqualError(t, err, "pcr 1 and 5: the request has no firmware event log")
}

func TestCheckPartitionTable(t *testing.T) {
	const image = "giantswarm-vm-base_0.1.0"
	disk := func(change func([]tpmquote.Partition) []tpmquote.Partition) tpmquote.GPT {
		return tpmquote.GPT{Partitions: change(quotetest.InstalledDisk(image))}
	}
	same := func(p []tpmquote.Partition) []tpmquote.Partition { return p }
	require.NoError(t, checkPartitionTable(disk(same), testImage))
	require.NoError(t, checkPartitionTable(disk(func(p []tpmquote.Partition) []tpmquote.Partition { return slices.Delete(p, 4, 7) }), testImage),
		"a disk installed before the B slots")

	for name, tc := range map[string]struct {
		change func([]tpmquote.Partition) []tpmquote.Partition
		want   string
	}{
		"a partition of another type": {func(p []tpmquote.Partition) []tpmquote.Partition {
			p[4].Type = "0fc63daf-8483-4772-8e79-3d69d8477de4"
			return p
		}, `pcr 5: the partition table holds a partition of type 0fc63daf-8483-4772-8e79-3d69d8477de4 ("_empty"), which the image does not define`},
		"another label": {func(p []tpmquote.Partition) []tpmquote.Partition {
			p[0].Name = "boot"
			return p
		}, `pcr 5: a esp partition is labelled "boot", the image's are labelled "esp"`},
		"another image": {func(p []tpmquote.Partition) []tpmquote.Partition {
			p[1].Name = "giantswarm-vm-base_0.0.9"
			return p
		}, `pcr 5: a root partition is labelled "giantswarm-vm-base_0.0.9", the image's are labelled "giantswarm-vm-base_0.1.0" or "_empty"`},
		"no-auto": {func(p []tpmquote.Partition) []tpmquote.Partition {
			p[7].Attributes |= 1 << 63
			return p
		}, `pcr 5: the var partition "var" carries the gpt attributes 0x8000000000000000, which the image's do not`},
		"an added partition": {func(p []tpmquote.Partition) []tpmquote.Partition {
			return append(p, tpmquote.Partition{Type: quotetest.TypeVar, Name: "var"})
		}, "pcr 5: the partition table holds 2 var partitions, the image's disk 1"},
		"a label twice": {func(p []tpmquote.Partition) []tpmquote.Partition {
			p[4].Name = image
			return p
		}, `pcr 5: two partitions are labelled "giantswarm-vm-base_0.1.0"`},
	} {
		t.Run(name, func(t *testing.T) {
			assert.EqualError(t, checkPartitionTable(disk(tc.change), testImage), tc.want)
		})
	}
	assert.EqualError(t, checkPartitionTable(disk(same), Policy{}), "pcr 5: the image policy names no image id and version, which the labels of its partitions carry")
}

func TestBootConfigChanged(t *testing.T) {
	recorded := []string{"BootOrder=00", "Boot0000=01", "Boot0001=02", "loader.conf=03"}
	for name, tc := range map[string]struct {
		now  []string
		want string
	}{
		"a boot option":   {[]string{"BootOrder=00", "Boot0000=01", "Boot0001=ff", "loader.conf=03"}, "Boot0001 changed"},
		"loader.conf":     {[]string{"BootOrder=00", "Boot0000=01", "Boot0001=02", "loader.conf=ff"}, "loader.conf changed"},
		"an added option": {[]string{"BootOrder=ff", "Boot0000=01", "Boot0001=02", "Boot0007=07", "loader.conf=03"}, "BootOrder changed, Boot0007 added"},
		"a removed one":   {[]string{"BootOrder=ff", "Boot0001=02", "loader.conf=03"}, "BootOrder changed, Boot0000 removed"},
		"the order":       {[]string{"BootOrder=00", "Boot0001=02", "Boot0000=01", "loader.conf=03"}, "the order of BootOrder, Boot0001, Boot0000, loader.conf"},
	} {
		t.Run(name, func(t *testing.T) {
			bc := bootConfig{entries: tc.now, gpt: tpmquote.GPT{Partitions: quotetest.InstalledDisk("giantswarm-vm-base_0.1.0")}}
			policy := testImage
			policy.BootConfig = recorded
			assert.EqualError(t, bc.check(policy), "pcr 1 and 5: the boot configuration changed since the vm's first verified boot: "+tc.want)
		})
	}
}

// TestInstalledDiskMatchesRepart keeps installedDisk in step with the
// definitions systemd-sysinstall installs a disk from and the ones repart
// completes it with at boot: every kind as often as it is defined, with the
// labels and read-only attribute the definitions give it.
func TestInstalledDiskMatchesRepart(t *testing.T) {
	const lib = "../../images/mkosi.images/base/mkosi.extra/usr/lib"
	for _, dir := range []string{"repart.sysinstall.d", "repart.d"} {
		files, err := filepath.Glob(filepath.Join(lib, dir, "*.conf"))
		require.NoError(t, err)
		require.NotEmpty(t, files, dir)
		count := map[string]int{}
		for _, f := range files {
			def := partitionDefinition(t, f)
			i := slices.IndexFunc(installedDisk, func(k partitionKind) bool { return k.name == def["Type"] })
			require.GreaterOrEqual(t, i, 0, "%s: type %s is no kind of installedDisk", f, def["Type"])
			kind := installedDisk[i]
			count[kind.name]++
			// A definition without a label takes the type's name, but
			// repart.d's slot A definitions only claim the partitions
			// systemd-sysinstall created and keep their labels.
			label := def["Label"]
			if label == "" && dir == "repart.sysinstall.d" {
				label = kind.name
			}
			if label != "" {
				assert.Contains(t, kind.labels, label, f)
			}
			if def["ReadOnly"] == "yes" {
				assert.NotZero(t, kind.attributes&gptReadOnly, "%s: read-only", f)
			}
		}
		for _, kind := range installedDisk {
			if dir == "repart.sysinstall.d" {
				assert.Equal(t, kind.max, count[kind.name], "%s defines %d %s partitions", dir, count[kind.name], kind.name)
			} else {
				assert.LessOrEqual(t, count[kind.name], kind.max, dir)
			}
		}
	}
}

// partitionDefinition reads the [Partition] keys of a repart definition.
func partitionDefinition(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- the repository's definitions
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	def := map[string]string{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		if k, v, ok := strings.Cut(strings.TrimSpace(s.Text()), "="); ok && !strings.HasPrefix(k, "#") {
			def[k] = v
		}
	}
	require.NoError(t, s.Err())
	return def
}
