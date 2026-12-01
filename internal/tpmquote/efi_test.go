package tpmquote_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/tpmquote"
	"github.com/giantswarm/vm-manager/internal/tpmquote/quotetest"
)

// TestParseEFIEventsOVMF decodes the boot variables and the partition table
// OVMF measured on a node's first installed boot.
func TestParseEFIEventsOVMF(t *testing.T) {
	events, err := tpmquote.ParseEventLog(readLog(t, "firstboot"))
	require.NoError(t, err)
	var names []string
	var gpt tpmquote.GPT
	for _, ev := range events {
		switch ev.Type {
		case tpmquote.EventEFIVariableBoot:
			v, err := tpmquote.ParseVariable(ev.Data)
			require.NoError(t, err)
			assert.Equal(t, tpmquote.EFIGlobalVariable, v.GUID)
			names = append(names, v.Name)
		case tpmquote.EventEFIGPT:
			gpt, err = tpmquote.ParseGPT(ev.Data)
			require.NoError(t, err)
		}
	}
	assert.Equal(t, []string{"BootOrder", "Boot0002", "Boot0004", "Boot0000", "Boot0001", "Boot0005"}, names)
	assert.Equal(t, "d30bbac5-6b03-4550-a5a6-5b87a72ea5b6", gpt.DiskGUID)
	require.Len(t, gpt.Partitions, 5)
	assert.Equal(t, tpmquote.Partition{Type: quotetest.TypeESP, GUID: "5ceac8ff-2490-4c72-8c4f-6c74a296584c", FirstLBA: 2048, LastLBA: 1050623, Name: "esp"}, gpt.Partitions[0])
	assert.Equal(t, tpmquote.Partition{Type: quotetest.TypeVar, GUID: "64fbe0b1-baf2-4b7c-9aa4-310cedcf37c1", FirstLBA: 9701440, LastLBA: 41942999, Attributes: quotetest.GrowFS, Name: "var"}, gpt.Partitions[4])
}

func TestParseEFIEventsRoundTrip(t *testing.T) {
	v, err := tpmquote.ParseVariable(quotetest.Variable(tpmquote.EFIGlobalVariable, "Boot0007", []byte{1, 2, 3}))
	require.NoError(t, err)
	assert.Equal(t, tpmquote.Variable{GUID: tpmquote.EFIGlobalVariable, Name: "Boot0007", Data: []byte{1, 2, 3}}, v)

	disk := quotetest.InstalledDisk("image_1")
	gpt, err := tpmquote.ParseGPT(quotetest.EncodeGPT(disk...))
	require.NoError(t, err)
	assert.Equal(t, disk, gpt.Partitions)
}

func TestParseEFIEventsMalformed(t *testing.T) {
	variable := quotetest.Variable(tpmquote.EFIGlobalVariable, "BootOrder", []byte{1, 0})
	for name, data := range map[string][]byte{
		"short":          variable[:20],
		"data truncated": variable[:len(variable)-1],
		"trailing bytes": append(append([]byte(nil), variable...), 0),
	} {
		_, err := tpmquote.ParseVariable(data)
		assert.ErrorIs(t, err, tpmquote.ErrEventLog, name)
	}
	gpt := quotetest.EncodeGPT(quotetest.InstalledDisk("image_1")...)
	for name, data := range map[string][]byte{
		"short":            gpt[:40],
		"not a gpt header": append([]byte("NOT PART"), gpt[8:]...),
		"entry truncated":  gpt[:len(gpt)-1],
		"trailing bytes":   append(append([]byte(nil), gpt...), 0),
	} {
		_, err := tpmquote.ParseGPT(data)
		assert.ErrorIs(t, err, tpmquote.ErrEventLog, name)
	}
}
