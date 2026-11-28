package quotetest

import (
	"bytes"
	"encoding/binary"
	"slices"
	"unicode/utf16"

	"github.com/google/go-tpm/tpm2"

	"github.com/giantswarm/vm-manager/internal/tpmquote"
)

// EncodeEventLog writes events as a crypto-agile firmware event log, the
// format tpmquote.ParseEventLog reads: a Spec ID header listing sha256 and
// every other bank the events carry digests of, then one TCG_PCR_EVENT2 per
// event in order (Seq is ignored).
func EncodeEventLog(events ...tpmquote.Event) []byte {
	algs := []tpm2.TPMAlgID{tpm2.TPMAlgSHA256}
	for _, ev := range events {
		for alg := range ev.Digests {
			if !slices.Contains(algs, alg) {
				algs = append(algs, alg)
			}
		}
	}
	slices.Sort(algs)

	var spec bytes.Buffer
	spec.WriteString("Spec ID Event03\x00")
	le(&spec, uint32(0))           // platformClass
	spec.Write([]byte{0, 2, 0, 2}) // specVersionMinor, specVersionMajor, specErrata, uintnSize
	le(&spec, uint32(len(algs)))   // #nosec G115 -- a handful of banks
	for _, alg := range algs {
		le(&spec, uint16(alg))
		h, err := alg.Hash()
		if err != nil {
			panic(err)
		}
		le(&spec, uint16(h.Size())) // #nosec G115 -- digest sizes are small
	}
	spec.WriteByte(0) // vendorInfoSize

	var out bytes.Buffer
	le(&out, uint32(0))
	le(&out, tpmquote.EventNoAction)
	out.Write(make([]byte, 20))
	le(&out, uint32(spec.Len())) // #nosec G115 -- small header
	out.Write(spec.Bytes())
	for _, ev := range events {
		le(&out, uint32(ev.PCR)) // #nosec G115 -- PCR indexes are small
		le(&out, ev.Type)
		le(&out, uint32(len(ev.Digests))) // #nosec G115 -- a handful of banks
		for _, alg := range algs {
			if d, ok := ev.Digests[alg]; ok {
				le(&out, uint16(alg))
				out.Write(d)
			}
		}
		le(&out, uint32(len(ev.Data))) // #nosec G115 -- test events are small
		out.Write(ev.Data)
	}
	return out.Bytes()
}

// UTF16 is s as systemd-boot and systemd-stub log a description: UTF-16LE
// with the terminating NUL.
func UTF16(s string) []byte {
	units := append(utf16.Encode([]rune(s)), 0)
	out := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2*i:], u)
	}
	return out
}

func le(b *bytes.Buffer, v any) {
	_ = binary.Write(b, binary.LittleEndian, v)
}
