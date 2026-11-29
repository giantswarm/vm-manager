package qemu

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProbeFirmware(t *testing.T) {
	share, etc, fw := t.TempDir(), t.TempDir(), t.TempDir()
	code := filepath.Join(fw, "OVMF_CODE_4M.secboot.fd")
	plain := filepath.Join(fw, "OVMF_CODE_4M.fd")
	link := filepath.Join(fw, "OVMF_CODE_4M.ms.fd")
	for _, p := range []string{code, plain} {
		require.NoError(t, os.WriteFile(p, []byte("fw"), 0o600))
	}
	require.NoError(t, os.Symlink(code, link))
	descriptor := func(dir, name, file string, features ...string) {
		t.Helper()
		doc := `{"mapping": {"device": "flash", "executable": {"filename": "` + file + `"}}, "features": [`
		for i, f := range features {
			if i > 0 {
				doc += ", "
			}
			doc += `"` + f + `"`
		}
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(doc+`]}`), 0o600))
	}
	descriptor(share, "40-secure-enrolled.json", link, "enrolled-keys", "requires-smm", "secure-boot")
	descriptor(share, "50-secure.json", code, "requires-smm", "secure-boot")
	descriptor(share, "60-plain.json", plain)
	require.NoError(t, os.WriteFile(filepath.Join(share, "10-broken.json"), []byte("{"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(share, "README"), []byte("x"), 0o600))

	got := ProbeFirmware(code, etc, share)
	assert.Equal(t, Firmware{Descriptor: filepath.Join(share, "40-secure-enrolled.json"), RequiresSMM: true, SecureBoot: true, EnrolledKeys: true}, got,
		"the first descriptor in name order whose code image resolves to the same file")
	assert.Equal(t, Firmware{Descriptor: filepath.Join(share, "60-plain.json")}, ProbeFirmware(plain, etc, share))
	assert.Equal(t, Firmware{}, ProbeFirmware(filepath.Join(fw, "other.fd"), etc, share), "no descriptor names it")
	assert.Equal(t, Firmware{}, ProbeFirmware(code, filepath.Join(fw, "missing")), "no descriptor directory")

	// /etc overrides /usr/share by file name.
	descriptor(etc, "40-secure-enrolled.json", plain)
	assert.Equal(t, Firmware{Descriptor: filepath.Join(share, "50-secure.json"), RequiresSMM: true, SecureBoot: true}, ProbeFirmware(code, etc, share))
}
