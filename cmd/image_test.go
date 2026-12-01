package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/attest"
	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/uefivars"
)

// TestImageGolden covers what `vm-manager image golden` decides before and
// after its reference boots, which need KVM and run in the e2e
// (TestAttestation): the image and its policy, the work directory, and the
// policy file it writes.
func TestImageGolden(t *testing.T) {
	hexOf := func(i int) string { return strings.Repeat(string("0123456789abcdef"[i%16]), 64) }
	imageDir := t.TempDir()
	for _, f := range []string{"giantswarm-vm-base_0.1.0.efi", "giantswarm-vm-base_0.1.0.raw"} {
		require.NoError(t, os.WriteFile(filepath.Join(imageDir, f), []byte(f), 0o600))
	}
	policyPath := filepath.Join(imageDir, "policy.json")
	policy := `{"image_id":"giantswarm-vm-base","image_version":"0.1.0","uki":"giantswarm-vm-base_0.1.0.efi",
		"pcr11":{"enter-initrd":"` + hexOf(1) + `","enter-initrd:leave-initrd:sysinit:ready":"` + hexOf(2) + `"}}`
	require.NoError(t, os.WriteFile(policyPath, []byte(policy), 0o600))
	ctx := context.Background()
	opts := func() *imageGoldenOptions {
		return &imageGoldenOptions{imageDirOptions: imageDirOptions{imageDir: imageDir}, ovmfCode: filepath.Join(imageDir, "missing.fd"), attempts: 1}
	}

	o := opts()
	o.attempts = 0
	assert.ErrorContains(t, runImageGolden(ctx, o, "giantswarm-vm-base", io.Discard), "--attempts")
	assert.ErrorContains(t, runImageGolden(ctx, opts(), "other-image", io.Discard), "other-image")
	assert.ErrorContains(t, runImageGolden(ctx, opts(), "giantswarm-vm-base", io.Discard), "missing.fd, which the golden values belong to",
		"the values belong to a firmware build: without one there is nothing to name them by")

	// The work directory is removed afterwards: one with content is refused.
	busy := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(busy, "keep"), nil, 0o600))
	assert.ErrorContains(t, emptyDir(busy), "is not empty")
	require.NoError(t, emptyDir(filepath.Join(busy, "new")))
	require.NoError(t, emptyDir(filepath.Join(busy, "new")), "an empty directory is accepted")

	pcrs := map[int]string{}
	for _, i := range attest.RequiredPCRs("ready") {
		pcrs[i] = hexOf(i)
	}
	golden := attest.GoldenFromPCRs(pcrs)
	assert.Equal(t, "0,2,3,4,6,7", indexes(golden))
	fw := &attest.Firmware{SHA256: hexOf(10), Package: "OVMF", Version: "edk2-stable202611"}
	require.NoError(t, writeGolden(policyPath, golden, fw))

	raw, err := os.ReadFile(policyPath) // #nosec G304 -- test temp dir.
	require.NoError(t, err)
	p, err := attest.ParsePolicy(raw)
	require.NoError(t, err)
	assert.Len(t, p.Golden[attest.Bank], len(attest.GoldenIndexes))
	assert.NotContains(t, p.Golden[attest.Bank], 13, "pcr 13 is computed from the policy, never golden")
	assert.Equal(t, fw, p.GoldenFirmware)
	assert.Equal(t, hexOf(1), p.PCR11[attest.PhaseInitrd], "the rest of the file is kept")
	var doc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &doc))
	assert.JSONEq(t, `"giantswarm-vm-base_0.1.0.efi"`, string(doc["uki"]))
	_, err = os.Stat(policyPath + ".tmp")
	assert.True(t, os.IsNotExist(err))

	// The catalog hands the completed policy to the verifier.
	cat, err := images.Load(imageDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	img, err := cat.Get("giantswarm-vm-base")
	require.NoError(t, err)
	assert.Equal(t, policyPath, cat.PolicyPath(img))
	assert.Contains(t, string(img.Policy), `"golden"`)

	// An image without any policy is refused rather than given a bare one.
	require.NoError(t, os.Remove(policyPath))
	assert.ErrorContains(t, runImageGolden(ctx, opts(), "giantswarm-vm-base", io.Discard), "has no policy.json")
}

func TestImageEnroll(t *testing.T) {
	dir := t.TempDir()
	vars := filepath.Join(dir, "vars.fd")
	require.NoError(t, os.WriteFile(vars, uefivars.Blank(), 0o600))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "image"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	certFile := filepath.Join(dir, "image.crt")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))

	cmd := newImageEnrollCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{vars, "--cert", certFile})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), `enrolled "CN=image" as the Secure Boot keys of `+vars)

	data, err := os.ReadFile(vars) // #nosec G304 -- the test's temp file
	require.NoError(t, err)
	store, err := uefivars.Parse(data)
	require.NoError(t, err)
	for _, k := range []struct {
		name string
		guid uefivars.GUID
	}{{"PK", uefivars.GlobalVariable}, {"KEK", uefivars.GlobalVariable}, {"db", uefivars.ImageSecurityDatabase}} {
		_, ok := store.Get(k.name, k.guid)
		assert.True(t, ok, k.name)
	}

	cmd = newImageEnrollCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{vars, "--cert", filepath.Join(dir, "missing.crt")})
	assert.ErrorContains(t, cmd.Execute(), "missing.crt")

	cmd = newImageEnrollCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{vars})
	assert.ErrorContains(t, cmd.Execute(), `"cert" not set`)
}
