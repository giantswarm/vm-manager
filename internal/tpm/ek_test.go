package tpm

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/tpmquote"
)

// TestRealEndorsementKey reads the EK of the swtpm on PATH: the TCG RSA
// key, the same on every read of one TPM state and another for another
// state, with swtpm gone after each read and the state usable by the next
// start, as the VM's QEMU uses it.
func TestRealEndorsementKey(t *testing.T) {
	if _, err := exec.LookPath(DefaultBinary); err != nil {
		t.Skip("swtpm not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	m := New(Options{Logger: quiet})
	// Unix socket paths are length-limited; keep the directory short.
	root, err := os.MkdirTemp("", "ek")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	cfg := func(name string) Config {
		dir := filepath.Join(root, name)
		return Config{StateDir: dir, Log: filepath.Join(root, name+".log")}
	}

	start := time.Now()
	first, err := m.EndorsementKey(ctx, cfg("a"))
	require.NoError(t, err)
	t.Logf("endorsement key of a new tpm state read in %s", time.Since(start))
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](first)
	require.NoError(t, err)
	assert.Equal(t, tpm2.TPMAlgRSA, pub.Type)
	assert.Equal(t, tpmquote.EKTemplate.ObjectAttributes, pub.ObjectAttributes)
	assert.Equal(t, tpmquote.EKTemplate.AuthPolicy, pub.AuthPolicy, "the ek's policy is the tcg one (PolicySecret of the endorsement hierarchy)")

	again, err := m.EndorsementKey(ctx, cfg("a"))
	require.NoError(t, err)
	assert.Equal(t, first, again, "the ek is derived from the endorsement seed of the state")
	other, err := m.EndorsementKey(ctx, cfg("b"))
	require.NoError(t, err)
	assert.NotEqual(t, first, other, "another tpm state has another endorsement seed")

	inst, err := m.Start(ctx, cfg("a"))
	require.NoError(t, err, "the state takes the next start")
	t.Cleanup(func() { _ = inst.Kill() })
	require.NoError(t, probe(ctx, inst.SocketPath(), nil, time.Now().Add(5*time.Second)))
	assert.Contains(t, inst.Stderr(), "Ctrl Cmd:")
}

// TestEndorsementKeyNoSwtpm reports a swtpm that never served its control
// socket as the start failure it is.
func TestEndorsementKeyNoSwtpm(t *testing.T) {
	m := New(Options{Logger: quiet, Binary: filepath.Join(t.TempDir(), "no-swtpm")})
	_, err := m.EndorsementKey(context.Background(), Config{StateDir: t.TempDir()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "swtpm")
}
