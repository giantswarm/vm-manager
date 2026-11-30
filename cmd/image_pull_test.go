package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestImagePullHasNoOptOut: the pull always verifies; no flag accepts an
// unsigned or unverified artifact, and none reaches a registry over HTTP.
func TestImagePullHasNoOptOut(t *testing.T) {
	flags := newImagePullCmd().Flags()
	for _, name := range []string{"allow-unsigned", "plain-http"} {
		assert.Nil(t, flags.Lookup(name), "image pull still takes --%s", name)
	}
	assert.NotNil(t, flags.Lookup("registry-ca"))
	assert.NotNil(t, newImagePushCmd().Flags().Lookup("sign-key"))
}

// TestImageKeygenAndTrust: keygen writes a build key and keeps an existing
// one; trust lists no build key in a binary built without one.
func TestImageKeygenAndTrust(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	keygen := newImageKeygenCmd()
	keygen.SetArgs([]string{"--dir", dir})
	keygen.SetOut(&bytes.Buffer{})
	require.NoError(t, keygen.Execute())
	st, err := os.Stat(filepath.Join(dir, "dev-signing.key"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	first, err := os.ReadFile(filepath.Join(dir, "dev-signing.key")) // #nosec G304 -- the test's own temporary directory
	require.NoError(t, err)

	again := newImageKeygenCmd()
	again.SetArgs([]string{"--dir", dir})
	out := &bytes.Buffer{}
	again.SetOut(out)
	require.NoError(t, again.Execute())
	assert.Contains(t, out.String(), "kept")
	kept, err := os.ReadFile(filepath.Join(dir, "dev-signing.key")) // #nosec G304 -- the test's own temporary directory
	require.NoError(t, err)
	assert.Equal(t, first, kept, "an existing key is kept")

	trust := newImageTrustCmd()
	trust.SetArgs(nil)
	out = &bytes.Buffer{}
	trust.SetOut(out)
	require.NoError(t, trust.Execute())
	assert.Contains(t, out.String(), "build keys: none")
	assert.Contains(t, out.String(), "https://oidc.circleci.com")
}
