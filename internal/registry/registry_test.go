package registry

import (
	"context"
	"encoding/pem"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ggcr "github.com/google/go-containerregistry/pkg/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	oras "oras.land/oras-go/v2"
)

func registryHandler() *httptest.Server {
	return httptest.NewUnstartedServer(ggcr.New(ggcr.Logger(log.New(io.Discard, "", 0))))
}

// TestRepositoryTLS: a registry under a private CA is reached over HTTPS
// with that CA trusted, refused without it, and a plain-HTTP registry is
// never reached in the clear.
func TestRepositoryTLS(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	ctx := context.Background()

	tlsSrv := registryHandler()
	tlsSrv.StartTLS()
	t.Cleanup(tlsSrv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}), 0o600))
	ref := strings.TrimPrefix(tlsSrv.URL, "https://") + "/giantswarm/x"

	trusted, err := Repository(ref, Options{CAFiles: []string{ca}})
	require.NoError(t, err)
	_, err = oras.PushBytes(ctx, trusted, "application/octet-stream", []byte("x"))
	require.NoError(t, err, "the registry's CA is trusted")

	untrusted, err := Repository(ref, Options{})
	require.NoError(t, err)
	_, err = oras.PushBytes(ctx, untrusted, "application/octet-stream", []byte("x"))
	require.Error(t, err)
	assert.ErrorContains(t, err, "certificate", "without its CA the certificate is refused")

	plainSrv := registryHandler()
	plainSrv.Start()
	t.Cleanup(plainSrv.Close)
	plain, err := Repository(strings.TrimPrefix(plainSrv.URL, "http://")+"/giantswarm/x", Options{CAFiles: []string{ca}})
	require.NoError(t, err)
	_, err = oras.PushBytes(ctx, plain, "application/octet-stream", []byte("x"))
	require.Error(t, err, "a plain-HTTP registry is not reached over HTTP")
}

func TestRepositoryCAFile(t *testing.T) {
	notPEM := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(notPEM, []byte("no certificate here"), 0o600))
	_, err := Repository("registry.example/x", Options{CAFiles: []string{notPEM}})
	require.ErrorContains(t, err, "holds no PEM certificate")
	_, err = Repository("registry.example/x", Options{CAFiles: []string{filepath.Join(t.TempDir(), "missing.pem")}})
	require.ErrorContains(t, err, "registry CA")
}
