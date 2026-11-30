// Package registry opens an OCI registry repository with the credentials of
// the Docker config, the way every vm-manager command that talks to a
// registry does.
package registry

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/credentials"
	"oras.land/oras-go/v2/registry/remote/retry"
)

// Options configure how a registry is reached.
type Options struct {
	// CAFiles are PEM files of CA certificates trusted for the registry's
	// TLS certificate besides the system roots: a registry under a private
	// CA (a lab's, a mirror's). Every registry is reached over HTTPS with its
	// certificate verified; there is no plain HTTP.
	CAFiles []string
}

// Repository opens the repository of reference
// (<registry>/<repository>[:<tag>|@<digest>]) over HTTPS. Credentials come
// from the Docker config ($DOCKER_CONFIG/config.json or
// ~/.docker/config.json) when one exists; without one the access is
// anonymous.
func Repository(reference string, opts Options) (*remote.Repository, error) {
	repo, err := remote.NewRepository(reference)
	if err != nil {
		return nil, fmt.Errorf("reference %q: %w", reference, err)
	}
	transport, err := opts.transport()
	if err != nil {
		return nil, err
	}
	client := &auth.Client{Client: &http.Client{Transport: retry.NewTransport(transport)}, Cache: auth.NewCache()}
	if store := dockerCredentials(); store != nil {
		client.Credential = credentials.Credential(store)
	}
	repo.Client = client
	return repo, nil
}

// transport is the default transport with the system roots plus CAFiles.
func (o Options) transport() (*http.Transport, error) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("the default HTTP transport is not an *http.Transport")
	}
	t := base.Clone()
	if len(o.CAFiles) == 0 {
		return t, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	for _, f := range o.CAFiles {
		pem, err := os.ReadFile(f) //nolint:gosec // G304: the CA file the operator names
		if err != nil {
			return nil, fmt.Errorf("registry CA: %w", err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("registry CA %s holds no PEM certificate", f)
		}
	}
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return t, nil
}

// dockerCredentials returns the Docker config credential store when a config
// file exists, else nil for anonymous access — the store is never created, so
// a read-only root file system is fine.
func dockerCredentials() credentials.Store {
	configDir := os.Getenv("DOCKER_CONFIG")
	if configDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		configDir = filepath.Join(home, ".docker")
	}
	path := filepath.Join(configDir, "config.json")
	if _, err := os.Stat(path); err != nil { //nolint:gosec // G703: the Docker config the user points DOCKER_CONFIG at
		return nil
	}
	store, err := credentials.NewStore(path, credentials.StoreOptions{})
	if err != nil {
		return nil
	}
	return store
}
