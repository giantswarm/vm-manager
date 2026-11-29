//go:build e2e

package e2e

import (
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/testidp"
)

// identityProvider is the OpenID provider every server of the suite trusts,
// as the platform's servers trust Dex: started on first use, it lives until
// the test binary exits. vm-manager has no anonymous mode, so the suite
// calls it as a signed-in person, with the id_token bearer returns.
var identityProvider = sync.OnceValues(func() (*testidp.IdP, error) {
	dir, err := os.MkdirTemp("", "vmm-e2e-idp")
	if err != nil {
		return nil, err
	}
	return testidp.Start(nil, dir)
})

// idpTokenTTL outlives the longest test of the suite (TestKubernetesCluster).
const idpTokenTTL = 3 * time.Hour

func idp(t *testing.T) *testidp.IdP {
	t.Helper()
	p, err := identityProvider()
	require.NoError(t, err, "the suite's identity provider")
	return p
}

// authFlags are the serve flags that make a server at baseURL trust the
// suite's identity provider; caFile is the provider's CA as the server sees
// it.
func authFlags(t *testing.T, baseURL, caFile string) []string {
	t.Helper()
	return append([]string{"--oauth-base-url=" + baseURL}, idp(t).Flags(caFile)...)
}

// bearer is an id_token of the suite's identity provider for the suite's
// person, the token muster forwards on the platform.
func bearer(t *testing.T) string {
	t.Helper()
	token, err := idp(t).Token("e2e@vm-manager.test", idpTokenTTL)
	require.NoError(t, err)
	return token
}
