package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/giantswarm/mcp-toolkit/httpx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/buildinfo"
	"github.com/giantswarm/vm-manager/internal/host"
	"github.com/giantswarm/vm-manager/internal/identity"
	"github.com/giantswarm/vm-manager/internal/metrics"
)

// testBearer is the token staticAuth admits.
const testBearer = "test-token"

// staticAuth admits testBearer the way the OAuth guard admits a validated
// token, so the routes behind it can be tested without an identity provider;
// the production guard is tested in oauth_test.go and oauth_realchain_test.go.
type staticAuth struct{}

func (staticAuth) register(*http.ServeMux) {}

func (staticAuth) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testBearer {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		id := &identity.Identity{Subject: "sub-test", Email: "test@vm-manager.test", Source: identity.SourceSSO}
		next.ServeHTTP(w, r.WithContext(identity.ContextWith(r.Context(), id)))
	})
}

func (staticAuth) shutdown(context.Context) {}

// do sends one request, with testBearer when authorized, and returns the
// status and content type.
func do(t *testing.T, method, url, body string, authorized bool) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	require.NoError(t, err)
	if authorized {
		req.Header.Set("Authorization", "Bearer "+testBearer)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Content-Type")
}

// bareHost is a host without any of the VM prerequisites.
func bareHost(t *testing.T) api.Services {
	t.Helper()
	runner := host.RunnerFunc(func(_ context.Context, name string, _ ...string) (string, error) {
		return "", errors.New(name + ": executable file not found in $PATH")
	})
	return api.Services{Host: host.New(host.Options{Runner: runner, Root: t.TempDir()})}
}

func TestProbesAndRoutes(t *testing.T) {
	svc := bareHost(t)
	srv, err := newServer(Config{Addr: "127.0.0.1:0"}, svc, api.NewMCPServer(svc, buildinfo.Info{Version: "test"}), staticAuth{}, quiet())
	require.NoError(t, err)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	status, _ := do(t, http.MethodGet, ts.URL+"/healthz", "", false)
	assert.Equal(t, http.StatusOK, status)
	status, _ = do(t, http.MethodGet, ts.URL+"/readyz", "", false)
	assert.Equal(t, http.StatusOK, status, "readiness is the listener, not the host prerequisites")
	status, _ = do(t, http.MethodGet, ts.URL+"/metrics", "", true)
	assert.Equal(t, http.StatusNotFound, status, "no exposition unless configured")
	status, _ = do(t, http.MethodGet, ts.URL+"/api/v1/host", "", false)
	assert.Equal(t, http.StatusUnauthorized, status, "the API refuses a caller without a token")
	status, ctype := do(t, http.MethodGet, ts.URL+"/api/v1/host", "", true)
	assert.Equal(t, http.StatusOK, status, "an unready host is still described")
	assert.Equal(t, "application/json", ctype)
	status, ctype = do(t, http.MethodGet, ts.URL+"/api/v1/does-not-exist", "", true)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "application/json", ctype, "REST 404s keep the JSON error body")

	initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"t"}}}`
	status, _ = do(t, http.MethodPost, ts.URL+"/mcp", initialize, false)
	assert.Equal(t, http.StatusUnauthorized, status, "the MCP endpoint refuses a caller without a token")
	status, _ = do(t, http.MethodPost, ts.URL+"/mcp", initialize, true)
	assert.Equal(t, http.StatusOK, status, "the MCP endpoint is mounted at the default path")
}

func TestMetricsMounted(t *testing.T) {
	svc := bareHost(t)
	reg := metrics.New(metrics.Options{Version: "test", ProcRoot: t.TempDir()})
	srv, err := newServer(Config{Addr: "127.0.0.1:0", Metrics: reg.Handler()}, svc, api.NewMCPServer(svc, buildinfo.Info{Version: "test"}), staticAuth{}, quiet())
	require.NoError(t, err)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	status, _ := do(t, http.MethodGet, ts.URL+"/metrics", "", false)
	assert.Equal(t, http.StatusUnauthorized, status, "the exposition names every VM: no token, no metrics")

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/metrics", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+testBearer)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("Content-Type"), "text/plain")
	assert.Contains(t, string(body), `vm_manager_build_info{commit="",go_version="`)
	assert.Contains(t, string(body), `version="test"} 1`)
}

// TestMetricsScrapeToken: the scrape token opens the exposition and nothing
// else, a rotated file takes effect at once, and a server does not start on
// a token file it cannot use.
func TestMetricsScrapeToken(t *testing.T) {
	svc := bareHost(t)
	reg := metrics.New(metrics.Options{Version: "test", ProcRoot: t.TempDir()})
	tokenFile := filepath.Join(t.TempDir(), "token")
	scrape := strings.Repeat("s", MinScrapeTokenBytes)
	require.NoError(t, os.WriteFile(tokenFile, []byte(scrape+"\n"), 0o600))
	srv, err := newServer(Config{Addr: "127.0.0.1:0", Metrics: reg.Handler(), MetricsTokenFile: tokenFile}, svc,
		api.NewMCPServer(svc, buildinfo.Info{Version: "test"}), staticAuth{}, quiet())
	require.NoError(t, err)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	get := func(path, authorization string) int {
		req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		require.NoError(t, err)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	assert.Equal(t, http.StatusOK, get("/metrics", "Bearer "+scrape), "the scrape token, trailing newline of the Secret trimmed")
	assert.Equal(t, http.StatusOK, get("/metrics", "bearer "+scrape), "the scheme is case-insensitive")
	assert.Equal(t, http.StatusOK, get("/metrics", "Bearer "+testBearer), "an OAuth token reads the metrics too")
	assert.Equal(t, http.StatusUnauthorized, get("/metrics", ""))
	assert.Equal(t, http.StatusUnauthorized, get("/metrics", "Bearer "+scrape[1:]), "a prefix of the token")
	assert.Equal(t, http.StatusUnauthorized, get("/metrics", "Basic "+scrape))
	assert.Equal(t, http.StatusUnauthorized, get("/api/v1/host", "Bearer "+scrape), "the scrape token opens nothing but /metrics")

	rotated := strings.Repeat("r", MinScrapeTokenBytes+8)
	require.NoError(t, os.WriteFile(tokenFile, []byte(rotated), 0o600))
	assert.Equal(t, http.StatusUnauthorized, get("/metrics", "Bearer "+scrape), "the old token is gone with the rotation")
	assert.Equal(t, http.StatusOK, get("/metrics", "Bearer "+rotated))

	require.NoError(t, os.WriteFile(tokenFile, []byte("short"), 0o600))
	assert.Equal(t, http.StatusUnauthorized, get("/metrics", "Bearer short"), "a short token admits nobody")
	require.NoError(t, os.Remove(tokenFile))
	assert.Equal(t, http.StatusUnauthorized, get("/metrics", "Bearer "+rotated), "a missing file admits nobody")
	assert.Equal(t, http.StatusOK, get("/metrics", "Bearer "+testBearer), "OAuth still does")

	_, err = newServer(Config{Metrics: reg.Handler(), MetricsTokenFile: tokenFile}, svc, api.NewMCPServer(svc, buildinfo.Info{Version: "test"}), staticAuth{}, quiet())
	require.ErrorContains(t, err, "metrics scrape token", "a missing file stops the start")
	require.NoError(t, os.WriteFile(tokenFile, []byte(" short \n"), 0o600))
	_, err = newServer(Config{Metrics: reg.Handler(), MetricsTokenFile: tokenFile}, svc, api.NewMCPServer(svc, buildinfo.Info{Version: "test"}), staticAuth{}, quiet())
	require.ErrorContains(t, err, "a scrape token needs at least 32")
}

func TestRunStopsOnContext(t *testing.T) {
	svc := bareHost(t)
	srv, err := newServer(Config{Addr: "127.0.0.1:0", MCPPath: "/tools"}, svc, api.NewMCPServer(svc, buildinfo.Info{Version: "test"}), staticAuth{}, quiet())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	cancel()
	require.NoError(t, <-done)
}

// A body beyond the bound is refused, and the endpoint keeps answering.
func TestMCPBodyIsBounded(t *testing.T) {
	svc := bareHost(t)
	srv, err := newServer(Config{Addr: "127.0.0.1:0"}, svc, api.NewMCPServer(svc, buildinfo.Info{Version: "test"}), staticAuth{}, quiet())
	require.NoError(t, err)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	big := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("x", api.MaxBodyBytes) + `"}}`
	status, _ := do(t, http.MethodPost, ts.URL+"/mcp", big, true)
	assert.GreaterOrEqual(t, status, 400)
	status, _ = do(t, http.MethodPost, ts.URL+"/mcp", `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`, true)
	assert.Equal(t, http.StatusOK, status)
}

// A browser request from a foreign origin is refused; one without an Origin,
// from the server's own origin or from a trusted one passes. A proxy's Host
// is admitted once listed.
func TestMCPOriginPolicy(t *testing.T) {
	svc := bareHost(t)
	srv, err := newServer(Config{Addr: "127.0.0.1:0", Origins: httpx.OriginPolicy{
		AllowedHosts:   []string{"mcp.example.com"},
		TrustedOrigins: []string{"https://portal.example.com"},
	}}, svc, api.NewMCPServer(svc, buildinfo.Info{Version: "test"}), staticAuth{}, quiet())
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		host, origin string
		want         int
	}{
		"no origin":      {"mcp.example.com", "", http.StatusOK},
		"own origin":     {"mcp.example.com", "https://mcp.example.com", http.StatusOK},
		"trusted origin": {"mcp.example.com", "https://portal.example.com", http.StatusOK},
		"foreign origin": {"mcp.example.com", "https://evil.example", http.StatusForbidden},
		"unlisted host":  {"evil.example", "", http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/mcp", strings.NewReader(body))
			r.Host = tc.host
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", "application/json, text/event-stream")
			r.Header.Set("Authorization", "Bearer "+testBearer)
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, r)
			assert.Equal(t, tc.want, w.Code, w.Body.String())
		})
	}
}
