// Package server assembles the single HTTP listener: health endpoints, and
// behind OAuth the REST API, the MCP streamable-HTTP endpoint and the
// Prometheus exposition.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/giantswarm/mcp-toolkit/httpx"
	"github.com/giantswarm/mcp-toolkit/telemetry/tracing"
	mcpserver "github.com/mark3labs/mcp-go/server"

	"github.com/giantswarm/vm-manager/internal/api"
)

// Config configures the listener.
type Config struct {
	Addr    string
	MCPPath string
	// OAuth makes the server an OAuth 2.1 resource server, always: the MCP
	// endpoint, the REST API and the exposition require a bearer token the
	// platform IdP issued (forwarded by muster / sent by the portal) or this
	// server's own, and every call carries the caller's identity.
	OAuth OAuthConfig
	// Metrics, when set, is served at GET /metrics behind the same guard as
	// the API: the exposition names every VM. A Prometheus scrapes it with a
	// token of its own (MetricsTokenFile) or an OAuth token.
	Metrics http.Handler
	// MetricsTokenFile names a file holding the scrape token, a bearer that
	// GET /metrics accepts besides the OAuth tokens and nothing else does.
	// Empty: the exposition takes OAuth tokens only.
	MetricsTokenFile string
	// Origins names the Host values a proxy in front of the listener keeps
	// and the browser origins trusted on the MCP endpoint
	// (httpx.OriginPolicyFromEnv). Empty: same-origin browsers and clients
	// without browser headers only.
	Origins httpx.OriginPolicy
}

// Server is the assembled HTTP server.
type Server struct {
	http   *http.Server
	auth   authenticator
	scrape *scrapeToken
	log    *slog.Logger
}

// authenticator admits a request that carries a validated bearer token,
// with the caller on its context, and refuses everything else with 401.
type authenticator interface {
	// register mounts the authorization server's own endpoints (metadata,
	// authorize, token, callback, registration, revocation, introspection).
	register(mux *http.ServeMux)
	protect(next http.Handler) http.Handler
	shutdown(ctx context.Context)
}

// New builds the server with the OAuth resource server cfg.OAuth configures.
func New(cfg Config, svc api.Services, mcpSrv *mcpserver.MCPServer, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	o, err := newOAuth(cfg.OAuth, mcpPath(cfg), log)
	if err != nil {
		return nil, err
	}
	s, err := newServer(cfg, svc, mcpSrv, o, log)
	if err != nil {
		o.shutdown(context.Background())
		return nil, err
	}
	return s, nil
}

func mcpPath(cfg Config) string {
	if cfg.MCPPath == "" {
		return "/mcp"
	}
	return cfg.MCPPath
}

// newServer assembles the listener around auth, which guards every route but
// the probes and the authorization server's own endpoints.
func newServer(cfg Config, svc api.Services, mcpSrv *mcpserver.MCPServer, auth authenticator, log *slog.Logger) (*Server, error) {
	cfg.MCPPath = mcpPath(cfg)
	s := &Server{auth: auth, log: log}
	if cfg.MetricsTokenFile != "" {
		s.scrape = &scrapeToken{path: cfg.MetricsTokenFile, log: log}
		if _, err := s.scrape.read(); err != nil {
			return nil, fmt.Errorf("metrics scrape token: %w", err)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", ok)
	// Readiness is the listener itself: host prerequisites are reported by
	// GET /api/v1/host, so clients can render what is missing instead of
	// getting connection errors from an unready server.
	mux.HandleFunc("GET /readyz", ok)
	if cfg.Metrics != nil {
		mux.Handle("GET /metrics", s.metricsGuard(cfg.Metrics))
	}
	auth.register(mux)

	// The REST API on its own mux so one guard covers every route; the
	// health endpoints above stay open for the probes and answer "ok" only.
	rest := http.NewServeMux()
	api.NewREST(svc, log).Register(rest)
	mux.Handle(api.Prefix+"/", auth.protect(rest))

	// mcp-go reads a POST body whole before validating it
	// (CVE-2026-108859): the REST bound keeps that read small.
	mcpHandler := mcpserver.NewStreamableHTTPServer(mcpSrv, mcpserver.WithEndpointPath(cfg.MCPPath), mcpserver.WithAllowedHosts(cfg.Origins.AllowedHosts...))
	protected, err := httpx.ProtectOriginWith(auth.protect(mcpHandler), cfg.Origins)
	if err != nil {
		return nil, fmt.Errorf("MCP origin policy: %w", err)
	}
	mux.Handle(cfg.MCPPath, http.MaxBytesHandler(protected, api.MaxBodyBytes))

	s.http = &http.Server{
		Addr:              cfg.Addr,
		Handler:           tracing.HTTPHandler(mux, "vm-manager"),
		ReadHeaderTimeout: 10 * time.Second,
		// No WriteTimeout: MCP streams and long VM operations outlive any
		// fixed value.
		IdleTimeout: 120 * time.Second,
	}
	return s, nil
}

func ok(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// metricsGuard admits the scrape token, and otherwise what the API admits.
func (s *Server) metricsGuard(next http.Handler) http.Handler {
	protected := s.auth.protect(next)
	if s.scrape == nil {
		return protected
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.scrape.admits(r) {
			next.ServeHTTP(w, r)
			return
		}
		protected.ServeHTTP(w, r)
	})
}

// Handler exposes the mux (tests).
func (s *Server) Handler() http.Handler { return s.http.Handler }

// Run serves until ctx is done, then shuts down gracefully.
func (s *Server) Run(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		s.log.Info("listening", "addr", s.http.Addr)
		if err := s.http.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()
	select {
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("http server: %w", err)
		}
		return nil
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s.auth.shutdown(shutdownCtx)
	if err := s.http.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	s.log.Info("server stopped")
	return nil
}
