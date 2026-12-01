package server

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"

	oauth "github.com/giantswarm/mcp-oauth"
	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/dex"
	"github.com/giantswarm/mcp-oauth/providers/google"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage/memory"

	"github.com/giantswarm/vm-manager/internal/identity"
)

// OAuth providers.
const (
	ProviderDex    = "dex"
	ProviderGoogle = "google"
)

// OAuthConfig makes vm-manager an OAuth 2.1 resource server (mcp-oauth) in
// front of the MCP endpoint, the REST API and the exposition; there is no
// anonymous mode. The platform's identity provider is the authority: on the Agent Platform, muster forwards the
// session's IdP id_token byte-identical (MCPServer auth.forwardToken) and the
// portal sends the signed-in user's id_token through the gateway; both are
// validated here against the IdP's JWKS when their audience is one of
// TrustedAudiences (the platform's OAuth client). The caller's identity then
// travels with the request (identity package).
type OAuthConfig struct {
	// BaseURL is the public URL of this server: the OAuth issuer identifier
	// of its own authorization-server metadata (https, or http on loopback).
	BaseURL string
	// Provider is the IdP: dex (default) or google.
	Provider string

	// Dex provider (Provider == dex).
	DexIssuerURL    string
	DexClientID     string
	DexClientSecret string
	// DexCAFile is a PEM CA bundle for an IdP with a private certificate;
	// verifies discovery, token and JWKS calls. Empty: system trust.
	DexCAFile string

	// Google provider (Provider == google).
	GoogleClientID     string
	GoogleClientSecret string

	// TrustedAudiences are the OAuth client ids whose IdP id_tokens are
	// accepted as bearer tokens (SSO token forwarding): the platform client
	// MCP clients and the muster CLI log in with. Empty: only tokens this
	// server issued itself.
	TrustedAudiences []string
	// AllowPrivateIPJWKSHosts lists the hosts, other than the issuer's own,
	// whose JWKS may resolve to RFC 1918 and RFC 4193 addresses: a jwks_uri
	// the IdP's discovery document puts on another host. The issuer host needs
	// no entry. Loopback, link-local and metadata addresses stay refused.
	AllowPrivateIPJWKSHosts []string
}

// Validate checks required fields.
func (c OAuthConfig) Validate() error {
	if c.BaseURL == "" {
		return fmt.Errorf("oauth: base URL is required")
	}
	if err := validateHTTPS(c.BaseURL); err != nil {
		return err
	}
	switch c.provider() {
	case ProviderDex:
		if c.DexIssuerURL == "" || c.DexClientID == "" || c.DexClientSecret == "" {
			return fmt.Errorf("oauth: dex issuer URL, client ID and client secret are required")
		}
	case ProviderGoogle:
		if c.GoogleClientID == "" || c.GoogleClientSecret == "" {
			return fmt.Errorf("oauth: google client ID and client secret are required")
		}
	default:
		return fmt.Errorf("oauth: provider %q: want %s or %s", c.Provider, ProviderDex, ProviderGoogle)
	}
	for _, a := range c.TrustedAudiences {
		if strings.TrimSpace(a) == "" {
			return fmt.Errorf("oauth: trusted audiences must not be empty strings")
		}
	}
	return nil
}

func (c OAuthConfig) provider() string {
	if c.Provider == "" {
		return ProviderDex
	}
	return c.Provider
}

type oauthRuntime struct {
	server  *oauth.Server
	handler *handler.Handler
	cfg     OAuthConfig
	mcpPath string
	log     *slog.Logger
}

func newOAuth(cfg OAuthConfig, mcpPath string, log *slog.Logger) (*oauthRuntime, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	rootCAs, err := loadRootCAs(cfg.DexCAFile)
	if err != nil {
		return nil, fmt.Errorf("oauth: %w", err)
	}
	provider, err := newProvider(cfg, rootCAs, log)
	if err != nil {
		return nil, err
	}
	store := memory.New()
	srv, err := oauth.NewServer(provider, store, store, store, oauthServerConfig(cfg, rootCAs), log,
		oauth.WithAuditor(security.NewAuditor(log, true)))
	if err != nil {
		return nil, fmt.Errorf("oauth: server: %w", err)
	}
	log.Info("OAuth resource server enabled", "provider", cfg.provider(), "issuer", cfg.BaseURL,
		"trustedAudiences", cfg.TrustedAudiences)
	return &oauthRuntime{server: srv, handler: handler.New(srv, log), cfg: cfg, mcpPath: mcpPath, log: log}, nil
}

func oauthServerConfig(cfg OAuthConfig, rootCAs *x509.CertPool) *oauth.ServerConfig {
	return &oauth.ServerConfig{
		EnableClientIDMetadataDocuments: true,
		Issuer:                          cfg.BaseURL,
		AllowRefreshTokenRotation:       true,
		// Dynamic client registration needs an initial access token, and
		// none is configured: MCP clients identify themselves by a client ID
		// metadata document instead.
		AllowPublicClientRegistration: false,
		MaxClientsPerIP:               10,
		TrustedAudiences:              cfg.TrustedAudiences,
		AllowPrivateIPJWKSHosts:       cfg.AllowPrivateIPJWKSHosts,
		JWKSRootCAs:                   rootCAs,
	}
}

func newProvider(cfg OAuthConfig, rootCAs *x509.CertPool, log *slog.Logger) (providers.Provider, error) {
	redirect := strings.TrimSuffix(cfg.BaseURL, "/") + "/oauth/callback"
	switch cfg.provider() {
	case ProviderGoogle:
		p, err := google.NewProvider(&google.Config{
			ClientID:     cfg.GoogleClientID,
			ClientSecret: cfg.GoogleClientSecret,
			RedirectURL:  redirect,
		})
		if err != nil {
			return nil, fmt.Errorf("oauth: google provider: %w", err)
		}
		return p, nil
	default:
		p, err := dex.NewProvider(&dex.Config{
			IssuerURL:    cfg.DexIssuerURL,
			ClientID:     cfg.DexClientID,
			ClientSecret: cfg.DexClientSecret,
			RedirectURL:  redirect,
			RootCAs:      rootCAs,
			Logger:       log,
		})
		if err != nil {
			return nil, fmt.Errorf("oauth: dex provider: %w", err)
		}
		return p, nil
	}
}

// loadRootCAs is the system pool plus the PEM bundle at caFile; (nil, nil)
// without a file, selecting the system trust everywhere the pool is used.
func loadRootCAs(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(caFile) // #nosec G304 -- operator-provided path
	if err != nil {
		return nil, fmt.Errorf("read CA file %s: %w", caFile, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no CA certificate in %s", caFile)
	}
	return pool, nil
}

func (o *oauthRuntime) register(mux *http.ServeMux) {
	o.handler.RegisterAuthorizationServerMetadataRoutes(mux)
	o.handler.RegisterProtectedResourceMetadataRoutes(mux, o.mcpPath)
	mux.HandleFunc("/oauth/authorize", o.handler.ServeAuthorization)
	mux.HandleFunc("/oauth/token", o.handler.ServeToken)
	mux.HandleFunc("/oauth/callback", o.handler.ServeCallback)
	mux.HandleFunc("/oauth/register", o.handler.ServeClientRegistration)
	mux.HandleFunc("/oauth/revoke", o.handler.ServeTokenRevocation)
	mux.HandleFunc("/oauth/introspect", o.handler.ServeTokenIntrospection)
}

// protect requires a valid bearer token (mcp-oauth ValidateToken: this
// server's own access tokens, or a forwarded IdP id_token whose audience is
// trusted) and then attaches the caller to the request.
func (o *oauthRuntime) protect(next http.Handler) http.Handler {
	return o.handler.ValidateToken(o.attachIdentity(next))
}

// attachIdentity translates the validated mcp-oauth user into the request's
// identity.
func (o *oauthRuntime) attachIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		info, ok := handler.UserInfoFromContext(ctx)
		if !ok || info == nil {
			// ValidateToken admits nothing without user info; defensive.
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		id := &identity.Identity{Subject: info.ID, Email: info.Email, Name: info.Name, Groups: info.Groups, Source: identity.SourceOAuth}
		if info.IsSSO() {
			id.Source = identity.SourceSSO
		}
		o.log.Debug("authenticated request", "caller", id.String(), "source", id.Source, "path", r.URL.Path)
		next.ServeHTTP(w, r.WithContext(identity.ContextWith(ctx, id)))
	})
}

func (o *oauthRuntime) shutdown(ctx context.Context) {
	// Shutdown stops the stores it was given.
	if err := o.server.Shutdown(ctx); err != nil {
		o.log.Warn("oauth server shutdown", "error", err)
	}
}

// validateHTTPS enforces OAuth 2.1's HTTPS requirement, allowing plain HTTP
// only for loopback development.
func validateHTTPS(baseURL string) error {
	u, err := url.Parse(baseURL)
	if err != nil {
		return fmt.Errorf("oauth: invalid base URL: %w", err)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return nil
		}
		return fmt.Errorf("oauth: base URL must use https (http is allowed for loopback only): %s", baseURL)
	default:
		return fmt.Errorf("oauth: base URL scheme must be http or https: %s", baseURL)
	}
}
