// Package testidp is an OpenID provider for tests and local development,
// shaped like the platform's Dex: OIDC discovery and the JWKS over TLS under
// /dex with a CA of its own, and id_tokens it mints for one client, the
// audience a `vm-manager serve` started with Flags trusts.
//
// It listens on an RFC 1918 address of this machine: mcp-oauth fetches an
// issuer's JWKS from a private address but never from loopback. It is no
// part of vm-manager: the server validates its tokens like any other IdP's,
// signature, issuer, audience and expiry.
package testidp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// ClientID is the OAuth client the IdP mints id_tokens for: the trusted
// audience of the server Flags configure.
const ClientID = "vm-manager-test"

// clientSecret is the client secret Flags pass. The forwarded id_tokens never
// use it; the server needs one to start its own login flow.
const clientSecret = "vm-manager-test-secret"

const keyID = "testidp"

// ErrNoPrivateAddress is returned when the machine has no RFC 1918 IPv4
// address to listen on.
var ErrNoPrivateAddress = errors.New("testidp: no RFC 1918 IPv4 address on this machine (mcp-oauth refuses a loopback JWKS)")

// IdP is a running provider.
type IdP struct {
	// Issuer is the issuer URL, https://<private address>:<port>/dex.
	Issuer string
	// CAFile is the PEM certificate the TLS listener serves, its own CA:
	// the server's --dex-ca-file.
	CAFile string

	key *rsa.PrivateKey
	srv *http.Server
}

// Start serves the provider on ip (any RFC 1918 address of this machine
// when nil) on a free port and writes the CA into dir.
func Start(ip net.IP, dir string) (*IdP, error) {
	if ip == nil {
		var err error
		if ip, err = PrivateIPv4(); err != nil {
			return nil, err
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("testidp: signing key: %w", err)
	}
	cert, err := selfSigned(ip)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		return nil, fmt.Errorf("testidp: listen: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	p := &IdP{
		Issuer: "https://" + net.JoinHostPort(ip.String(), strconv.Itoa(port)) + "/dex",
		CAFile: filepath.Join(dir, "ca.crt"),
		key:    key,
	}
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	if err := os.WriteFile(p.CAFile, pemCert, 0o644); err != nil { // #nosec G306 -- a public certificate
		_ = ln.Close()
		return nil, fmt.Errorf("testidp: %w", err)
	}
	p.srv = &http.Server{
		Handler:           p.mux(),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	go func() { _ = p.srv.ServeTLS(ln, "", "") }()
	return p, nil
}

// Close stops the listener.
func (p *IdP) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return p.srv.Shutdown(ctx)
}

// Flags are the `vm-manager serve` flags that make the server trust this
// provider, next to its own --oauth-base-url: caFile is the CA's path as the
// server sees it (CAFile, or where a container mounts it).
func (p *IdP) Flags(caFile string) []string {
	return []string{
		"--oauth-provider=dex",
		"--dex-issuer-url=" + p.Issuer,
		"--dex-client-id=" + ClientID,
		"--dex-client-secret=" + clientSecret,
		"--dex-ca-file=" + caFile,
		"--oauth-trusted-audiences=" + ClientID,
	}
}

// Token mints an id_token for ClientID, valid for ttl, as Dex issues one
// to a person who signed in with email.
func (p *IdP) Token(email string, ttl time.Duration) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key},
		(&jose.SignerOptions{}).WithHeader("kid", keyID).WithType("JWT"))
	if err != nil {
		return "", fmt.Errorf("testidp: signer: %w", err)
	}
	now := time.Now()
	claims := jwt.Claims{
		Issuer:   p.Issuer,
		Subject:  "sub-" + email,
		Audience: jwt.Audience{ClientID},
		Expiry:   jwt.NewNumericDate(now.Add(ttl)),
		IssuedAt: jwt.NewNumericDate(now.Add(-time.Minute)),
	}
	extra := map[string]any{"email": email, "email_verified": true, "name": email, "groups": []string{"vm-manager-test"}}
	return jwt.Signed(signer).Claims(claims).Claims(extra).Serialize()
}

func (p *IdP) mux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /dex/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                p.Issuer,
			"authorization_endpoint":                p.Issuer + "/auth",
			"token_endpoint":                        p.Issuer + "/token",
			"userinfo_endpoint":                     p.Issuer + "/userinfo",
			"jwks_uri":                              p.Issuer + "/keys",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"scopes_supported":                      []string{"openid", "email", "profile", "groups", "offline_access"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		})
	})
	mux.HandleFunc("GET /dex/keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &p.key.PublicKey, KeyID: keyID, Algorithm: string(jose.RS256), Use: "sig"},
		}})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// PrivateIPv4 is the first RFC 1918 IPv4 address of this machine's
// interfaces.
func PrivateIPv4() (net.IP, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("testidp: interface addresses: %w", err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			return n.IP.To4(), nil
		}
	}
	return nil, ErrNoPrivateAddress
}

// selfSigned is a CA certificate for ip that the listener serves itself.
func selfSigned(ip net.IP) (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("testidp: TLS key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vm-manager testidp"},
		IPAddresses:           []net.IP{ip},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("testidp: TLS certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
