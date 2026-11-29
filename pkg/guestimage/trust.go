package guestimage

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/root"
)

// devSigningKeys are the public keys of local builds' signing keys this
// binary trusts: PEM, base64-encoded, comma-separated. Only a build from
// source sets it, on the machine that holds the key (`make` with the key
// `make dev-signing-key` made, -ldflags -X). CI builds, releases and
// branches alike, never do, so a released vm-manager trusts the release
// identity alone, and no flag, value or environment variable adds a signer.
var devSigningKeys string

// Trust is whose signature Pull accepts on a guest image. There is no trust
// that accepts an unsigned or unverified one.
type Trust struct {
	// Release is the cosign keyless identity of a vm-manager release.
	Release Identity
	// TrustedMaterial is the Sigstore trust root (Fulcio CAs, Rekor and CT
	// log keys, timestamp authorities) the release identity is verified
	// against; nil fetches the public-good instance's current one through
	// its TUF repository.
	TrustedMaterial root.TrustedMaterial
	// Keys are the public keys of local builds' signing keys this binary
	// was built to trust: none in a release (devSigningKeys).
	Keys []*ecdsa.PublicKey
}

// BuildTrust is what this binary trusts: the release identity, and the
// local build keys compiled into it.
func BuildTrust() (Trust, error) {
	keys, err := parseKeyList(devSigningKeys)
	if err != nil {
		return Trust{}, fmt.Errorf("the signing keys built into vm-manager: %w", err)
	}
	return Trust{Release: ReleaseIdentity, Keys: keys}, nil
}

// parseKeyList reads devSigningKeys' format.
func parseKeyList(list string) ([]*ecdsa.PublicKey, error) {
	var keys []*ecdsa.PublicKey
	for _, enc := range strings.Split(list, ",") {
		if enc = strings.TrimSpace(enc); enc == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return nil, err
		}
		key, err := ParsePublicKey(raw)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// GenerateSigningKey makes a signing key for local builds: an ECDSA P-256
// key as PEM PKCS#8, and its public key as PEM PKIX.
func GenerateSigningKey() (keyPEM, pubPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), nil
}

// ParseSigningKey reads an ECDSA P-256 private key (PEM PKCS#8 or SEC 1).
func ParseSigningKey(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM private key")
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("PEM %q is not a private key", block.Type)
	}
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("the signing key is not ECDSA P-256")
	}
	return ec, nil
}

// ParsePublicKey reads an ECDSA P-256 public key (PEM PKIX).
func ParsePublicKey(data []byte) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("no PEM public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("the public key is not ECDSA P-256")
	}
	return ec, nil
}

// Fingerprint names a public key: the hex SHA-256 of its PKIX DER, what
// `vm-manager image trust` prints.
func Fingerprint(pub *ecdsa.PublicKey) (string, error) {
	sum, err := keySum(pub)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:]), nil
}

// keyHint is the key's hint in a Sigstore bundle: the base64 SHA-256 of its
// PKIX DER, sigstore-go's own.
func keyHint(pub *ecdsa.PublicKey) (string, error) {
	sum, err := keySum(pub)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

func keySum(pub *ecdsa.PublicKey) ([sha256.Size]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(der), nil
}
