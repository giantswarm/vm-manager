package guestimage

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/sign"
	oras "oras.land/oras-go/v2"
	"oras.land/oras-go/v2/registry/remote"
)

// A local build is signed the way the release is, but with a key instead of
// a Fulcio certificate: a Sigstore bundle, stored as an OCI referrer of the
// manifest, holding a DSSE envelope whose in-toto statement is cosign's
// signature statement over the manifest digest. It carries the key's hint
// and is verified against the key alone, with no transparency log: only a
// vm-manager built to trust that key accepts it (Trust.Keys).
const (
	inTotoStatementType = "https://in-toto.io/Statement/v1"
	inTotoPayloadType   = "application/vnd.in-toto+json"
)

// statement is the in-toto statement the signature covers.
type statement struct {
	Type          string             `json:"_type"`
	Subject       []statementSubject `json:"subject"`
	PredicateType string             `json:"predicateType"`
	Predicate     struct{}           `json:"predicate"`
}

type statementSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// signArtifact signs the pushed manifest desc of repo with key and pushes
// the bundle as its referrer; it returns the referrer's descriptor.
func signArtifact(ctx context.Context, repo *remote.Repository, desc ocispec.Descriptor, key *ecdsa.PrivateKey) (ocispec.Descriptor, error) {
	if desc.Digest.Algorithm() != "sha256" {
		return ocispec.Descriptor{}, fmt.Errorf("digest %s is not sha256", desc.Digest)
	}
	payload, err := json.Marshal(statement{
		Type:          inTotoStatementType,
		Subject:       []statementSubject{{Name: repo.Reference.Repository, Digest: map[string]string{"sha256": desc.Digest.Encoded()}}},
		PredicateType: SignPredicateType,
	})
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	kp, err := newKeypair(key)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	pb, err := sign.Bundle(&sign.DSSEData{Data: payload, PayloadType: inTotoPayloadType}, kp, sign.BundleOptions{Context: ctx})
	if err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("sign %s: %w", desc.Digest, err)
	}
	b, err := bundle.NewBundle(pb)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	data, err := b.MarshalJSON()
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	layer, err := oras.PushBytes(ctx, repo, BundleArtifactType, data)
	if err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("push the signature of %s: %w", desc.Digest, err)
	}
	ref, err := oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, BundleArtifactType, oras.PackManifestOptions{
		Subject:             &desc,
		Layers:              []ocispec.Descriptor{layer},
		ManifestAnnotations: map[string]string{ocispec.AnnotationCreated: manifestCreated},
	})
	if err != nil {
		return ocispec.Descriptor{}, fmt.Errorf("push the signature referrer of %s: %w", desc.Digest, err)
	}
	return ref, nil
}

// keypair is sigstore-go's Keypair over an ECDSA P-256 signing key.
type keypair struct {
	key  *ecdsa.PrivateKey
	hint string
}

func newKeypair(key *ecdsa.PrivateKey) (*keypair, error) {
	hint, err := keyHint(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &keypair{key: key, hint: hint}, nil
}

func (k *keypair) GetHashAlgorithm() protocommon.HashAlgorithm {
	return protocommon.HashAlgorithm_SHA2_256
}

func (k *keypair) GetSigningAlgorithm() protocommon.PublicKeyDetails {
	return protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256
}

func (k *keypair) GetHint() []byte { return []byte(k.hint) }

func (k *keypair) GetKeyAlgorithm() string { return "ECDSA" }

func (k *keypair) GetPublicKey() crypto.PublicKey { return &k.key.PublicKey }

func (k *keypair) GetPublicKeyPem() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&k.key.PublicKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func (k *keypair) SignData(_ context.Context, data []byte) ([]byte, []byte, error) {
	digest := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	return sig, digest[:], err
}
