package guestimage

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/registry"
)

// signatureSource is where the signatures of a manifest are found: its
// repository, through the referrers API (or the referrers tag schema of a
// registry without it).
type signatureSource interface {
	content.Fetcher
	registry.ReferrerLister
}

// The release signs the guest image at its manifest digest with cosign
// keyless: a Sigstore bundle, stored as an OCI referrer of the manifest,
// holding a DSSE envelope whose in-toto statement names the digest, signed
// with a short-lived Fulcio certificate issued to the release job's CircleCI
// OIDC identity and logged in Rekor (.circleci/custom.yml, the architect orb's
// cosign-sign-verify).
const (
	// BundleArtifactType is the artifactType of the referrer that carries a
	// Sigstore bundle.
	BundleArtifactType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	// SignPredicateType is the predicate of cosign's signature statement.
	SignPredicateType = "https://sigstore.dev/cosign/sign/v1"
	// maxBundleBytes bounds what is read of one referrer; a bundle is a few
	// kilobytes.
	maxBundleBytes = 1 << 20
	// releaseRefPrefix is the git ref of every release: a v* tag.
	releaseRefPrefix = "refs/tags/v"
)

// Identity is who must have signed an artifact: a Fulcio certificate's
// issuer, subject (its URI SAN) and source repository.
type Identity struct {
	// Issuer is the OIDC issuer the certificate records, matched exactly.
	Issuer string
	// Subject matches the certificate's subject alternative name.
	Subject *regexp.Regexp
	// SourceRepository is the certificate's source repository URI
	// extension, matched exactly; empty does not check it.
	SourceRepository string
	// ReleaseRefs requires the certificate's source repository ref to be a
	// release tag (refs/tags/v*), and the tag a reference names to be that
	// release's.
	ReleaseRefs bool
}

// ReleaseIdentity signs the guest image of every vm-manager release: the
// CircleCI project of giantswarm/vm-manager (its project id pins it, the
// pipeline definition may change), through CircleCI's root OIDC issuer, on a
// v* tag.
var ReleaseIdentity = Identity{
	Issuer:           "https://oidc.circleci.com",
	Subject:          regexp.MustCompile(`^https://circleci\.com/api/v2/projects/016f005c-c313-4094-9e10-661519466d2e/pipeline-definitions/[0-9a-f-]+$`),
	SourceRepository: "github.com/giantswarm/vm-manager",
	ReleaseRefs:      true,
}

// String names the identity in messages.
func (id Identity) String() string {
	s := fmt.Sprintf("issuer %s, subject %s", id.Issuer, id.Subject)
	if id.SourceRepository != "" {
		s += ", repository " + id.SourceRepository
	}
	return s
}

// ErrUnverified is a guest image without a valid signature of a signer this
// vm-manager trusts.
var ErrUnverified = errors.New("guest image signature not verified")

// Signature describes the signature Pull accepted.
type Signature struct {
	// Subject, Issuer and Ref are the signing certificate's (the release).
	Subject, Issuer, Ref string
	// Key is the fingerprint of the build key that signed a local build.
	Key string
}

// String names the signer in logs.
func (s Signature) String() string {
	if s.Key != "" {
		return "build key " + s.Key
	}
	return fmt.Sprintf("%s (%s, %s)", s.Subject, s.Issuer, s.Ref)
}

// verifySignature checks that desc, the manifest the reference resolved to,
// carries a valid signature of a signer trust names among its Sigstore
// bundle referrers: the release identity (a Fulcio certificate), or a build
// key compiled into this binary (a key hint). tag is the tag the reference
// named, "" for a digest.
func verifySignature(ctx context.Context, repo signatureSource, desc ocispec.Descriptor, tag string, trust *Trust) (Signature, error) {
	digest, err := hex.DecodeString(desc.Digest.Encoded())
	if err != nil || desc.Digest.Algorithm() != "sha256" {
		return Signature{}, fmt.Errorf("%w: digest %s is not sha256", ErrUnverified, desc.Digest)
	}
	bundles, err := referrerBundles(ctx, repo, desc)
	if err != nil {
		return Signature{}, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	if len(bundles) == 0 {
		return Signature{}, fmt.Errorf("%w: %s carries no signature", ErrUnverified, desc.Digest)
	}
	var release *verify.Verifier
	var reasons []string
	for _, b := range bundles {
		var sig Signature
		hint, err := keyHintOf(b.entity)
		switch {
		case err != nil:
		case hint != "":
			sig, err = verifyKeyBundle(b.entity, digest, hint, trust.Keys)
		default:
			if release == nil {
				if release, err = releaseVerifier(trust.TrustedMaterial); err != nil {
					return Signature{}, err
				}
			}
			sig, err = verifyBundle(release, desc, b.entity, trust.Release, tag)
		}
		if err == nil {
			return sig, nil
		}
		reasons = append(reasons, fmt.Sprintf("%s: %v", b.digest, err))
	}
	return Signature{}, fmt.Errorf("%w: no signature of %s on %s (%s)", ErrUnverified, trust, desc.Digest, strings.Join(reasons, "; "))
}

// String names the signers in messages.
func (t *Trust) String() string {
	s := "the release identity (" + t.Release.String() + ")"
	if len(t.Keys) > 0 {
		s += fmt.Sprintf(" or one of %d build keys", len(t.Keys))
	}
	return s
}

// releaseVerifier verifies the release identity's bundles: Fulcio, SCTs, the
// transparency log and its timestamps, against tm or the public-good trust
// root.
func releaseVerifier(tm root.TrustedMaterial) (*verify.Verifier, error) {
	if tm == nil {
		opts := tuf.DefaultOptions()
		opts.DisableLocalCache = true // nothing to keep on a read-only root file system
		trusted, err := root.FetchTrustedRootWithOptions(opts)
		if err != nil {
			return nil, fmt.Errorf("%w: fetch the Sigstore trust root: %w", ErrUnverified, err)
		}
		tm = trusted
	}
	v, err := verify.NewVerifier(tm,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnverified, err)
	}
	return v, nil
}

// keyHintOf is the key hint of a bundle signed with a key; "" for one with
// a certificate.
func keyHintOf(entity verify.SignedEntity) (string, error) {
	vc, err := entity.VerificationContent()
	if err != nil {
		return "", err
	}
	if vc.Certificate() != nil {
		return "", nil
	}
	if pk := vc.PublicKey(); pk != nil && pk.Hint() != "" {
		return pk.Hint(), nil
	}
	return "", errors.New("neither a certificate nor a key hint")
}

// verifyKeyBundle verifies a bundle signed with a build key against the
// keys this binary trusts: the key the hint names, over digest, cosign's
// signature statement.
func verifyKeyBundle(entity verify.SignedEntity, digest []byte, hint string, keys []*ecdsa.PublicKey) (Signature, error) {
	if len(keys) == 0 {
		return Signature{}, errors.New("signed with a build key, and this vm-manager trusts none: a released vm-manager accepts the release's signature alone")
	}
	mapping := make(map[string]*root.ExpiringKey, len(keys))
	var fingerprint string
	for _, k := range keys {
		h, err := keyHint(k)
		if err != nil {
			return Signature{}, err
		}
		v, err := signature.LoadECDSAVerifier(k, crypto.SHA256)
		if err != nil {
			return Signature{}, err
		}
		mapping[h] = root.NewExpiringKey(v, time.Time{}, time.Time{})
		if h == hint {
			if fingerprint, err = Fingerprint(k); err != nil {
				return Signature{}, err
			}
		}
	}
	if fingerprint == "" {
		return Signature{}, fmt.Errorf("signed with key %s, which this vm-manager does not trust", hint)
	}
	verifier, err := verify.NewVerifier(root.NewTrustedPublicKeyMaterialFromMapping(mapping), verify.WithCurrentTime())
	if err != nil {
		return Signature{}, err
	}
	res, err := verifier.Verify(entity, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithKey()))
	if err != nil {
		return Signature{}, err
	}
	if res.Statement == nil || res.Statement.GetPredicateType() != SignPredicateType {
		return Signature{}, fmt.Errorf("not cosign's signature statement (%s)", SignPredicateType)
	}
	return Signature{Key: fingerprint}, nil
}

// signaturePolicy requires a signature over desc's digest by id.
func signaturePolicy(desc ocispec.Descriptor, id Identity) (verify.PolicyBuilder, error) {
	digest, err := hex.DecodeString(desc.Digest.Encoded())
	if err != nil || desc.Digest.Algorithm() != "sha256" {
		return verify.PolicyBuilder{}, fmt.Errorf("digest %s is not sha256", desc.Digest)
	}
	san, err := verify.NewSANMatcher("", id.Subject.String())
	if err != nil {
		return verify.PolicyBuilder{}, err
	}
	issuer, err := verify.NewIssuerMatcher(id.Issuer, "")
	if err != nil {
		return verify.PolicyBuilder{}, err
	}
	certID, err := verify.NewCertificateIdentity(san, issuer, certificate.Extensions{SourceRepositoryURI: id.SourceRepository})
	if err != nil {
		return verify.PolicyBuilder{}, err
	}
	return verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithCertificateIdentity(certID)), nil
}

// verifyBundle verifies one release bundle against id's policy over desc
// and checks what the policy cannot express: a signature statement (not some
// other attestation), and a release ref that matches the tag.
func verifyBundle(verifier *verify.Verifier, desc ocispec.Descriptor, entity verify.SignedEntity, id Identity, tag string) (Signature, error) {
	policy, err := signaturePolicy(desc, id)
	if err != nil {
		return Signature{}, err
	}
	res, err := verifier.Verify(entity, policy)
	if err != nil {
		return Signature{}, err
	}
	if res.Statement != nil && res.Statement.GetPredicateType() != SignPredicateType {
		return Signature{}, fmt.Errorf("predicate %q is not a signature (%s)", res.Statement.GetPredicateType(), SignPredicateType)
	}
	if res.Signature == nil || res.Signature.Certificate == nil {
		return Signature{}, errors.New("no certificate in the verified signature")
	}
	cert := res.Signature.Certificate
	sig := Signature{Subject: cert.SubjectAlternativeName, Issuer: cert.Issuer, Ref: cert.SourceRepositoryRef}
	if id.ReleaseRefs {
		if !strings.HasPrefix(sig.Ref, releaseRefPrefix) {
			return Signature{}, fmt.Errorf("signed on %q, not on a release tag", sig.Ref)
		}
		if tag != "" && sig.Ref != releaseRefPrefix+strings.TrimPrefix(tag, "v") {
			return Signature{}, fmt.Errorf("signed for %s, but the reference names tag %s", sig.Ref, tag)
		}
	}
	return sig, nil
}

// referrerBundle is one Sigstore bundle found as a referrer.
type referrerBundle struct {
	digest string
	entity verify.SignedEntity
}

// referrerBundles fetches the Sigstore bundles that refer to desc. A
// referrer that does not parse is skipped; it cannot be a valid signature.
func referrerBundles(ctx context.Context, repo signatureSource, desc ocispec.Descriptor) ([]referrerBundle, error) {
	var refs []ocispec.Descriptor
	if err := repo.Referrers(ctx, desc, BundleArtifactType, func(r []ocispec.Descriptor) error {
		refs = append(refs, r...)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("list the signatures of %s: %w", desc.Digest, err)
	}
	var out []referrerBundle
	for _, ref := range refs {
		b, err := fetchBundle(ctx, repo, ref)
		if err != nil {
			continue
		}
		out = append(out, referrerBundle{digest: ref.Digest.String(), entity: b})
	}
	return out, nil
}

// fetchBundle reads the bundle a referrer manifest carries as its layer.
func fetchBundle(ctx context.Context, fetcher content.Fetcher, ref ocispec.Descriptor) (*bundle.Bundle, error) {
	if ref.Size > maxBundleBytes {
		return nil, fmt.Errorf("referrer %s is %d bytes", ref.Digest, ref.Size)
	}
	raw, err := content.FetchAll(ctx, fetcher, ref)
	if err != nil {
		return nil, err
	}
	var m ocispec.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if len(m.Layers) != 1 || m.Layers[0].Size > maxBundleBytes {
		return nil, fmt.Errorf("referrer %s is not one bundle", ref.Digest)
	}
	data, err := content.FetchAll(ctx, fetcher, m.Layers[0])
	if err != nil {
		return nil, err
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(data); err != nil {
		return nil, err
	}
	return &b, nil
}
