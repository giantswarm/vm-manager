package guestimage

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/giantswarm/vm-manager/internal/registry"
)

// The release fixture is the 0.29.3 guest image's manifest, the referrer
// that carries its signature and the Sigstore bundle, as the release
// pipeline published them, and the public-good trust root of that day. The
// bundle carries its own transparency log proof, so it verifies offline.
const (
	releaseFixture = "testdata/release-0.29.3"
	releaseDigest  = "sha256:fcb893346052e90f333d228009fa6ad45c0b47910e133ef0244620bdf922fa52"
	releaseTag     = "0.29.3"
)

func releaseTrust(t *testing.T) root.TrustedMaterial {
	t.Helper()
	tr, err := root.NewTrustedRootFromPath(filepath.Join(releaseFixture, "trusted_root.json"))
	require.NoError(t, err)
	return tr
}

// pushRelease puts the release fixture into a test registry: the manifest
// (its layers are not needed to verify it), the referrer and the bundle.
// It returns the repository with the reference set to tag, and the
// registry's CA.
func pushRelease(t *testing.T, tag string) (*remote.Repository, string) {
	t.Helper()
	ctx := context.Background()
	host, ca := testRegistry(t)
	repo, err := registry.Repository(host+"/giantswarm/vm-manager-guest-image:"+tag, registry.Options{CAFiles: []string{ca}})
	require.NoError(t, err)
	push := func(name, mediaType string, manifest bool) ocispec.Descriptor {
		raw, err := os.ReadFile(filepath.Join(releaseFixture, name)) // #nosec G304 -- test fixtures
		require.NoError(t, err)
		desc := ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(raw), Size: int64(len(raw))}
		if manifest {
			require.NoError(t, repo.Manifests().Push(ctx, desc, bytes.NewReader(raw)))
		} else {
			require.NoError(t, repo.Blobs().Push(ctx, desc, bytes.NewReader(raw)))
		}
		return desc
	}
	push("bundle.sigstore.json", BundleArtifactType, false)
	m := push("manifest.json", ocispec.MediaTypeImageManifest, true)
	require.Equal(t, releaseDigest, m.Digest.String())
	require.NoError(t, repo.Tag(ctx, m, tag))
	push("referrer.json", ocispec.MediaTypeImageManifest, true)
	return repo, ca
}

func releaseDescriptor(t *testing.T, repo *remote.Repository) ocispec.Descriptor {
	t.Helper()
	desc, err := repo.Resolve(context.Background(), repo.Reference.Reference)
	require.NoError(t, err)
	return desc
}

func TestVerifyReleaseSignature(t *testing.T) {
	ctx := context.Background()
	repo, _ := pushRelease(t, releaseTag)
	v := &Trust{Release: ReleaseIdentity, TrustedMaterial: releaseTrust(t)}

	sig, err := verifySignature(ctx, repo, releaseDescriptor(t, repo), releaseTag, v)
	require.NoError(t, err, "the release's own signature verifies against the release identity")
	assert.Equal(t, "https://oidc.circleci.com", sig.Issuer)
	assert.Equal(t, "refs/tags/v0.29.3", sig.Ref)
	assert.Regexp(t, ReleaseIdentity.Subject, sig.Subject)

	_, err = verifySignature(ctx, repo, releaseDescriptor(t, repo), "", v)
	require.NoError(t, err, "by digest, any release tag signs")
}

func TestVerifyRefusesAnotherRelease(t *testing.T) {
	// The 0.29.3 artifact under the 0.29.2 tag: a genuine signature, of
	// another release. A tag that moved to an older (or newer) release is
	// refused like an unsigned one.
	repo, _ := pushRelease(t, "0.29.2")
	_, err := verifySignature(context.Background(), repo, releaseDescriptor(t, repo), "0.29.2",
		&Trust{Release: ReleaseIdentity, TrustedMaterial: releaseTrust(t)})
	require.ErrorIs(t, err, ErrUnverified)
	assert.ErrorContains(t, err, "signed for refs/tags/v0.29.3, but the reference names tag 0.29.2")
}

func TestVerifyRefusesAnotherIdentity(t *testing.T) {
	ctx := context.Background()
	repo, _ := pushRelease(t, releaseTag)
	trust := releaseTrust(t)
	for name, id := range map[string]Identity{
		"another CircleCI project": {
			Issuer:  ReleaseIdentity.Issuer,
			Subject: regexp.MustCompile(`^https://circleci\.com/api/v2/projects/00000000-0000-0000-0000-000000000000/pipeline-definitions/[0-9a-f-]+$`),
		},
		"another issuer": {
			Issuer:  "https://token.actions.githubusercontent.com",
			Subject: ReleaseIdentity.Subject,
		},
		"another repository": {
			Issuer:           ReleaseIdentity.Issuer,
			Subject:          ReleaseIdentity.Subject,
			SourceRepository: "github.com/giantswarm/other",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := verifySignature(ctx, repo, releaseDescriptor(t, repo), releaseTag, &Trust{Release: id, TrustedMaterial: trust})
			require.ErrorIs(t, err, ErrUnverified)
		})
	}
}

func TestPullRefusesUnsigned(t *testing.T) {
	ctx := context.Background()
	host, ca := testRegistry(t)
	ref := host + "/giantswarm/vm-manager-guest-image:0.1.0"
	_, err := Push(ctx, buildDir(t, "0.1.0"), ref, Options{RegistryCAs: []string{ca}})
	require.NoError(t, err)

	dst := filepath.Join(t.TempDir(), "images")
	_, err = Pull(ctx, ref, dst, Options{RegistryCAs: []string{ca}, trust: &Trust{Release: ReleaseIdentity, TrustedMaterial: releaseTrust(t)}})
	require.ErrorIs(t, err, ErrUnverified)
	assert.ErrorContains(t, err, "carries no signature")
	assert.NoDirExists(t, dst, "nothing is written before the signature verified")

	// The binary's own trust, as the CLI pulls: no build keys compiled into
	// the test binary, and an unsigned artifact is still refused.
	_, err = Pull(ctx, ref, dst, Options{RegistryCAs: []string{ca}})
	require.ErrorIs(t, err, ErrUnverified)
	assert.NoDirExists(t, dst)
}

// TestPullBuildKey: a local build signed at push with a build key is pulled
// by a vm-manager that trusts the key, and refused by one that trusts no key
// (a release) or another key, before anything is written.
func TestPullBuildKey(t *testing.T) {
	ctx := context.Background()
	host, ca := testRegistry(t)
	ref := host + "/vm-manager-guest-image:dev"
	keyPEM, pubPEM, err := GenerateSigningKey()
	require.NoError(t, err)
	key, err := ParseSigningKey(keyPEM)
	require.NoError(t, err)
	pub, err := ParsePublicKey(pubPEM)
	require.NoError(t, err)
	_, otherPEM, err := GenerateSigningKey()
	require.NoError(t, err)
	other, err := ParsePublicKey(otherPEM)
	require.NoError(t, err)

	_, err = Push(ctx, buildDir(t, "0.1.0"), ref, Options{RegistryCAs: []string{ca}, SigningKey: key})
	require.NoError(t, err)
	fp, err := Fingerprint(pub)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		keys []*ecdsa.PublicKey
		want string
	}{
		"a release trusts no build key": {want: "this vm-manager trusts none"},
		"another build key":             {keys: []*ecdsa.PublicKey{other}, want: "which this vm-manager does not trust"},
	} {
		t.Run(name, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "images")
			_, err := Pull(ctx, ref, dst, Options{RegistryCAs: []string{ca}, trust: &Trust{Release: ReleaseIdentity, Keys: tc.keys}})
			require.ErrorIs(t, err, ErrUnverified)
			assert.ErrorContains(t, err, tc.want)
			assert.NoDirExists(t, dst, "nothing is written before the signature verified")
		})
	}

	dst := filepath.Join(t.TempDir(), "images")
	res, err := Pull(ctx, ref, dst, Options{RegistryCAs: []string{ca}, trust: &Trust{Release: ReleaseIdentity, Keys: []*ecdsa.PublicKey{other, pub}}})
	require.NoError(t, err, "the build key %s is trusted", fp)
	assert.True(t, res.Fetched)
	assert.FileExists(t, filepath.Join(dst, PolicyFile))

	// A pushed tag moved to an unsigned build is refused again: the
	// signature is the manifest's, not the tag's.
	_, err = Push(ctx, buildDir(t, "0.2.0"), ref, Options{RegistryCAs: []string{ca}})
	require.NoError(t, err)
	_, err = Pull(ctx, ref, filepath.Join(t.TempDir(), "images"), Options{RegistryCAs: []string{ca}, trust: &Trust{Release: ReleaseIdentity, Keys: []*ecdsa.PublicKey{pub}}})
	require.ErrorIs(t, err, ErrUnverified)
}

// TestBuildTrust: a binary built without build keys (every CI build) trusts
// the release identity alone; the compiled list parses into the keys.
func TestBuildTrust(t *testing.T) {
	trust, err := BuildTrust()
	require.NoError(t, err)
	assert.Equal(t, ReleaseIdentity.Issuer, trust.Release.Issuer)
	assert.Empty(t, trust.Keys, "no build key without -ldflags -X")

	_, pubPEM, err := GenerateSigningKey()
	require.NoError(t, err)
	saved := devSigningKeys
	t.Cleanup(func() { devSigningKeys = saved })
	devSigningKeys = base64.StdEncoding.EncodeToString(pubPEM)
	trust, err = BuildTrust()
	require.NoError(t, err)
	require.Len(t, trust.Keys, 1)
	devSigningKeys = "not base64!"
	_, err = BuildTrust()
	require.Error(t, err)
}

// TestPullVerifiesBeforeWriting: a pull of the signed release passes the
// signature check and only then reads the artifact; the fixture has no
// layers to fetch, so the pull ends there, but past the check.
func TestPullVerifiesBeforeWriting(t *testing.T) {
	repo, ca := pushRelease(t, releaseTag)
	ref := repo.Reference.String()
	_, err := Pull(context.Background(), ref, filepath.Join(t.TempDir(), "images"), Options{RegistryCAs: []string{ca}, trust: &Trust{Release: ReleaseIdentity, TrustedMaterial: releaseTrust(t)}})
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrUnverified, "the signature verified: %v", err)
}
