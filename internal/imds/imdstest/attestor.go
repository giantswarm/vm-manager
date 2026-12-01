// Package imdstest has test doubles for the imds package's dependencies.
package imdstest

import (
	"context"
	"sync"

	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/nonce"
)

// AKPub is the attestation key the tests name in a challenge and a quote.
var AKPub = []byte("test ak")

// Attestor stands in for attest.Verifier in tests of the IMDS protocol and
// the VM service: it issues each challenged key a nonce, put in the
// challenge's credential blob in the clear (Activate recovers it), and
// judges a quote by its nonce alone (issued to the VM, for the quote's
// ak_pub, unexpired, unused), rejecting it with Reject when that is set. It
// seals nothing, checks nothing about a TPM and is never wired into a
// server. The zero value is ready to use.
type Attestor struct {
	// Reject is the verdict on every quote whose nonce matched; empty
	// verifies them.
	Reject string

	once   sync.Once
	nonces *nonce.Store
}

// Challenge implements imds.Attestor.
func (a *Attestor) Challenge(_ context.Context, vmID string, akPub []byte) (imds.Challenge, error) {
	n, err := a.store().Issue(vmID, string(akPub))
	if err != nil {
		return imds.Challenge{}, err
	}
	return imds.Challenge{CredentialBlob: []byte(n), EncryptedSecret: []byte("not sealed (test attestor)")}, nil
}

// SubmitQuote implements imds.Attestor.
func (a *Attestor) SubmitQuote(_ context.Context, vmID string, req imds.QuoteRequest) (imds.QuoteResult, error) {
	key, ok := a.store().Consume(vmID, req.Nonce)
	switch {
	case !ok:
		return imds.QuoteResult{Message: "unknown or expired nonce"}, nil
	case key != string(req.AKPub):
		return imds.QuoteResult{Message: "the nonce was issued for another ak"}, nil
	case a.Reject != "":
		return imds.QuoteResult{Message: a.Reject}, nil
	}
	return imds.QuoteResult{Verified: true, Message: "nonce matched (test attestor)"}, nil
}

// ResetNonces implements vm.NonceResetter.
func (a *Attestor) ResetNonces(vmID string) {
	a.store().Forget(vmID)
}

func (a *Attestor) store() *nonce.Store {
	a.once.Do(func() { a.nonces = nonce.New() })
	return a.nonces
}

// Activate recovers the nonce of a challenge of Attestor, as a guest's TPM
// recovers the one attest.Verifier seals.
func Activate(c imds.Challenge) (string, error) { return string(c.CredentialBlob), nil }

// Nonce asks att for a challenge for AKPub and recovers its nonce: what a
// guest does before it quotes, for an attestor that seals like Attestor.
func Nonce(ctx context.Context, att imds.Attestor, vmID string) (string, error) {
	c, err := att.Challenge(ctx, vmID, AKPub)
	if err != nil {
		return "", err
	}
	return Activate(c)
}
