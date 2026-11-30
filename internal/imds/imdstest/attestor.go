// Package imdstest has test doubles for the imds package's dependencies.
package imdstest

import (
	"context"
	"sync"

	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/nonce"
)

// Attestor stands in for attest.Verifier in tests of the IMDS protocol and
// the VM service: it hands out nonces and judges a quote by its nonce alone
// (issued to the VM, unexpired, unused), rejecting it with Reject when that
// is set. It checks nothing about a TPM and is never wired into a server.
// The zero value is ready to use.
type Attestor struct {
	// Reject is the verdict on every quote whose nonce matched; empty
	// verifies them.
	Reject string

	once   sync.Once
	nonces *nonce.Store
}

// Nonce implements imds.Attestor.
func (a *Attestor) Nonce(_ context.Context, vmID string) (string, error) {
	return a.store().Issue(vmID)
}

// SubmitQuote implements imds.Attestor.
func (a *Attestor) SubmitQuote(_ context.Context, vmID string, req imds.QuoteRequest) (imds.QuoteResult, error) {
	switch {
	case !a.store().Consume(vmID, req.Nonce):
		return imds.QuoteResult{Message: "unknown or expired nonce"}, nil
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
