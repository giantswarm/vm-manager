package testidp

import (
	"errors"
	"testing"
)

// ForTest starts a provider for t, closed when t ends. t is skipped on a
// machine without an RFC 1918 address, which CI runners have.
func ForTest(t testing.TB) *IdP {
	t.Helper()
	p, err := Start(nil, t.TempDir())
	if errors.Is(err, ErrNoPrivateAddress) {
		t.Skip(err.Error())
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}
