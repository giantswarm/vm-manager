package tpmquote

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
)

// EKTemplate is the endorsement key: the TCG default RSA 2048 EK template,
// whose key a TPM derives from its endorsement seed, the same key on every
// derivation. vm-manager reads it from a VM's vTPM before the guest first
// runs (internal/tpm); the guest agent derives it to activate a credential
// (internal/agent/quote).
var EKTemplate = tpm2.RSAEKTemplate

// ErrEK is an endorsement key a credential cannot be made for.
var ErrEK = errors.New("endorsement key")

// MakeCredential seals secret for the attestation key ak under the
// endorsement key ekPub (its TPMT_PUBLIC) the way TPM2_MakeCredential does,
// in software: the TPM that holds the EK's private key returns secret
// through TPM2_ActivateCredential, and only while a key of ak's name is
// loaded in it. A quote over secret signed by ak therefore proves that ak
// lives in the TPM of that EK. The results are the TPM2B_ID_OBJECT and
// TPM2B_ENCRYPTED_SECRET buffers ActivateCredential takes; secret is at
// most the size of the EK's name hash (32 bytes for the TCG EK templates).
func MakeCredential(ekPub []byte, ak *tpm2.TPMTPublic, secret []byte) (credentialBlob, encryptedSecret []byte, err error) {
	ek, err := tpm2.Unmarshal[tpm2.TPMTPublic](ekPub)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrEK, err)
	}
	key, err := tpm2.ImportEncapsulationKey(ek)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrEK, err)
	}
	name, err := tpm2.ObjectName(ak)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: ak name: %v", ErrMalformed, err)
	}
	return tpm2.CreateCredential(rand.Reader, key, name.Buffer, secret)
}
