//go:build e2e

package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/tpmquote"
	"github.com/giantswarm/vm-manager/internal/vm"
)

const (
	certifiedNetwork = "e2e-ak"
	certifiedCIDR    = "192.168.149.0/24"
	// certifiedTestTimeout covers two VMs booted to ready and one boot
	// refused, at the latest at the boot timeout.
	certifiedTestTimeout = 20 * time.Minute
	// noReadyQuote starts the reason vm-manager refuses a boot without a
	// verified ready-stage quote by the boot timeout (internal/vm).
	noReadyQuote = "no verified ready-stage attestation quote within "
)

// TestAttestationKeyCertified proves that every attestation key is certified
// against the VM's own endorsement key (giantswarm/vm-manager#316), the
// first quote of the VM's first boot included:
//
//  1. two VMs boot to ready: each record holds the endorsement key
//     vm-manager read from the VM's vTPM before the VM's first QEMU (the
//     TCG RSA key, another one per VM), and each verdict of each first boot
//     names its key certified against it;
//  2. the record of one VM is given the other VM's endorsement key, as if
//     the quotes of its vTPM were another TPM's: its next boot recovers no
//     challenge's nonce (the agent's TPM2_ActivateCredential fails on the
//     console), posts no quote, is never released its user-data and is
//     refused: at its READY=1 without a verified ready quote, or at the
//     boot timeout without one.
func TestAttestationKeyCertified(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), certifiedTestTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)

	srv := startServer(ctx, t, dir, image.Dir)
	m := newMCPClient(ctx, t, srv.URL)
	m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": certifiedNetwork, "cidr": certifiedCIDR}, nil)
	create := func(name string) vm.VM {
		t.Helper()
		var v vm.VM
		m.call(ctx, api.ToolCreateVM, map[string]any{
			"name":      name,
			"hostname":  name,
			"network":   certifiedNetwork,
			"user_data": ignitionConfig(t),
			"wait_for":  string(vm.WaitReady),
		}, &v)
		require.Equal(t, vm.StateReady, v.State, "create_vm %s with wait_for ready: lastError %q\n%s", name, v.LastError, srv.logTail())
		return v
	}
	a, b := create("ak-a-e2e"), create("ak-b-e2e")

	t.Run("every first boot quotes with a certified key", func(t *testing.T) {
		for _, v := range []vm.VM{a, b} {
			ek, err := tpm2.Unmarshal[tpm2.TPMTPublic](v.EndorsementKey)
			require.NoError(t, err, "get_vm %s: endorsementKey is a TPMT_PUBLIC", v.Name)
			assert.Equal(t, tpm2.TPMAlgRSA, ek.Type)
			assert.Equal(t, tpmquote.EKTemplate.ObjectAttributes, ek.ObjectAttributes, "the tcg default ek")
			assertVerified(t, getAttestation(ctx, t, m, v.ID))
		}
		assert.NotEqual(t, a.EndorsementKey, b.EndorsementKey, "every vm has a vtpm of its own")
	})

	// The restarted server belongs to the test, not to the subtest that
	// starts it: its cleanup ends it with the test.
	outer := t
	t.Run("a vtpm whose endorsement key is not the vm's is refused", func(t *testing.T) {
		var stopped vm.VM
		m.call(ctx, api.ToolStopVM, map[string]any{"id": a.ID}, &stopped)
		require.Eventually(t, func() bool {
			m.call(ctx, api.ToolGetVM, map[string]any{"id": a.ID}, &stopped)
			return stopped.State == vm.StateStopped
		}, stopTimeout+30*time.Second, pollEvery, "stop_vm: state %s lastError %q", stopped.State, stopped.LastError)
		var deleted api.DeletedResponse
		m.call(ctx, api.ToolDeleteVM, map[string]any{"id": b.ID}, &deleted)
		require.True(t, deleted.Deleted)
		srv.stop()

		record := filepath.Join(a.Paths.Dir, "vm.json")
		data, err := os.ReadFile(record) // #nosec G304 -- the test's VM record
		require.NoError(t, err)
		var raw map[string]any
		require.NoError(t, json.Unmarshal(data, &raw))
		require.Equal(t, base64.StdEncoding.EncodeToString(a.EndorsementKey), raw["endorsementKey"], "the record keeps the key get_vm shows")
		raw["endorsementKey"] = base64.StdEncoding.EncodeToString(b.EndorsementKey)
		data, err = json.Marshal(raw)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(record, data, 0o600))

		srv = startServer(ctx, outer, dir, image.Dir)
		m = newMCPClient(ctx, outer, srv.URL)
		var v vm.VM
		m.call(ctx, api.ToolStartVM, map[string]any{"id": a.ID}, &v)
		v = waitRefused(ctx, t, m, a.ID, vm.DefaultBootTimeout+refusedWithin)
		assert.True(t, containsAny(v.LastError, []string{readyWithoutQuote, noReadyQuote}), "get_vm names the refusal: %q", v.LastError)
		assert.Nil(t, v.ReadyAt, "never ready")
		att := getAttestation(ctx, t, m, a.ID)
		assert.Nil(t, att.Initrd, "no quote of the boot reached the verifier: %+v", att.Initrd)
		assert.Nil(t, att.Ready)
		assert.False(t, att.UserDataReleased)
		console := waitConsole(ctx, t, m, a.ID, time.Minute, "activate credential")
		t.Logf("the agent on the console:\n%s", tail(console, 20))
	})

	var deleted api.DeletedResponse
	m.call(ctx, api.ToolDeleteVM, map[string]any{"id": a.ID}, &deleted)
	assert.True(t, deleted.Deleted)
	m.call(ctx, api.ToolDeleteNetwork, map[string]any{"name": certifiedNetwork}, &deleted)
	assert.True(t, deleted.Deleted)
	srv.stop()
}
