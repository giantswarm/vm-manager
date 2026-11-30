//go:build e2e

package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/vm"
)

const (
	skippedNetwork = "e2e-skipped"
	skippedCIDR    = "192.168.146.0/24"
	// skippedTestTimeout covers three VMs, each installed, booted and
	// rebooted once.
	skippedTestTimeout = 25 * time.Minute
	// readyWithoutQuote is the reason vm-manager refuses a boot that sent
	// READY=1 without a verified ready-stage quote (internal/vm).
	readyWithoutQuote = "READY=1 without a verified ready-stage attestation quote of this boot"
)

// TestAttestationSkipped proves that a boot which skips vm-manager's
// attestation is never ready (giantswarm/vm-manager#337): root changes the
// node so that the next boot does not run vm-agent-attest.service, the VM
// is rebooted, and vm-manager kills that boot and fails the VM. Each route
// gets a VM of its own:
//
//   - a loader entry whose options turn the IMDS off (systemd.imds=no);
//   - a loader entry whose options mask the agent's unit on the kernel
//     command line (systemd.mask=vm-agent-attest.service), in the initrd and
//     the system alike;
//   - a mask of the system's unit in the persistent /etc: the initrd's quote
//     verifies, the ready quote never comes.
//
// The first two change the kernel command line, which PCR 12 records: a
// quote of such a boot is rejected as well, so either reason may end it.
func TestAttestationSkipped(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), skippedTestTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)

	srv := startServer(ctx, t, dir, image.Dir)
	m := newMCPClient(ctx, t, srv.URL)
	m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": skippedNetwork, "cidr": skippedCIDR}, nil)

	appendOption := func(option string) string {
		return `entry=$(ls /boot/loader/entries/*.conf) && echo "options $(cat /proc/cmdline) ` + option + `" >>"$entry" && sync && cat "$entry"`
	}
	for _, route := range []struct {
		name, vm, script string
		reasons          []string
	}{
		{
			name: "a loader entry turns the IMDS off", vm: "skip-imds-e2e",
			script:  appendOption("systemd.imds=no"),
			reasons: []string{readyWithoutQuote, "attestation rejected: pcr 12: "},
		},
		{
			name: "the kernel command line masks the agent", vm: "skip-mask-e2e",
			script:  appendOption("systemd.mask=" + attestUnit),
			reasons: []string{readyWithoutQuote, "attestation rejected: pcr 12: "},
		},
		{
			name: "the persistent /etc masks the agent", vm: "skip-etc-e2e",
			script:  "ln -sf /dev/null /etc/systemd/system/" + attestUnit + " && sync && readlink /etc/systemd/system/" + attestUnit,
			reasons: []string{readyWithoutQuote},
		},
	} {
		t.Run(route.name, func(t *testing.T) {
			var v vm.VM
			m.call(ctx, api.ToolCreateVM, map[string]any{
				"name":     route.vm,
				"hostname": route.vm,
				"network":  skippedNetwork,
				"wait_for": string(vm.WaitReady),
			}, &v)
			require.Equal(t, vm.StateReady, v.State, "create_vm with wait_for ready: lastError %q\n%s", v.LastError, srv.logTail())
			t.Cleanup(func() {
				var deleted api.DeletedResponse
				m.call(ctx, api.ToolDeleteVM, map[string]any{"id": v.ID}, &deleted)
			})
			assertVerified(t, getAttestation(ctx, t, m, v.ID))

			g := &guest{m: m, id: v.ID}
			g.waitSSH(ctx)
			t.Logf("as root on the node: %s\n%s", route.script, g.sh(ctx, route.script))
			require.NotNil(t, v.BootedAt)
			before := *v.BootedAt
			m.call(ctx, api.ToolRebootVM, map[string]any{"id": v.ID}, &v)

			v = waitRefused(ctx, t, m, v.ID, refusedWithin)
			require.NotNil(t, v.BootedAt)
			assert.True(t, v.BootedAt.After(before), "the refused boot is the one after the change")
			assert.Nil(t, v.ReadyAt, "never ready")
			assert.True(t, containsAny(v.LastError, route.reasons), "lastError %q names one of %q", v.LastError, route.reasons)
			if att := getAttestation(ctx, t, m, v.ID); att.Ready != nil {
				assert.False(t, att.Ready.Verified, "no verified ready quote of the refused boot: %s", att.Ready.Message)
			}
		})
	}

	var deleted api.DeletedResponse
	m.call(ctx, api.ToolDeleteNetwork, map[string]any{"name": skippedNetwork}, &deleted)
	assert.True(t, deleted.Deleted)
	srv.stop()
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
