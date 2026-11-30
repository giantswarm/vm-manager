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
	"github.com/giantswarm/vm-manager/internal/attest"
	"github.com/giantswarm/vm-manager/internal/vm"
)

const (
	cmdlineNetwork = "e2e-cmdline"
	cmdlineCIDR    = "192.168.145.0/24"
	cmdlineVM      = "cmdline-e2e"
	// cmdlineTestTimeout covers the install, the first boot and two
	// reboots.
	cmdlineTestTimeout = 12 * time.Minute
	// ipeEnforce is where the kernel reports whether IPE enforces its policy.
	ipeEnforce = "/sys/kernel/security/ipe/enforce"
	// cmdlineRejected starts the verdict on a boot that ran with a command
	// line vm-manager did not pass (internal/attest).
	cmdlineRejected = "pcr 12: the boot ran with a kernel command line vm-manager did not pass: "
)

// TestKernelCommandLineAttestation proves PCR 12 end to end
// (giantswarm/vm-manager#293). With Secure Boot off, systemd-stub boots the
// command line a loader entry's `options` passes instead of the UKI's own,
// and PCR 11 does not change; PCR 12 records it.
//
//  1. The first installed boot, where vm-manager passes ignition.firstboot
//     through the stub's SMBIOS extra, verifies at both stages, and the
//     verdicts name that command line.
//  2. reboot_vm: the next boot passes none and verifies.
//  3. Root appends `options <current command line> ipe.enforce=0` to the
//     loader entry on the ESP and reboot_vm: the boot runs with IPE
//     permissive, its initrd quote is rejected with a verdict that names
//     PCR 12 and the appended option, and vm-manager kills it: the VM is
//     failed with that reason and never ready.
func TestKernelCommandLineAttestation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdlineTestTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)

	srv := startServer(ctx, t, dir, image.Dir)
	m := newMCPClient(ctx, t, srv.URL)
	m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": cmdlineNetwork, "cidr": cmdlineCIDR}, nil)

	var v vm.VM
	m.call(ctx, api.ToolCreateVM, map[string]any{
		"name":      cmdlineVM,
		"hostname":  cmdlineVM,
		"network":   cmdlineNetwork,
		"user_data": ignitionConfig(t),
		"wait_for":  string(vm.WaitReady),
	}, &v)
	require.Equal(t, vm.StateReady, v.State, "create_vm with wait_for ready: lastError %q\n%s", v.LastError, srv.logTail())
	g := &guest{m: m, id: v.ID}
	// reboot calls reboot_vm and waits for the next boot to report ready.
	reboot := func(t *testing.T) {
		t.Helper()
		require.NotNil(t, v.BootedAt)
		before := *v.BootedAt
		m.call(ctx, api.ToolRebootVM, map[string]any{"id": v.ID}, &v)
		v = waitRebooted(ctx, t, m, v.ID, before)
	}
	var pcr11 string

	t.Run("first boot verifies with ignition.firstboot", func(t *testing.T) {
		att := getAttestation(ctx, t, m, v.ID)
		assertVerified(t, att)
		for stage, q := range map[string]*vm.Quote{"initrd": att.Initrd, "ready": att.Ready} {
			assert.Len(t, q.PCRs[attest.PCRKernelConfig], 64, "the %s quote covers pcr 12", stage)
			assert.Contains(t, q.Message, `pcr 12 command line "ignition.firstboot"`, "the %s verdict names the command line vm-manager passed", stage)
		}
		g.waitSSH(ctx)
		assert.Contains(t, g.sh(ctx, "cat /proc/cmdline"), "ignition.firstboot")
	})

	t.Run("a reboot verifies without a command line", func(t *testing.T) {
		reboot(t)
		att := getAttestation(ctx, t, m, v.ID)
		assertVerified(t, att)
		pcr11 = att.Initrd.PCRs[attest.PCRUKI]
		for stage, q := range map[string]*vm.Quote{"initrd": att.Initrd, "ready": att.Ready} {
			assert.Contains(t, q.Message, ", pcr 12 ", "the %s verdict covers pcr 12", stage)
			assert.NotContains(t, q.Message, "command line", "the %s verdict: vm-manager passed none", stage)
		}
		assert.Empty(t, v.LastError)
	})

	t.Run("an appended loader entry option fails the next boot", func(t *testing.T) {
		g.waitSSH(ctx)
		require.Equal(t, "1", g.sh(ctx, "cat "+ipeEnforce), "IPE enforces before the change")
		entry := g.sh(ctx, `entry=$(ls /boot/loader/entries/*.conf) && echo "options $(cat /proc/cmdline) ipe.enforce=0" >>"$entry" && sync && cat "$entry"`)
		t.Logf("loader entry after the change:\n%s", entry)

		require.NotNil(t, v.BootedAt)
		before := *v.BootedAt
		m.call(ctx, api.ToolRebootVM, map[string]any{"id": v.ID}, &v)
		v = waitRefused(ctx, t, m, v.ID, refusedWithin)
		require.NotNil(t, v.BootedAt)
		assert.True(t, v.BootedAt.After(before), "the refused boot is the one after the change")
		assert.True(t, strings.HasPrefix(v.LastError, "initrd attestation rejected: "+cmdlineRejected), "get_vm names the rejection: %q", v.LastError)
		assert.Contains(t, v.LastError, `ipe.enforce=0" (vm-manager passed none)`, "the rejection quotes the command line")

		att := getAttestation(ctx, t, m, v.ID)
		require.NotNil(t, att.Initrd)
		t.Logf("initrd verdict: %s", att.Initrd.Message)
		assert.False(t, att.Initrd.Verified, "the initrd quote of the changed boot")
		assert.Equal(t, pcr11, att.Initrd.PCRs[attest.PCRUKI], "pcr 11 is the same as in the unchanged boot: it does not see the change")
		assert.Nil(t, att.Ready, "the boot ended at its initrd quote")
	})

	var deleted api.DeletedResponse
	m.call(ctx, api.ToolDeleteVM, map[string]any{"id": v.ID}, &deleted)
	assert.True(t, deleted.Deleted)
	m.call(ctx, api.ToolDeleteNetwork, map[string]any{"name": cmdlineNetwork}, &deleted)
	assert.True(t, deleted.Deleted)
	srv.stop()
}
