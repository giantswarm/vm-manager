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
	noLoginNetwork = "e2e-no-login"
	noLoginCIDR    = "192.168.148.0/24"
	noLoginVM      = "no-login-e2e"
	noLoginTimeout = 12 * time.Minute
	// The two attestation units, by the Description= systemd logs when it
	// starts them, or skips them for an unmet condition.
	initrdAttestUnit = "Attest the initrd to vm-manager"
	readyAttestUnit  = "Attest the running system to vm-manager"
	// switchesOption is what root appends to the loader entry: the switch
	// that made both attestation units skip themselves, and the ones that
	// ask systemd for a root shell without a password.
	switchesOption = "systemd.imds=no systemd.debug_shell rd.systemd.debug_shell"
)

// noLoginUnits are masked in the guest (scripts/no-login): no getty and no
// debug shell can start.
var noLoginUnits = []string{
	"debug-shell.service",
	"serial-getty@ttyS0.service",
	"getty@tty1.service",
	"autovt@tty2.service",
	"console-getty.service",
}

// TestGuestNoLogin boots a VM through vm-manager with attestation required
// and checks the guest offers no login and no shell (images/README.md, Image
// content): every getty and the debug shell masked, emergency and rescue
// mode without a shell, no getty or shell process. Root then appends
// switchesOption to the loader entry, which a boot takes over the UKI's own
// command line while Secure Boot is off, and reboots: both attestation units
// still run, their quotes are judged (and rejected for the command line),
// and no debug shell starts.
func TestGuestNoLogin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), noLoginTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)

	srv := startServer(ctx, t, dir, image.Dir, "--attestation=verify", flagLearnGolden)
	m := newMCPClient(ctx, t, srv.URL)
	m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": noLoginNetwork, "cidr": noLoginCIDR}, nil)
	var v vm.VM
	m.call(ctx, api.ToolCreateVM, map[string]any{
		"name":                noLoginVM,
		"hostname":            noLoginVM,
		"network":             noLoginNetwork,
		"require_attestation": true,
		"wait_for":            string(vm.WaitReady),
	}, &v)
	require.Equal(t, vm.StateReady, v.State, "create_vm with wait_for ready: lastError %q\n%s", v.LastError, srv.logTail())
	g := &guest{m: m, id: v.ID}
	g.waitSSH(ctx)
	assertNoLogin(ctx, t, g)
	assertAttestUnitsStarted(ctx, t, g)

	entry := g.sh(ctx, `entry=$(ls /boot/loader/entries/*.conf) && echo "options $(cat /proc/cmdline) `+switchesOption+`" >>"$entry" && sync && cat "$entry"`)
	t.Logf("loader entry after the change:\n%s", entry)
	require.NotNil(t, v.BootedAt)
	before := *v.BootedAt
	m.call(ctx, api.ToolRebootVM, map[string]any{"id": v.ID}, &v)
	v = waitRebooted(ctx, t, m, v.ID, before)
	g.waitSSH(ctx)
	cmdline := g.sh(ctx, "cat /proc/cmdline")
	for _, opt := range strings.Fields(switchesOption) {
		require.Contains(t, cmdline, opt, "the boot took the loader entry's command line")
	}

	assertAttestUnitsStarted(ctx, t, g)
	att := getAttestation(ctx, t, m, v.ID)
	require.NotNil(t, att.Ready, "the ready stage quoted despite systemd.imds=no")
	assert.False(t, att.Ready.Verified, "the ready quote of a boot with a foreign command line")
	assert.Contains(t, att.Ready.Message, "systemd.imds=no", "the verdict names the command line")
	if att.Initrd != nil {
		t.Logf("initrd verdict: %s", att.Initrd.Message)
	} else {
		t.Logf("no initrd quote arrived: the initrd has no network without systemd-imds's early network; its unit ran and failed")
	}
	t.Logf("ready verdict: %s", att.Ready.Message)
	assertNoLogin(ctx, t, g)

	var deleted api.DeletedResponse
	m.call(ctx, api.ToolDeleteVM, map[string]any{"id": v.ID}, &deleted)
	assert.True(t, deleted.Deleted)
	m.call(ctx, api.ToolDeleteNetwork, map[string]any{"name": noLoginNetwork}, &deleted)
	assert.True(t, deleted.Deleted)
	srv.stop()
}

// assertNoLogin checks that no getty or debug shell can start and that
// emergency and rescue mode run no shell.
func assertNoLogin(ctx context.Context, t *testing.T, g *guest) {
	t.Helper()
	for _, unit := range noLoginUnits {
		assert.Equal(t, "masked", g.sh(ctx, "systemctl show "+unit+" -p LoadState --value"), "%s", unit)
	}
	for _, unit := range []string{"emergency.service", "rescue.service"} {
		exec := g.sh(ctx, "systemctl show "+unit+" -p ExecStart --value")
		assert.NotContains(t, exec, "sulogin", "%s starts no shell", unit)
		assert.Contains(t, exec, "/usr/bin/echo", "%s says why the boot stopped", unit)
	}
	procs := g.sh(ctx, "pgrep -l -x 'agetty|sulogin|login' || true")
	assert.Empty(t, procs, "getty, sulogin or login processes")
}

// assertAttestUnitsStarted checks in the boot's journal that systemd started
// both attestation units rather than skipping them.
func assertAttestUnitsStarted(ctx context.Context, t *testing.T, g *guest) {
	t.Helper()
	journal := g.sh(ctx, `journalctl -b -o cat --no-pager | grep -F -e "`+initrdAttestUnit+`" -e "`+readyAttestUnit+`" || true`)
	for _, unit := range []string{initrdAttestUnit, readyAttestUnit} {
		var started, skipped bool
		for _, line := range strings.Split(journal, "\n") {
			if !strings.Contains(line, unit) {
				continue
			}
			started = started || strings.HasPrefix(line, "Starting ")
			skipped = skipped || strings.Contains(line, "skipped")
		}
		assert.True(t, started, "systemd started %q in this boot:\n%s", unit, journal)
		assert.False(t, skipped, "systemd skipped %q in this boot:\n%s", unit, journal)
	}
}
