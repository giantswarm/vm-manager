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
	// cmdlineTestTimeout covers three VMs: each installed, booted and
	// rebooted, the first once more.
	cmdlineTestTimeout = 20 * time.Minute
	// ipeEnforce is where the kernel reports whether IPE enforces its policy.
	ipeEnforce = "/sys/kernel/security/ipe/enforce"
	// cmdlineRejected starts the verdict on a boot that measured a command
	// line vm-manager did not pass (internal/attest).
	cmdlineRejected = "pcr 12: the boot ran with a kernel command line vm-manager did not pass: "
	// espEntry is the installed system's loader entry; `extra` paths are
	// relative to the ESP, which the installed system mounts at /boot.
	espEntry = "/boot/loader/entries/*.conf"
)

// TestKernelCommandLineAttestation proves that the ESP is no way into a node
// (giantswarm/vm-manager#293): the image signs its boot loader and UKI,
// vm-manager boots the VM with Secure Boot on, and PCRs 12 and 13 hold only
// what vm-manager passed; a boot that measured anything else is refused at
// its initrd quote, killed and never ready.
//
//  1. The first installed boot runs with Secure Boot on, passes
//     ignition.firstboot through the stub's SMBIOS extra, and verifies at
//     both stages; the verdicts name that command line.
//  2. reboot_vm: the next boot passes none and verifies.
//  3. Root appends `options <current command line> ipe.enforce=0` to the
//     loader entry: systemd-stub ignores it under Secure Boot, but
//     systemd-boot measured the options into PCR 12, so the next boot is
//     refused naming them.
//  4. On a VM of its own, root adds a credential file to the entry (`extra
//     …/x.cred`): the next boot is refused, naming the credential archive.
//  5. On a VM of its own, root adds an extension image to the entry (`extra
//     …/x.sysext.raw`): the next boot is refused on PCR 13.
func TestKernelCommandLineAttestation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdlineTestTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)

	srv := startServer(ctx, t, dir, image.Dir)
	m := newMCPClient(ctx, t, srv.URL)
	m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": cmdlineNetwork, "cidr": cmdlineCIDR}, nil)
	// Cleanups run last first, the VMs before their network, and after the
	// test's context is cancelled.
	cleanupCtx := context.WithoutCancel(ctx)
	t.Cleanup(func() {
		var deleted api.DeletedResponse
		m.call(cleanupCtx, api.ToolDeleteNetwork, map[string]any{"name": cmdlineNetwork}, &deleted)
		srv.stop()
	})

	// create boots a VM to ready, its first boot attested.
	create := func(t *testing.T, name string, userData bool) (vm.VM, *guest) {
		t.Helper()
		args := map[string]any{
			"name":     name,
			"hostname": name,
			"network":  cmdlineNetwork,
			"wait_for": string(vm.WaitReady),
		}
		if userData {
			args["user_data"] = ignitionConfig(t)
		}
		var v vm.VM
		m.call(ctx, api.ToolCreateVM, args, &v)
		require.Equal(t, vm.StateReady, v.State, "create_vm %s with wait_for ready: lastError %q\n%s", name, v.LastError, srv.logTail())
		g := &guest{m: m, id: v.ID}
		g.waitSSH(ctx)
		return v, g
	}
	remove := func(t *testing.T, id string) {
		t.Helper()
		var deleted api.DeletedResponse
		m.call(cleanupCtx, api.ToolDeleteVM, map[string]any{"id": id}, &deleted)
		assert.True(t, deleted.Deleted)
	}
	// entry runs a shell snippet on the loader entry ($entry) and syncs.
	entry := func(t *testing.T, g *guest, snippet string) {
		t.Helper()
		out := g.sh(ctx, `entry=$(ls `+espEntry+`) && `+snippet+` && sync && cat "$entry"`)
		t.Logf("loader entry:\n%s", out)
	}
	// refused reboots the VM and requires the next boot refused at its
	// initrd quote with a verdict that starts with prefix and contains every
	// part: the VM failed, never ready, no ready quote.
	refused := func(t *testing.T, v vm.VM, prefix string, parts ...string) vm.VM {
		t.Helper()
		require.NotNil(t, v.BootedAt)
		before := *v.BootedAt
		m.call(ctx, api.ToolRebootVM, map[string]any{"id": v.ID}, &v)
		v = waitRefused(ctx, t, m, v.ID, refusedWithin)
		require.NotNil(t, v.BootedAt)
		assert.True(t, v.BootedAt.After(before), "the refused boot is the one after the change")
		assert.True(t, strings.HasPrefix(v.LastError, "initrd attestation rejected: "+prefix), "get_vm names the rejection: %q", v.LastError)
		for _, p := range parts {
			assert.Contains(t, v.LastError, p)
		}
		att := getAttestation(ctx, t, m, v.ID)
		require.NotNil(t, att.Initrd)
		t.Logf("initrd verdict: %s", att.Initrd.Message)
		assert.False(t, att.Initrd.Verified, "the initrd quote of the changed boot")
		assert.Nil(t, att.Ready, "the boot ended at its initrd quote")
		return v
	}

	v, g := create(t, cmdlineVM, true)
	t.Cleanup(func() { remove(t, v.ID) })
	var pcr11 string

	t.Run("first boot verifies with Secure Boot and ignition.firstboot", func(t *testing.T) {
		assert.True(t, v.SecureBoot, "get_vm: the image signs its boot loader")
		att := getAttestation(ctx, t, m, v.ID)
		assertVerified(t, att)
		for stage, q := range map[string]*vm.Quote{"initrd": att.Initrd, "ready": att.Ready} {
			assert.Len(t, q.PCRs[attest.PCRKernelConfig], 64, "the %s quote covers pcr 12", stage)
			assert.Len(t, q.PCRs[attest.PCRSysext], 64, "the %s quote covers pcr 13", stage)
			assert.Contains(t, q.Message, `pcr 12 command line "ignition.firstboot"`, "the %s verdict names the command line vm-manager passed", stage)
		}
		assert.Contains(t, attest.InitrdSysextPCRs(), att.Initrd.PCRs[attest.PCRSysext], "nothing extended the initrd")
		assert.Contains(t, g.sh(ctx, "cat /proc/cmdline"), "ignition.firstboot")
		assert.Contains(t, g.sh(ctx, "bootctl status 2>/dev/null | grep 'Secure Boot:'"), "Secure Boot: enabled", "the firmware enforces Secure Boot")
		assert.Empty(t, g.sh(ctx, `find /boot -name '*.cred'`), "no credentials on the ESP")
	})

	t.Run("a reboot verifies without a command line", func(t *testing.T) {
		require.NotNil(t, v.BootedAt)
		before := *v.BootedAt
		m.call(ctx, api.ToolRebootVM, map[string]any{"id": v.ID}, &v)
		v = waitRebooted(ctx, t, m, v.ID, before)
		g.waitSSH(ctx)
		att := getAttestation(ctx, t, m, v.ID)
		assertVerified(t, att)
		pcr11 = att.Initrd.PCRs[attest.PCRUKI]
		for stage, q := range map[string]*vm.Quote{"initrd": att.Initrd, "ready": att.Ready} {
			assert.Contains(t, q.Message, ", pcr 12 no command line", "the %s verdict: vm-manager passed none", stage)
		}
		assert.Empty(t, v.LastError)
	})

	t.Run("an appended loader entry option takes no effect and refuses the next boot", func(t *testing.T) {
		require.Equal(t, "1", g.sh(ctx, "cat "+ipeEnforce), "IPE enforces before the change")
		entry(t, g, `echo "options $(cat /proc/cmdline) ipe.enforce=0" >>"$entry"`)
		v = refused(t, v, cmdlineRejected, `ipe.enforce=0" (vm-manager passed none)`)
		att := getAttestation(ctx, t, m, v.ID)
		assert.Equal(t, pcr11, att.Initrd.PCRs[attest.PCRUKI], "pcr 11 is the same as in the unchanged boot: it does not see the change")
	})

	t.Run("a credential added to the entry refuses the next boot", func(t *testing.T) {
		v, g := create(t, cmdlineVM+"-cred", false)
		t.Cleanup(func() { remove(t, v.ID) })
		entry(t, g, `echo sealed >/boot/x.cred && echo "extra /x.cred" >>"$entry"`)
		refused(t, v, `pcr 12: firmware event `, `a credential archive loaded from the ESP ("Entry credentials initrd")`)
	})

	t.Run("an extension image added to the entry refuses the next boot", func(t *testing.T) {
		v, g := create(t, cmdlineVM+"-sysext", false)
		t.Cleanup(func() { remove(t, v.ID) })
		entry(t, g, `head -c 4096 /dev/zero >/boot/x.sysext.raw && echo "extra /x.sysext.raw" >>"$entry"`)
		refused(t, v, `pcr 13 at the initrd stage is `, `an extension image extended the initrd (the firmware event log names "Entry system extension initrd")`)
	})

}
