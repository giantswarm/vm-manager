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
	bootConfigNetwork = "e2e-bootconfig"
	bootConfigCIDR    = "192.168.152.0/24"
	bootConfigVM      = "bootconfig-e2e"
	// bootConfigTestTimeout covers three VMs, each installed, booted and
	// rebooted, the first once more.
	bootConfigTestTimeout = 20 * time.Minute
	// bootConfigChanged starts the verdict on a boot whose boot variables
	// or loader.conf differ from the VM's first verified boot's
	// (internal/attest).
	bootConfigChanged = "pcr 1 and 5: the boot configuration changed since the vm's first verified boot: "
	// efiVars is where the guest's kernel exposes the firmware's variables;
	// globalVar is the vendor GUID of BootOrder and the Boot#### options.
	efiVars   = "/sys/firmware/efi/efivars"
	globalVar = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	// linuxGeneric is a partition type the image does not define.
	linuxGeneric = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
)

// TestBootConfigAttestation proves that PCRs 1 and 5 are judged
// (giantswarm/vm-manager#316): what the guest can change of them, the
// firmware's boot variables in the VM's variable store, the disk's
// partition table and systemd-boot's loader.conf on the ESP, fails the next
// boot when it changes; a boot is refused at its initrd quote, killed and
// never ready.
//
//  1. The first installed boot verifies and records the VM's boot
//     configuration (get_vm bootConfig: BootOrder, the Boot#### options,
//     loader.conf); a reboot verifies against it.
//  2. Root changes the description of the boot option bootctl installed
//     (efivarfs): the next boot is refused naming the option.
//  3. On a VM of its own, root retypes an empty B slot (sfdisk): the next
//     boot is refused naming a partition the image does not define.
//  4. On a VM of its own, root adds an option to loader.conf: the next
//     boot is refused naming loader.conf.
func TestBootConfigAttestation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), bootConfigTestTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)

	srv := startServer(ctx, t, dir, image.Dir)
	m := newMCPClient(ctx, t, srv.URL)
	m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": bootConfigNetwork, "cidr": bootConfigCIDR}, nil)
	cleanupCtx := context.WithoutCancel(ctx)
	t.Cleanup(func() {
		var deleted api.DeletedResponse
		m.call(cleanupCtx, api.ToolDeleteNetwork, map[string]any{"name": bootConfigNetwork}, &deleted)
		srv.stop()
	})

	create := func(t *testing.T, name string) (vm.VM, *guest) {
		t.Helper()
		var v vm.VM
		m.call(ctx, api.ToolCreateVM, map[string]any{
			"name":     name,
			"hostname": name,
			"network":  bootConfigNetwork,
			"wait_for": string(vm.WaitReady),
		}, &v)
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
	// refused reboots the VM and requires the next boot refused at its
	// initrd quote with a verdict that starts with prefix and contains
	// every part.
	refused := func(t *testing.T, v vm.VM, prefix string, parts ...string) {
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
		assert.False(t, att.Initrd.Verified)
		assert.Nil(t, att.Ready, "the boot ended at its initrd quote")
	}

	v, g := create(t, bootConfigVM)
	t.Cleanup(func() { remove(t, v.ID) })

	t.Run("the first boot records the boot configuration and a reboot keeps it", func(t *testing.T) {
		att := getAttestation(ctx, t, m, v.ID)
		assertVerified(t, att)
		assert.Contains(t, att.Initrd.Message, ", pcr 1 and 5 boot configuration recorded, gpt of ")
		require.NotEmpty(t, v.BootConfig, "get_vm: the first verified boot's configuration")
		assert.True(t, strings.HasPrefix(v.BootConfig[0], "BootOrder="), v.BootConfig[0])
		assert.True(t, strings.HasPrefix(v.BootConfig[len(v.BootConfig)-1], attest.LoaderConf+"="), v.BootConfig)
		t.Logf("boot configuration: %v", v.BootConfig)

		before := *v.BootedAt
		m.call(ctx, api.ToolRebootVM, map[string]any{"id": v.ID}, &v)
		v = waitRebooted(ctx, t, m, v.ID, before)
		g.waitSSH(ctx)
		att = getAttestation(ctx, t, m, v.ID)
		assertVerified(t, att)
		for stage, q := range map[string]*vm.Quote{"initrd": att.Initrd, "ready": att.Ready} {
			assert.Contains(t, q.Message, ", pcr 1 and 5 boot configuration as on the first verified boot, gpt of ", "the %s verdict", stage)
			assert.Equal(t, v.BootConfig, q.BootConfig, "the %s quote measured the recorded configuration", stage)
		}
	})

	t.Run("a changed boot option refuses the next boot", func(t *testing.T) {
		// The option bootctl installed (systemd-boot on the ESP), which the
		// firmware's boot manager leaves alone, else the one BootOrder
		// starts with; its description begins after efivarfs' 4 attribute
		// bytes, the option's attributes (4) and the length of its device
		// paths (2).
		out := g.sh(ctx, `n=$(od -An -tx2 -j4 -N2 `+efiVars+`/BootOrder-`+globalVar+` | tr -d ' ' | tr a-f A-F) && `+
			`for o in `+efiVars+`/Boot[0-9A-F][0-9A-F][0-9A-F][0-9A-F]-`+globalVar+`; do `+
			`tr -d '\000' <"$o" | grep -q 'Linux Boot Manager' && n=$(basename "$o" -`+globalVar+` | cut -c5-); done; `+
			`f=`+efiVars+`/Boot$n-`+globalVar+` && cp "$f" /run/bootvar && `+
			`c=X; [ "$(dd if="$f" bs=1 skip=10 count=1 status=none)" = X ] && c=Y; `+
			`printf "$c" | dd of=/run/bootvar bs=1 seek=10 count=1 conv=notrunc status=none && `+
			`{ chattr -i "$f" 2>/dev/null || true; } && cat /run/bootvar >"$f" && echo "Boot$n" && tr -d '\000' <"$f" | head -c 40`)
		t.Logf("as root: %s", out)
		option, _, _ := strings.Cut(out, "\n")
		require.True(t, strings.HasPrefix(option, "Boot"), "the option BootOrder starts with: %q", out)
		// The firmware may have written BootOrder again too.
		refused(t, v, bootConfigChanged, option+" changed")
	})

	t.Run("a retyped partition refuses the next boot", func(t *testing.T) {
		v, g := create(t, bootConfigVM+"-gpt")
		t.Cleanup(func() { remove(t, v.ID) })
		// The disk is the one holding var (/boot is an automount).
		out := g.sh(ctx, `d=/dev/$(lsblk -no PKNAME "$(readlink -f /dev/disk/by-partlabel/var)") && `+
			`slot=$(sfdisk -d "$d" | grep 'name="_empty"' | grep -i 'type=4F68BCE3' | cut -d' ' -f1) && `+
			`sfdisk --no-reread --no-tell-kernel --part-type "$d" "${slot#$d}" `+linuxGeneric+` && sync && sfdisk -d "$d" | grep "$slot"`)
		t.Logf("as root: %s", out)
		refused(t, v, `pcr 5: the partition table holds a partition of type `+strings.ToLower(linuxGeneric)+` ("_empty"), which the image does not define`)
	})

	t.Run("an option added to loader.conf refuses the next boot", func(t *testing.T) {
		v, g := create(t, bootConfigVM+"-loader")
		t.Cleanup(func() { remove(t, v.ID) })
		t.Logf("as root: %s", g.sh(ctx, `echo "timeout 5" >>/boot/loader/loader.conf && sync && cat /boot/loader/loader.conf`))
		refused(t, v, bootConfigChanged+attest.LoaderConf+" changed")
	})
}
