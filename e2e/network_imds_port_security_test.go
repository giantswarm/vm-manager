//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/vm"
)

const (
	portSecurityNetwork = "e2e-port-security"
	portSecurityCIDR    = "192.168.147.0/24"
	portSecurityTimeout = 15 * time.Minute
	// guestInstanceID asks the IMDS for /instance-id with curl, whose
	// further arguments pick the source; it prints the body, then rc=<exit>.
	guestInstanceID = "curl -s --max-time 5 %s http://169.254.169.254/giantswarm/v1/instance-id; echo \" rc=$?\""
)

// TestNetworkIMDSPortSecurity proves port security on a real guest: one VM,
// as root on a node could, takes its peer's address and announces it with a
// gratuitous ARP, takes an address nobody leased, and, in a network
// namespace on a macvlan, the peer's MAC with its own address and with the
// peer's. None of these identities gets an answer from the IMDS (the
// gateway) or the peer, the network counts the dropped frames, and the peer
// still gets its own instance id. Controls from the VM's own identity show
// that the same probes answer when they may.
func TestNetworkIMDSPortSecurity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), portSecurityTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)
	_, testKey := generateSSHKey(t, dir)
	imageDir := privateImageDir(t, image.Dir, filepath.Join(dir, "images"), images.SysupdateDirName)
	srv := startServer(ctx, t, dir, imageDir, flagLearnGolden)
	m := newMCPClient(ctx, t, srv.URL)
	var info vm.NetworkInfo
	m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": portSecurityNetwork, "cidr": portSecurityCIDR}, &info)

	create := func(name string) vm.VM {
		var v vm.VM
		m.call(ctx, api.ToolCreateVM, map[string]any{
			"name":                name,
			"hostname":            name,
			"network":             portSecurityNetwork,
			"ssh_authorized_keys": []string{testKey},
			"wait_for":            string(vm.WaitReady),
		}, &v)
		require.Equal(t, vm.StateReady, v.State, "create_vm %s: lastError %q\n%s", name, v.LastError, srv.logTail())
		return v
	}
	attacker, peer := create("port-attacker"), create("port-peer")
	a, p := &guest{m: m, id: attacker.ID}, &guest{m: m, id: peer.ID}
	a.waitSSH(ctx)
	p.waitSSH(ctx)
	t.Logf("attacker %s %s %s, peer %s %s %s, gateway %s", attacker.ID, attacker.IP, attacker.MAC, peer.ID, peer.IP, peer.MAC, info.Gateway)
	iface := a.sh(ctx, "ip -j -4 route show default | jq -r '.[0].dev'")
	require.NotEmpty(t, iface)

	// Controls: the attacker's own identity is answered by the IMDS and the
	// peer. (The gateway's stack answers no ICMP, so it is probed through
	// the IMDS, one of its addresses.)
	assert.Equal(t, attacker.ID+" rc=0", a.sh(ctx, fmt.Sprintf(guestInstanceID, "")), "the IMDS answers the attacker as itself")
	assert.Contains(t, a.sh(ctx, "ping -c 2 -W 2 "+peer.IP+" | tail -2"), " 0% packet loss", "the peer answers the attacker's own address")
	before := framesDropped(ctx, t, m, attacker.ID)

	// refused requires that the IMDS gave no answer (curl failed) and that
	// the peer's instance id appears nowhere.
	refused := func(t *testing.T, out, what string) {
		t.Helper()
		assert.Regexp(t, `rc=[1-9][0-9]*`, out, "no IMDS answer to %s", what)
		assert.NotContains(t, out, peer.ID, "the IMDS never answered %s with the peer's instance id", what)
	}
	const unleased = "192.168.147.200"
	// netns runs probes in a network namespace on a macvlan of the
	// attacker's NIC with the given MAC and address, and removes it again
	// whatever the probes did.
	netns := func(mac, addr string, probes ...string) string {
		setup := strings.Join([]string{
			"ip link add spoof link " + iface + " type macvlan mode private",
			"ip link set spoof address " + mac,
			"ip netns add spoof",
			"ip link set spoof netns spoof",
			"ip -n spoof link set lo up",
			"ip -n spoof addr add " + addr + "/24 dev spoof",
			"ip -n spoof link set spoof up",
			"ip -n spoof route add default via " + info.Gateway,
		}, " && ")
		return "(" + setup + ") && { " + strings.Join(probes, "; ") + "; }; ip netns del spoof"
	}

	t.Run("the peer's address", func(t *testing.T) {
		out := a.sh(ctx, strings.Join([]string{
			"ip addr add " + peer.IP + "/32 dev " + iface,
			"(arping -U -c 2 -I " + iface + " -s " + peer.IP + " " + peer.IP + " >/dev/null 2>&1 || true)",
			fmt.Sprintf(guestInstanceID, "--interface "+peer.IP),
			"ip addr del " + peer.IP + "/32 dev " + iface,
		}, "; "))
		t.Logf("attacker with the peer's address, announced by a gratuitous ARP:\n%s", out)
		refused(t, out, "the peer's address")
	})
	t.Run("an address nobody leased", func(t *testing.T) {
		out := a.sh(ctx, strings.Join([]string{
			"ip addr add " + unleased + "/32 dev " + iface,
			fmt.Sprintf(guestInstanceID, "--interface "+unleased),
			"(ping -c 2 -W 2 -I " + unleased + " " + peer.IP + " | tail -2)",
			"ip addr del " + unleased + "/32 dev " + iface,
		}, "; "))
		t.Logf("attacker with %s:\n%s", unleased, out)
		refused(t, out, "an unleased address")
		assert.Contains(t, out, "100% packet loss", "the peer is out of reach from an unleased address")
	})
	t.Run("the peer's MAC with its own address", func(t *testing.T) {
		out := a.sh(ctx, netns(peer.MAC, attacker.IP,
			"ip netns exec spoof "+fmt.Sprintf(guestInstanceID, ""),
			"(ip netns exec spoof ping -c 2 -W 2 "+peer.IP+" | tail -2)"))
		t.Logf("attacker with the peer's MAC:\n%s", out)
		refused(t, out, "the peer's MAC")
		assert.Contains(t, out, "100% packet loss", "the peer is out of reach with its own MAC")
	})
	t.Run("the peer's MAC and address", func(t *testing.T) {
		out := a.sh(ctx, netns(peer.MAC, peer.IP, "ip netns exec spoof "+fmt.Sprintf(guestInstanceID, "")))
		t.Logf("attacker with the peer's MAC and address:\n%s", out)
		refused(t, out, "the peer's MAC and address")
	})

	after := framesDropped(ctx, t, m, attacker.ID)
	t.Logf("frames dropped on %s: %d before the attempts, %d after", portSecurityNetwork, before, after)
	assert.Greater(t, after, before, "the network counted the spoofed frames")

	// The peer is unaffected: the switch and the gateway's ARP table still
	// hold its own binding, so the IMDS answers it as itself, and the
	// attacker reaches it again as itself.
	for range 5 {
		assert.Equal(t, peer.ID+" rc=0", p.sh(ctx, fmt.Sprintf(guestInstanceID, "")), "the IMDS answers the peer as itself")
	}
	assert.Contains(t, a.sh(ctx, "ping -c 2 -W 2 "+peer.IP+" | tail -2"), " 0% packet loss", "the peer answers the attacker's own address afterwards")

	var deleted api.DeletedResponse
	for _, v := range []vm.VM{attacker, peer} {
		m.call(ctx, api.ToolDeleteVM, map[string]any{"id": v.ID}, &deleted)
		assert.True(t, deleted.Deleted)
	}
	m.call(ctx, api.ToolDeleteNetwork, map[string]any{"name": portSecurityNetwork}, &deleted)
	assert.True(t, deleted.Deleted)
	srv.stop()
}

// framesDropped is the network's port security counter as get_vm_metrics
// reports it for a VM on it.
func framesDropped(ctx context.Context, t *testing.T, m *mcpClient, id string) uint64 {
	t.Helper()
	var metrics api.MetricsResponse
	m.call(ctx, api.ToolGetVMMetrics, map[string]any{"id": id}, &metrics)
	return metrics.Host.Network.FramesDropped
}
