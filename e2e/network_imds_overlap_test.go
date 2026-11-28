//go:build e2e

package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/vm"
)

// Two networks with one CIDR, clear of the other tests' and of the server's
// default network.
const (
	overlapCIDR      = "192.168.145.0/24"
	overlapOwnerFile = "/etc/vm-manager-owner"
	overlapTimeout   = 15 * time.Minute
	// overlapProbes is how often each guest asks for its instance id: a
	// resolver that mixed the networks answered for the wrong VM most of
	// the time, not every time.
	overlapProbes = 10
)

// TestNetworkIMDSOverlappingCIDRs runs a VM with its own user-data on each of
// two networks that share a CIDR, so both VMs hold the same address, with
// attestation verified (learn mode). Each network's IMDS must answer for its
// own VM only: each guest applied its own user-data, reads its own instance
// id, and both VMs attest with their own keys, the nonce and quotes of each
// booked to its own record.
func TestNetworkIMDSOverlappingCIDRs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), overlapTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)
	_, testKey := generateSSHKey(t, dir)
	// Without the sysupdate tree the VMs run without Kubernetes: the test is
	// about the IMDS, not the sysext pull.
	imageDir := privateImageDir(t, image.Dir, filepath.Join(dir, "images"), images.SysupdateDirName)
	srv := startServer(ctx, t, dir, imageDir, "--attestation=verify", flagLearnGolden)
	m := newMCPClient(ctx, t, srv.URL)

	type node struct {
		network, name, owner string
		v                    vm.VM
	}
	nodes := []*node{
		{network: "e2e-overlap-a", name: "overlap-a", owner: "overlap-a " + randomHex(8)},
		{network: "e2e-overlap-b", name: "overlap-b", owner: "overlap-b " + randomHex(8)},
	}
	for _, n := range nodes {
		var info vm.NetworkInfo
		m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": n.network, "cidr": overlapCIDR}, &info)
	}
	// The second VM boots while the first runs, as two callers' clusters do.
	for _, n := range nodes {
		started := time.Now()
		m.call(ctx, api.ToolCreateVM, map[string]any{
			"name":                n.name,
			"hostname":            n.name,
			"network":             n.network,
			"ssh_authorized_keys": []string{testKey},
			"user_data":           ownerIgnition(t, n.owner),
			"require_attestation": true,
			"wait_for":            string(vm.WaitReady),
		}, &n.v)
		t.Logf("create_vm_seconds=%.1f (%s on %s): id %s state %s ip %s", time.Since(started).Seconds(), n.name, n.network, n.v.ID, n.v.State, n.v.IP)
		require.Equal(t, vm.StateReady, n.v.State, "create_vm %s: lastError %q\n%s", n.name, n.v.LastError, srv.logTail())
	}
	require.Equal(t, nodes[0].v.IP, nodes[1].v.IP, "both VMs hold the first address of the shared CIDR")

	fingerprints := map[string]string{}
	for _, n := range nodes {
		att := getAttestation(ctx, t, m, n.v.ID)
		assertVerified(t, att)
		fingerprints[att.Initrd.AKFingerprint] = n.name

		g := &guest{m: m, id: n.v.ID}
		g.waitSSH(ctx)
		assert.Equal(t, n.owner, g.sh(ctx, "cat "+overlapOwnerFile), "%s applied its own user-data", n.name)
		ids := strings.Fields(g.sh(ctx, "for i in $(seq "+strconv.Itoa(overlapProbes)+"); do "+guestIMDS+" /instance-id; echo; done"))
		assert.Equal(t, slices.Repeat([]string{n.v.ID}, overlapProbes), ids, "%s reads its own instance id every time", n.name)
		assert.Equal(t, n.name, g.sh(ctx, guestIMDS+" -K hostname"), "%s reads its own hostname", n.name)
		assert.Empty(t, g.sh(ctx, "systemctl --failed --no-legend --plain"), "failed units on %s", n.name)
	}
	assert.Len(t, fingerprints, len(nodes), "each VM pinned its own attestation key: %v", fingerprints)

	for _, n := range nodes {
		var deleted api.DeletedResponse
		m.call(ctx, api.ToolDeleteVM, map[string]any{"id": n.v.ID}, &deleted)
		assert.True(t, deleted.Deleted)
		m.call(ctx, api.ToolDeleteNetwork, map[string]any{"name": n.network}, &deleted)
		assert.True(t, deleted.Deleted)
	}
	srv.stop()
}

// ownerIgnition is user-data that writes owner (plus a newline) to
// overlapOwnerFile: what each VM finds there names the user-data it applied.
func ownerIgnition(t *testing.T, owner string) string {
	t.Helper()
	cfg := map[string]any{
		"ignition": map[string]any{"version": "3.4.0"},
		"storage": map[string]any{"files": []map[string]any{{
			"path":      overlapOwnerFile,
			"mode":      0o644,
			"overwrite": true,
			"contents":  map[string]any{"source": "data:;base64," + base64.StdEncoding.EncodeToString([]byte(owner+"\n"))},
		}}},
	}
	b, err := json.Marshal(cfg)
	require.NoError(t, err)
	return string(b)
}
