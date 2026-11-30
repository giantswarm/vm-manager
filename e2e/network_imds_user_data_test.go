//go:build e2e

package e2e

import (
	"context"
	"errors"
	"io/fs"
	"os"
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
	userDataGoneNetwork = "e2e-user-data"
	userDataGoneCIDR    = "192.168.146.0/24"
	userDataGoneVM      = "user-data-gone"
	userDataGoneTimeout = 15 * time.Minute
	// guestUserData asks the IMDS for /user-data from the guest and prints
	// the status code only.
	guestUserData = "curl -s -o /dev/null -w '%{http_code}' http://169.254.169.254/giantswarm/v1/user-data"
)

// TestNetworkIMDSUserDataGone proves that user-data lives exactly as long as
// the first boot needs it: a VM with attested user-data applies it, and once
// ready the IMDS answers 410 for it, the server holds no copy (record names
// the moment, no file below the VM's state directory carries it), and a
// reboot runs without Ignition, still attests and still gets 410.
func TestNetworkIMDSUserDataGone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), userDataGoneTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)
	_, testKey := generateSSHKey(t, dir)
	imageDir := privateImageDir(t, image.Dir, filepath.Join(dir, "images"), images.SysupdateDirName)
	srv := startServer(ctx, t, dir, imageDir, "--attestation=verify", flagLearnGolden)
	m := newMCPClient(ctx, t, srv.URL)
	m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": userDataGoneNetwork, "cidr": userDataGoneCIDR}, nil)

	owner := userDataGoneVM + " " + randomHex(8)
	userData := ownerIgnition(t, owner)
	var v vm.VM
	m.call(ctx, api.ToolCreateVM, map[string]any{
		"name":                userDataGoneVM,
		"hostname":            userDataGoneVM,
		"network":             userDataGoneNetwork,
		"ssh_authorized_keys": []string{testKey},
		"user_data":           userData,
		"require_attestation": true,
		"wait_for":            string(vm.WaitReady),
	}, &v)
	require.Equal(t, vm.StateReady, v.State, "create_vm: lastError %q\n%s", v.LastError, srv.logTail())
	assertVerified(t, getAttestation(ctx, t, m, v.ID))
	require.NotNil(t, v.UserDataConsumedAt, "the first boot consumed its user-data")
	assert.False(t, v.UserDataConsumedAt.Before(*v.BootedAt), "consumed during the boot it was released to")
	t.Logf("user-data consumed %.1fs after the installed boot started, ready after %.1fs",
		v.UserDataConsumedAt.Sub(*v.BootedAt).Seconds(), v.ReadyAt.Sub(*v.BootedAt).Seconds())
	assertNoUserDataOnHost(t, srv, v, userData)

	g := &guest{m: m, id: v.ID}
	g.waitSSH(ctx)
	assert.Equal(t, owner, g.sh(ctx, "cat "+overlapOwnerFile), "Ignition applied the user-data")
	assert.Equal(t, "410", g.sh(ctx, guestUserData), "/user-data of a ready VM is gone")
	assert.Equal(t, v.ID, g.sh(ctx, guestIMDS+" /instance-id"), "the rest of the IMDS still answers")

	firstBoot := *v.BootedAt
	m.call(ctx, api.ToolRebootVM, map[string]any{"id": v.ID}, &v)
	v = waitRebooted(ctx, t, m, v.ID, firstBoot)
	assertVerified(t, getAttestation(ctx, t, m, v.ID))
	assertIgnitionIdle(ctx, t, m, v.ID)
	g.waitSSH(ctx)
	assert.Equal(t, owner, g.sh(ctx, "cat "+overlapOwnerFile), "what Ignition wrote survives the reboot")
	assert.Equal(t, "410", g.sh(ctx, guestUserData), "still gone after the reboot attested again")
	assertNoUserDataOnHost(t, srv, v, userData)

	var deleted api.DeletedResponse
	m.call(ctx, api.ToolDeleteVM, map[string]any{"id": v.ID}, &deleted)
	assert.True(t, deleted.Deleted)
	m.call(ctx, api.ToolDeleteNetwork, map[string]any{"name": userDataGoneNetwork}, &deleted)
	assert.True(t, deleted.Deleted)
	srv.stop()
}

// assertNoUserDataOnHost requires that the VM's state directory has no
// user-data file and no file containing the user-data. The VM's disk, which
// holds what Ignition wrote, is a storage volume outside that directory.
func assertNoUserDataOnHost(t *testing.T, srv *server, v vm.VM, userData string) {
	t.Helper()
	assert.NoFileExists(t, v.Paths.UserData)
	vmDir := filepath.Join(srv.state, "vms", v.ID)
	require.Equal(t, vmDir, v.Paths.Dir)
	root, err := os.OpenRoot(vmDir)
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	files := root.FS()
	// vm-manager keeps writing the directory while the walk reads it: vm.json
	// and the UEFI variable store are replaced through a dot-prefixed temp
	// file renamed into place. A file that vanishes under the walk is no
	// finding: what it held is read under its final name, which sorts after it.
	err = fs.WalkDir(files, ".", func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := fs.ReadFile(files, path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		assert.False(t, strings.Contains(string(b), userData), "%s holds the user-data", filepath.Join(vmDir, path))
		return nil
	})
	require.NoError(t, err)
}
