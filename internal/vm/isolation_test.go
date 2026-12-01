package vm_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/imds/imdstest"
	"github.com/giantswarm/vm-manager/internal/network"
	"github.com/giantswarm/vm-manager/internal/runtime/proc"
	"github.com/giantswarm/vm-manager/internal/tpm"
	"github.com/giantswarm/vm-manager/internal/vm"
	"github.com/giantswarm/vm-manager/internal/vm/vmtest"
)

const testUIDBase = vm.DefaultUIDBase

// isolation is a Service on fakes with per-VM users, the ownership changes
// (which need root) recorded instead of made.
type isolation struct {
	t        *testing.T
	ctx      context.Context
	stateDir string
	imageDir string
	deps     *vmtest.Deps
	imgs     *vmtest.Images
	svc      *vm.Service
	owned    func() []vm.Ownership
	// detach is Options.DetachOnClose of the next start.
	detach bool
}

func newIsolation(t *testing.T, uidBase uint32) *isolation {
	t.Helper()
	x := &isolation{t: t, ctx: context.Background(), stateDir: t.TempDir(), imageDir: t.TempDir(), owned: vm.RecordOwnership(t)}
	require.NoError(t, os.Chmod(x.stateDir, 0o750), "as serve creates it") // #nosec G302 -- the mode serve creates
	x.deps = vmtest.NewDeps(t.TempDir(), time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC))
	for _, f := range []string{"giantswarm-vm-base_0.1.0.efi", "giantswarm-vm-base_0.1.0.raw", "OVMF_CODE.fd", "OVMF_VARS.fd"} {
		require.NoError(t, os.WriteFile(filepath.Join(x.imageDir, f), []byte(f), 0o600))
	}
	cert := filepath.Join(x.imageDir, "giantswarm-vm-base_0.1.0.crt")
	require.NoError(t, os.WriteFile(cert, testCertPEM(t), 0o600))
	x.imgs = vmtest.NewImages(x.imageDir, images.Image{
		ID: "giantswarm-vm-base", Version: "0.1.0",
		UKI:         filepath.Join(x.imageDir, "giantswarm-vm-base_0.1.0.efi"),
		Disk:        filepath.Join(x.imageDir, "giantswarm-vm-base_0.1.0.raw"),
		Certificate: cert,
		Policy:      json.RawMessage(signedPolicy),
	})
	x.start(uidBase)
	_, err := x.svc.CreateNetwork(x.ctx, network.Spec{Name: testNetwork, CIDR: "127.0.0.0/24"})
	require.NoError(t, err)
	return x
}

// start builds the Service (again) on the same state and fakes.
func (x *isolation) start(uidBase uint32) {
	x.t.Helper()
	svc, err := vm.New(vm.Options{
		StateDir:         x.stateDir,
		Images:           x.imgs,
		Storage:          x.deps.Storage,
		TPM:              x.deps.TPM,
		Runtime:          x.deps.Runtime,
		Networks:         x.deps.Networks,
		Notify:           x.deps.Notifier,
		Attestor:         &imdstest.Attestor{},
		OVMFCode:         filepath.Join(x.imageDir, "OVMF_CODE.fd"),
		OVMFVarsTemplate: filepath.Join(x.imageDir, "OVMF_VARS.fd"),
		Region:           "host1",
		Logger:           quiet(),
		Clock:            x.deps.Clock,
		UIDBase:          uidBase,
		DetachOnClose:    x.detach,
	})
	require.NoError(x.t, err)
	require.NoError(x.t, svc.Load(x.ctx))
	x.svc = svc
	x.t.Cleanup(func() { _ = svc.Close(context.Background()) })
}

func (x *isolation) create(name string) *vm.VM {
	x.t.Helper()
	v, err := x.svc.Create(x.ctx, vm.Spec{Name: name, CPUs: 1, MemoryMiB: 512, DiskGiB: 1, Network: testNetwork})
	require.NoError(x.t, err)
	return v
}

func (x *isolation) record(id string) vm.VM {
	x.t.Helper()
	data, err := os.ReadFile(filepath.Join(x.stateDir, vm.VMsDir, id, vm.RecordFile)) // #nosec G304 -- the test's state dir
	require.NoError(x.t, err)
	var rec vm.VM
	require.NoError(x.t, json.Unmarshal(data, &rec))
	return rec
}

func TestPerVMUsers(t *testing.T) {
	x := newIsolation(t, testUIDBase)
	a := x.create("a")
	b := x.create("b")
	require.Equal(t, testUIDBase, x.record(a.ID).UID, "the first VM gets the base, persisted")
	require.Equal(t, testUIDBase+1, x.record(b.ID).UID)

	gid := x.svc.NetworkGID(testNetwork)
	assert.GreaterOrEqual(t, gid, testUIDBase+1<<24)
	assert.Less(t, gid, testUIDBase+2<<24)

	require.Equal(t, 2, x.deps.Runtime.Count())
	spec := x.deps.Runtime.At(0).Spec()
	assert.Equal(t, &proc.Identity{UID: testUIDBase, GID: testUIDBase, Groups: []uint32{gid}}, spec.User, "QEMU runs as the VM's user with its network's group")
	vmDir := filepath.Join(x.stateDir, vm.VMsDir, a.ID)
	assert.Equal(t, filepath.Join(vmDir, "run", "qmp.sock"), spec.QMPSocket, "the QMP socket has a directory of its own")

	cfgs := x.deps.TPM.Configs()
	require.Len(t, cfgs, 2)
	assert.Equal(t, &proc.Identity{UID: testUIDBase, GID: testUIDBase}, cfgs[0].User, "swtpm runs as the VM's user, without the network's group")
	assert.Equal(t, filepath.Join(vmDir, tpm.LogName), cfgs[0].Log, "swtpm's log is outside the directory its user can write")
	assert.Equal(t, &proc.Identity{UID: testUIDBase + 1, GID: testUIDBase + 1}, cfgs[1].User)

	owned := x.owned()
	assert.Contains(t, owned, vm.Ownership{Path: vmDir, UID: 0, GID: int(testUIDBase), Mode: 0o710}, "the VM's directory: search for its user, nothing else")
	assert.Contains(t, owned, vm.Ownership{Path: "/run/" + testNetwork, UID: 0, GID: int(gid), Mode: 0o710}, "the network's directory: search for its VMs' QEMUs")
	assert.Contains(t, owned, vm.Ownership{Path: "/run/" + testNetwork + "/" + a.ID + ".sock", UID: 0, GID: int(testUIDBase), Mode: 0o660}, "a's port: a's QEMU only")
	assert.Contains(t, owned, vm.Ownership{Path: "/run/" + testNetwork + "/" + b.ID + ".sock", UID: 0, GID: int(testUIDBase + 1), Mode: 0o660}, "b's port: b's QEMU only")
	for _, o := range owned {
		if strings.HasSuffix(o.Path, ".sock") {
			assert.NotEqual(t, int(gid), o.GID, "no port is open to the network's group: %+v", o)
		}
	}
	for _, d := range []string{x.stateDir, filepath.Join(x.stateDir, vm.VMsDir)} {
		st, err := os.Stat(d)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o001), st.Mode().Perm()&0o007, "%s (%s): others may search, not list", d, st.Mode())
	}

	// A uid comes free with its VM.
	require.NoError(t, x.svc.Delete(x.ctx, a.ID))
	c := x.create("c")
	assert.Equal(t, testUIDBase, x.record(c.ID).UID)
}

// TestPerVMPortOnReattach: a vm-manager that picks a running VM back up
// gives the VM's port, which the restored network created anew, to the VM's
// user again, so its QEMU reconnects and nobody else can.
func TestPerVMPortOnReattach(t *testing.T) {
	x := newIsolation(t, testUIDBase)
	x.detach = true
	require.NoError(t, x.svc.Close(x.ctx))
	x.deps.Networks = vmtest.NewNetworks(x.deps.Events)
	x.start(testUIDBase)
	v := x.create("a")
	rec := x.record(v.ID)
	require.NotNil(t, rec.Processes, "the installer runs")
	require.NoError(t, x.svc.Close(x.ctx), "detaches")

	x.deps.Runtime.SetAttachable(rec.Processes.QEMU.PID)
	x.deps.Networks = vmtest.NewNetworks(x.deps.Events) // a new process, a new network
	before := len(x.owned())
	x.start(testUIDBase)
	assert.Equal(t, vm.StateInstalling, x.record(v.ID).State, "reattached, not stopped")
	assert.Contains(t, x.owned()[before:], vm.Ownership{Path: "/run/" + testNetwork + "/" + v.ID + ".sock", UID: 0, GID: int(rec.UID), Mode: 0o660},
		"the reattached VM's port is its QEMU's again")
}

func TestNoPerVMUsers(t *testing.T) {
	x := newIsolation(t, 0)
	v := x.create("a")
	assert.Zero(t, x.record(v.ID).UID)
	assert.Nil(t, x.deps.Runtime.At(0).Spec().User, "QEMU runs as vm-manager's own user")
	assert.Nil(t, x.deps.TPM.Configs()[0].User)
	assert.Empty(t, x.owned())
}

// TestPerVMUserForOlderRecord: a VM recorded before per-VM users (no uid,
// the QMP socket in its directory) gets both at its next start.
func TestPerVMUserForOlderRecord(t *testing.T) {
	x := newIsolation(t, 0)
	v := x.create("a")
	require.NoError(t, x.svc.Close(x.ctx))
	path := filepath.Join(x.stateDir, vm.VMsDir, v.ID, vm.RecordFile)
	rec := x.record(v.ID)
	rec.State = vm.StateStopped
	rec.Processes = nil
	rec.Booted = true
	rec.InstalledAt = &rec.CreatedAt
	rec.Paths.QMPSocket = filepath.Join(rec.Paths.Dir, "qmp.sock")
	require.NoError(t, vm.WriteJSON(path, rec))

	x.deps.Networks = vmtest.NewNetworks(x.deps.Events) // a new process, a new network
	x.start(testUIDBase)
	_, err := x.svc.Start(x.ctx, v.ID)
	require.NoError(t, err)
	got := x.record(v.ID)
	assert.Equal(t, testUIDBase, got.UID)
	assert.Equal(t, filepath.Join(got.Paths.Dir, "run", "qmp.sock"), got.Paths.QMPSocket)
	last := x.deps.Runtime.At(x.deps.Runtime.Count() - 1).Spec()
	require.NotNil(t, last.User)
	assert.Equal(t, testUIDBase, last.User.UID)
}

func TestUIDBaseRange(t *testing.T) {
	d := vmtest.NewDeps(t.TempDir(), time.Now())
	for _, base := range []uint32{1000, vm.MaxUIDBase + 1} {
		_, err := vm.New(vm.Options{StateDir: t.TempDir(), Images: vmtest.NewImages(t.TempDir()), Storage: d.Storage, TPM: d.TPM,
			Runtime: d.Runtime, Networks: d.Networks, Notify: d.Notifier, Attestor: &imdstest.Attestor{}, UIDBase: base})
		assert.ErrorContains(t, err, "UIDBase", "base %d", base)
	}
}
