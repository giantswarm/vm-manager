package qemu

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/runtime/proc"
)

// self is an identity a non-root test may hand files to: its own.
func self() *proc.Identity {
	return &proc.Identity{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())} // #nosec G115 -- ids
}

func TestRuntimeStartUser(t *testing.T) {
	h := newHarness(t, Options{})
	dir := t.TempDir()
	h.spec.Target = filepath.Join(dir, "target.raw")
	h.spec.ExtraDrives = []Drive{
		{Path: filepath.Join(dir, "data.raw"), Serial: "data0"},
		{Path: filepath.Join(dir, "seed.raw"), Serial: "seed0", ReadOnly: true},
	}
	for _, p := range []string{h.spec.Target, h.spec.ExtraDrives[0].Path, h.spec.ExtraDrives[1].Path} {
		require.NoError(t, os.WriteFile(p, nil, 0o600))
	}
	h.spec.User = self()
	h.rt.devices = nil

	inst, _ := h.start(t)
	cmd := h.exec.Started()[0]
	require.NotNil(t, cmd.User, "QEMU starts as the VM's user")
	assert.Equal(t, *h.spec.User, *cmd.User)
	assert.True(t, cmd.NoIOUring, "the io_uring filter stays")
	assert.Contains(t, cmd.Args, Sandbox)
	require.NotNil(t, inst.QMP(), "a QMP socket the VM's user serves is accepted")

	st, err := os.Stat(filepath.Dir(h.spec.QMPSocket))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), st.Mode().Perm(), "the QMP socket's directory is the user's alone")
	st, err = os.Stat(h.spec.SerialLog)
	require.NoError(t, err, "the serial log exists before QEMU, which cannot create it")
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
}

func TestRuntimeStartUserMissingTarget(t *testing.T) {
	h := newHarness(t, Options{})
	h.spec.Target = filepath.Join(t.TempDir(), "missing.raw")
	h.spec.ExtraDrives = nil
	h.spec.User = self()
	_, err := h.rt.Start(context.Background(), h.spec)
	require.ErrorContains(t, err, "missing.raw")
	assert.Empty(t, h.exec.Started(), "nothing starts with a file it cannot open")
}

// TestRuntimeAttachForeignQMP: a QMP socket served by another user than the
// VM's (one its QEMU replaced with another VM's) is refused at once, before
// a command reaches it.
func TestRuntimeAttachForeignQMP(t *testing.T) {
	h := newHarness(t, Options{})
	inst, _ := h.start(t)
	require.NoError(t, inst.Detach())
	spec := h.spec
	spec.User = &proc.Identity{UID: self().UID + 1, GID: self().GID}
	_, err := h.rt.Attach(context.Background(), spec, inst.Handle())
	require.ErrorIs(t, err, errForeignQMP)
	require.ErrorIs(t, err, proc.ErrForeignPeer)
	assert.Equal(t, []string{"qmp_capabilities"}, h.qmp.received(), "nothing was sent to the foreign socket")
}

func TestWithDeviceGroups(t *testing.T) {
	gid := uint32(os.Getgid()) // #nosec G115 -- an id
	if gid == 0 {
		t.Skip("the device files of this test belong to the caller's group, which must not be root's")
	}
	dir := t.TempDir()
	open := filepath.Join(dir, "kvm")
	group := filepath.Join(dir, "vhost-vsock")
	require.NoError(t, os.WriteFile(open, nil, 0o600))
	require.NoError(t, os.Chmod(open, 0o666)) // #nosec G302 -- a stand-in for a device every user may open
	require.NoError(t, os.WriteFile(group, nil, 0o600))
	require.NoError(t, os.Chmod(group, 0o660)) // #nosec G302 -- a stand-in for a 0660 root:kvm device

	u := &proc.Identity{UID: 1879048193, GID: 1879048193, Groups: []uint32{1895825409}}
	got := withDeviceGroups(u, []string{open, group, group, filepath.Join(dir, "missing")})
	assert.Equal(t, []uint32{1895825409, gid}, got.Groups, "the group of a device not open to everyone, once")
	assert.Equal(t, []uint32{1895825409}, u.Groups, "the caller's identity is not changed")

	got = withDeviceGroups(u, []string{open})
	assert.Equal(t, u.Groups, got.Groups, "a device every user may open adds nothing")

	got = withDeviceGroups(&proc.Identity{UID: 7, GID: gid}, []string{group})
	assert.Empty(t, got.Groups, "the primary group already reaches it")
}
