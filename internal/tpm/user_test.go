package tpm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/apierr"
	"github.com/giantswarm/vm-manager/internal/runtime/proc"
)

// self is an identity a non-root test may hand files to: its own.
func self() *proc.Identity {
	return &proc.Identity{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())} // #nosec G115 -- ids
}

func TestStartUser(t *testing.T) {
	vmDir := t.TempDir()
	cfg := Config{ID: "vm-1", StateDir: filepath.Join(vmDir, "tpm"), Log: filepath.Join(vmDir, LogName), User: self()}
	fe := &proc.FakeExec{Hook: createSocket(t)}
	m := New(Options{Exec: fe, Logger: quiet})

	inst, err := m.Start(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = inst.Kill() })
	cmd := fe.Started()[0]
	require.NotNil(t, cmd.User, "swtpm starts as the VM's user")
	assert.Equal(t, *cfg.User, *cmd.User)
	st, err := os.Stat(cfg.StateDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), st.Mode().Perm())
}

// TestProbeForeignSocket: a control socket another user serves (one the
// VM's user replaced) gets no command. Handing a directory to another uid
// needs root, so the probe is driven directly.
func TestProbeForeignSocket(t *testing.T) {
	cfg := Config{StateDir: t.TempDir()}
	require.NoError(t, createSocket(t)(proc.Cmd{Args: Args(cfg, DefaultLogLevel)}, nil))
	deadline := time.Now().Add(5 * time.Second)
	other := self()
	other.UID++
	require.ErrorIs(t, probe(context.Background(), cfg.socket(), other, deadline), proc.ErrForeignPeer)
	require.NoError(t, probe(context.Background(), cfg.socket(), self(), deadline))
}

func TestStartUserLogInStateDir(t *testing.T) {
	dir := t.TempDir()
	fe := &proc.FakeExec{Hook: createSocket(t)}
	_, err := New(Options{Exec: fe, Logger: quiet}).Start(context.Background(), Config{ID: "vm-1", StateDir: dir, Log: filepath.Join(dir, LogName), User: self()})
	require.ErrorIs(t, err, apierr.ErrInvalid)
	assert.Empty(t, fe.Started())
}

func TestHandOver(t *testing.T) {
	t.Run("own directory is left alone", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(dir, "planted")))
		require.NoError(t, handOver(dir, self()), "a tree the user owns is not walked")
	})
	t.Run("a foreign tree is handed over", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "tpm2-00.permall"), []byte("state"), 0o600))
		u := self()
		u.GID = gidOther(t)
		require.NoError(t, handOver(dir, u))
		st, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), st.Mode().Perm())
	})
	t.Run("a symbolic link is refused", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Symlink("/etc/shadow", filepath.Join(dir, "tpm2-00.permall")))
		u := self()
		u.GID = gidOther(t)
		require.ErrorIs(t, handOver(dir, u), errForeignState)
	})
	t.Run("a hard link is refused", func(t *testing.T) {
		dir := t.TempDir()
		f := filepath.Join(dir, "a")
		require.NoError(t, os.WriteFile(f, nil, 0o600))
		require.NoError(t, os.Link(f, filepath.Join(dir, "b")))
		u := self()
		u.GID = gidOther(t)
		require.ErrorIs(t, handOver(dir, u), errForeignState)
	})
}

// gidOther is a supplementary group of the test process other than its
// primary one, which it may chown its files to: a tree owned by the test's
// uid but another group counts as foreign to handOver.
func gidOther(t *testing.T) uint32 {
	t.Helper()
	groups, err := os.Getgroups()
	require.NoError(t, err)
	probe := t.TempDir()
	for _, g := range groups {
		if g != os.Getgid() {
			// A user namespace may report an unmapped supplementary group
			// as the overflow gid. It cannot own a file in this namespace.
			err := os.Chown(probe, -1, g)
			if errors.Is(err, syscall.EINVAL) {
				continue
			}
			require.NoError(t, err)
			return uint32(g) // #nosec G115 -- an id
		}
	}
	t.Skip("the test process has no supplementary group to hand a tree to")
	return 0
}

func TestInside(t *testing.T) {
	assert.True(t, inside("/s/vms/x/tpm", "/s/vms/x/tpm/swtpm.log"))
	assert.True(t, inside("/s/vms/x/tpm/", "/s/vms/x/tpm"))
	assert.False(t, inside("/s/vms/x/tpm", "/s/vms/x/swtpm.log"))
	assert.False(t, inside("/s/vms/x/tpm", "/s/vms/x/tpm2/swtpm.log"))
	assert.False(t, inside("/s/vms/x/tpm", ""))
}
