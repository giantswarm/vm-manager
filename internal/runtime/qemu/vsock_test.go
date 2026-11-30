package qemu

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/runtime/proc"
)

func TestDialVsock(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		ok          bool
	}{
		{"stream", "OK 1025\nSSH-2.0-guest\r\n", true},
		{"bad status", "ERROR 22\n", false},
		{"bad port", "OK invalid\n", false},
		{"unterminated", "OK 22", false},
		{"oversize", strings.Repeat("1", 100), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), hybridSocket)
			l, err := net.Listen("unix", path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = l.Close() })
			done := make(chan error, 1)
			go func() {
				c, err := l.Accept()
				if err == nil {
					defer func() { _ = c.Close() }()
					var line string
					line, err = bufio.NewReader(c).ReadString('\n')
					if err == nil && line != "CONNECT 22\n" {
						err = fmt.Errorf("request %q", line)
					}
					if err == nil {
						_, err = io.WriteString(c, tc.reply)
					}
				}
				done <- err
			}()
			c, err := DialVsock(t.Context(), path, 22, self())
			require.NoError(t, <-done)
			if !tc.ok {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			defer func() { _ = c.Close() }()
			data, err := io.ReadAll(c)
			require.NoError(t, err)
			assert.Equal(t, "SSH-2.0-guest\r\n", string(data))
		})
	}
}

func TestDialVsockCancelledAndForeignPeer(t *testing.T) {
	path := filepath.Join(t.TempDir(), hybridSocket)
	l, err := net.Listen("unix", path)
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	other := &proc.Identity{UID: self().UID + 1}
	_, err = DialVsock(t.Context(), path, 22, other)
	require.ErrorIs(t, err, proc.ErrForeignPeer)
	c, err := l.Accept()
	require.NoError(t, err)
	data, err := io.ReadAll(c)
	require.NoError(t, err)
	assert.Empty(t, data)
	require.NoError(t, c.Close())

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := DialVsock(ctx, path, 22, self()); done <- err }()
	c, err = l.Accept()
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	_, err = bufio.NewReader(c).ReadString('\n')
	require.NoError(t, err)
	cancel()
	require.True(t, errors.Is(<-done, context.Canceled))
}

func TestVsockDeviceLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	cfg := VsockConfig{ID: "vm", RunDir: dir, User: self()}
	vhost := filepath.Join(dir, vhostSocket)
	launcher := &proc.FakeExec{Hook: func(cmd proc.Cmd, _ *proc.FakeProcess) error {
		assert.Equal(t, VsockBinary, cmd.Path)
		assert.Equal(t, proc.UnitName(cfg.ID, "vsock"), cmd.Unit)
		assert.Equal(t, cfg.User, cmd.User)
		assert.Equal(t, []string{"--guest-cid", "3", "--socket", vhost, "--uds-path", VsockPath(dir)}, cmd.Args)
		l, err := net.Listen("unix", vhost)
		require.NoError(t, err)
		t.Cleanup(func() { _ = l.Close() })
		return nil
	}}
	device := VsockDevice{Exec: launcher}
	v, err := device.Start(t.Context(), cfg)
	require.NoError(t, err)
	h := v.Handle()
	v.Detach()
	require.False(t, launcher.Processes()[0].Exited())

	v, err = device.Attach(t.Context(), cfg, h)
	require.NoError(t, err)
	t.Cleanup(func() { _ = v.Stop() })
	require.Equal(t, h, v.Handle())
	path := fmt.Sprintf("%s_%d", VsockPath(dir), NotifyPort)
	c, err := net.Dial("unix", path)
	require.NoError(t, err)
	_, err = io.WriteString(c, "READY=1\n")
	require.NoError(t, err)
	require.NoError(t, c.Close())
	select {
	case n := <-v.Messages():
		assert.True(t, n.Ready())
	case <-time.After(time.Second):
		t.Fatal("missing READY after reattach")
	}
	require.NoError(t, v.Stop())
	assert.True(t, launcher.Processes()[0].Exited())
	assert.NoFileExists(t, path)
}
