package qemu

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseNotify(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want map[string]string
	}{
		{name: "empty", in: "", want: map[string]string{}},
		{name: "ready", in: "READY=1\n", want: map[string]string{"READY": "1"}},
		{name: "ready with status and hostname", in: "READY=1\nSTATUS=Ready.\nX_SYSTEMD_HOSTNAME=node-1\n",
			want: map[string]string{"READY": "1", "STATUS": "Ready.", "X_SYSTEMD_HOSTNAME": "node-1"}},
		{name: "value with equals", in: "STATUS=a=b\n", want: map[string]string{"STATUS": "a=b"}},
		{name: "empty value", in: "STATUS=\n", want: map[string]string{"STATUS": ""}},
		{name: "last wins", in: "STATUS=one\nSTATUS=two\n", want: map[string]string{"STATUS": "two"}},
		{name: "garbage skipped", in: "noequals\n=novalue\n\nREADY=1", want: map[string]string{"READY": "1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ParseNotify([]byte(tc.in)))
		})
	}
	n := Notification{Fields: ParseNotify([]byte("READY=1\nSTATUS=up\n"))}
	assert.True(t, n.Ready())
	assert.Equal(t, "up", n.Status())
	assert.False(t, Notification{Fields: map[string]string{"READY": "0"}}.Ready())
}

func TestListenNotify(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	require.NoError(t, os.Mkdir(dir, 0o700))
	path := fmt.Sprintf("%s_%d", VsockPath(dir), NotifyPort)
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	l, err := ListenNotify(dir, self(), nil)
	require.NoError(t, err)
	t.Cleanup(l.Close)
	st, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.ModeSocket, st.Mode().Type())
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	c, err := net.Dial("unix", path)
	require.NoError(t, err)
	_, err = io.WriteString(c, "READY=1\n")
	require.NoError(t, err)
	require.NoError(t, c.Close())
	select {
	case n := <-l.Messages():
		assert.True(t, n.Ready())
	case <-time.After(time.Second):
		t.Fatal("guest notification was not delivered")
	}
}
