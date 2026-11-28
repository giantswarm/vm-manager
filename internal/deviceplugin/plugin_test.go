package deviceplugin

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	pluginapi "k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1"
)

// fakeKubelet serves the registration socket and records registrations.
type fakeKubelet struct {
	pluginapi.UnimplementedRegistrationServer
	mu   sync.Mutex
	reqs []*pluginapi.RegisterRequest
}

func (k *fakeKubelet) Register(_ context.Context, r *pluginapi.RegisterRequest) (*pluginapi.Empty, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reqs = append(k.reqs, r)
	return &pluginapi.Empty{}, nil
}

func (k *fakeKubelet) registrations() []*pluginapi.RegisterRequest {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]*pluginapi.RegisterRequest(nil), k.reqs...)
}

func startKubelet(t *testing.T, dir string) *fakeKubelet {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(dir, "kubelet.sock"))
	require.NoError(t, err)
	k := &fakeKubelet{}
	srv := grpc.NewServer()
	pluginapi.RegisterRegistrationServer(srv, k)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return k
}

// shortDir is a directory whose unix socket paths fit sun_path.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "dp-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func pluginClient(t *testing.T, dir string) pluginapi.DevicePluginClient {
	t.Helper()
	conn, err := grpc.NewClient("unix://"+filepath.Join(dir, SocketName), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return pluginapi.NewDevicePluginClient(conn)
}

func TestPlugin(t *testing.T) {
	dir := shortDir(t)
	kubelet := startKubelet(t, dir)
	// /dev/null stands in for the device nodes: a character device every
	// host has. The second device decides the health.
	dev := filepath.Join(shortDir(t), "dev")
	require.NoError(t, os.Symlink("/dev/null", dev))
	p := New(Options{Dir: dir, Devices: []string{"/dev/null", dev}, Count: 3, CheckInterval: 20 * time.Millisecond,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-done)
	})

	require.Eventually(t, func() bool { return len(kubelet.registrations()) == 1 }, 5*time.Second, 10*time.Millisecond)
	reg := kubelet.registrations()[0]
	assert.Equal(t, pluginapi.Version, reg.GetVersion())
	assert.Equal(t, ResourceName, reg.GetResourceName())
	assert.Equal(t, SocketName, reg.GetEndpoint())

	c := pluginClient(t, dir)
	stream, err := c.ListAndWatch(ctx, &pluginapi.Empty{})
	require.NoError(t, err)
	first, err := stream.Recv()
	require.NoError(t, err)
	require.Len(t, first.GetDevices(), 3)
	for _, d := range first.GetDevices() {
		assert.Equal(t, pluginapi.Healthy, d.GetHealth())
	}

	alloc, err := c.Allocate(ctx, &pluginapi.AllocateRequest{ContainerRequests: []*pluginapi.ContainerAllocateRequest{{DevicesIds: []string{"kvm-0"}}}})
	require.NoError(t, err)
	require.Len(t, alloc.GetContainerResponses(), 1)
	var specs []string
	for _, s := range alloc.GetContainerResponses()[0].GetDevices() {
		specs = append(specs, s.GetHostPath()+"->"+s.GetContainerPath()+":"+s.GetPermissions())
	}
	assert.Equal(t, []string{"/dev/null->/dev/null:rw", dev + "->" + dev + ":rw"}, specs, "every device node, read-write, at its host path")

	// A device node that disappears makes every device unhealthy.
	require.NoError(t, os.Remove(dev))
	next, err := stream.Recv()
	require.NoError(t, err)
	for _, d := range next.GetDevices() {
		assert.Equal(t, pluginapi.Unhealthy, d.GetHealth())
	}

	// A kubelet restart removes the plugin's socket: the plugin registers
	// again.
	require.NoError(t, os.Remove(filepath.Join(dir, SocketName)))
	require.Eventually(t, func() bool { return len(kubelet.registrations()) == 2 }, 5*time.Second, 10*time.Millisecond)
}

func TestDevicesPresent(t *testing.T) {
	p := New(Options{Devices: []string{"/dev/null"}})
	assert.True(t, p.devicesPresent())
	p = New(Options{Devices: []string{"/dev/null"}, HostRoot: t.TempDir()})
	assert.False(t, p.devicesPresent(), "the host root is where the nodes are looked up")
	p = New(Options{Devices: []string{"/proc/self/status"}})
	assert.False(t, p.devicesPresent(), "a regular file is no device node")
}
