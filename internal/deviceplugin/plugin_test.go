package deviceplugin

import (
	"context"
	"fmt"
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

func pluginClient(t *testing.T, dir, socket string) pluginapi.DevicePluginClient {
	t.Helper()
	conn, err := grpc.NewClient("unix://"+filepath.Join(dir, socket), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return pluginapi.NewDevicePluginClient(conn)
}

func TestPlugin(t *testing.T) {
	dir := shortDir(t)
	kubelet := startKubelet(t, dir)
	// A misc device directory of the test's stands in for the kernel's: the
	// second device decides the health.
	misc := fakeMisc(t, "kvm", "vhost-vsock")
	p := New(Options{Dir: dir, Devices: []string{"/dev/kvm", "/dev/vhost-vsock"}, SysClassMisc: misc, Count: 3, CheckInterval: 20 * time.Millisecond, Instance: "pod-a",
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
	assert.Equal(t, "vm-manager-kvm-pod-a.sock", reg.GetEndpoint())

	c := pluginClient(t, dir, p.Socket())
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
	assert.Equal(t, []string{"/dev/kvm->/dev/kvm:rw", "/dev/vhost-vsock->/dev/vhost-vsock:rw"}, specs, "every device node, read-write, at its host path")

	// A device the kernel no longer has (its module unloaded) makes every
	// device unhealthy.
	require.NoError(t, os.RemoveAll(filepath.Join(misc, "vhost-vsock")))
	next, err := stream.Recv()
	require.NoError(t, err)
	for _, d := range next.GetDevices() {
		assert.Equal(t, pluginapi.Unhealthy, d.GetHealth())
	}

	// A kubelet restart removes the plugin's socket: the plugin registers
	// again.
	require.NoError(t, os.Remove(filepath.Join(dir, p.Socket())))
	require.Eventually(t, func() bool { return len(kubelet.registrations()) == 2 }, 5*time.Second, 10*time.Millisecond)
}

// fakeMisc is a misc device directory listing names, as sysfs does.
func fakeMisc(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for i, name := range names {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, name), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name, "dev"), []byte(fmt.Sprintf("10:%d\n", 232+i)), 0o600))
	}
	return dir
}

func TestDevicesPresent(t *testing.T) {
	devices := []string{"/dev/kvm", "/dev/vhost-vsock"}
	assert.True(t, New(Options{Devices: devices, SysClassMisc: fakeMisc(t, "kvm", "vhost-vsock")}).devicesPresent())
	assert.False(t, New(Options{Devices: devices, SysClassMisc: fakeMisc(t, "kvm")}).devicesPresent(), "a device the kernel lacks")
	empty := fakeMisc(t, "kvm", "vhost-vsock")
	require.NoError(t, os.WriteFile(filepath.Join(empty, "kvm", "dev"), nil, 0o600))
	assert.False(t, New(Options{Devices: devices, SysClassMisc: empty}).devicesPresent(), "a dev attribute without major:minor")
	if _, err := os.Stat("/sys/class/misc"); err == nil {
		// sysfs lists misc devices by name; /dev/null is a mem device.
		assert.False(t, New(Options{Devices: []string{"/dev/null"}}).devicesPresent(), "the kernel's misc devices are the default")
	}
}

// TestPluginRollout runs two instances in one kubelet directory, as a
// DaemonSet rollout with a surge does: each serves and registers a socket of
// its own, and the old one leaving takes only its own socket with it, so the
// new registration keeps serving the resource.
func TestPluginRollout(t *testing.T) {
	dir := shortDir(t)
	kubelet := startKubelet(t, dir)
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	misc := fakeMisc(t, "kvm")
	start := func(instance string) (*Plugin, context.CancelFunc, chan error) {
		p := New(Options{Dir: dir, Devices: []string{"/dev/kvm"}, SysClassMisc: misc, Count: 1, CheckInterval: 20 * time.Millisecond, Instance: instance, Logger: discard})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- p.Run(ctx) }()
		return p, cancel, done
	}
	oldP, stopOld, oldDone := start("vm-manager-device-plugin-old")
	require.Eventually(t, func() bool { return len(kubelet.registrations()) == 1 }, 5*time.Second, 10*time.Millisecond)
	newP, stopNew, newDone := start("vm-manager-device-plugin-new")
	t.Cleanup(func() {
		stopNew()
		require.NoError(t, <-newDone)
	})
	require.Eventually(t, func() bool { return len(kubelet.registrations()) == 2 }, 5*time.Second, 10*time.Millisecond)
	regs := kubelet.registrations()
	assert.NotEqual(t, regs[0].GetEndpoint(), regs[1].GetEndpoint(), "each instance registers its own socket")
	assert.Equal(t, newP.Socket(), regs[1].GetEndpoint())

	stopOld()
	require.NoError(t, <-oldDone)
	_, err := os.Stat(filepath.Join(dir, oldP.Socket()))
	assert.ErrorIs(t, err, os.ErrNotExist, "the old plugin takes its socket with it")
	stream, err := pluginClient(t, dir, newP.Socket()).ListAndWatch(context.Background(), &pluginapi.Empty{})
	require.NoError(t, err)
	resp, err := stream.Recv()
	require.NoError(t, err)
	require.Len(t, resp.GetDevices(), 1)
	assert.Equal(t, pluginapi.Healthy, resp.GetDevices()[0].GetHealth(), "the new plugin keeps serving the resource")
	assert.Len(t, kubelet.registrations(), 2, "the old one leaving made the new one register nothing again")
}

func TestSocketName(t *testing.T) {
	assert.Equal(t, "vm-manager-kvm-vm-manager-device-plugin-x7k2p.sock", socketName("vm-manager-device-plugin-x7k2p"))
	assert.Equal(t, "vm-manager-kvm-a-b-c.sock", socketName("a/b c"), "no path separators in a socket name")
	assert.Equal(t, "vm-manager-kvm.sock", socketName(""))
}
