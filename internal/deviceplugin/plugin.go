// Package deviceplugin is the kubelet device plugin that hands /dev/kvm and
// /dev/vhost-vsock to an unprivileged vm-manager pod (`vm-manager
// device-plugin`, a DaemonSet of the chart on the KVM nodes). A container
// does not get a host device by mounting it: the device cgroup refuses the
// open unless the runtime was told to admit it, which is what the kubelet
// does for devices a device plugin allocates.
//
// The plugin advertises the resource ResourceName with Count devices while
// the kernel has every device registered — a misc device's
// /sys/class/misc/<name>, which sysfs shows in any container, so the plugin
// mounts no device node of the host; each allocation gives the container
// all the nodes, read-write (the devices are shared: a VM per allocation is
// not the unit, a vm-manager pod is). It registers with the kubelet through
// its registration socket and registers again whenever the kubelet removed
// the plugin's socket, which it does when it restarts.
//
// Each instance serves a socket of its own name (SocketName with the
// instance's name, the pod's), so a new plugin can register next to the old
// one during a rollout: the kubelet moves the resource to the newer
// registration, and the old plugin leaving no longer marks the devices
// unhealthy, which would reject every pod admitted until the new one
// registered.
package deviceplugin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	pluginapi "k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1"
)

// Defaults.
const (
	// ResourceName is the extended resource a vm-manager pod requests.
	ResourceName = "giantswarm.io/kvm"
	// SocketName is the stem of the plugin's socket in the kubelet's device
	// plugin directory: <stem>-<instance>.sock.
	SocketName = "vm-manager-kvm"
	// DefaultCount is how many pods of a node may hold the devices at once.
	DefaultCount = 10
	// DefaultCheckInterval paces the health and socket checks.
	DefaultCheckInterval = 5 * time.Second
)

// DefaultSysClassMisc lists the kernel's misc devices, /dev/kvm and
// /dev/vhost-vsock among them.
const DefaultSysClassMisc = "/sys/class/misc"

// DefaultDevices are the nodes every vm-manager needs.
var DefaultDevices = []string{"/dev/kvm", "/dev/vhost-vsock"}

// Options configure a Plugin.
type Options struct {
	// Dir is the kubelet's device plugin directory, which holds its
	// registration socket and the plugin's (pluginapi.DevicePluginPath).
	Dir string
	// Devices are the host paths handed to each container, at the same path.
	Devices []string
	// SysClassMisc is where the kernel lists its misc devices
	// (DefaultSysClassMisc): a device /dev/<name> is present while
	// <SysClassMisc>/<name>/dev is.
	SysClassMisc string
	// Instance names this plugin's socket (the pod's name); the hostname
	// when empty.
	Instance string
	// Count is the number of devices advertised.
	Count int
	// CheckInterval paces health and socket checks.
	CheckInterval time.Duration
	Logger        *slog.Logger
}

// Plugin serves pluginapi.DevicePluginServer.
type Plugin struct {
	pluginapi.UnimplementedDevicePluginServer
	opts Options
	log  *slog.Logger

	mu      sync.Mutex
	healthy bool
	changed chan struct{}
}

// New builds a Plugin with defaults filled in.
func New(opts Options) *Plugin {
	if opts.Dir == "" {
		opts.Dir = pluginapi.DevicePluginPath
	}
	if len(opts.Devices) == 0 {
		opts.Devices = DefaultDevices
	}
	if opts.SysClassMisc == "" {
		opts.SysClassMisc = DefaultSysClassMisc
	}
	if opts.Count <= 0 {
		opts.Count = DefaultCount
	}
	if opts.CheckInterval <= 0 {
		opts.CheckInterval = DefaultCheckInterval
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Instance == "" {
		opts.Instance, _ = os.Hostname()
	}
	return &Plugin{opts: opts, log: opts.Logger, changed: make(chan struct{})}
}

// Socket is the name of this instance's socket in the kubelet's directory.
func (p *Plugin) Socket() string {
	return socketName(p.opts.Instance)
}

// socketName is SocketName with the instance's name in it, reduced to the
// characters a file name and the kubelet's endpoint take.
func socketName(instance string) string {
	clean := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return '-'
	}, instance)
	if clean == "" {
		return SocketName + ".sock"
	}
	return SocketName + "-" + clean + ".sock"
}

// Run serves and registers until ctx ends, starting over whenever the
// kubelet removed the plugin's socket.
func (p *Plugin) Run(ctx context.Context) error {
	p.setHealth(p.devicesPresent())
	go p.watchHealth(ctx)
	for {
		err := p.serveOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		p.log.Warn("device plugin restarts", "err", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(p.opts.CheckInterval):
		}
	}
}

// serveOnce serves the plugin socket, registers with the kubelet and
// returns when the socket disappears (the kubelet restarted) or ctx ends.
func (p *Plugin) serveOnce(ctx context.Context) error {
	socket := filepath.Join(p.opts.Dir, p.Socket())
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stale plugin socket: %w", err)
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", socket, err)
	}
	srv := grpc.NewServer()
	pluginapi.RegisterDevicePluginServer(srv, p)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	defer srv.Stop()

	if err := p.register(ctx); err != nil {
		return err
	}
	p.log.Info("device plugin registered with the kubelet", "resource", ResourceName, "devices", p.opts.Devices, "count", p.opts.Count, "socket", socket)
	tick := time.NewTicker(p.opts.CheckInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-served:
			return fmt.Errorf("plugin server ended: %w", err)
		case <-tick.C:
			if _, err := os.Stat(socket); err != nil {
				return fmt.Errorf("plugin socket gone (kubelet restarted): %w", err)
			}
		}
	}
}

// register announces the plugin on the kubelet's registration socket.
func (p *Plugin) register(ctx context.Context) error {
	conn, err := grpc.NewClient("unix://"+filepath.Join(p.opts.Dir, filepath.Base(pluginapi.KubeletSocket)), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("kubelet registration socket: %w", err)
	}
	defer func() { _ = conn.Close() }()
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = pluginapi.NewRegistrationClient(conn).Register(rctx, &pluginapi.RegisterRequest{
		Version:      pluginapi.Version,
		Endpoint:     p.Socket(),
		ResourceName: ResourceName,
		Options:      &pluginapi.DevicePluginOptions{},
	})
	if err != nil {
		return fmt.Errorf("register with the kubelet: %w", err)
	}
	return nil
}

// devicesPresent reports whether the kernel has every device registered:
// its misc device's dev attribute (major:minor) is there.
func (p *Plugin) devicesPresent() bool {
	for _, dev := range p.opts.Devices {
		raw, err := os.ReadFile(filepath.Join(p.opts.SysClassMisc, filepath.Base(dev), "dev")) // #nosec G304 -- sysfs
		if err != nil || !strings.Contains(string(raw), ":") {
			return false
		}
	}
	return true
}

func (p *Plugin) watchHealth(ctx context.Context) {
	tick := time.NewTicker(p.opts.CheckInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			p.setHealth(p.devicesPresent())
		}
	}
}

// setHealth records the devices' health and wakes ListAndWatch on a change.
func (p *Plugin) setHealth(healthy bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if healthy == p.healthy {
		return
	}
	p.log.Info("device health changed", "healthy", healthy, "devices", p.opts.Devices)
	p.healthy = healthy
	close(p.changed)
	p.changed = make(chan struct{})
}

// devices is the advertised list with the current health.
func (p *Plugin) devices() ([]*pluginapi.Device, chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	health := pluginapi.Unhealthy
	if p.healthy {
		health = pluginapi.Healthy
	}
	out := make([]*pluginapi.Device, p.opts.Count)
	for i := range out {
		out[i] = &pluginapi.Device{ID: "kvm-" + strconv.Itoa(i), Health: health}
	}
	return out, p.changed
}

// GetDevicePluginOptions implements pluginapi.DevicePluginServer.
func (p *Plugin) GetDevicePluginOptions(context.Context, *pluginapi.Empty) (*pluginapi.DevicePluginOptions, error) {
	return &pluginapi.DevicePluginOptions{}, nil
}

// ListAndWatch implements pluginapi.DevicePluginServer: the list now, and
// again whenever the health changes.
func (p *Plugin) ListAndWatch(_ *pluginapi.Empty, stream pluginapi.DevicePlugin_ListAndWatchServer) error {
	for {
		devs, changed := p.devices()
		if err := stream.Send(&pluginapi.ListAndWatchResponse{Devices: devs}); err != nil {
			return err
		}
		select {
		case <-stream.Context().Done():
			return nil
		case <-changed:
		}
	}
}

// Allocate implements pluginapi.DevicePluginServer: every container gets
// every device node, read-write, at its host path.
func (p *Plugin) Allocate(_ context.Context, req *pluginapi.AllocateRequest) (*pluginapi.AllocateResponse, error) {
	resp := &pluginapi.AllocateResponse{}
	for range req.GetContainerRequests() {
		specs := make([]*pluginapi.DeviceSpec, 0, len(p.opts.Devices))
		for _, dev := range p.opts.Devices {
			specs = append(specs, &pluginapi.DeviceSpec{ContainerPath: dev, HostPath: dev, Permissions: "rw"})
		}
		resp.ContainerResponses = append(resp.ContainerResponses, &pluginapi.ContainerAllocateResponse{Devices: specs})
	}
	return resp, nil
}
