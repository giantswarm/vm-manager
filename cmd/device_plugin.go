package cmd

import (
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	pluginapi "k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1"

	"github.com/giantswarm/vm-manager/internal/deviceplugin"
)

func newDevicePluginCmd() *cobra.Command {
	opts := deviceplugin.Options{}
	cmd := &cobra.Command{
		Use:   "device-plugin",
		Short: "Hand /dev/kvm and /dev/vhost-vsock to unprivileged pods as a kubelet device plugin",
		Long: `Serve the kubelet device plugin API and advertise the extended resource ` + deviceplugin.ResourceName + `
while the device nodes exist on the host. A pod that requests it gets every device node
read-write at its host path, admitted by the device cgroup: what lets the vm-manager pod run
unprivileged. The chart runs it as a DaemonSet on the KVM nodes, with the kubelet's device
plugin directory and the device nodes mounted from the host.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			opts.Logger = slog.Default()
			return deviceplugin.New(opts).Run(ctx)
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.Dir, "dir", envOr("VM_MANAGER_DEVICE_PLUGIN_DIR", pluginapi.DevicePluginPath), "The kubelet's device plugin directory: its registration socket and the plugin's (VM_MANAGER_DEVICE_PLUGIN_DIR)")
	f.StringSliceVar(&opts.Devices, "device", deviceplugin.DefaultDevices, "Device nodes handed to each pod, at their host path")
	f.StringVar(&opts.HostRoot, "host-root", envOr("VM_MANAGER_DEVICE_PLUGIN_HOST_ROOT", "/"), "Where the host's device nodes are seen, to check they exist (VM_MANAGER_DEVICE_PLUGIN_HOST_ROOT)")
	f.IntVar(&opts.Count, "count", envInt("VM_MANAGER_DEVICE_PLUGIN_COUNT", deviceplugin.DefaultCount), "How many pods of the node may hold the devices at once (VM_MANAGER_DEVICE_PLUGIN_COUNT)")
	f.StringVar(&opts.Instance, "instance", envOr("VM_MANAGER_DEVICE_PLUGIN_INSTANCE", ""), "Names this plugin's socket, so a new plugin registers next to the old one during a rollout; the hostname (the pod's name) when empty (VM_MANAGER_DEVICE_PLUGIN_INSTANCE)")
	return cmd
}
