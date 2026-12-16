# Configuration

`vm-manager serve` is the server. It does not start without an identity provider
([identity.md](identity.md)); a run against a Dex:

```sh
make build
./vm-manager serve --listen 0.0.0.0:8080 --oauth-base-url https://vmm.example \
  --dex-issuer-url https://dex.example/dex --dex-client-id ... --dex-client-secret ... \
  --oauth-trusted-audiences agent-platform
```

## Flags

Every flag has an environment fallback named in `vm-manager serve --help`; flags win.

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--listen` | `VM_MANAGER_LISTEN` | `127.0.0.1:8080` | listen address |
| `--mcp-path` | `VM_MANAGER_MCP_PATH` | `/mcp` | MCP endpoint path |
| `--state-dir` | `VM_MANAGER_STATE_DIR` | `$XDG_STATE_HOME/vm-manager`, else `~/.local/state/vm-manager`, else `/var/lib/vm-manager` | VM records, consoles, vTPM state, sockets; keep it short (unix socket paths) |
| `--image-dir` | `VM_MANAGER_IMAGE_DIR` | `<state-dir>/images` | the image directory of [images.md](images.md) |
| `--network-subnet` | `VM_MANAGER_NETWORK_SUBNET` | `192.168.127.0/24` | CIDR of the default network, created at startup when missing |
| `--default-network` | `VM_MANAGER_DEFAULT_NETWORK` | `default` | its name; `create_vm` attaches to it unless told otherwise, and refuses `user_data` on it: every caller's VMs share it, so a bootstrapped node goes on a network of its cluster's own |
| `--install-timeout` | `VM_MANAGER_INSTALL_TIMEOUT` | `5m` | installer boot ceiling, then `failed` |
| `--boot-timeout` | `VM_MANAGER_BOOT_TIMEOUT` | `4m` | ceiling of an installed boot: without a verified ready-stage quote by then it is killed and the VM `failed`, attested without `READY=1` it is `running`; raise it when user-data runs `kubeadm init` with image pulls |
| `--stop-timeout` | `VM_MANAGER_STOP_TIMEOUT` | `30s` | graceful power-down before SIGKILL, also on shutdown |
| `--ovmf-code`, `--ovmf-vars` | `VM_MANAGER_OVMF_CODE`, `VM_MANAGER_OVMF_VARS` | `/usr/share/vm-manager/firmware/OVMF_CODE.fd`, `OVMF_VARS.fd` | code image and variable store template (copied per VM) of vm-manager's own firmware (`firmware/README.md`; `make firmware` fetches it into `firmware/build`). Every VM boots it with SMM and Secure Boot, the image certificate enrolled as PK, KEK and db |
| `--notify-port` | `VM_MANAGER_NOTIFY_PORT` | `0` (kernel picks) | vsock port for the guests' `READY=1` |
| `--metrics-enabled`, `--metrics-guest-series-limit`, `--metrics-token-file` | `VM_MANAGER_METRICS_ENABLED`, `VM_MANAGER_METRICS_GUEST_SERIES_LIMIT`, `VM_MANAGER_METRICS_TOKEN_FILE` | `true`, `1000` (also the maximum), — | see [Metrics](observability.md#metrics) |
| `--oauth-base-url`, `--oauth-provider`, `--oauth-trusted-audiences`, `--sso-allow-private-ip-jwks-hosts` | `VM_MANAGER_OAUTH_BASE_URL`, `VM_MANAGER_OAUTH_PROVIDER`, `OAUTH_TRUSTED_AUDIENCES`, `SSO_ALLOW_PRIVATE_IP_JWKS_HOSTS` | required, `dex`, —, — | see [identity.md](identity.md) |
| `--dex-issuer-url`, `--dex-client-id`, `--dex-client-secret`, `--dex-ca-file` | `DEX_ISSUER_URL`, `DEX_CLIENT_ID`, `DEX_CLIENT_SECRET`, `DEX_CA_FILE` | — | the Dex provider; the first three are required with it |
| `--google-client-id`, `--google-client-secret` | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | — | the Google provider |
| `--vm-uid-base` | `VM_MANAGER_VM_UID_BASE` | `1879048192` | first of the user ids the QEMU and swtpm of each VM run as when vm-manager runs as root, one per VM; the next 2^24 ids above that range are the networks' groups; two vm-managers on one host need different bases |
| `--launcher` | `VM_MANAGER_LAUNCHER` | `auto` | `systemd` (transient services under the user or system manager), `process` (plain children), or `auto` |
| `--detach-vms-on-exit` | `VM_MANAGER_DETACH_VMS_ON_EXIT` | `true` | with the systemd launcher, leave VMs running on shutdown and reattach on the next start |


## VMs and restarts

VMs survive vm-manager restarts. QEMU and swtpm run as transient systemd
services (`vm-manager-<id>-qemu`, `vm-manager-<id>-swtpm`, grouped in
`vm-manager.slice`) under the user's service manager when vm-manager is
unprivileged and under the system manager when it is root; on shutdown the
VMs are left running (`--detach-vms-on-exit`, default on) and the next
`serve` on the same `--state-dir` reattaches to them, exit status included.
The state dir is the contract: `vms/<id>/vm.json` names the units and PIDs,
and the sockets, console and logs below it are where the running processes
expect them, so do not move it while VMs run. vm-manager's own systemd unit
needs no cgroup delegation; without a reachable service manager (`--launcher
process`, or no `$XDG_RUNTIME_DIR/systemd` for an unprivileged run) the VMs
are plain child processes and end with vm-manager, which logs a warning.

## The state directory

The state directory holds `lock` (an `flock(2)`: a second vm-manager on it fails fast),
`notify-port` (the vsock port the guests send `READY=1` to, kept across restarts), `networks.json`, `networks/<name>/<n>.sock` (a VM's port, `n` the host number of its address), one `vms/<id>/`
per VM (`vm.json`, `console.log`, `user-data`, `ssh_key` and the pinned `ssh_host_key`,
`ovmf_vars.fd`, `tpm/`, `swtpm.log`, `run/qmp.sock`, `report.json`), `volumes/` when no systemd storage
provider is present, and by default `images/`. Startup order: storage detection (the
`fs` provider's socket under `/run/systemd/io.systemd.StorageProvider/`, else files),
networks restored with their leases, the vsock notify listener, the image catalog, the
VM records (a VM whose processes still run is reattached, any other that was running
becomes `stopped` with a note), then the default network.

## Host prerequisites

What `create_vm` needs on the host: KVM (`/dev/kvm`), `vhost_vsock` (`/dev/vhost-vsock`),
`qemu-system-x86_64`, `swtpm` and an OVMF build. systemd (the transient units VMs
survive restarts in) and systemd 261's storage provider (provider volumes instead of
files) are capabilities the report names but does not require: without them VMs are
child processes and volumes plain files — the shape of vm-manager in a pod. No root on a
host: the daemon needs group access to the two devices and nothing else.
`GET /api/v1/host` reports `ready` and `missing` so a client can show what to install;
[install.md](install.md) lists the packages.

## Commands

| Command | What it does |
|---|---|
| `vm-manager serve` | the REST and MCP server, configured above |
| `vm-manager image golden` | records an image's golden PCR values from a reference boot ([attestation.md](attestation.md)) |
| `vm-manager image pull`, `image push` | fetch a published guest image artifact into the image directory, verifying its signature first; publish the image directory as one |
| `vm-manager image keygen`, `image trust` | make the build key that signs local guest image builds; print whose guest image signatures this binary accepts ([design.md](design.md)) |
| `vm-manager image enroll` | write an image's signing certificate into an OVMF variable store as its Secure Boot keys |
| `vm-manager layers sign`, `layers verify` | sign the layers of a container image for IPE nodes, and check them as a node does ([layer-signing.md](layer-signing.md)) |
| `vm-manager device-plugin` | the kubelet device plugin the chart runs as a DaemonSet ([install.md](install.md#on-kubernetes-the-chart)) |
| `vm-manager version` | the build's version, commit and time |

Installing it as a system service or as a pod: [install.md](install.md).
