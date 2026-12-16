# The API

The same operations are exposed twice from one process:

- **REST/JSON** under `/api/v1` for the portal backend and scripts. Contract in
  [`api/openapi.yaml`](../api/openapi.yaml), also served at `/api/v1/openapi.yaml`.
- **MCP** (streamable HTTP, `/mcp`) for muster and agents: tools `get_info`, `get_host`,
  `list_images`, `get_image`, `list_networks`, `get_network`, `list_vms`, `get_vm`,
  `get_vm_console`, `get_vm_metrics`, `get_vm_attestation`, `create_network`,
  `delete_network`, `create_vm`, `start_vm`, `stop_vm`, `reboot_vm`, `delete_vm`,
  `exec_vm`, `forward_port` (through muster: `x_vm-manager_<tool>`). Every description
  says what to call first; the read-only, destructive, idempotent and open-world
  annotations, set on every tool, say whether it writes; and the server's instructions
  tell a model the call order (`get_host` first, then images and a network, then
  `create_vm`). The server's icon (`serverInfo.icons`) is the vm-manager logo, a light and a
  dark variant, which muster shows for the server.

Both surfaces call the same service and return the same JSON. Every request but the
probes needs a bearer token ([identity.md](identity.md)).

## Operations

| Operation | REST | MCP tool | Writes |
|---|---|---|---|
| This server's build (release version, commit, build time) and the names of its tools | — | `get_info` | no |
| Host capabilities: kernel, CPUs, memory, `/dev/kvm`, `/dev/vhost-vsock`, qemu / swtpm / systemd versions, OVMF image and its build, storage providers, `ready` + `missing` | `GET /api/v1/host` | `get_host` | no |
| List the bootable images (id, version, UKI, disk, Kubernetes sysext versions, PCR policy) | `GET /api/v1/images` | `list_images` | no |
| Describe one image (`<id>_<version>` or bare id = newest) | `GET /api/v1/images/{ref}` | `get_image` | no |
| List the virtual networks with gateway and leases | `GET /api/v1/networks` | `list_networks` | no |
| Describe one network | `GET /api/v1/networks/{name}` | `get_network` | no |
| List every VM record, oldest first | `GET /api/v1/vms` | `list_vms` | no |
| Fetch one VM: state, IP, attestation, last error | `GET /api/v1/vms/{id}` | `get_vm` | no |
| Tail of the serial console (`lines`, default 100) | `GET /api/v1/vms/{id}/console?lines=` | `get_vm_console` | no |
| Per-VM metrics: `host` (state, attestation, QEMU `cpu_seconds` and `memory_rss_bytes`, `disk_bytes`, `install_seconds`, `boot_to_ready_seconds`, the network's byte counters) and `guest` (summary of the last `systemd-report` upload, `null` until one arrived) | `GET /api/v1/vms/{id}/metrics` | `get_vm_metrics` | no |
| The guest's last `systemd-report` upload in full (REST only: too large for a tool result) | `GET /api/v1/vms/{id}/report` | — | no |
| The current boot's attestation verdicts | `GET /api/v1/vms/{id}/attestation` | `get_vm_attestation` | no |
| Create a network (`name`, `cidr`, `dns_search_domain`); IMDS always on | `POST /api/v1/networks` | `create_network` | yes |
| Delete a network; `conflict` while a VM is attached | `DELETE /api/v1/networks/{name}` | `delete_network` | yes, destructive |
| Create a VM (`name`, `image`, `kubernetes_version`, `cni_version`, `cpus` 2, `memory_mib` 2048, `disk_gib` 20, `network` default, `user_data` (not on the default network), `hostname`, `metadata`, `layer_certificates`, `wait_for` ready) | `POST /api/v1/vms` | `create_vm` | yes |
| Boot a stopped or failed VM from its disk | `POST /api/v1/vms/{id}/start` | `start_vm` | yes |
| Power a VM down (ACPI, then SIGTERM/SIGKILL after `--stop-timeout`) | `POST /api/v1/vms/{id}/stop` | `stop_vm` | yes |
| Stop, then start | `POST /api/v1/vms/{id}/reboot` | `reboot_vm` | yes |
| Stop if running, remove disk, vTPM state, lease, forwards and record | `DELETE /api/v1/vms/{id}` | `delete_vm` | yes, destructive |
| Run a command as root in the guest over ssh on its vsock (`command` array; non-zero exit is a result) | `POST /api/v1/vms/{id}/exec` | `exec_vm` | yes, destructive |
| Expose a guest TCP port on a host loopback address (`port`) | `POST /api/v1/vms/{id}/forward` | `forward_port` | yes |
| Prometheus exposition (a token, see [Metrics](observability.md#metrics)); health, without a token | `GET /metrics`; `GET /healthz`, `GET /readyz` | — | no |

Request bodies use the tool argument names (snake_case); resources come back as the
service records them (camelCase). Errors are `{"error":{"code","message"}}` with a stable
code, and MCP tool errors carry the same code: `not_found`, `invalid_request`, `conflict`,
`unsupported`, `timeout` (504: a `wait_for` milestone was not reached; the VM keeps
running), `vm_failed` (the VM failed before the milestone; `lastError` and the console say
why), `internal_error`.

[tools.md](tools.md) lists every MCP tool's description and input schema as a model
reads them (`make tools-doc` regenerates it).
