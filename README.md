<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" alt="vm-manager" width="96" height="96">
  </picture>
</p>

<h1 align="center">vm-manager</h1>

<p align="center">
  Virtual machines that behave like cloud instances, on KVM hosts you own.
</p>

<p align="center">
  <a href="https://github.com/giantswarm/vm-manager/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/giantswarm/vm-manager?sort=semver"></a>
  <a href="https://dl.circleci.com/status-badge/redirect/gh/giantswarm/vm-manager/tree/main"><img alt="CircleCI" src="https://dl.circleci.com/status-badge/img/gh/giantswarm/vm-manager/tree/main.svg?style=shield"></a>
  <a href="https://github.com/giantswarm/vm-manager/actions/workflows/test.yml"><img alt="test" src="https://github.com/giantswarm/vm-manager/actions/workflows/test.yml/badge.svg"></a>
  <a href="https://github.com/giantswarm/vm-manager/actions/workflows/e2e.yml"><img alt="e2e" src="https://github.com/giantswarm/vm-manager/actions/workflows/e2e.yml/badge.svg"></a>
  <a href="https://github.com/giantswarm/vm-manager/actions/workflows/image.yml"><img alt="image" src="https://github.com/giantswarm/vm-manager/actions/workflows/image.yml/badge.svg"></a>
  <a href="https://github.com/giantswarm/vm-manager/actions/workflows/chart.yml"><img alt="chart" src="https://github.com/giantswarm/vm-manager/actions/workflows/chart.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/giantswarm/vm-manager"></a>
</p>

---

vm-manager turns a KVM host (a laptop, a bare-metal node, a CI runner, a Kubernetes node)
into a small cloud region. Every VM it creates boots an immutable, signed OS image and gets
an instance metadata service, a vTPM with measured boot and Kubernetes as a versioned
layer. It receives its bootstrap secrets only after a TPM quote proved that it booted
exactly that image. To Cluster API such a VM looks like an AWS or GCP instance, with no
hypervisor management plane in between.

It is the Giant Swarm Agent Platform's write surface for virtual machines, the sibling of
[agent-manager](https://github.com/giantswarm/agent-manager) (agents) and
[model-manager](https://github.com/giantswarm/model-manager) (models). One process serves
its API twice: as REST/JSON for the developer portal and scripts, and as MCP tools for
[muster](https://github.com/giantswarm/muster) and the agents behind it.

## What it does

- **VMs like cloud instances.** `create_vm` installs the image onto a fresh disk and boots
  it. The VM keeps its MAC and address for life, takes its hostname and CAPI's user-data
  from the metadata service at `169.254.169.254` (Ignition applies the user-data in the
  initrd), and reports `READY=1` over vsock once its boot, `kubeadm` included, is done.
  [VM lifecycle](docs/vm-lifecycle.md)
- **Attested before it gets secrets.** The guest quotes its vTPM twice per boot, with a key
  certified against the VM's own endorsement key. vm-manager replays the event logs and
  compares the PCRs with the image's golden values, which every release records and ships.
  Only a verified initrd quote releases the user-data, and a boot that fails either quote
  is killed. [Attestation](docs/attestation.md)
- **Only the image's code runs.** The firmware runs only the signed boot loader and UKI;
  the root is erofs under signed dm-verity. An IPE policy, locked for the boot, lets the
  kernel run code only from signed dm-verity volumes, so containers run from image layers
  signed the same way. [IPE](images/README.md#ipe), [layer signing](docs/layer-signing.md)
- **Kubernetes as a layer.** One base image serves many Kubernetes versions: the Kubernetes
  and CNI system extensions are pulled at boot with `systemd-sysupdate`, verified, and
  measured into PCR 13. [The image directory](docs/images.md)
- **Rootless networks.** Each network is a userspace switch with gateway, DHCP, DNS, NAT
  and the metadata service: no bridges, tap devices or `CAP_NET_ADMIN`, the same on a
  laptop and a CI runner. Every VM has its own switch port and sends only as its own
  lease. [Networking](docs/networking.md)
- **REST and MCP from one process.** REST under `/api/v1` with an
  [OpenAPI contract](api/openapi.yaml), and 20 MCP tools at `/mcp`, annotated as read-only,
  destructive or idempotent; through muster they are `x_vm-manager_<tool>`.
  [API](docs/api.md), [tools](docs/tools.md)
- **No anonymous access.** vm-manager is an OAuth 2.1 resource server in front of
  everything but the health probes. muster and the portal forward the person's id_token;
  other clients identify themselves with a client ID metadata document.
  [Identity](docs/identity.md)
- **Observable.** Prometheus metrics for every VM, from the host and from the guest's own
  `systemd-report` uploads (bounded per VM), and OpenTelemetry traces.
  [Metrics and traces](docs/observability.md)

## How it works

```mermaid
flowchart LR
    subgraph callers [Callers]
        Portal["Developer portal,<br/>scripts"]
        Agents["muster and agents"]
    end

    subgraph host [KVM host]
        subgraph vmm [vm-manager]
            API["REST /api/v1 · MCP /mcp<br/>OAuth 2.1"]
            Service["VM service<br/>state machine · state directory"]
            Net["Userspace networks<br/>DHCP · DNS · NAT"]
            IMDS["Metadata service 169.254.169.254<br/>user-data · attestation · sysupdate"]
        end
        subgraph vm [VM: QEMU, OVMF, swtpm]
            Guest["signed UKI · dm-verity root · IPE<br/>vm-agent · Ignition · kubelet"]
        end
    end

    Portal -->|REST| API
    Agents -->|MCP| API
    API --> Service
    Service -->|starts| Guest
    Guest <-->|virtio-net| Net
    Net --- IMDS
    Guest -.->|"READY=1 over vsock"| Service
```

A new VM boots twice:

1. **Installer boot.** QEMU boots the image's UKI directly, and `systemd-sysinstall`
   copies the signed partitions onto the VM's disk.
2. **Installed boot.** The firmware boots systemd-boot and the UKI from that disk. The
   initrd takes its identity from the metadata service, and `vm-agent` sends the first
   quote; once it verifies, Ignition applies the user-data.
3. **Kubernetes.** The Kubernetes and CNI sysexts the VM asked for are pulled, verified and
   merged, and CAPI's units run `kubeadm`.
4. **Ready.** A second quote covers the whole boot; vm-manager deletes the user-data for
   good, and the guest's service manager sends `READY=1`.

Every later boot is an installed boot, attested anew. The guest is built from systemd's
own primitives (sysinstall, firstboot, imdsd, sysext, sysupdate, measure, report) rather
than a cloud-init-style agent: the only Giant Swarm binary in it, `vm-agent`, quotes the
TPM. The decisions and their reasons are in [docs/design.md](docs/design.md).

## Getting started

### On the Agent Platform

vm-manager runs as a pod of a KVM node. The
[agent-platform](https://github.com/giantswarm/agent-platform) meta chart installs it as
`components.vm-manager`, off by default, since not every node has KVM. The
[chart](helm/vm-manager) runs it unprivileged: `/dev/kvm` and `/dev/vhost-vsock` come from
vm-manager's own kubelet device plugin, QEMU and swtpm of each VM run as a user of their
own, and the pod fetches its release's guest image at start, verifying the signature
first. Every release publishes three artifacts:

| Artifact | Reference |
|---|---|
| Container image | `gsoci.azurecr.io/giantswarm/vm-manager:<version>` |
| Helm chart | `oci://gsoci.azurecr.io/charts/giantswarm/vm-manager:<version>` |
| Guest image | `gsoci.azurecr.io/giantswarm/vm-manager-guest-image:<version>` |

What the chart renders and why: [docs/install.md](docs/install.md#on-kubernetes-the-chart).

### On a host

vm-manager needs KVM, vsock, QEMU, swtpm, its own OVMF build and a guest image with
recorded golden values; [docs/install.md](docs/install.md) installs all of it as a system
service. The server itself:

```sh
make build
./vm-manager serve --listen 0.0.0.0:8080 --oauth-base-url https://vmm.example \
  --dex-issuer-url https://dex.example/dex --dex-client-id ... --dex-client-secret ... \
  --oauth-trusted-audiences agent-platform
```

With an id_token of that identity provider for a trusted audience in `$T`
(`T="Authorization: Bearer <id_token>"`), a VM is one call:

```sh
curl -s -H "$T" -X POST localhost:8080/api/v1/vms -d '{"name":"node-1","wait_for":"ready"}' | jq '{id, state, ip}'
```

Every flag of `serve` and every other command: [docs/configuration.md](docs/configuration.md).

## Documentation

| Document | What it covers |
|---|---|
| [Installing](docs/install.md) | host packages, the systemd unit, images and golden values, the first VM, the chart |
| [Configuration](docs/configuration.md) | `serve`'s flags, the state directory, restarts, the commands |
| [API](docs/api.md), [tools](docs/tools.md) | REST endpoints and MCP tools, errors; every tool's description and schema |
| [VM lifecycle](docs/vm-lifecycle.md) | states, `wait_for`, what a boot does step by step |
| [Attestation](docs/attestation.md) | the quotes, what each PCR is compared against, golden values |
| [The image directory](docs/images.md) | what `--image-dir` holds, the catalog, the keys |
| [Building the guest image](images/README.md) | the mkosi project: content, IPE, containerd, CNI, verification |
| [Firmware](firmware/README.md) | the OVMF build every VM boots |
| [Layer signing](docs/layer-signing.md) | signing container image layers for nodes that run only signed code |
| [Networking](docs/networking.md) | userspace networks, port security, the metadata service, port forwards |
| [Identity](docs/identity.md), [client registration](docs/oauth-client-registration.md) | tokens, trusted audiences, client ID metadata documents |
| [Metrics and traces](docs/observability.md), [guest metrics](docs/guest-metrics.md) | host and guest metrics, their limits, traces |
| [Reference cluster](docs/reference-cluster.md) | the cluster that templates for these nodes follow |
| [Design](docs/design.md) | the decisions and their reasons |
| [Development](docs/development.md) | building, unit and KVM end-to-end tests, CI, the agentlab |

## Status

vm-manager releases from every merge to `main` ([releases](https://github.com/giantswarm/vm-manager/releases)),
and the agent-platform meta chart ships it as an optional component. The end-to-end suite
boots real VMs on KVM for every pull request, and its full run, a Kubernetes cluster of
these nodes included, runs nightly. One vm-manager serves one host; nothing schedules VMs
across hosts. Callers are authenticated but not yet authorized per VM: every caller with a
trusted token may act on every VM. Open work is in the
[issues](https://github.com/giantswarm/vm-manager/issues).

## Development

`make build`, `make test` and `make lint` need no KVM; `make -C images` builds the guest
image, and `make e2e` boots it on the host's KVM. [docs/development.md](docs/development.md)
has the rest, [AGENTS.md](AGENTS.md) the rules for coding agents.

## License

Apache 2.0, see [LICENSE](LICENSE).
