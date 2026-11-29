# vm-manager as a platform pod: the binary next to the runtime a KVM node
# needs — QEMU and swtpm from Ubuntu 26.04 LTS, the lineage the e2e tests run
# on (Debian trixie's swtpm is 0.7.1), and the OVMF firmware of the Giant
# Swarm EDK2 line the stage below fetches. The image is x86-64 only (qemu-system-x86_64,
# the x64 OVMF), like the guests it boots.
#
# The Go binary is built by CircleCI (architect/go-build) and attached to the
# build context as vm-manager-<os>-<arch>; this image only assembles the
# runtime. Local build: `make docker-build` (TAG=vm-manager:dev) produces the
# binary first.

# The firmware every VM boots with: OVMF of the Giant Swarm EDK2 line, a
# reproducible SMM, Secure Boot and TPM 2.0 build published as an OCI
# artifact, pinned by tag and digest and checked against both
# (firmware/README.md). PCR 0 measures it, so another build invalidates every
# recorded golden value (README.md, Attestation). Renovate proposes each new
# release of the line with its digest as its own pull request.
FROM ubuntu:26.04 AS firmware
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl jq ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# renovate: datasource=docker depName=gsoci.azurecr.io/giantswarm/edk2-ovmf
ARG EDK2_OVMF_IMAGE=gsoci.azurecr.io/giantswarm/edk2-ovmf:edk2-stable202611-gs.5@sha256:22ca05b34bf0622b6bffe3557eebf5d04cb4ac2200212a5c3638f94771af0db6
COPY firmware/fetch.sh /firmware/fetch.sh
RUN /firmware/fetch.sh "$EDK2_OVMF_IMAGE" /out

# `make firmware` exports this stage: the firmware files alone.
FROM scratch AS firmware-files
COPY --from=firmware /out/ /

FROM ubuntu:26.04
# qemu-system-x86: qemu-system-x86_64 10.2; swtpm 0.10 (the vTPM, one per VM);
# openssh-client: exec_vm; ca-certificates: the identity provider's and the
# registry's TLS; erofs-utils: mkfs.erofs for `vm-manager layers sign`, which
# release pipelines and customers run from this image (docs/layer-signing.md). No systemd: the pod has no service manager, VMs are plain
# child processes (--launcher process) and volumes plain files.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      qemu-system-x86 swtpm \
      openssh-client ca-certificates erofs-utils \
 && rm -rf /var/lib/apt/lists/*
COPY --from=firmware /out/ /usr/share/vm-manager/firmware/
ARG TARGETOS
ARG TARGETARCH
COPY vm-manager-${TARGETOS}-${TARGETARCH} /usr/local/bin/vm-manager
# Root, on purpose: vm-manager starts the QEMU and swtpm of each VM as a user
# of their own, without capabilities (--vm-uid-base); the pod is otherwise
# unprivileged (the chart says how) and the state directory is its own
# volume. The same image runs `vm-manager device-plugin`, the chart's
# DaemonSet that hands the pod /dev/kvm and /dev/vhost-vsock.
ENTRYPOINT ["/usr/local/bin/vm-manager"]
CMD ["serve"]
