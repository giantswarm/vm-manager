# vm-manager as a platform pod: the binary next to the runtime a KVM node
# needs — QEMU, swtpm and OVMF from Ubuntu 26.04 LTS, the lineage the e2e tests
# run on (Debian trixie's swtpm is 0.7.1). The image is x86-64 only (qemu-system-x86_64,
# the x64 OVMF), like the guests it boots.
#
# The Go binary is built by CircleCI (architect/go-build) and attached to the
# build context as vm-manager-<os>-<arch>; this image only assembles the
# runtime. Local build: `make docker-build` (TAG=vm-manager:dev) produces the
# binary first.
# vhost-device-vsock, each VM's vsock backend, is not packaged for Ubuntu
# 26.04: it is built from its crate with the crate's own lock file.
FROM ubuntu:26.04 AS vsock-build
# renovate: datasource=crate depName=vhost-device-vsock
ARG VHOST_DEVICE_VSOCK_VERSION=0.3.0
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends cargo rustc gcc libc6-dev ca-certificates \
 && cargo install vhost-device-vsock --version "${VHOST_DEVICE_VSOCK_VERSION}" --locked --root /opt/vsock

FROM ubuntu:26.04
COPY --from=vsock-build /opt/vsock/bin/vhost-device-vsock /usr/local/bin/
# The firmware VMs boot with is pinned: PCR 0 measures it, so another build
# invalidates every recorded golden value (README.md, Attestation). ovmf-generic
# owns /usr/share/OVMF/OVMF_CODE_4M.fd and OVMF_VARS_4M.fd; the ovmf
# metapackage depends on it without a version and would not pin anything.
# Renovate proposes each new build of the archive's updates pocket as its own
# pull request; once the archive supersedes the pinned build, apt no longer
# finds it and the image build fails until that pull request merges.
# renovate: suite=resolute-updates depName=ovmf-generic
ARG OVMF_GENERIC_VERSION=2025.11-3ubuntu7.4
# qemu-system-x86: qemu-system-x86_64 10.2; swtpm 0.10 (the vTPM, one per VM);
# ovmf-generic: the firmware, a location the firmware probe knows;
# openssh-client: exec_vm; ca-certificates: the identity provider's and the
# registry's TLS; erofs-utils: mkfs.erofs for `vm-manager layers sign`, which
# release pipelines and customers run from this image (docs/layer-signing.md). No systemd: the pod has no service manager, VMs are plain
# child processes (--launcher process) and volumes plain files.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      qemu-system-x86 swtpm "ovmf-generic=${OVMF_GENERIC_VERSION}" \
      openssh-client ca-certificates erofs-utils \
 && rm -rf /var/lib/apt/lists/*
ARG TARGETOS
ARG TARGETARCH
COPY vm-manager-${TARGETOS}-${TARGETARCH} /usr/local/bin/vm-manager
# Root, on purpose: vm-manager starts the QEMU, swtpm and vsock backend of each VM as a user
# of their own, without capabilities (--vm-uid-base); the pod is otherwise
# unprivileged (the chart says how) and the state directory is its own
# volume. The same image runs `vm-manager device-plugin`, the chart's
# DaemonSet that hands the pod /dev/kvm.
ENTRYPOINT ["/usr/local/bin/vm-manager"]
CMD ["serve"]
