#!/usr/bin/env bash
# Record the golden PCR values of a guest image build for a vm-manager
# container image: the release pipeline (the guest-image job of
# .circleci/custom.yml) runs this between the build and `vm-manager image
# push`, so the published artifact carries the values a pod of the same
# release measures. A local build records its values the same way (make
# guest-image-golden).
#
#   hack/guest-image-golden.sh <vm-manager-image> [<image-dir>]
#
# <image-dir> is a `make -C images` output (default images/build); its
# policy.json gains golden.sha256 (PCRs 0, 2-4, 6 and 7) and
# golden_firmware, the build of the firmware they belong to.
#
# What a boot measures into those PCRs are files: the firmware code and
# variable store (PCRs 0 and 7), the virtio-net option ROM (PCR 2, QEMU's
# efi-virtio.rom), the boot loader and UKI of the guest image (PCR 4),
# separators (3, 6); PCR 13 is computed from policy.json. `vm-manager image
# golden` runs in a container of <vm-manager-image>, as a pod of it does: the
# image's own firmware, QEMU and swtpm boot a reference VM of the guest image,
# whose quotes are checked as every boot's are but for the golden comparison,
# the PCRs of its ready quote become the golden values, and a fresh VM must
# then verify against them. serve has no mode that accepts a PCR without a
# golden value. The firmware is vm-manager's own (firmware/README.md), booted
# with SMM and Secure Boot and the guest image's certificate enrolled as PK,
# KEK and db, so PCR 7 carries Secure Boot on and those keys.
#
# A reference boot that does not attest is tried again with a fresh VM, up
# to GOLDEN_ATTEMPTS times, each bounded by GOLDEN_INSTALL_TIMEOUT and
# GOLDEN_BOOT_TIMEOUT.
#
# The host needs docker, /dev/kvm, /dev/vhost-vsock (the vhost_vsock module)
# and no AppArmor profile confining swtpm (Ubuntu's usr.bin.swtpm also confines
# the image's /usr/bin/swtpm and refuses its sockets); vsock CIDs are
# host-global: never run this next to another vm-manager on the same host.
set -euo pipefail

image=${1:?usage: $0 <vm-manager-image> [<image-dir>]}
dir=$(cd "${2:-images/build}" && pwd)
policy="$dir/policy.json"
test -f "$policy" || { echo "no policy.json in $dir: run make -C images verify" >&2; exit 1; }
ref=$(jq -er '"\(.image_id)_\(.image_version)"' "$policy")
# The reference VMs' disks and state, on a volume: the container writes them
# as root.
volume="vm-manager-golden-$$"

cleanup() { docker volume rm -f "$volume" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# A registry reference is pulled, a local build (make docker-build) used as is.
docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null
echo "recording the golden PCR values of $ref with $(docker image inspect -f '{{index .RepoDigests 0}}' "$image" 2>/dev/null || echo "$image")" >&2
docker volume create "$volume" >/dev/null
docker run --rm --privileged \
  -v "$dir:/images" -v "$volume:/work" \
  "$image" image golden "$ref" \
  --image-dir=/images --work-dir=/work/golden --launcher=process \
  --attempts="${GOLDEN_ATTEMPTS:-3}" \
  --install-timeout="${GOLDEN_INSTALL_TIMEOUT:-150s}" --boot-timeout="${GOLDEN_BOOT_TIMEOUT:-150s}" >&2
jq '{golden, golden_firmware}' "$policy"
