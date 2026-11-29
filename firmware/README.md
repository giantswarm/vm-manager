# The VM firmware

Every VM boots the OVMF firmware of the Giant Swarm EDK2 line
([giantswarm/edk2](https://github.com/giantswarm/edk2), its `FORK.md`). Nothing
else is supported: no distribution package. The vm-manager container image
ships it under `/usr/share/vm-manager/firmware/`, which is where `serve` looks
by default (`--ovmf-code`, `--ovmf-vars`).

| File | What it is |
|---|---|
| `OVMF_CODE.fd` | The firmware code, read-only flash. PCR 0 measures it. |
| `OVMF_VARS.fd` | The variable store template, no keys enrolled. Each VM gets its own copy, with the image's certificate enrolled as PK, KEK and db (`internal/uefivars`). |
| `firmware.json` | The build's source: the line's release (`version`, e.g. `edk2-stable202611-gs.5`), the artifact reference with its digest, the source revision, the upstream EDK2 tag and the build's defines. `get_host` reports the release next to the code image's digest, and recorded golden values name it (`golden_firmware`). |

## The build

The line builds `OvmfPkg/OvmfPkgX64.dsc` for X64 with GCC, `RELEASE`, from an
EDK2 stable tag with the patches it carries, twice in independent jobs that
must agree byte for byte, and publishes each release as the OCI artifact
`gsoci.azurecr.io/giantswarm/edk2-ovmf:<tag>`, signed with its CircleCI
identity. Its defines:

- `SMM_REQUIRE`: the variable store lives in flash only System Management
  Mode writes (QEMU `-machine q35,smm=on` and secure pflash), so the guest
  cannot change the Secure Boot keys or any other authenticated variable.
- `SECURE_BOOT_ENABLE`: the firmware runs only boot loaders and UKIs signed by
  the key vm-manager enrolls, the guest image's certificate.
- `TPM2_ENABLE`: the firmware measures the boot into the VM's vTPM.
- `FD_SIZE_4MB`, and no HTTP boot or TLS: guests boot from their disk.

The line carries the fixes that make PCR 0 independent of the VM: OVMF runs the
PEI firmware volume in place from RAM and Tcg2Pei measures it into PCR 0, and
without them PlatformPei wrote into its own image first (the
MemoryTypeInformation defaults, refreshed from a UEFI variable that grows with
the CPU count, and the SMM relocation's CPU count and SMBASE values), so a VM's
PCR 0 depended on its size and changed across reboots. With them the measured
volume is the built one, and one golden value fits every VM.

## Fetching it

`fetch.sh` downloads the release the `Dockerfile` pins by tag and digest
(`EDK2_OVMF_IMAGE`): the manifest must hash to the digest and name the tag as
its version, each image must hash to the digest the manifest lists. It runs in
the Dockerfile's `firmware` stage; `make firmware` runs it on the host into
`firmware/build/`, for a vm-manager or the e2e tests there.

PCR 0 measures the firmware, so another release of the line invalidates every
recorded golden value. A release of vm-manager records the values for its own
guest image with its own container image (`hack/guest-image-golden.sh`).
Renovate proposes each release of the line, tag and digest, as its own pull
request (`renovate-custom.json5`).
