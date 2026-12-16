# Attestation

The guest proves its integrity to vm-manager over the IMDS, twice per boot. `POST
/attest/challenge` with `{ak_pub}` answers `{credential_blob, encrypted_secret}`: a 32-byte
nonce, valid for 5 minutes and one use, sealed for that attestation key under the VM's
endorsement key (`TPM2_MakeCredential`); `POST /attest/quote` carries `{stage, nonce, ak_pub,
quote, signature, pcrs: {sha256: {...}}, event_log, userspace_log}`. The verifier
(`internal/attest`) judges every quote; nothing turns it off. It checks that the attestation
key is certified, the signature over the quote with it, the nonce, that the quoted PCR digest
matches the PCR values sent, and then the values:

| PCR | Compared against | Meaning |
|---|---|---|
| 11 | `policy.json` `pcr11[<phase path>]` | the exact UKI (kernel, initrd, command line) and its boot phase |
| 0, 2, 3, 4, 6, 7 | `policy.json` `golden.sha256` | firmware code, option ROMs, boot loader and UKI, Secure Boot policy |
| 12 | replay of `event_log` (systemd-boot's and systemd-stub's events) and then `userspace_log` (the initrd's `os-separator`), every event bound to what it claims: a command line's digest is that of its UTF-16 text; archives of credentials or configuration extensions from the ESP, add-ons and UKI profiles are rejected; the command lines must be exactly the one vm-manager passed through `io.systemd.stub.kernel-cmdline-extra` (`ignition.firstboot` on a boot that runs Ignition) or none | the kernel command line and the ESP: a loader entry's `options` (measured by systemd-boot even where Secure Boot makes the stub ignore them) or a credential added on the ESP fails the boot's attestation |
| 13 (initrd stage) | zero or the os-separator alone | nothing extended the initrd: an extension image added on the ESP fails the quote that releases user-data |
| 13 (ready stage) | computed from `policy.json` `sysexts` for the VM's Kubernetes and CNI versions, the os-separator alone for a VM without Kubernetes; never golden | the exact Kubernetes and CNI sysexts, or none |
| 15 (ready stage; required when `policy.json` has `"pcr15": "layer-certificates"`, which every image of this repository sets) | replay of `userspace_log`, every record bound to its word (sha256 of a `machine-id:`, `file-system:` or `layer-certificate:` word, anything else rejected); its `layer-certificate:<sha256>` words against the VM's `layer_certificates`, in order | the installation layer certificates the initrd enrolled, exactly those served |
| 1 | replay of `event_log`: the ACPI and SMBIOS tables QEMU builds from vm-manager's arguments and the SMBIOS structures systemd-boot and systemd-stub measure, which the guest cannot write, replayed; `BootOrder` and the `Boot####` options, each bound to its data, against the VM's first verified boot (`get_vm` `bootConfig`) | the firmware's boot configuration in the VM's variable store: an option root changes fails the next boot |
| 5 | replay of `event_log`: the GPT, bound to its event, holds the partitions of the image's installed disk and nothing else (the ESP, slots A and B of root, verity and verity signature, var: their types, labels, attributes and counts); systemd-boot's `loader.conf` against the VM's first verified boot; the separator and `ExitBootServices` | the partition table and the boot loader's configuration: a partition added, retyped, relabelled or given another attribute, or an edited `loader.conf`, fails the next boot |

Every attestation key is certified against the VM's own endorsement key (EK), the first
quote of the VM's first boot included. vm-manager reads the EK from the VM's vTPM itself
before the VM's first QEMU starts (`get_vm` shows it as `endorsementKey`), and the guest
recovers a challenge's nonce only with `TPM2_ActivateCredential` in the vTPM that holds that
EK, with the attestation key loaded: a quote by a key of another TPM, another VM's included,
or by a key the nonce was not sealed for is rejected. The certified key of the first verified
initrd quote is pinned per VM, kept in the VM's record so a restarted vm-manager pins it
again; a later quote from a different key is rejected. Only
a verified initrd quote releases `/user-data`, for every VM; the ready stage is what makes
the boot `ready`. `get_vm_attestation` shows both verdicts, the PCRs quoted and whether
user-data was released.

A boot that fails its attestation is killed, not powered down, and the VM is `failed`
with the reason in `lastError`: a rejected quote of either stage, on any boot (e.g.
`initrd attestation rejected: golden mismatch: pcr 0 expected ..., got ...`, also on the
console from `vm-agent-attest.service`), `READY=1` without a verified ready-stage quote of
the same boot (a boot that skipped the agent: a masked unit, a command line that turns it
off), and a boot without one by `--boot-timeout`. A rejected initrd quote ends the boot
before user-data is released. `start_vm` boots the VM again and judges that boot anew.

## Caveats

PCR 1 and 5 have no golden values, because EDK2 measures the ACPI and SMBIOS
tables (sized for the VM, carrying vm-manager's per-VM credential strings) and the boot
entry with the ESP's partition GUID into PCR 1, and PCR 5 holds the installed disk's GPT;
the verifier replays the firmware event log against them instead. The boot variables and
`loader.conf` are compared with what the VM's first verified boot measured: before it,
only vm-manager's installer wrote them. The ESP is writable for root on a node, so the verifier judges what
the boot took from it: the command line and the archives in PCR 12, an extension image in
PCR 13 at the initrd stage; with Secure Boot on, a loader entry's command line does not take
effect either. The integrity story rests on PCRs 0, 4, 7 (Secure Boot with the image's keys),
11, 12 and 13, and on the verity signature and `SHA256SUMS.gpg` for the content itself.

## Released golden values

The release pipeline records the golden values of every
release before it pushes and signs the guest image artifact (which `vm-manager image
pull`, the pod's init container, refuses without that signature): the `guest-image` job of
`.circleci/custom.yml` runs `hack/guest-image-golden.sh`, which boots the release's guest
image on the release's container image as a pod of the release does, with its
vm-manager, QEMU, swtpm and OVMF (the firmware PCRs measure its OVMF code and variable
store and its virtio-net option ROM): `vm-manager image golden` boots a reference VM of the
image, records the PCRs of its ready quote, and boots a fresh VM that must verify against
them. A pod of a release therefore verifies both quotes of its first VM, and a release
that moves the firmware ships the values of the new build.

## Golden values of a local build

Golden values come from that recording only. A local build's `policy.json` has none, and
the verifier rejects every quote of it: record them the same way, `vm-manager image golden
<image> --image-dir <dir>` on the host whose firmware the server boots, or
`hack/guest-image-golden.sh <vm-manager image> <image dir>` (`make guest-image-golden`)
for a container image. The reference boot is checked as every boot is but for the golden
comparison, gets no user-data, and runs in the command's own process: `serve` has no mode
that accepts a PCR without a golden value. A boot on other firmware is then refused;
`e2e/attestation_test.go` proves it with a distribution's OVMF build (`golden mismatch` on
PCR 0, the VM killed before user-data is released).

## What invalidates golden values

They belong to one image and one firmware build. A new
image changes PCR 4 (boot loader and UKI), and PCR 13 with its Kubernetes sysext; a new
firmware build changes PCR 0, which measures the firmware, and PCR 7 when its variable
store template changes. Every VM boots the OVMF of the Giant Swarm EDK2 line, a
reproducible build with SMM, Secure Boot and TPM 2.0 that the `Dockerfile` pins by tag and
digest ([firmware/README.md](../firmware/README.md)); the container image ships it under
`/usr/share/vm-manager/firmware`, and `make firmware` fetches the same files on a host. Its
PCR 0 is the same for every VM size and every boot of a VM. A new release of the line
arrives as a pull request and release note of its own (`update OVMF firmware to <version>,
re-record golden PCRs`), whose release records the values for it, and no other release
changes it. `get_host` reports the build VMs boot with (`firmware`: the SHA-256 of
`ovmfCode` and the line's release its `firmware.json` names) and `serve` logs it at start,
with a warning per image whose `golden_firmware` names another build. Values recorded under
another build fail every quote with `golden mismatch: pcr 0`, and the verdict says which
build they were recorded for and which one boots; when the build is the recorded one, it
says so, and the boot itself differs.

## Recording golden values again

In the pod the firmware changes only with a release of
vm-manager, whose guest image artifact carries the values for it. On a host install a
system update may replace the firmware package: run `vm-manager image golden <image>` there
again (as root next to a running server, with a `--vm-uid-base` apart from the server's)
and restart the server, which reads the policy at start.

Without a state claim the pod fetches the guest image at every start and forgets the
values recorded into it; a released artifact brings its own values back each time.
