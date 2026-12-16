# The image directory

[`images/`](../images/README.md) is a mkosi 27 project that builds, unprivileged, the base
image and the Kubernetes and CNI sysexts. Everything vm-manager needs from a build is one directory,
the contract of `--image-dir`:

| Path | Content |
|---|---|
| `giantswarm-vm-base_<v>.efi` | the UKI: kernel, initrd (systemd-networkd, systemd-imdsd, `vm-agent`, Ignition), command line with `roothash=`, `.pcrsig` / `.pcrpkey` for PCR 11 |
| `giantswarm-vm-base_<v>.raw` | the disk image: ESP with systemd-boot and the UKI, erofs root, verity hash and signature partitions |
| `policy.json` | `pcr11` per phase path (computed with `systemd-measure calculate` by `make -C images verify`), `sysexts` (the sha256 of every Kubernetes and CNI sysext, from which PCR 13 is computed), `golden.sha256` for PCRs 0, 2-4, 6, 7 and `golden_firmware` (the firmware build they belong to) once `vm-manager image golden` ran; a released guest image artifact carries them |
| `sysupdate/base/` | the A/B OS update artifacts the image's `/usr/lib/sysupdate.d/` transfers name, with `SHA256SUMS` and `SHA256SUMS.gpg` |
| `sysupdate/kubernetes/` | `kubernetes_<kv>.raw` per Kubernetes version, `SHA256SUMS`, `SHA256SUMS.gpg` |
| `sysupdate/cni/` | `cni_<cni>-<release>.raw` per CNI release, `SHA256SUMS`, `SHA256SUMS.gpg` |

The catalog (`internal/images`) pairs `.efi` and `.raw` by stem, reads the Kubernetes
versions and CNI releases from the `SHA256SUMS` of `sysupdate/kubernetes/` and `sysupdate/cni/`, and serves the `sysupdate/` trees to the
guests at `http://169.254.169.254/giantswarm/v1/sysupdate/<component>/`, unfiltered: the
manifests are signed at build time, so the guest selects its version explicitly from
`/kubernetes-version` and `/cni-version` rather than trusting a per-VM listing. `list_images` is what the
catalog found; `create_vm` defaults to the newest version of the newest image and to the
newest Kubernetes version it offers.

Inside the image (`images/mkosi.images/base`): the hwdb record that maps SMBIOS vendor
`GiantSwarm` to the IMDS URL and key names (generated from the Go key table,
`internal/imds`), `repart.sysinstall.d` with the target layout (ESP, root A / verity A /
signature A copied bit for bit, empty B slots for A/B updates, var for the rest of the
disk), the credential-gated `vm-sysinstall.service`, the sysupdate transfers for the OS
and the Kubernetes component, `vm-kubernetes.service`, both `vm-agent-attest.service`
units, the report timer, and the exitrd that lets `systemd-shutdown` unmount var cleanly
under the `/etc` and `/usr` overlays. The Kubernetes sysext
(`images/mkosi.images/kubernetes`) is an erofs `/usr` delta with kubeadm, kubelet, kubectl,
containerd, runc, crictl and the CNI plugins, signed with the verity certificate the base
trusts, its units started through `Upholds=` on `multi-user.target` because a layer merged
during boot cannot be enabled by presets. A CNI's plugins come from a CNI sysext
(`cni_<cni>-<release>.raw`, chosen per VM with `cni_version`, default the newest Cilium
release): containerd's `bin_dirs` is `/usr/lib/cni` alone, and the copy a CNI DaemonSet
still makes into `/opt/cni/bin` is ignored.

Keys are generated per build (`make -C images keys`, git-ignored `images/keys/`): the
verity certificate, the PCR signing key for the UKI, and the PGP key behind `SHA256SUMS`,
whose public half ships in the image as `/etc/systemd/import-pubring.pgp`. vm-manager only
serves signed artifacts and never holds a private key. PCR 11 values are reproducible from
the UKI; PCR 13 from the sysext's `SHA256SUMS` line; the firmware PCRs are recorded once
per image and firmware build by a reference boot ([attestation.md](attestation.md#released-golden-values)).

Container images for these guests carry a dm-verity signature per layer, since IPE lets
the guest run code only from signed dm-verity devices: `vm-manager layers sign` signs an
image's layers in its registry and `vm-manager layers verify` checks them as a node does
([layer-signing.md](layer-signing.md)).
