# VM lifecycle

A VM needs a network: `create_network`, or the network named `default` that `serve`
creates at startup from `--network-subnet`. `create_vm` allocates a disk on the storage
provider, a vTPM, a lease (MAC and IP are fixed for the VM's life) and a vsock id, then
runs two boots:

| State | What happens |
|---|---|
| `creating` | resources allocated, nothing running yet |
| `installing` | **installer boot**: QEMU boots the image's UKI directly (`-kernel`) with the image attached read-only and the blank target disk; `vm-sysinstall.service` runs `systemd-sysinstall` onto the target and reboots; QEMU runs with `-no-reboot`, its exit ends the phase. About 12 s. |
| `booting` | **installed boot**: OVMF, systemd-boot, the UKI from the target's ESP. Every later boot (`start_vm`, `reboot_vm`, a reboot from inside the guest) is this phase, each a new QEMU process. |
| `attesting` | the guest fetched its first nonce |
| `ready` | the boot's ready-stage quote verified and the guest's service manager sent `READY=1` over vsock: 11 to 15 s after the installed boot starts for the bare image, longer when user-data runs `kubeadm`, which `READY=1` waits for |
| `running` | the boot attested but `READY=1` did not arrive within `--boot-timeout`; `lastError` says so, a late `READY=1` still moves it to `ready` |
| `stopping`, `stopped` | `stop_vm`: ACPI power-down, SIGTERM and SIGKILL after `--stop-timeout`; a guest that powers itself off also lands in `stopped`. The disk stays, `start_vm` boots it again. |
| `failed` | the installer exited non-zero or hit `--install-timeout` (the console tail is in `lastError`), the installed boot's process died, or vm-manager killed a boot that failed its attestation (a rejected quote, `READY=1` or `--boot-timeout` without a verified ready-stage quote; the reason is in `lastError`); `start_vm` boots an installed disk again, judged anew, `delete_vm` cleans up |
| `deleting` | `delete_vm`: stop if running, remove disk, vTPM state, lease, port forwards and record |

`wait_for` picks how long `create_vm` blocks: `none` returns at once and `get_vm` follows
the progress; `installed`, `attested` or `ready` block for that milestone, bounded by
`--install-timeout` (5 m) and `--boot-timeout` (4 m). Inside the guest, an installed boot
does the following in order:

1. **Firmware and boot loader.** vm-manager's own OVMF ([firmware/README.md](../firmware/README.md)), with SMM
   and the image's certificate enrolled as PK, KEK and db, runs only the signed
   systemd-boot and UKI; it measures
   itself, the option ROMs and the SMBIOS tables; systemd-boot and the UKI are measured
   into PCR 4, the UKI's sections and phase transitions into PCR 11, the command-line
   addition into PCR 12.
2. **Credentials.** vm-manager passes `firstboot.hostname`, `ssh.authorized_keys.root`,
   `system.machine_id` and `vmm.notify_socket` as SMBIOS type 11 credentials on every
   boot; the installer seals none onto the ESP. SMBIOS type 1 carries
   `manufacturer=GiantSwarm`, which the image's hwdb record keys the IMDS on.
3. **IMDS in the initrd.** `systemd-imds-early-network.service` brings up DHCP on the
   virtual network, `systemd-imds-import.service` turns `/hostname` and `/public-keys/0`
   into credentials.
4. **Persistent state.** The verity root is set up from `roothash=`; `persistent-etc.service`
   mounts the var partition, an overlay for `/etc` with its upper directory on var, and
   `/root` and `/opt` as bind mounts from var, before `initrd-root-fs.target`. The root
   stays the read-only erofs.
5. **Attestation, initrd stage.** `vm-agent attest --stage=initrd` posts a quote of PCRs
   0-7, 11 (phase path `enter-initrd`), 12 and 13 with both event logs. A verified quote releases
   `/user-data`; until then it answers 503.
6. **Ignition** (first installed boot only: vm-manager adds `ignition.firstboot` through the
   stub's `kernel-cmdline-extra` SMBIOS string) fetches `/user-data` and applies CAPI's
   files and units to `/sysroot`; files below `/etc`, `/var`, `/root` and `/opt` land on
   the var partition. A VM without user-data gets 204 and the stages finish with nothing
   to do.
7. **Switch root.** `systemd-firstboot` applies hostname and friends once (the overlay keeps
   them), sshd comes up with `systemd-ssh-generator`'s AF_VSOCK listener and the per-VM key
   `exec_vm` uses, networkd on the virtio NIC.
8. **Kubernetes and CNI sysexts.** `vm-kubernetes.service` reads `/kubernetes-version` and
   `/cni-version` from the IMDS, pulls `kubernetes_<kv>.raw` with `systemd-sysupdate
   --component=kubernetes` (2 s for the 206 MB, a no-op on later boots) and
   `cni_<cni>-<release>.raw` with `--component=cni`, merges both with `systemd-sysext
   refresh`, extends PCR 13 with each file's `SHA256SUMS` line, re-applies the extension's modules and sysctls and
   waits for containerd. A VM without a Kubernetes version skips it.
9. **User-data's units.** CAPI's kubeadm unit, ordered `After=vm-kubernetes.service`, runs
   `kubeadm init|join`.
10. **Attestation, ready stage.** `vm-agent attest --stage=ready` quotes PCRs 0-7, 11, 12, 13 and 15
    once the phase path is `enter-initrd:leave-initrd:sysinit:ready`; recorded for
    `get_vm_attestation`. A verified ready quote tells vm-manager that the boot is past
    Ignition: it drops the user-data from memory and from the state directory
    (`userDataConsumedAt` on the VM), and `/user-data` answers 410 for the rest of the VM's
    life, so nothing that runs on the node later, pods included, can read it.
11. **READY.** PID 1 sends `READY=1` over vsock when the boot transaction is complete, so
    with user-data `ready` means `kubeadm` succeeded; it consumes the user-data as well
    when no verified ready quote did. `vm-report-upload.timer` posts
    `systemd-report upload` to the IMDS every 15 s from then on.

Attestation and the user-data gate reset on every installed boot, so `start_vm` and
`reboot_vm` attest again (the user-data itself is gone after the first boot, which no
later boot needs: none of them runs Ignition), as does a reboot from inside the guest: QEMU runs with
`-no-reboot`, ends on it, and vm-manager starts the next boot as a new process, so that the
firmware starts from a variable store vm-manager wrote. A reboot to ready takes 11 s; what user-data and
firstboot wrote survives it, as do the machine ID and the ssh host key. vm-manager does not
reattach to QEMU across its own restarts: on shutdown every VM is stopped gracefully, on
startup such VMs are `stopped` with a note in `lastError`.
