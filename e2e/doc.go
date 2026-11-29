// Package e2e holds the T3 boot end-to-end tests of docs/design.md "Testing
// strategy": real QEMU on KVM, swtpm, OVMF and the mkosi image from images/.
// TestInstallBoot and TestInstallBootSystemdBoot (the installer booted
// through systemd-boot instead of -kernel) drive them through
// internal/runtime/qemu and internal/tpm with user networking; the others (TestNetworkIMDS, TestIgnition,
// TestPersistentEtc, TestKubernetesSysext, TestAttestation) build and start
// vm-manager serve and drive it through its MCP endpoint, so the guest gets a
// virtual network with the IMDS; TestAttestation runs three servers in turn
// (learn, golden, tampered firmware) against a private copy of the image
// directory's policy.json.
//
// The tests are behind the e2e build tag so that go test ./... and go vet ./...
// stay fast and hermetic:
//
//	make e2e                         # go test -tags e2e -count=1 -timeout 45m -v ./e2e/...
//	VM_MANAGER_E2E_IMAGE_DIR=... make e2e
//
// They need /dev/kvm and /dev/vhost-vsock, qemu-system-x86_64, swtpm,
// vm-manager's own firmware (`make firmware` fetches it into firmware/build,
// or set $VM_MANAGER_E2E_FIRMWARE_DIR), sfdisk, and the image artifacts built by
// `make -C images keys base` (giantswarm-vm-base_<v>.efi and .raw in
// images/build, or in $VM_MANAGER_E2E_IMAGE_DIR). ssh into the guest is
// dialed over AF_VSOCK from Go, so no ssh client or systemd-ssh-proxy is
// needed on the host. A host without them skips with a message saying what
// is missing. .github/workflows/e2e.yml runs them on a hosted ubuntu-26.04
// runner (KVM and vhost_vsock enabled there), see docs/development.md "CI".
//
// On failure the per-test state directory (serial consoles, TPM state, target
// disk) is kept and its path printed; VM_MANAGER_E2E_KEEP=1 keeps it always.
// The tests that drive QEMU directly also keep each boot's guest journal there
// (<phase>-journal.log, see GuestJournal).
package e2e
