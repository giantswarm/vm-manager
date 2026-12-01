//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/attest"
	"github.com/giantswarm/vm-manager/internal/layercert/layercerttest"
	"github.com/giantswarm/vm-manager/internal/vm"
)

// The test's network and VMs; the CIDR stays clear of the other tests'.
const (
	attestNetwork   = "e2e-attest"
	attestCIDR      = "192.168.143.0/24"
	attestUnknownVM = "attest-unknown-e2e"
	attestGoldenVM  = "attest-golden-e2e"
	attestTamperVM  = "attest-tamper-e2e"
	attestLayerVM   = "attest-layers-e2e"
	// attestUnit is the agent's unit in the initrd and in the system.
	attestUnit = "vm-agent-attest.service"
	// policyFile is the image policy the server reads next to the artifacts.
	policyFile = "policy.json"
)

// tamperedOVMFCandidates are a distribution's Secure Boot builds of OVMF
// (Arch edk2-ovmf, Ubuntu/Debian ovmf), the test's stand-in for firmware
// that is not vm-manager's: built with SMM and from the same variable store
// format, so the VM boots, but a different firmware volume, hence a
// different PCR 0 than the golden values recorded with vm-manager's build.
// The tamper case of the design.
var tamperedOVMFCandidates = []string{
	"/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd",
	"/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
}

// findTamperedOVMF returns the first installed candidate, or the error of
// the last stat when the host has none.
func findTamperedOVMF() (string, error) {
	var err error
	for _, p := range tamperedOVMFCandidates {
		if _, err = os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", err
}

// Ceilings. The VMs are created in turn, each through the installer boot;
// the refused ones only have to reach their initrd quote.
const (
	attestTestTimeout = 35 * time.Minute
	refusedWithin     = 3 * time.Minute
)

// goldenMismatch is the verifier's rejection for a golden firmware PCR
// (internal/attest); the tampered firmware must show up in one of them.
var goldenMismatch = regexp.MustCompile(`golden mismatch: .*\bpcr [02-47] expected [0-9a-f]{64}, got [0-9a-f]{64}`)

// TestAttestation proves the attestation gate end to end through the MCP
// API, on a private copy of the image's policy.json. Servers run in turn on
// one state directory (the network is created once and restored by the next
// server):
//
//  1. no golden values: a VM of an image whose policy has none is refused
//     at its initrd quote: killed, failed with the reason, user-data never
//     released. No mode accepts a PCR without a golden value.
//  2. record: `vm-manager image golden`, as the release pipeline runs it,
//     records the values from a reference boot and verifies a fresh VM
//     against them; they are the values TestMain recorded for the suite,
//     bit for bit.
//  3. golden: a VM with user-data reaches ready, both quotes verified,
//     user-data released and applied by Ignition.
//  4. layer certificates: enrolled, sealed and measured; a node that
//     measures one more is refused at its next ready quote.
//  5. tamper: a server booting a distribution's OVMF build against the
//     same golden values; the initrd quote is rejected with a golden mismatch of
//     a firmware PCR that names the build the values were recorded for, and
//     the VM is killed with user-data still gated.
func TestAttestation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), attestTestTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)
	imageDir := privateImageDir(t, image.Dir, filepath.Join(dir, "images"))
	require.FileExists(t, filepath.Join(imageDir, policyFile), "run `make -C images verify`")
	suite := readPolicy(t, filepath.Join(image.Dir, policyFile))
	require.Len(t, suite.Golden[attest.Bank], len(attest.GoldenIndexes), "TestMain recorded the suite's golden values")
	userData := ignitionConfig(t)

	create := func(t *testing.T, m *mcpClient, name string, waitFor vm.WaitFor, layerCertificates ...string) vm.VM {
		t.Helper()
		started := time.Now()
		args := map[string]any{
			"name":      name,
			"hostname":  name,
			"network":   attestNetwork,
			"user_data": userData,
			"wait_for":  string(waitFor),
		}
		if len(layerCertificates) > 0 {
			args["layer_certificates"] = layerCertificates
		}
		var v vm.VM
		m.call(ctx, api.ToolCreateVM, args, &v)
		t.Logf("create_vm_seconds=%.1f (%s, wait_for %s): id %s state %s kubernetes %q", time.Since(started).Seconds(), name, waitFor, v.ID, v.State, v.KubernetesVersion)
		return v
	}
	remove := func(t *testing.T, m *mcpClient, id string) {
		t.Helper()
		var deleted api.DeletedResponse
		m.call(ctx, api.ToolDeleteVM, map[string]any{"id": id}, &deleted)
		assert.True(t, deleted.Deleted)
	}

	// Servers belong to the parent test: a subtest's cleanup would stop one
	// started inside it. The first serves a policy without golden values.
	clearGolden(t, filepath.Join(imageDir, policyFile))
	srv := startServer(ctx, t, dir, imageDir)
	m := newMCPClient(ctx, t, srv.URL)
	m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": attestNetwork, "cidr": attestCIDR}, nil)

	t.Run("no golden values: the VM is refused at its initrd quote", func(t *testing.T) {
		v := create(t, m, attestUnknownVM, vm.WaitInstalled)
		require.NotNil(t, v.InstalledAt, "create_vm with wait_for installed: state %s lastError %q\n%s", v.State, v.LastError, srv.logTail())
		t.Cleanup(func() { remove(t, m, v.ID) })
		v = waitRefused(ctx, t, m, v.ID, refusedWithin)
		assert.True(t, strings.HasPrefix(v.LastError, "initrd attestation rejected: no golden value for pcr 0,2,3,4,6,7 in the image policy"), "lastError: %q", v.LastError)
		assert.False(t, v.Attestation.UserDataReleased, "user-data stays gated")
		assert.Nil(t, v.Attestation.Ready, "the boot ended at its initrd quote")
	})
	srv.stop()

	t.Run("record: the release pipeline's recording reproduces the suite's values", func(t *testing.T) {
		var out bytes.Buffer
		err := recordGolden(ctx, repoRoot(t), filepath.Join(dir, "vm-manager-golden"), imageDir, filepath.Join(dir, "g"), &out)
		t.Logf("%s", strings.TrimSpace(out.String()))
		require.NoError(t, err)
		assert.Contains(t, out.String(), "recorded golden sha256 PCRs 0,2,3,4,6,7")
		assert.Contains(t, out.String(), "verified a fresh VM of "+imageID)
		policy := readPolicy(t, filepath.Join(imageDir, policyFile))
		assert.Equal(t, suite.Golden, policy.Golden, "a reference boot of the same image on the same firmware measures the same values")
		require.NotNil(t, policy.GoldenFirmware, "policy.json names the firmware build the values belong to")
		assert.Len(t, policy.GoldenFirmware.SHA256, 64, "golden_firmware.sha256")
	})
	policy := readPolicy(t, filepath.Join(imageDir, policyFile))
	require.NotNil(t, policy.GoldenFirmware, "the record subtest must have written the values")

	srv = startServer(ctx, t, dir, imageDir)
	m = newMCPClient(ctx, t, srv.URL)
	t.Run("golden: verified quotes release user-data", func(t *testing.T) {
		v := create(t, m, attestGoldenVM, vm.WaitReady)
		require.Equal(t, vm.StateReady, v.State, "create_vm with wait_for ready against golden values: lastError %q\n%s", v.LastError, srv.logTail())
		assert.True(t, v.Attestation.UserDataReleased, "get_vm exposes the release")
		att := getAttestation(ctx, t, m, v.ID)
		assertVerified(t, att)
		if v.KubernetesVersion != "" {
			assert.Contains(t, att.Ready.Message, "pcr 13 kubernetes "+v.KubernetesVersion, "pcr 13 is compared against the sysexts of the VM's versions")
		}

		g := &guest{m: m, id: v.ID}
		g.waitSSH(ctx)
		assert.Equal(t, strings.TrimSpace(ignitionEtcContent), g.sh(ctx, "cat "+ignitionEtcFile), "Ignition applied the released user-data")
		assertAttestUnits(ctx, t, g)
		remove(t, m, v.ID)
	})

	// The installation's layer certificates (images/README.md, Layer
	// certificates): the initrd enrolls them next to the image's own into the
	// sealed .dm-verity keyring and measures them into PCR 15, the ready
	// quote records them, and a node that measures one more is refused.
	t.Run("layer certificates: enrolled, sealed and measured; another measured one is refused", func(t *testing.T) {
		certs := []layercerttest.Cert{layercerttest.New(t, "e2e layer certificate 1"), layercerttest.New(t, "e2e layer certificate 2")}
		v := create(t, m, attestLayerVM, vm.WaitReady, certs[0].PEM, certs[1].PEM)
		require.Equal(t, vm.StateReady, v.State, "create_vm with layer_certificates: lastError %q\n%s", v.LastError, srv.logTail())
		t.Cleanup(func() { remove(t, m, v.ID) })
		served := []string{certs[0].Digest, certs[1].Digest}
		assertVerified(t, getAttestation(ctx, t, m, v.ID), served...)

		g := &guest{m: m, id: v.ID}
		g.waitSSH(ctx)
		assertLayerKeyring(t, func(command string) string { return g.sh(ctx, command) },
			gsLayerCertificateCN, "e2e layer certificate 1", "e2e layer certificate 2")

		// vm-manager kills the VM on the rejection, possibly before the agent
		// reads the verdict or exec_vm returns.
		other := layercerttest.New(t, "e2e layer certificate not served")
		res, err := g.run(ctx, "/usr/lib/systemd/systemd-pcrextend --pcr=15 layer-certificate:"+other.Digest+
			" && vm-agent attest --stage=ready --timeout=60s")
		t.Logf("vm-agent attest --stage=ready after measuring %s from the root: %v exit %d\n%s%s", other.Digest, err, res.ExitCode, res.Stdout, res.Stderr)
		v = waitRefused(ctx, t, m, v.ID, refusedWithin)
		assert.True(t, strings.HasPrefix(v.LastError, "ready attestation rejected: "), "lastError: %q", v.LastError)
		assert.Contains(t, v.LastError, "not served "+other.Digest, "the rejection names the extra digest")
		att := getAttestation(ctx, t, m, v.ID)
		require.NotNil(t, att.Ready)
		assert.False(t, att.Ready.Verified, "a node whose certificates differ from those served is rejected")
		assert.Equal(t, append(served, other.Digest), att.Ready.LayerCertificates, "the verdict records what the node measured")
	})

	tamperedOVMF, tamperErr := findTamperedOVMF()
	if tamperErr == nil {
		srv.stop()
		srv = startServer(ctx, t, dir, imageDir, "--ovmf-code="+tamperedOVMF)
		m = newMCPClient(ctx, t, srv.URL)
	}
	t.Run("tamper: different firmware is refused and user-data stays gated", func(t *testing.T) {
		if tamperErr != nil {
			t.Skipf("e2e: no distribution OVMF build to tamper with: %v", tamperErr)
		}
		v := create(t, m, attestTamperVM, vm.WaitInstalled)
		require.NotNil(t, v.InstalledAt, "create_vm with wait_for installed: state %s lastError %q\n%s", v.State, v.LastError, srv.logTail())
		t.Cleanup(func() { remove(t, m, v.ID) })

		v = waitRefused(ctx, t, m, v.ID, refusedWithin)
		require.NotNil(t, v.Attestation.Initrd)
		t.Logf("initrd quote of the tampered VM: %q", v.Attestation.Initrd.Message)
		assert.False(t, v.Attestation.Initrd.Verified, "a boot on other firmware must not verify")
		assert.Regexp(t, goldenMismatch, v.Attestation.Initrd.Message, "the rejection names a golden firmware PCR")
		assert.Contains(t, v.Attestation.Initrd.Message, "the golden values were recorded for firmware "+policy.GoldenFirmware.String(),
			"the rejection names the build the values belong to, not the one this server boots")
		assert.False(t, v.Attestation.UserDataReleased, "user-data stays gated")
		assert.Nil(t, v.Attestation.Ready, "no ready quote: the boot ended at its initrd quote")
		assert.Nil(t, v.ReadyAt)
		assert.True(t, strings.HasPrefix(v.LastError, "initrd attestation rejected: "), "get_vm names the rejection, no vTPM stall in front: %q", v.LastError)
		assert.Regexp(t, goldenMismatch, v.LastError, "lastError carries the verifier's reason")
	})

	var deleted api.DeletedResponse
	m.call(ctx, api.ToolDeleteNetwork, map[string]any{"name": attestNetwork}, &deleted)
	assert.True(t, deleted.Deleted)
	srv.stop()
}

// clearGolden removes the golden values and their firmware build from a
// policy file, keeping the rest.
func clearGolden(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- under the test's state dir
	require.NoError(t, err)
	var doc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &doc))
	delete(doc, "golden")
	delete(doc, "golden_firmware")
	raw, err = json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o600)) // #nosec G703 -- under the test's state dir
}

// waitRefused polls get_vm until the VM failed, the state vm-manager leaves
// a refused boot in, and returns it; within bounds the wait.
func waitRefused(ctx context.Context, t *testing.T, m *mcpClient, id string, within time.Duration) vm.VM {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		var v vm.VM
		m.call(ctx, api.ToolGetVM, map[string]any{"id": id}, &v)
		require.NotEqual(t, vm.StateReady, v.State, "the boot must not become ready")
		if v.State == vm.StateFailed {
			t.Logf("vm %s refused: %s", id, v.LastError)
			return v
		}
		if time.Now().After(deadline) {
			var console api.ConsoleResponse
			m.call(ctx, api.ToolGetVMConsole, map[string]any{"id": id, "lines": 10000}, &console)
			t.Fatalf("vm %s not refused within %s (state %s, lastError %q); last console lines:\n%s", id, within, v.State, v.LastError, tail(console.Console, 40))
		}
		time.Sleep(pollEvery)
	}
}

// privateImageDir stages an image directory for one test (stageImageDir), so
// `vm-manager image golden` writes golden values without touching the
// artifacts the other tests and the next run read.
func privateImageDir(t *testing.T, src, dst string, omit ...string) string {
	t.Helper()
	require.NoError(t, stageImageDir(src, dst, omit...))
	return dst
}

// stageImageDir fills dst with every entry of src but the omitted names: a
// symlink into src for each artifact, a copy of policy.json.
func stageImageDir(src, dst string, omit ...string) error {
	src, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	for _, e := range entries {
		if slices.Contains(omit, e.Name()) {
			continue
		}
		from, to := filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())
		if e.Name() != policyFile {
			if err := os.Symlink(from, to); err != nil {
				return err
			}
			continue
		}
		b, err := os.ReadFile(from) // #nosec G304 -- build artifact under the configured image dir
		if err != nil {
			return err
		}
		if err := os.WriteFile(to, b, 0o600); err != nil { // #nosec G703 -- under the test's state dir
			return err
		}
	}
	return nil
}

// getAttestation calls get_vm_attestation.
func getAttestation(ctx context.Context, t *testing.T, m *mcpClient, id string) vm.Attestation {
	t.Helper()
	var att vm.Attestation
	m.call(ctx, api.ToolGetVMAttestation, map[string]any{"id": id}, &att)
	return att
}

// assertVerified checks a ready VM's attestation: both stages verified by
// the same key, certified against the VM's endorsement key, each verdict
// naming the key and the PCR 11 phase path of its stage, user-data released, the golden PCRs and PCR 15 quoted at ready, and
// the layer certificates measured into PCR 15 the served ones (digests).
func assertVerified(t *testing.T, att vm.Attestation, layerCertificates ...string) {
	t.Helper()
	require.NotNil(t, att.Initrd, "initrd stage recorded")
	require.NotNil(t, att.Ready, "ready stage recorded")
	t.Logf("initrd: %s\nready:  %s", att.Initrd.Message, att.Ready.Message)
	assert.True(t, att.Initrd.Verified, "initrd quote: %s", att.Initrd.Message)
	assert.True(t, att.Ready.Verified, "ready quote: %s", att.Ready.Message)
	assert.True(t, att.UserDataReleased)
	assert.NotNil(t, att.NonceIssuedAt)
	require.NotEmpty(t, att.Initrd.AKFingerprint, "the verifier records the attestation key")
	assert.Equal(t, att.Initrd.AKFingerprint, att.Ready.AKFingerprint, "one key per VM, pinned at initrd")
	assert.Contains(t, att.Initrd.Message, "verified: ak "+att.Initrd.AKFingerprint[:16]+" "+attest.Certified, "the verdict names the key, certified against the vm's endorsement key")
	assert.Contains(t, att.Initrd.Message, "pcr 11 phase "+attest.PhaseInitrd, "the initrd quote covers the enter-initrd phase alone")
	assert.Contains(t, att.Ready.Message, "pcr 11 phase "+attest.PhaseReady, "the ready quote covers the full phase path")
	assert.Contains(t, att.Ready.Message, attest.Certified, "the ready quote's key is certified too")
	assert.True(t, att.Ready.At.After(att.Initrd.At), "the ready quote follows the initrd quote")
	for _, index := range attest.GoldenIndexes {
		assert.Len(t, att.Ready.PCRs[index], 64, "ready quote carries PCR %d", index)
	}
	assert.Len(t, att.Ready.PCRs[attest.PCRSystemIdentity], 64, "the image measures layer certificates (policy pcr15): the ready quote carries PCR 15")
	if len(layerCertificates) == 0 {
		assert.Empty(t, att.Ready.LayerCertificates, "no layer certificates served, none measured")
	} else {
		assert.Equal(t, layerCertificates, att.Ready.LayerCertificates, "the served layer certificates measured, in order")
	}
}

// assertAttestUnits checks the guest's side: the ready-stage unit succeeded
// and the journal holds the initrd stage's run of this boot.
func assertAttestUnits(ctx context.Context, t *testing.T, g *guest) {
	t.Helper()
	show := g.sh(ctx, "systemctl show -p UnitFileState -p ActiveState -p Result "+attestUnit)
	assert.Contains(t, show, "UnitFileState=enabled", attestUnit)
	assert.Contains(t, show, "ActiveState=active", attestUnit)
	assert.Contains(t, show, "Result=success", attestUnit)
	journal := g.sh(ctx, "journalctl -b -o cat -u "+attestUnit+" --no-pager")
	t.Logf("%s journal (initrd and system stage):\n%s", attestUnit, journal)
	for _, stage := range []string{"stage=initrd", "stage=ready"} {
		assert.Contains(t, journal, stage, "the journal shows the %s run", stage)
	}
	assert.Empty(t, g.sh(ctx, "systemctl --failed --no-legend --plain"), "failed units")
}

// waitConsole polls get_vm_console until every substring appeared.
func waitConsole(ctx context.Context, t *testing.T, m *mcpClient, id string, within time.Duration, substrings ...string) string {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		var console api.ConsoleResponse
		m.call(ctx, api.ToolGetVMConsole, map[string]any{"id": id, "lines": 10000}, &console)
		missing := 0
		for _, s := range substrings {
			if !strings.Contains(console.Console, s) {
				missing++
			}
		}
		if missing == 0 {
			return console.Console
		}
		require.False(t, time.Now().After(deadline), "%d of %d expected console lines missing after %s; last lines:\n%s", missing, len(substrings), within, tail(console.Console, 30))
		time.Sleep(pollEvery)
	}
}
