package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/attest"
	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/metrics"
	"github.com/giantswarm/vm-manager/internal/runtime/proc"
	"github.com/giantswarm/vm-manager/internal/vm"
)

// serveWiringHelperEnv makes TestServeWiringHelper the child that runs
// serve: serve always installs its seccomp filter on its own process, so it
// runs in a process of its own rather than this test binary.
const serveWiringHelperEnv = "VM_MANAGER_TEST_SERVE_WIRING"

func TestServeWiring(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestServeWiringHelper$", "-test.v") // #nosec G204 G702 -- the test binary itself
	cmd.Env = append(os.Environ(), serveWiringHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	assert.Contains(t, string(out), "--- PASS: TestServeWiringHelper")
}

// TestServeWiringHelper runs serve the way CI does: a fresh state dir, no
// images and no /dev/kvm. Every component
// must come up, the default network must exist, and cancelling the context
// must shut it all down within a few seconds.
func TestServeWiringHelper(t *testing.T) {
	if os.Getenv(serveWiringHelperEnv) != "1" {
		t.Skip("helper process for TestServeWiring")
	}
	// Unix socket paths below the state dir are length-limited; keep it short.
	stateDir, err := os.MkdirTemp("", "vmm-serve")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	o := &serveOptions{
		listen:                  addr,
		mcpPath:                 "/mcp",
		stateDir:                stateDir,
		networkSubnet:           "192.168.221.0/24",
		defaultNetwork:          "default",
		installTimeout:          vm.DefaultInstallTimeout,
		bootTimeout:             vm.DefaultBootTimeout,
		stopTimeout:             2 * time.Second,
		metricsEnabled:          true,
		metricsGuestSeriesLimit: metrics.DefaultMaxGuestSeries,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- runServe(ctx, o) }()

	var nets []vm.NetworkInfo
	up := func() bool {
		resp, err := http.Get("http://" + addr + api.Prefix + "/networks")
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode == http.StatusOK && json.Unmarshal(body, &nets) == nil && len(nets) == 1
	}
	for deadline := time.Now().Add(5 * time.Second); !up(); {
		select {
		case err := <-done:
			t.Fatalf("serve stopped: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("serve did not come up")
		}
	}
	assert.Less(t, time.Since(start), 5*time.Second, "startup")
	assert.Equal(t, "default", nets[0].Spec.Name)
	assert.Equal(t, "192.168.221.0/24", nets[0].Spec.CIDR)
	assert.Equal(t, "192.168.221.1", nets[0].Gateway)
	assert.True(t, nets[0].Spec.EnableIMDS, "the default network serves the IMDS")

	resp, err := http.Get("http://" + addr + api.Prefix + "/images")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.JSONEq(t, "[]", string(body), "an empty image dir is a warning, not an error")
	assert.DirExists(t, filepath.Join(stateDir, imagesSubdir), "the default image dir is created")

	resp, err = http.Get("http://" + addr + "/metrics")
	require.NoError(t, err)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, string(body), `vm_manager_network_leases{network="default"} 0`, "the host collector scrapes the VM service")
	assert.Contains(t, string(body), `vm_manager_vms{state="ready"} 0`)

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop within 5s")
	}

	// A second start restores the network from networks.json instead of
	// creating it again.
	ctx, cancel = context.WithCancel(context.Background())
	go func() { done <- runServe(ctx, o) }()
	require.Eventually(t, func() bool {
		resp, err := http.Get("http://" + addr + api.Prefix + "/networks/default")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 5*time.Second, 50*time.Millisecond, "serve did not come up again")
	cancel()
	require.NoError(t, <-done)
}

// TestNewComponentsFailureCleansUp makes the image catalog fail to load: the
// components built before it are closed and the error is returned, not a
// nil dereference in the deferred close.
func TestNewComponentsFailureCleansUp(t *testing.T) {
	stateDir, err := os.MkdirTemp("", "vmm-fail")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	notADir := filepath.Join(stateDir, "images-file")
	require.NoError(t, os.WriteFile(notADir, []byte("x"), 0o600))
	o := &serveOptions{stateDir: stateDir, imageDir: notADir, networkSubnet: "192.168.222.0/24", defaultNetwork: "default", stopTimeout: time.Second}

	c, err := newComponents(context.Background(), o, nil, metrics.New(metrics.Options{}), slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.ErrorContains(t, err, "load images")
	assert.Nil(t, c)
}

func TestServeOptionsComplete(t *testing.T) {
	base := func() *serveOptions {
		return &serveOptions{stateDir: t.TempDir(), networkSubnet: "10.0.0.0/24", defaultNetwork: "default"}
	}
	o := base()
	require.NoError(t, o.complete())
	assert.Equal(t, filepath.Join(o.stateDir, imagesSubdir), o.imageDir)

	o = base()
	o.networkSubnet = "nope"
	assert.ErrorContains(t, o.complete(), "--network-subnet")

	o = base()
	o.defaultNetwork = ""
	assert.ErrorContains(t, o.complete(), "--default-network")

	o = base()
	require.NoError(t, o.complete())
	assert.Equal(t, metrics.DefaultMaxGuestSeries, o.metricsGuestSeriesLimit, "an unset limit is the default")
	assert.Equal(t, attestationVerify, o.attestation, "empty means the default, verify")
	o = base()
	o.metricsGuestSeriesLimit = -1
	assert.ErrorContains(t, o.complete(), "--metrics-guest-series-limit")
	o = base()
	o.metricsGuestSeriesLimit = metrics.DefaultMaxGuestSeries + 1
	assert.ErrorContains(t, o.complete(), "never raised", "the limit cannot be raised above the default")
	o = base()
	o.metricsGuestSeriesLimit = 10
	require.NoError(t, o.complete(), "the limit can be lowered")

	o = base()
	o.attestation = "maybe"
	assert.ErrorContains(t, o.complete(), "--attestation: \"maybe\"")

	o = base()
	o.attestation, o.learnGolden = attestationNoop, true
	assert.ErrorContains(t, o.complete(), "--attestation-learn-golden needs --attestation=verify")

	o = base()
	o.attestation, o.learnGolden = attestationVerify, true
	require.NoError(t, o.complete())

	o = base()
	require.NoError(t, o.complete())
	assert.Equal(t, vm.DefaultUIDBase, o.vmUIDBase, "an unset base is the default")
	o = base()
	o.vmUIDBase = 1000
	assert.ErrorContains(t, o.complete(), "--vm-uid-base")
	o = base()
	require.NoError(t, o.complete())
	st, err := os.Stat(o.imageDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), st.Mode().Perm(), "every VM's user may read the images")
}

// TestAttestorWiring builds both attestors; the verifier resolves the VM
// service lazily, so it must not need c.vm at construction.
func TestAttestorWiring(t *testing.T) {
	c := &components{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := c.attestor(&serveOptions{attestation: attestationNoop}, nil, log)
	require.NoError(t, err)
	assert.IsType(t, &imds.NoopAttestor{}, a)

	a, err = c.attestor(&serveOptions{attestation: attestationVerify, learnGolden: true}, &attest.Firmware{SHA256: "00"}, log)
	require.NoError(t, err)
	assert.IsType(t, &attest.Verifier{}, a)
	_, err = a.SubmitQuote(context.Background(), "vm-1", imds.QuoteRequest{Stage: imds.StageInitrd, Nonce: "00"})
	assert.NoError(t, err, "an unknown nonce is a rejection, not an error, and the policy is never consulted")
}

// TestWarnStaleGolden names the image whose golden values belong to another
// firmware build than the one VMs boot with, and only that one.
func TestWarnStaleGolden(t *testing.T) {
	hexOf := func(c string) string { return strings.Repeat(c, 64) }
	dir := t.TempDir()
	policy := func(fw string) string {
		p := `{"pcr11":{"enter-initrd":"` + hexOf("1") + `","enter-initrd:leave-initrd:sysinit:ready":"` + hexOf("2") + `"}`
		if fw != "" {
			p += `,"golden":{"sha256":{"0":"` + hexOf("3") + `"}},"golden_firmware":{"sha256":"` + fw + `","package":"ovmf-generic","version":"7"}`
		}
		return p + "}"
	}
	for image, fw := range map[string]string{"stale_1": hexOf("a"), "current_1": hexOf("b"), "unrecorded_1": ""} {
		for _, ext := range []string{".efi", ".raw"} {
			require.NoError(t, os.WriteFile(filepath.Join(dir, image+ext), nil, 0o600))
		}
		require.NoError(t, os.WriteFile(filepath.Join(dir, image+".policy.json"), []byte(policy(fw)), 0o600))
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	catalog, err := images.Load(dir, quiet)
	require.NoError(t, err)
	require.Len(t, catalog.List(), 3)

	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	warnStaleGolden(catalog, &attest.Firmware{SHA256: hexOf("b"), Package: "ovmf-generic", Version: "8"}, log)
	assert.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), logs.String())
	assert.Contains(t, logs.String(), "image=stale_1")
	assert.Contains(t, logs.String(), `recordedFor="ovmf-generic 7 (sha256 aaaaaaaaaaaaaaaa)" boots="ovmf-generic 8 (sha256 bbbbbbbbbbbbbbbb)"`)

	logs.Reset()
	warnStaleGolden(catalog, nil, log)
	assert.Empty(t, logs.String(), "no firmware to compare with")
}

func TestWarnDeprecatedOAuthOptions(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))

	warnDeprecatedOAuthOptions(&serveOptions{dexAllowPrivateIP: true}, log)
	assert.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), logs.String())
	assert.Contains(t, logs.String(), "--allow-private-oauth-urls")
	assert.Contains(t, logs.String(), "NO_PROXY")

	logs.Reset()
	warnDeprecatedOAuthOptions(&serveOptions{ssoAllowPrivateIPs: true}, log)
	assert.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), logs.String())
	assert.Contains(t, logs.String(), "--sso-allow-private-ips (SSO_ALLOW_PRIVATE_IPS) has no effect")
	assert.Contains(t, logs.String(), "--sso-allow-private-ip-jwks-hosts")

	logs.Reset()
	warnDeprecatedOAuthOptions(&serveOptions{}, log)
	assert.Empty(t, logs.String())
}

func TestAllowPrivateOAuthURLsFlagStillParses(t *testing.T) {
	cmd := newServeCmd()
	require.NoError(t, cmd.Flags().Parse([]string{"--allow-private-oauth-urls=true"}))
}

func TestFilteredUnits(t *testing.T) {
	backend, err := exec.LookPath("true")
	require.NoError(t, err)
	fake := &proc.FakeExec{}
	launcher := filteredUnits{Attacher: fake, binary: "/usr/local/bin/vm-manager"}
	child := proc.Cmd{Path: "true", Args: []string{"--guest-cid", "3"}, Unit: proc.UnitName("test", "vsock"), User: &proc.Identity{UID: 123, GID: 123}}
	p, err := launcher.Start(t.Context(), child)
	require.NoError(t, err)
	want := child
	want.Path = launcher.binary
	want.Args = []string{filteredExec, "--", backend, "--guest-cid", "3"}
	assert.Equal(t, []proc.Cmd{want}, fake.Started())
	attached, err := launcher.Attach(t.Context(), p.Handle())
	require.NoError(t, err)
	assert.Same(t, p, attached)
}
