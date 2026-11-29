package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/giantswarm/vm-manager/internal/runtime/seccomp"
	"github.com/giantswarm/vm-manager/internal/testidp"
	"github.com/giantswarm/vm-manager/internal/vm"
)

// serveWiringHelperEnv makes TestServeWiringHelper the child that runs
// serve: serve always installs its seccomp filter on its own process, so it
// runs in a process of its own rather than this test binary.
const serveWiringHelperEnv = "VM_MANAGER_TEST_SERVE_WIRING"

// TestServeWiring runs TestServeWiringHelper in a child process. Where a
// seccomp filter around this process already refuses AF_VSOCK (a CI
// container under its runtime's default profile), serve refuses to start and
// names it; everywhere else the wiring must hold.
func TestServeWiring(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestServeWiringHelper$", "-test.v") // #nosec G204 G702 -- the test binary itself
	cmd.Env = append(os.Environ(), serveWiringHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if errors.Is(seccomp.CheckVsock(), seccomp.ErrVsockRefused) {
		require.Error(t, err, "serve ran under a filter that refuses vsock:\n%s", out)
		assert.Contains(t, string(out), seccomp.ErrVsockRefused.Error())
		return
	}
	require.NoError(t, err, "%s", out)
	assert.Contains(t, string(out), "--- PASS: TestServeWiringHelper")
}

// TestServeWiringHelper runs serve the way CI does: a fresh state dir, no
// images, no /dev/kvm and possibly no AF_VSOCK, against an identity provider
// on a private address. Every component must come up, every route but the
// probes must refuse a caller without a token and answer the person's
// id_token, the exposition the scrape token, the default network must exist,
// and cancelling the context must shut it all down within a few seconds.
func TestServeWiringHelper(t *testing.T) {
	if os.Getenv(serveWiringHelperEnv) != "1" {
		t.Skip("helper process for TestServeWiring")
	}
	idp := testidp.ForTest(t)
	person, err := idp.Token("admin@vm-manager.test", time.Hour)
	require.NoError(t, err)
	scrapeFile := filepath.Join(t.TempDir(), "scrape-token")
	scrape := strings.Repeat("m", 40)
	require.NoError(t, os.WriteFile(scrapeFile, []byte(scrape+"\n"), 0o600))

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
		metricsTokenFile:        scrapeFile,
		oauthBaseURL:            "http://" + addr,
		oauthProvider:           "dex",
		dexIssuerURL:            idp.Issuer,
		dexClientID:             testidp.ClientID,
		dexClientSecret:         "unused",
		dexCAFile:               idp.CAFile,
		oauthTrustedAudiences:   testidp.ClientID,
	}
	get := func(path, bearer string) (int, []byte) {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
		require.NoError(t, err)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, nil
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- runServe(ctx, o) }()

	var nets []vm.NetworkInfo
	up := func() bool {
		status, body := get(api.Prefix+"/networks", person)
		return status == http.StatusOK && json.Unmarshal(body, &nets) == nil && len(nets) == 1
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

	status, body := get(api.Prefix+"/images", person)
	assert.Equal(t, http.StatusOK, status)
	assert.JSONEq(t, "[]", string(body), "an empty image dir is a warning, not an error")
	assert.DirExists(t, filepath.Join(stateDir, imagesSubdir), "the default image dir is created")

	for _, path := range []string{api.Prefix + "/networks", api.Prefix + "/host", "/metrics"} {
		status, _ := get(path, "")
		assert.Equal(t, http.StatusUnauthorized, status, "%s without a token", path)
	}
	status, _ = get(api.Prefix+"/networks", scrape)
	assert.Equal(t, http.StatusUnauthorized, status, "the scrape token opens the exposition only")
	status, _ = get("/healthz", "")
	assert.Equal(t, http.StatusOK, status)

	for _, bearer := range []string{scrape, person} {
		status, body = get("/metrics", bearer)
		assert.Equal(t, http.StatusOK, status)
		assert.Contains(t, string(body), `vm_manager_network_leases{network="default"} 0`, "the host collector scrapes the VM service")
		assert.Contains(t, string(body), `vm_manager_vms{state="ready"} 0`)
	}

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
		status, _ := get(api.Prefix+"/networks/default", person)
		return status == http.StatusOK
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

	c, err := newComponents(context.Background(), o, nil, verifier, metrics.New(metrics.Options{}), slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.ErrorContains(t, err, "load images")
	assert.Nil(t, c)
}

func TestServeOptionsComplete(t *testing.T) {
	base := func() *serveOptions {
		return &serveOptions{stateDir: t.TempDir(), networkSubnet: "10.0.0.0/24", defaultNetwork: "default", metricsEnabled: true,
			oauthBaseURL: "https://vmm.example.com", dexIssuerURL: "https://dex.example.com", dexClientID: "agent-platform", dexClientSecret: "s"}
	}
	o := base()
	require.NoError(t, o.completeServe())
	assert.Equal(t, filepath.Join(o.stateDir, imagesSubdir), o.imageDir)

	// No identity provider, no server: there is no anonymous mode.
	o = base()
	o.oauthBaseURL = ""
	assert.ErrorContains(t, o.completeServe(), "every request needs a token the identity provider issued")
	assert.NoDirExists(t, filepath.Join(o.stateDir, imagesSubdir), "refused before anything is created")
	o = base()
	o.dexClientSecret = ""
	assert.ErrorContains(t, o.completeServe(), "--dex-client-secret")
	o = base()
	o.oauthBaseURL = "http://vmm.example.com"
	assert.ErrorContains(t, o.completeServe(), "http is allowed for loopback only")

	o = base()
	o.metricsEnabled, o.metricsTokenFile = false, "/run/secrets/token"
	assert.ErrorContains(t, o.completeServe(), "--metrics-token-file needs --metrics-enabled")

	// image golden boots VMs with complete alone: it serves nothing, so it
	// needs no identity provider.
	o = base()
	o.oauthBaseURL, o.dexIssuerURL, o.dexClientID, o.dexClientSecret = "", "", "", ""
	require.NoError(t, o.complete())

	o = base()
	o.networkSubnet = "nope"
	assert.ErrorContains(t, o.complete(), "--network-subnet")

	o = base()
	o.notifyPort = -1
	assert.ErrorContains(t, o.complete(), "--notify-port")

	o = base()
	o.defaultNetwork = ""
	assert.ErrorContains(t, o.complete(), "--default-network")

	o = base()
	require.NoError(t, o.complete())
	assert.Equal(t, metrics.DefaultMaxGuestSeries, o.metricsGuestSeriesLimit, "an unset limit is the default")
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

// TestAttestorWiring builds serve's verifier and the reference boot's
// recorder from what newComponents passes; the policy provider resolves the
// VM service lazily, so neither needs it at construction. serve has no flag
// that selects another attestor.
func TestAttestorWiring(t *testing.T) {
	opts := attest.Options{
		Policies: attest.PolicyProviderFunc(func(context.Context, string) (attest.Policy, error) {
			t.Fatal("an unknown nonce is rejected before the policy is consulted")
			return attest.Policy{}, nil
		}),
		EndorsementKeys: attest.EndorsementKeyFunc(func(context.Context, string) ([]byte, error) {
			return nil, errors.New("no vm")
		}),
		Firmware: &attest.Firmware{SHA256: "00"},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	a, err := verifier(opts)
	require.NoError(t, err)
	assert.IsType(t, &attest.Verifier{}, a)
	res, err := a.SubmitQuote(context.Background(), "vm-1", imds.QuoteRequest{Stage: imds.StageInitrd, Nonce: "00"})
	require.NoError(t, err, "an unknown nonce is a rejection, not an error")
	assert.False(t, res.Verified)

	for _, name := range []string{"attestation", "attestation-learn-golden"} {
		assert.Nil(t, newServeCmd().Flags().Lookup(name), "--%s is gone: every quote is verified against the image's golden values", name)
	}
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

// TestRemovedAuthSwitchesAreGone: no flag turns authentication off or
// loosens it; a configuration that still names one fails to start instead of
// running with something else than it asked for.
func TestRemovedAuthSwitchesAreGone(t *testing.T) {
	for _, flag := range []string{
		"--enable-oauth=false",
		"--allow-public-client-registration=true",
		"--allow-private-oauth-urls=true",
		"--sso-allow-private-ips=true",
	} {
		cmd := newServeCmd()
		assert.ErrorContains(t, cmd.Flags().Parse([]string{flag}), "unknown flag", flag)
	}
}
