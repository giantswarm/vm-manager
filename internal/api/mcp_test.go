package api_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	brandmcpgo "github.com/giantswarm/mcp-toolkit/brand/mcpgo"
	mcpclient "github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/buildinfo"
	"github.com/giantswarm/vm-manager/internal/host"
	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/imds/imdstest"
	"github.com/giantswarm/vm-manager/internal/layercert/layercerttest"
	"github.com/giantswarm/vm-manager/internal/metrics"
	"github.com/giantswarm/vm-manager/internal/vm"
	"github.com/giantswarm/vm-manager/internal/vm/vmtest"
)

const (
	testImageRef = "giantswarm-vm-base_0.1.0"
	testNetwork  = "lan"
	testCIDR     = "10.10.0.0/24"
)

// fakeTools answers the version probes; the empty root makes every device
// and firmware probe report absent, which is what a laptop without the VM
// stack looks like.
func fakeTools(_ context.Context, name string, _ ...string) (string, error) {
	switch name {
	case host.QEMUBinary:
		return "QEMU emulator version 11.1.1\n", nil
	case "systemctl":
		return "systemd 261 (261.3-1-arch)\n", nil
	default:
		return "", errors.New(name + ": executable file not found in $PATH")
	}
}

// newServices wires the real image catalog and VM service to the vmtest
// fakes: one image, no network yet.
func newServices(t *testing.T) api.Services {
	t.Helper()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	imageDir := t.TempDir()
	for _, f := range []string{testImageRef + ".efi", testImageRef + ".raw", "OVMF_CODE.fd", "OVMF_VARS.fd"} {
		require.NoError(t, os.WriteFile(filepath.Join(imageDir, f), []byte(f), 0o600))
	}
	// Signed for Secure Boot, which every VM boots with: a certificate and a
	// policy that says so.
	require.NoError(t, os.WriteFile(filepath.Join(imageDir, testImageRef+".crt"), testCertPEM(t), 0o600))
	a := strings.Repeat("a", 64)
	require.NoError(t, os.WriteFile(filepath.Join(imageDir, testImageRef+".policy.json"),
		[]byte(`{"pcr11":{"enter-initrd":"`+a+`","enter-initrd:leave-initrd:sysinit:ready":"`+a+`"},"secure_boot":true}`), 0o600))
	sums := filepath.Join(imageDir, images.SysupdateDirName, images.KubernetesComponent)
	require.NoError(t, os.MkdirAll(sums, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(sums, "SHA256SUMS"), []byte("00  kubernetes_1.32.0.raw\n"), 0o600))
	catalog, err := images.Load(imageDir, quiet)
	require.NoError(t, err)

	d := vmtest.NewDeps(t.TempDir(), time.Now())
	// The fakes' QEMU has no PID, so the registry never reads procfs; an
	// empty root keeps it off the host's /proc regardless.
	reg := metrics.New(metrics.Options{States: vm.StateNames(), ProcRoot: t.TempDir(), Logger: quiet})
	svc, err := vm.New(vm.Options{
		StateDir:         t.TempDir(),
		Images:           catalog,
		Storage:          d.Storage,
		TPM:              d.TPM,
		Runtime:          d.Runtime,
		Networks:         d.Networks,
		Notify:           d.Notifier,
		Attestor:         &imdstest.Attestor{},
		OVMFCode:         filepath.Join(imageDir, "OVMF_CODE.fd"),
		OVMFVarsTemplate: filepath.Join(imageDir, "OVMF_VARS.fd"),
		Region:           "host1",
		Logger:           quiet,
		Clock:            d.Clock,
		Metrics:          reg,
	})
	require.NoError(t, err)
	require.NoError(t, svc.Load(context.Background()))
	t.Cleanup(func() { require.NoError(t, svc.Close(context.Background())) })
	reg.SetSource(svc)
	return api.Services{
		Host:    host.New(host.Options{Runner: host.RunnerFunc(fakeTools), Root: t.TempDir()}),
		VM:      svc,
		Images:  catalog,
		Metrics: reg,
	}
}

// testCertPEM is a fresh self-signed certificate, the test image's.
func testCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "image"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// guestReport is the systemd 261 report fixture of the metrics package.
func guestReport(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "metrics", "testdata", "report.json"))
	require.NoError(t, err)
	return raw
}

// testBuild is the build identity the contract test's server reports.
var testBuild = buildinfo.Info{Version: "test", Commit: "abc1234", Date: "2026-09-16T08:00:00Z"}

func newTestServer(t *testing.T) (*httptest.Server, api.Services) {
	t.Helper()
	svc := newServices(t)
	ts := httptest.NewServer(apiHandler(svc))
	t.Cleanup(ts.Close)
	return ts, svc
}

// apiHandler mounts the REST API and the MCP endpoint at the paths the
// server does. The server's OAuth guard in front of both is internal/server's
// to test: the contract here is what an admitted caller gets.
func apiHandler(svc api.Services) http.Handler {
	rest := http.NewServeMux()
	api.NewREST(svc, nil).Register(rest)
	mux := http.NewServeMux()
	mux.Handle(api.Prefix+"/", rest)
	mux.Handle("/mcp", mcpserver.NewStreamableHTTPServer(api.NewMCPServer(svc, testBuild), mcpserver.WithEndpointPath("/mcp")))
	return mux
}

// mcpSession is an initialized client with a call helper.
type mcpSession struct {
	t *testing.T
	c *mcpclient.Client
}

func newMCPSession(t *testing.T, url string) (*mcpSession, *mcp.InitializeResult) {
	t.Helper()
	ctx := context.Background()
	c, err := mcpclient.NewStreamableHttpClient(url + "/mcp")
	require.NoError(t, err)
	require.NoError(t, c.Start(ctx))
	t.Cleanup(func() { _ = c.Close() })
	var initReq mcp.InitializeRequest
	initReq.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	initReq.Params.ClientInfo = mcp.Implementation{Name: "contract-test", Version: "test"}
	initRes, err := c.Initialize(ctx, initReq)
	require.NoError(t, err)
	return &mcpSession{t: t, c: c}, initRes
}

// call invokes a tool and decodes its JSON text result into out.
func (s *mcpSession) call(name string, args map[string]any, out any) {
	s.t.Helper()
	res := s.callRaw(name, args)
	require.False(s.t, res.IsError, "%s: %+v", name, res.Content)
	require.Len(s.t, res.Content, 1)
	text, ok := res.Content[0].(mcp.TextContent)
	require.True(s.t, ok, "tool results are JSON text")
	if out != nil {
		require.NoError(s.t, json.Unmarshal([]byte(text.Text), out), text.Text)
	}
}

func (s *mcpSession) callRaw(name string, args map[string]any) *mcp.CallToolResult {
	s.t.Helper()
	var call mcp.CallToolRequest
	call.Params.Name = name
	call.Params.Arguments = args
	res, err := s.c.CallTool(context.Background(), call)
	require.NoError(s.t, err)
	return res
}

// errText returns the text of a failed tool call.
func (s *mcpSession) errText(name string, args map[string]any) string {
	s.t.Helper()
	res := s.callRaw(name, args)
	require.True(s.t, res.IsError, "%s should fail: %+v", name, res.Content)
	text, ok := res.Content[0].(mcp.TextContent)
	require.True(s.t, ok)
	return text.Text
}

func getJSON(t *testing.T, url string, out any) int {
	t.Helper()
	resp, err := http.Get(url) // #nosec G107 -- test server URL.
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	if out != nil && resp.StatusCode < 300 {
		require.NoError(t, json.Unmarshal(body, out), string(body))
	}
	return resp.StatusCode
}

// TestMCPContract drives the assembled server the way muster does: an MCP
// client over streamable HTTP initializes, lists the tools and walks the
// lifecycle create_network -> create_vm -> get_vm -> delete_vm ->
// delete_network against the fake runtime; every result must match the REST
// body of the same operation.
func TestMCPContract(t *testing.T) {
	ts, svc := newTestServer(t)
	s, initRes := newMCPSession(t, ts.URL)
	ctx := context.Background()

	assert.Equal(t, "vm-manager", initRes.ServerInfo.Name)
	assert.Equal(t, "test", initRes.ServerInfo.Version)
	assert.Equal(t, []mcp.Icon{brandmcpgo.GiantSwarmIcon()}, initRes.ServerInfo.Icons)
	assert.Contains(t, initRes.Instructions, "get_host first")
	assert.Contains(t, initRes.Instructions, "Ignition JSON")
	assert.Contains(t, initRes.Instructions, "create_network")

	listed, err := s.c.ListTools(ctx, mcp.ListToolsRequest{})
	require.NoError(t, err)
	names := make([]string, 0, len(listed.Tools))
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
		a := tool.Annotations
		require.NotNil(t, a.ReadOnlyHint, tool.Name)
		require.NotNil(t, a.DestructiveHint, tool.Name)
		require.NotNil(t, a.IdempotentHint, tool.Name)
		require.NotNil(t, a.OpenWorldHint, tool.Name)
		if *a.ReadOnlyHint {
			assert.False(t, *a.DestructiveHint, "%s is read-only but reported destructive", tool.Name)
			assert.True(t, *a.IdempotentHint, "%s is read-only but not reported idempotent", tool.Name)
		}
	}
	assert.ElementsMatch(t, api.ToolNames(), names, "exactly the declared tools (tools/list sorts by name)")
	assert.ElementsMatch(t, []string{
		"get_info", "get_host", "list_images", "get_image", "list_networks", "get_network", "list_vms", "get_vm",
		"get_vm_console", "get_vm_metrics", "get_vm_attestation", "create_network", "delete_network",
		"create_vm", "start_vm", "stop_vm", "reboot_vm", "delete_vm", "exec_vm", "forward_port",
	}, names, "the v1 surface from docs/design.md")

	// Read-only: the build, host and images.
	var info api.Info
	s.call(api.ToolGetInfo, nil, &info)
	assert.Equal(t, api.Info{Version: "test", Commit: "abc1234", Built: "2026-09-16T08:00:00Z", Tools: api.ToolNames()}, info)
	assert.Contains(t, info.Tools, api.ToolGetInfo)

	var viaMCP, viaREST host.Info
	s.call(api.ToolGetHost, nil, &viaMCP)
	assert.Equal(t, host.Tool{Found: true, Version: "11.1.1"}, viaMCP.QEMU)
	assert.False(t, viaMCP.Ready)
	assert.Contains(t, viaMCP.Missing, host.KVMDevice)
	require.Equal(t, http.StatusOK, getJSON(t, ts.URL+api.Prefix+"/host", &viaREST))
	assert.Equal(t, viaREST, viaMCP, "MCP and REST expose the same operation")

	var imgs, restImgs []images.Image
	s.call(api.ToolListImages, nil, &imgs)
	require.Len(t, imgs, 1)
	assert.Equal(t, testImageRef, imgs[0].Ref())
	assert.Equal(t, []string{"1.32.0"}, imgs[0].KubernetesVersions)
	require.Equal(t, http.StatusOK, getJSON(t, ts.URL+api.Prefix+"/images", &restImgs))
	assert.Equal(t, imgs, restImgs)
	var img images.Image
	s.call(api.ToolGetImage, map[string]any{"ref": "giantswarm-vm-base"}, &img)
	// The policy is raw JSON, indented where the response nests it.
	assert.JSONEq(t, string(imgs[0].Policy), string(img.Policy))
	want := imgs[0]
	want.Policy, img.Policy = nil, nil
	assert.Equal(t, want, img, "a bare id resolves to the newest version")
	assert.Regexp(t, `^not_found: `, s.errText(api.ToolGetImage, map[string]any{"ref": "nope"}))
	assert.Regexp(t, `^invalid_request: `, s.errText(api.ToolGetImage, nil))

	// Network lifecycle.
	var nets []vm.NetworkInfo
	s.call(api.ToolListNetworks, nil, &nets)
	assert.Empty(t, nets)
	var n vm.NetworkInfo
	s.call(api.ToolCreateNetwork, map[string]any{"name": testNetwork, "cidr": testCIDR, "dns_search_domain": "lab.internal"}, &n)
	assert.Equal(t, testNetwork, n.Spec.Name)
	assert.Equal(t, "10.10.0.1", n.Gateway)
	assert.Equal(t, "lab.internal", n.Spec.DNSSearchDomain)
	assert.True(t, n.Spec.EnableIMDS, "the IMDS is always on")
	assert.Empty(t, n.Leases)
	s.call(api.ToolListNetworks, nil, &nets)
	require.Len(t, nets, 1)
	var restNet vm.NetworkInfo
	require.Equal(t, http.StatusOK, getJSON(t, ts.URL+api.Prefix+"/networks/"+testNetwork, &restNet))
	assert.Equal(t, n, restNet)
	assert.Regexp(t, `^conflict: `, s.errText(api.ToolCreateNetwork, map[string]any{"name": testNetwork, "cidr": testCIDR}))

	// VM lifecycle with wait_for none: the installer is started and the
	// call returns at once.
	var v vm.VM
	cert := layercerttest.New(t, "installation")
	s.call(api.ToolCreateVM, map[string]any{
		"name": "node-1", "network": testNetwork, "wait_for": "none",
		"user_data": `{"ignition":{"version":"3.4.0"}}`, "metadata": map[string]any{"role": "control-plane"},
		"layer_certificates": []string{cert.PEM},
	}, &v)
	assert.NotEmpty(t, v.ID)
	assert.Equal(t, vm.StateInstalling, v.State)
	assert.Equal(t, testImageRef, v.Image, "the catalog default is pinned")
	assert.Equal(t, "1.32.0", v.KubernetesVersion, "the newest sysext version is picked")
	assert.Equal(t, api.DefaultCPUs, v.CPUs)
	assert.Equal(t, api.DefaultMemoryMiB, v.MemoryMiB)
	assert.Equal(t, api.DefaultDiskGiB, v.DiskGiB)
	assert.Equal(t, "node-1", v.Hostname)
	assert.Equal(t, "10.10.0.2", v.IP)
	assert.Equal(t, map[string]string{"role": "control-plane"}, v.Metadata)
	assert.Equal(t, []string{cert.PEM}, v.LayerCertificates)
	assert.Regexp(t, `^invalid_request: .*layer certificate 0: block 0 is a "EC PRIVATE KEY" block`,
		s.errText(api.ToolCreateVM, map[string]any{"name": "node-2", "network": testNetwork, "wait_for": "none", "layer_certificates": []string{cert.KeyPEM}}))

	var got, restGot vm.VM
	s.call(api.ToolGetVM, map[string]any{"id": v.ID}, &got)
	assert.Equal(t, v.ID, got.ID)
	require.Equal(t, http.StatusOK, getJSON(t, ts.URL+api.Prefix+"/vms/"+v.ID, &restGot))
	assert.Equal(t, got.ID, restGot.ID)
	assert.Equal(t, got.State, restGot.State)
	var vms []vm.VM
	s.call(api.ToolListVMs, nil, &vms)
	require.Len(t, vms, 1)

	var console api.ConsoleResponse
	s.call(api.ToolGetVMConsole, map[string]any{"id": v.ID, "lines": 5}, &console)
	assert.Equal(t, api.ConsoleResponse{ID: v.ID, Lines: 5}, console, "no console output yet")
	var m api.MetricsResponse
	s.call(api.ToolGetVMMetrics, map[string]any{"id": v.ID}, &m)
	assert.Equal(t, string(vm.StateInstalling), m.Host.State)
	assert.Equal(t, metrics.AttestationPending, m.Host.Attestation)
	assert.Equal(t, int64(api.DefaultDiskGiB)<<30, m.Host.DiskBytes)
	assert.Equal(t, metrics.NetworkMetrics{Name: testNetwork, Leases: 1}, m.Host.Network)
	assert.Nil(t, m.Host.CPUSeconds, "the fake QEMU has no process to read")
	assert.Nil(t, m.Guest, "no upload yet")
	assert.Empty(t, m.RawReportURL)
	assert.Equal(t, api.MetricsNote, m.Note)
	require.NoError(t, svc.VM.StoreReport(context.Background(), v.ID, guestReport(t)))
	var reported api.MetricsResponse
	s.call(api.ToolGetVMMetrics, map[string]any{"id": v.ID}, &reported)
	require.NotNil(t, reported.Guest, "the upload is summarized")
	assert.Equal(t, 22, reported.Guest.Families)
	assert.Equal(t, 137, reported.Guest.Series)
	assert.Equal(t, 137, reported.Guest.SeriesExported)
	assert.Len(t, reported.Guest.Sample, metrics.SampleSize)
	assert.Equal(t, "io.systemd.Manager.ActiveTimestamp", reported.Guest.Sample[0].Name)
	assert.Equal(t, api.Prefix+"/vms/"+v.ID+"/report", reported.RawReportURL)
	assert.Empty(t, reported.Note)
	var att vm.Attestation
	s.call(api.ToolGetVMAttestation, map[string]any{"id": v.ID}, &att)
	assert.False(t, att.UserDataReleased)

	s.call(api.ToolListNetworks, nil, &nets)
	require.Len(t, nets[0].Leases, 1, "the VM holds a lease")
	assert.Regexp(t, `^conflict: `, s.errText(api.ToolDeleteNetwork, map[string]any{"name": testNetwork}), "network in use")
	assert.Regexp(t, `^conflict: `, s.errText(api.ToolStartVM, map[string]any{"id": v.ID}), "already running")
	assert.Regexp(t, `^invalid_request: `, s.errText(api.ToolCreateVM, map[string]any{"name": "Bad Name", "network": testNetwork, "wait_for": "none"}))
	assert.Regexp(t, `^invalid_request: `, s.errText(api.ToolCreateVM, map[string]any{"name": "node-2", "network": "nope", "wait_for": "none"}), "an unknown network is a spec error")
	assert.Regexp(t, `^not_found: `, s.errText(api.ToolGetVM, map[string]any{"id": "nope"}))

	var deleted api.DeletedResponse
	s.call(api.ToolDeleteVM, map[string]any{"id": v.ID}, &deleted)
	assert.Equal(t, api.DeletedResponse{ID: v.ID, Deleted: true}, deleted)
	assert.Equal(t, http.StatusNotFound, getJSON(t, ts.URL+api.Prefix+"/vms/"+v.ID, nil))
	s.call(api.ToolDeleteNetwork, map[string]any{"name": testNetwork}, &deleted)
	assert.Equal(t, api.DeletedResponse{ID: testNetwork, Deleted: true}, deleted)
	s.call(api.ToolListNetworks, nil, &nets)
	assert.Empty(t, nets)

	var call mcp.CallToolRequest
	call.Params.Name = "no_such_tool"
	_, err = s.c.CallTool(ctx, call)
	require.Error(t, err, "unknown tools are a protocol error, not a result")
}

func TestCreateVMAttachesToConfiguredDefaultNetwork(t *testing.T) {
	services := newServices(t)
	services.DefaultNetwork = testNetwork
	ts := httptest.NewServer(apiHandler(services))
	t.Cleanup(ts.Close)
	session, initRes := newMCPSession(t, ts.URL)

	assert.Contains(t, initRes.Instructions, `use the network named "lan"`)
	listed, err := session.c.ListTools(t.Context(), mcp.ListToolsRequest{})
	require.NoError(t, err)
	descriptions := map[string]string{}
	for _, tool := range listed.Tools {
		descriptions[tool.Name] = tool.Description
		if tool.Name == api.ToolCreateVM {
			networkArg, ok := tool.InputSchema.Properties["network"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, `Network to attach to, default "lan", which every caller shares and which refuses user_data`, networkArg["description"])
		}
	}
	assert.Contains(t, descriptions[api.ToolListNetworks], "a network named lan at startup")
	assert.Contains(t, descriptions[api.ToolCreateNetwork], "unless the lan network is enough")
	for name, description := range descriptions {
		assert.NotContains(t, description, "default network", name)
	}

	session.call(api.ToolCreateNetwork, map[string]any{"name": testNetwork, "cidr": testCIDR}, nil)
	var created vm.VM
	session.call(api.ToolCreateVM, map[string]any{"name": "node-1", "wait_for": "none"}, &created)
	assert.Equal(t, testNetwork, created.Network)
	assert.Equal(t, "10.10.0.2", created.IP)

	// User-data is refused on the shared network, named or implied, and
	// accepted on a network of the caller's own.
	assert.Contains(t, initRes.Instructions, "a VM with user_data needs a network of your own, since the lan network, shared by every caller's VMs, refuses user_data")
	userData := `{"ignition":{"version":"3.4.0"}}`
	for _, args := range []map[string]any{
		{"name": "node-2", "wait_for": "none", "user_data": userData},
		{"name": "node-2", "wait_for": "none", "user_data": userData, "network": testNetwork},
	} {
		assert.Regexp(t, `^invalid_request: invalid request: user_data is refused on the lan network, which every caller's VMs share: create_network a network of your own \(one per cluster\) and pass its name as network$`,
			session.errText(api.ToolCreateVM, args))
	}
	var vms []vm.VM
	session.call(api.ToolListVMs, nil, &vms)
	assert.Len(t, vms, 1, "nothing was created for the refused calls")
	session.call(api.ToolCreateNetwork, map[string]any{"name": "cluster-a", "cidr": "10.11.0.0/24"}, nil)
	session.call(api.ToolCreateVM, map[string]any{"name": "node-2", "wait_for": "none", "user_data": userData, "network": "cluster-a"}, &created)
	assert.Equal(t, "cluster-a", created.Network)
}
