package vm_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/imds/imdstest"
	"github.com/giantswarm/vm-manager/internal/network"
	"github.com/giantswarm/vm-manager/internal/vm"
	"github.com/giantswarm/vm-manager/internal/vm/vmtest"
)

// lookup resolves a lease address the way the IMDS of the harness network
// does for a connection from the VM holding it.
func (h *harness) lookup(ip netip.Addr) (imds.Instance, bool) {
	ctx := h.ctx
	if vmID, ok := h.lan().Holder(ip); ok {
		ctx = network.ConnContext(ctx, &network.IMDSConn{VMID: vmID})
	}
	return h.svc.IMDSDeps(testNetwork).Resolver.LookupByIP(ctx, ip)
}

// imdsClient talks to one network's IMDS listener from a lease address, as
// the guest holding it would.
type imdsClient struct {
	t    *testing.T
	addr string
	http *http.Client
}

func (h *harness) imdsClient(networkName, from string) *imdsClient {
	h.t.Helper()
	n, err := h.nets.Get(networkName)
	require.NoError(h.t, err)
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	return &imdsClient{t: h.t, addr: n.(*vmtest.Network).IMDSAddr, http: &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext}}}
}

func (c *imdsClient) do(method, key string, body []byte) (int, string) {
	c.t.Helper()
	req, err := http.NewRequest(method, "http://"+c.addr+imds.BasePath+key, bytes.NewReader(body))
	require.NoError(c.t, err)
	resp, err := c.http.Do(req)
	require.NoError(c.t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	require.NoError(c.t, err)
	return resp.StatusCode, string(b)
}

func (c *imdsClient) get(key string) (int, string) {
	c.t.Helper()
	return c.do(http.MethodGet, key, nil)
}

// nonce asks for a challenge for imdstest.AKPub and recovers its nonce, as
// the guest's vm-agent does.
func (c *imdsClient) nonce() string {
	c.t.Helper()
	req, err := json.Marshal(imds.ChallengeRequest{AKPub: imdstest.AKPub})
	require.NoError(c.t, err)
	code, body := c.do(http.MethodPost, "/attest/challenge", req)
	require.Equal(c.t, http.StatusOK, code, body)
	var ch imds.Challenge
	require.NoError(c.t, json.Unmarshal([]byte(body), &ch))
	nonce, err := imdstest.Activate(ch)
	require.NoError(c.t, err)
	return nonce
}

func (c *imdsClient) quote(stage imds.Stage, nonce string) (int, imds.QuoteResult) {
	c.t.Helper()
	body, err := json.Marshal(imds.QuoteRequest{Stage: stage, Nonce: nonce, AKPub: imdstest.AKPub, Quote: []byte("q"),
		Signature: []byte("s"), PCRs: map[string]map[string]string{"sha256": {"11": "00"}}})
	require.NoError(c.t, err)
	code, out := c.do(http.MethodPost, "/attest/quote", body)
	var res imds.QuoteResult
	require.NoError(c.t, json.Unmarshal([]byte(out), &res), out)
	return code, res
}

// TestIMDSScopedToNetwork has two networks with the same CIDR and a VM on
// each holding the same address. Each network's IMDS answers with its own
// VM only: instance id, user-data and the attestation record a nonce and a
// quote reach are those of the VM on the network the request arrived on.
func TestIMDSScopedToNetwork(t *testing.T) {
	h := newHarness(t)
	_, err := h.svc.CreateNetwork(h.ctx, network.Spec{Name: "blue", CIDR: "127.0.0.0/24"})
	require.NoError(t, err)

	create := func(name, net, userData string) *vm.VM {
		t.Helper()
		s := h.spec(name)
		s.Network, s.UserData = net, []byte(userData)
		v, err := h.svc.Create(h.ctx, s)
		require.NoError(t, err)
		return v
	}
	red := create("red", testNetwork, `{"owner":"red"}`)
	h.install(red.ID)
	blue := create("blue", "blue", `{"owner":"blue"}`)
	h.waitInstances(3).Exit(0)
	h.waitState(blue.ID, vm.StateBooting)
	require.Equal(t, red.IP, blue.IP, "the first lease of either network")

	onRed, onBlue := h.imdsClient(testNetwork, red.IP), h.imdsClient("blue", blue.IP)
	for range 10 {
		_, id := onRed.get("/instance-id")
		assert.Equal(t, red.ID, id, "the red network's IMDS answers for its own VM")
		_, id = onBlue.get("/instance-id")
		assert.Equal(t, blue.ID, id, "the blue network's IMDS answers for its own VM")
	}
	_, hostname := onBlue.get("/hostname")
	assert.Equal(t, "blue", hostname)
	for _, c := range []*imdsClient{onRed, onBlue} {
		code, _ := c.get("/user-data")
		assert.Equal(t, http.StatusServiceUnavailable, code, "gated until each VM's own initrd quote verifies")
	}

	redNonce := onRed.nonce()
	code, res := onBlue.quote(imds.StageInitrd, onBlue.nonce())
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, res.UserDataReleased)
	code, userData := onBlue.get("/user-data")
	assert.Equal(t, http.StatusOK, code)
	assert.JSONEq(t, `{"owner":"blue"}`, userData)
	code, _ = onRed.get("/user-data")
	assert.Equal(t, http.StatusServiceUnavailable, code, "the blue VM's release does not open the red VM's user-data")

	code, res = onRed.quote(imds.StageInitrd, redNonce)
	assert.Equal(t, http.StatusOK, code, "the red nonce is still unused on its own network")
	assert.True(t, res.UserDataReleased)
	code, userData = onRed.get("/user-data")
	assert.Equal(t, http.StatusOK, code)
	assert.JSONEq(t, `{"owner":"red"}`, userData)

	// Reports are booked to the VM of the network they arrived on.
	code, _ = onBlue.do(http.MethodPost, "/report", []byte(`{"from":"blue"}`))
	assert.Equal(t, http.StatusNoContent, code)
	rep, err := h.svc.Report(blue.ID)
	require.NoError(t, err)
	assert.JSONEq(t, `{"from":"blue"}`, string(rep))
	rep, err = h.svc.Report(red.ID)
	require.NoError(t, err)
	assert.Empty(t, rep)

	// An address leased on one network only is a stranger on the other.
	green := create("green", testNetwork, `{"owner":"green"}`)
	require.NotEqual(t, red.IP, green.IP)
	_, ok := h.svc.IMDSDeps("blue").Resolver.LookupByIP(h.ctx, netip.MustParseAddr(green.IP))
	assert.False(t, ok, "no VM holds %s on the blue network", green.IP)
	code, body := h.imdsClient("blue", green.IP).get("/instance-id")
	assert.Equal(t, http.StatusForbidden, code)
	assert.True(t, strings.HasPrefix(body, "forbidden"), body)
	inst, ok := h.lookup(netip.MustParseAddr(green.IP))
	require.True(t, ok)
	assert.Equal(t, green.ID, inst.ID)

	// A nonce issued on one network is not accepted on the other, and the
	// rejected quote lands on the VM of the network it arrived on, whose
	// boot it ends.
	redNonce = onRed.nonce()
	code, res = onBlue.quote(imds.StageReady, redNonce)
	assert.Equal(t, http.StatusForbidden, code)
	assert.False(t, res.Verified)
	assert.Equal(t, "unknown or expired nonce", res.Message)
	att, err := h.svc.Attestation(red.ID)
	require.NoError(t, err)
	assert.Nil(t, att.Ready, "a quote from the blue network never reaches the red VM's record")
	att, err = h.svc.Attestation(blue.ID)
	require.NoError(t, err)
	require.NotNil(t, att.Ready, "the blue VM's own record has the rejection")
	assert.False(t, att.Ready.Verified)
	assert.Equal(t, "ready attestation rejected: unknown or expired nonce", h.waitState(blue.ID, vm.StateFailed).LastError)
	assert.Equal(t, vm.StateAttesting, h.waitState(red.ID, vm.StateAttesting).State, "the red VM boots on")
}

// TestUserDataConsumed follows user-data through a VM's first boot: served
// once released, dropped from memory and disk as soon as the boot is past
// Ignition (its verified ready quote), 410 from then on, across
// restarts and reboots, and no later boot runs Ignition.
func TestUserDataConsumed(t *testing.T) {
	const userData = `{"ignition":{"version":"3.4.0"}}`

	t.Run("verified ready quote of the boot it was released to", func(t *testing.T) {
		h := newHarness(t)
		v, err := h.svc.Create(h.ctx, h.spec("quoted"))
		require.NoError(t, err)
		h.install(v.ID)
		c := h.imdsClient(testNetwork, v.IP)
		assert.FileExists(t, v.Paths.UserData)

		code, res := c.quote(imds.StageReady, c.nonce())
		require.Equal(t, http.StatusOK, code)
		require.True(t, res.Verified)
		code, _ = c.get("/user-data")
		assert.Equal(t, http.StatusServiceUnavailable, code, "a ready quote before the release consumes nothing")
		assert.FileExists(t, v.Paths.UserData)

		// A restart stops the VM; the next boot runs Ignition again, with
		// the user-data reloaded from disk.
		h.restart()
		inst, ok := h.lookup(netip.MustParseAddr(v.IP))
		require.True(t, ok)
		assert.JSONEq(t, userData, string(inst.UserData), "reloaded while not consumed")
		_, err = h.svc.Start(h.ctx, v.ID)
		require.NoError(t, err)
		assert.Equal(t, "ignition.firstboot", h.waitInstances(3).Spec().KernelCmdlineExtra)
		c = h.imdsClient(testNetwork, v.IP)

		code, _ = c.quote(imds.StageInitrd, c.nonce())
		require.Equal(t, http.StatusOK, code)
		code, body := c.get("/user-data")
		require.Equal(t, http.StatusOK, code)
		assert.JSONEq(t, userData, body)

		code, res = c.quote(imds.StageReady, c.nonce())
		require.Equal(t, http.StatusOK, code)
		require.True(t, res.Verified)
		got, err := h.svc.Get(v.ID)
		require.NoError(t, err)
		require.NotNil(t, got.UserDataConsumedAt)
		assert.Nil(t, got.ReadyAt, "consumed before READY=1")
		assert.False(t, got.Booted)
		assertConsumed(t, h, got, c)

		// The boot ends before READY=1; the next one does not run Ignition,
		// which would find nothing, and nothing comes back from disk.
		_, err = h.svc.Stop(h.ctx, v.ID)
		require.NoError(t, err)
		h.restart()
		_, err = h.svc.Start(h.ctx, v.ID)
		require.NoError(t, err)
		assert.Empty(t, h.waitInstances(4).Spec().KernelCmdlineExtra, "no ignition.firstboot once consumed")
		got, err = h.svc.Get(v.ID)
		require.NoError(t, err)
		assertConsumed(t, h, got, h.imdsClient(testNetwork, v.IP))
	})

	t.Run("booted under an earlier vm-manager", func(t *testing.T) {
		h := newHarness(t)
		v := h.create("older")
		h.install(v.ID)
		v = h.ready(v.ID, v.CID)
		require.NoError(t, h.svc.Close(h.ctx))
		// What an earlier vm-manager left: a booted VM with its user-data.
		v.UserDataConsumedAt = nil
		require.NoError(t, vm.WriteJSON(filepath.Join(v.Paths.Dir, vm.RecordFile), v))
		require.NoError(t, os.WriteFile(v.Paths.UserData, []byte(userData), 0o600))
		h.nets = vmtest.NewNetworks(h.ev)
		h.start()
		got, err := h.svc.Get(v.ID)
		require.NoError(t, err)
		require.NotNil(t, got.UserDataConsumedAt, "consumed on Load")
		assertConsumed(t, h, got, h.imdsClient(testNetwork, v.IP))
	})
}

// assertConsumed checks a VM whose user-data was consumed: nothing in
// memory, nothing on disk, 410 from the IMDS.
func assertConsumed(t *testing.T, h *harness, v *vm.VM, c *imdsClient) {
	t.Helper()
	inst, ok := h.lookup(netip.MustParseAddr(v.IP))
	require.True(t, ok)
	assert.True(t, inst.UserDataConsumed)
	assert.Empty(t, inst.UserData, "no copy in memory")
	assert.NoFileExists(t, v.Paths.UserData, "no copy on disk")
	code, body := c.get("/user-data")
	assert.Equal(t, http.StatusGone, code)
	assert.Contains(t, body, "consumed")
}
