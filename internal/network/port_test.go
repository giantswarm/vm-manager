package network

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func ethFrame(src net.HardwareAddr, typ tcpip.NetworkProtocolNumber, payload []byte) []byte {
	b := make([]byte, header.EthernetMinimumSize+len(payload))
	header.Ethernet(b).Encode(&header.EthernetFields{SrcAddr: tcpip.LinkAddress(src), DstAddr: header.EthernetBroadcastAddress, Type: typ})
	copy(b[header.EthernetMinimumSize:], payload)
	return b
}

func udpPacket(src netip.Addr, sport, dport uint16, flags uint8) []byte {
	b := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize)
	header.IPv4(b).Encode(&header.IPv4Fields{
		TotalLength: header.IPv4MinimumSize + header.UDPMinimumSize, TTL: 64, Protocol: uint8(header.UDPProtocolNumber), Flags: flags,
		SrcAddr: tcpip.AddrFrom4(src.As4()), DstAddr: tcpip.AddrFrom4([4]byte{255, 255, 255, 255}),
	})
	header.UDP(b[header.IPv4MinimumSize:]).Encode(&header.UDPFields{SrcPort: sport, DstPort: dport, Length: header.UDPMinimumSize})
	return b
}

func tcpPacket(src netip.Addr) []byte {
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	header.IPv4(b).Encode(&header.IPv4Fields{
		TotalLength: header.IPv4MinimumSize + header.TCPMinimumSize, TTL: 64, Protocol: uint8(header.TCPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4(src.As4()), DstAddr: tcpip.AddrFrom4([4]byte{169, 254, 169, 254}),
	})
	return b
}

func arpPacket(sha net.HardwareAddr, spa netip.Addr) []byte {
	b := make([]byte, header.ARPSize)
	a := header.ARP(b)
	a.SetIPv4OverEthernet()
	a.SetOp(header.ARPReply)
	copy(a.HardwareAddressSender(), sha)
	copy(a.ProtocolAddressSender(), spa.AsSlice())
	return b
}

// TestCheckFrame pins the port filter: what a VM with a lease may send.
func TestCheckFrame(t *testing.T) {
	ip, peerIP := netip.MustParseAddr("10.42.0.2"), netip.MustParseAddr("10.42.0.3")
	mac, peerMAC := macFor("dev", ip), macFor("dev", peerIP)
	unspecified := netip.IPv4Unspecified()
	for _, tc := range []struct {
		name  string
		frame []byte
		want  string
		spoof bool
	}{
		{"own address", ethFrame(mac, header.IPv4ProtocolNumber, tcpPacket(ip)), "", false},
		{"peer's address", ethFrame(mac, header.IPv4ProtocolNumber, tcpPacket(peerIP)), "source address 10.42.0.3", true},
		{"peer's mac", ethFrame(peerMAC, header.IPv4ProtocolNumber, tcpPacket(ip)), "source mac " + peerMAC.String(), true},
		{"dhcp request before a lease", ethFrame(mac, header.IPv4ProtocolNumber, udpPacket(unspecified, dhcpClientPort, dhcpServerPort, 0)), "", false},
		{"unaddressed dns", ethFrame(mac, header.IPv4ProtocolNumber, udpPacket(unspecified, dhcpClientPort, 53, 0)), "unaddressed ip protocol 17, not a dhcp request", false},
		{"unaddressed from another port", ethFrame(mac, header.IPv4ProtocolNumber, udpPacket(unspecified, 1068, dhcpServerPort, 0)), "unaddressed ip protocol 17, not a dhcp request", false},
		{"unaddressed fragment", ethFrame(mac, header.IPv4ProtocolNumber, udpPacket(unspecified, dhcpClientPort, dhcpServerPort, header.IPv4FlagMoreFragments)), "unaddressed ip protocol 17, not a dhcp request", false},
		{"unaddressed tcp", ethFrame(mac, header.IPv4ProtocolNumber, tcpPacket(unspecified)), "unaddressed ip protocol 6, not a dhcp request", false},
		{"arp for itself", ethFrame(mac, header.ARPProtocolNumber, arpPacket(mac, ip)), "", false},
		{"arp probe", ethFrame(mac, header.ARPProtocolNumber, arpPacket(mac, unspecified)), "", false},
		{"arp claiming the peer's address", ethFrame(mac, header.ARPProtocolNumber, arpPacket(mac, peerIP)), "arp sender address 10.42.0.3", true},
		{"arp claiming the peer's mac", ethFrame(mac, header.ARPProtocolNumber, arpPacket(peerMAC, ip)), "arp sender mac " + peerMAC.String(), true},
		{"ipv6", ethFrame(mac, header.IPv6ProtocolNumber, make([]byte, header.IPv6MinimumSize)), "ethertype 0x86dd", false},
		{"vlan tag", ethFrame(mac, 0x8100, make([]byte, 32)), "ethertype 0x8100", false},
		{"short frame", make([]byte, header.EthernetMinimumSize-1), "short frame", false},
		{"short ipv4", ethFrame(mac, header.IPv4ProtocolNumber, make([]byte, header.IPv4MinimumSize-1)), "short ipv4 packet", false},
		{"short arp", ethFrame(mac, header.ARPProtocolNumber, make([]byte, header.ARPSize-1)), "short arp packet", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, verdict{reason: tc.want, spoof: tc.spoof}, checkFrame(tc.frame, mac, ip))
		})
	}
}

// TestPortSecurity runs in-process guests on their own ports and one that
// takes a peer's identity on its port: with the peer's address, and with the
// peer's MAC and address. Neither reaches the IMDS, the gateway or another
// VM, the switch and the gateway learn nothing from them, and the peer keeps
// working under its own identity.
func TestPortSecurity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m := newTestManager(t)
	n, err := m.Create(ctx, Spec{Name: "lab", CIDR: "10.77.0.0/24", EnableIMDS: true})
	require.NoError(t, err)
	attach := func(id string) *Attachment {
		t.Helper()
		a, err := n.Attach(ctx, id)
		require.NoError(t, err)
		return a
	}
	att1, att2, att3 := attach("vm-1"), attach("vm-2"), attach("vm-3")
	require.NotEqual(t, att2.SocketPath, att3.SocketPath)

	var (
		mu      sync.Mutex
		callers []string
	)
	imds, err := n.ListenIMDS()
	require.NoError(t, err)
	imdsSrv := &http.Server{ReadHeaderTimeout: time.Second, ConnContext: ConnContext, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vmID, ok := CallerVM(r.Context())
		if !ok {
			vmID = "(none)"
		}
		mu.Lock()
		callers = append(callers, vmID)
		mu.Unlock()
		_, _ = io.WriteString(w, vmID)
	})}
	go func() { _ = imdsSrv.Serve(imds) }()
	t.Cleanup(func() { _ = imdsSrv.Close() })

	vm1, vm2 := newFakeVM(t, n, att1), newFakeVM(t, n, att2)
	const echoPort = 2222
	vm1.echoListener(t, echoPort)
	echoAddr := net.JoinHostPort(att1.IP.String(), strconv.Itoa(echoPort))
	assert.Equal(t, "vm-2", get(t, vm2.httpClient(), "http://"+IMDSAddress+"/"), "the peer before the attack")

	refused := func(t *testing.T, vm *fakeVM, what string) {
		t.Helper()
		short, done := context.WithTimeout(ctx, time.Second)
		defer done()
		for _, addr := range []string{IMDSAddress, echoAddr, net.JoinHostPort(n.GatewayIP().String(), "53")} {
			c, err := vm.dial(short, addr)
			if err == nil {
				_ = c.Close()
			}
			assert.Error(t, err, "%s reached %s", what, addr)
		}
	}
	before := n.Stats().FramesDropped
	t.Run("the peer's address on its own port", func(t *testing.T) {
		spoof := *att3
		spoof.IP = att2.IP
		refused(t, newFakeVM(t, n, &spoof), "vm-3 with vm-2's address")
	})
	t.Run("the peer's MAC and address on its own port", func(t *testing.T) {
		spoof := *att3
		spoof.IP, spoof.MAC = att2.IP, att2.MAC
		refused(t, newFakeVM(t, n, &spoof), "vm-3 with vm-2's MAC and address")
	})
	assert.Greater(t, n.Stats().FramesDropped, before, "the spoofed frames were counted")

	t.Run("the peer is unaffected", func(t *testing.T) {
		assert.Equal(t, "vm-2", get(t, vm2.httpClient(), "http://"+IMDSAddress+"/"), "the IMDS still names vm-2 for vm-2")
		c, err := vm2.dial(ctx, echoAddr)
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		echo(t, c, "vm-2 reaches vm-1 under its own identity")
	})
	mu.Lock()
	defer mu.Unlock()
	assert.NotContains(t, callers, "vm-3", "no request from vm-3's port reached the IMDS")
}

// stubListener accepts one connection from a fixed client address.
type stubListener struct {
	net.Listener
	conn net.Conn
}

func (l stubListener) Accept() (net.Conn, error) { return l.conn, nil }

type stubConn struct {
	net.Conn
	remote net.Addr
}

func (c stubConn) RemoteAddr() net.Addr { return c.remote }

func TestIMDSListenerNamesNoVMForAnUnknownAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m := newTestManager(t)
	n, err := m.Create(ctx, Spec{Name: "lab", CIDR: "10.77.0.0/24", EnableIMDS: true})
	require.NoError(t, err)
	_, err = n.Attach(ctx, "vm-1")
	require.NoError(t, err)

	for name, remote := range map[string]net.Addr{
		"a leased address without a connected port": &net.TCPAddr{IP: net.ParseIP("10.77.0.2"), Port: 40000},
		"an address nobody leased":                  &net.TCPAddr{IP: net.ParseIP("10.77.0.9"), Port: 40000},
		"no address at all":                         stubAddr("pipe"),
	} {
		t.Run(name, func(t *testing.T) {
			ln := imdsListener{Listener: stubListener{conn: stubConn{remote: remote}}, n: n}
			c, err := ln.Accept()
			require.NoError(t, err)
			_, named := c.(*IMDSConn)
			assert.False(t, named, "the connection names no VM")
			_, ok := CallerVM(ConnContext(ctx, c))
			assert.False(t, ok)
		})
	}
}

type stubAddr string

func (a stubAddr) Network() string { return string(a) }
func (a stubAddr) String() string  { return string(a) }
