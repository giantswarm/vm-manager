package network

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// Port security. Every VM has a port of its own on the switch: a unix socket
// only its QEMU connects to, named after the host number of its lease. A
// connection on that socket
// is that VM, whatever it sends, and every frame it sends must carry the VM's
// lease: the source MAC is the leased MAC, an IPv4 packet's source is the
// leased address (or 0.0.0.0 for a DHCP request, before the guest has one),
// an ARP packet's sender is the leased MAC and address (or 0.0.0.0 for an
// address probe). Anything else, IPv6 and VLAN tags included, is dropped
// before the switch sees it, so a VM can neither take a peer's address or
// MAC nor teach the switch or the gateway a binding that is not its own.
// Frames with another MAC or address than the lease's are counted and a
// port's first one is a warning; the rest is noise every guest sends.
const (
	// portSocketSuffix follows the lease's host number in the name of its
	// port's socket.
	portSocketSuffix = ".sock"
	// maxFrame is the largest frame a port accepts: the switch's own limit
	// for the stream protocol.
	maxFrame = 128 * 1024
	// frameHeader is the stream framing: a 32-bit big-endian length.
	frameHeader = 4
	// dhcpClientPort and dhcpServerPort are the only ports an unaddressed
	// guest may send from and to.
	dhcpClientPort = 68
	dhcpServerPort = 67
)

// port is one VM's seat on the switch: its socket and listener, the lease
// every frame from it must carry, and its live QEMU connections.
type port struct {
	vmID   string
	mac    net.HardwareAddr
	ip     netip.Addr
	socket string
	ln     net.Listener
	conns  map[net.Conn]struct{}
	// warned is set once the first dropped frame of the port was logged
	// at warning level; later ones are debug lines.
	warned atomic.Bool
}

// portSocket is the socket path of the port leased ip: <dir>/<n>.sock, n the
// host number of ip in the network (2 for a.b.c.2 in a /24), so the path is
// no longer than the network's directory allows (checked at creation).
func portSocket(dir string, l layout, ip netip.Addr) string {
	return filepath.Join(dir, strconv.FormatUint(uint64(l.hostNumber(ip)), 10)+portSocketSuffix)
}

// openPortLocked starts listening on vmID's socket for the VM holding ip;
// a port that is open already is returned as it is. The caller holds n.mu.
func (n *Network) openPortLocked(vmID string, ip netip.Addr) (*port, error) {
	if p, ok := n.ports[vmID]; ok {
		return p, nil
	}
	socket := portSocket(n.dir, n.layout, ip)
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove stale socket: %w", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(n.ctx, "unix", socket)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", socket, err)
	}
	p := &port{vmID: vmID, mac: macFor(n.spec.Name, ip), ip: ip, socket: socket, ln: ln, conns: make(map[net.Conn]struct{})}
	n.ports[vmID] = p
	n.wg.Add(1)
	go n.servePort(p)
	return p, nil
}

// closePortLocked stops vmID's port: no new connection, the live ones
// dropped, the socket removed. The caller holds n.mu.
func (n *Network) closePortLocked(p *port) {
	delete(n.ports, p.vmID)
	_ = p.ln.Close()
	for c := range p.conns {
		_ = c.Close()
	}
	if err := os.Remove(p.socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		n.log.Warn("remove port socket", "vm", p.vmID, "err", err)
	}
}

// servePort accepts the QEMU connections of one VM until its port closes
// and plugs each into the switch behind the port's frame filter.
func (n *Network) servePort(p *port) {
	defer n.wg.Done()
	for {
		raw, err := p.ln.Accept()
		if err != nil {
			if n.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			n.log.Error("accept qemu connection", "vm", p.vmID, "err", err)
			time.Sleep(acceptRetry)
			continue
		}
		counted := countingConn{Conn: raw, read: &n.received, written: &n.sent}
		conn := &portConn{Conn: counted, r: bufio.NewReader(counted), port: p, net: n}
		if !n.trackPort(p, conn) {
			_ = conn.Close()
			continue
		}
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			defer n.untrackPort(p, conn)
			n.log.Debug("qemu connected", "vm", p.vmID)
			if err := n.vn.AcceptQemu(n.ctx, conn); err != nil && n.ctx.Err() == nil {
				n.log.Debug("qemu disconnected", "vm", p.vmID, "err", err)
			}
		}()
	}
}

func (n *Network) trackPort(p *port, c net.Conn) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.ports[p.vmID] != p {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (n *Network) untrackPort(p *port, c net.Conn) {
	n.mu.Lock()
	delete(p.conns, c)
	n.mu.Unlock()
	_ = c.Close()
}

// portConn is a QEMU connection seen through its port's filter: Read hands
// the switch only the frames the VM may send.
type portConn struct {
	net.Conn
	r       *bufio.Reader
	port    *port
	net     *Network
	pending []byte
}

// Read returns the next allowed frames, length prefix included, and drops
// the rest. A length beyond maxFrame ends the connection, as the switch
// would.
func (c *portConn) Read(b []byte) (int, error) {
	for len(c.pending) == 0 {
		var size [frameHeader]byte
		if _, err := io.ReadFull(c.r, size[:]); err != nil {
			return 0, err
		}
		length := binary.BigEndian.Uint32(size[:])
		if length > maxFrame {
			return 0, fmt.Errorf("frame of %d bytes exceeds %d", length, maxFrame)
		}
		buf := make([]byte, frameHeader+int(length))
		copy(buf, size[:])
		if _, err := io.ReadFull(c.r, buf[frameHeader:]); err != nil {
			return 0, err
		}
		switch v := checkFrame(buf[frameHeader:], c.port.mac, c.port.ip); {
		case v.spoof:
			c.net.dropped.Add(1)
			log := c.net.log.Debug
			if c.port.warned.CompareAndSwap(false, true) {
				log = c.net.log.Warn
			}
			log("frame dropped: not the VM's lease", "vm", c.port.vmID, "reason", v.reason)
			continue
		case v.reason != "":
			c.net.log.Debug("frame dropped: not carried", "vm", c.port.vmID, "reason", v.reason)
			continue
		}
		c.pending = buf
	}
	n := copy(b, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// verdict is checkFrame's answer: why a frame is dropped ("" when it may
// pass), and whether it impersonates, carrying another MAC or address than
// the lease's, rather than being traffic the network does not carry (IPv6,
// an unaddressed packet that is no DHCP request, a malformed frame), which
// every guest sends some of.
type verdict struct {
	reason string
	spoof  bool
}

var pass verdict

func noise(reason string) verdict { return verdict{reason: reason} }
func spoof(reason string) verdict { return verdict{reason: reason, spoof: true} }

// checkFrame judges a frame a VM with the lease mac/ip sent.
func checkFrame(frame []byte, mac net.HardwareAddr, ip netip.Addr) verdict {
	if len(frame) < header.EthernetMinimumSize {
		return noise("short frame")
	}
	eth := header.Ethernet(frame)
	if src := eth.SourceAddress(); string(src) != string(mac) {
		return spoof("source mac " + src.String())
	}
	payload := frame[header.EthernetMinimumSize:]
	switch eth.Type() {
	case header.IPv4ProtocolNumber:
		return checkIPv4(payload, ip)
	case header.ARPProtocolNumber:
		return checkARP(payload, mac, ip)
	default:
		return noise(fmt.Sprintf("ethertype %#04x", binary.BigEndian.Uint16(frame[header.EthernetMinimumSize-2:])))
	}
}

func checkIPv4(payload []byte, ip netip.Addr) verdict {
	if len(payload) < header.IPv4MinimumSize {
		return noise("short ipv4 packet")
	}
	pkt := header.IPv4(payload)
	hlen := int(pkt.HeaderLength())
	if hlen < header.IPv4MinimumSize || len(payload) < hlen {
		return noise("bad ipv4 header")
	}
	src := netip.AddrFrom4(pkt.SourceAddress().As4())
	switch {
	case src == ip:
		return pass
	case !src.IsUnspecified():
		return spoof("source address " + src.String())
	case dhcpRequest(pkt, hlen):
		return pass
	default:
		return noise(fmt.Sprintf("unaddressed ip protocol %d, not a dhcp request", pkt.Protocol()))
	}
}

// dhcpRequest reports whether an unaddressed guest's packet is a DHCP
// request: an unfragmented UDP datagram from the client to the server port.
func dhcpRequest(pkt header.IPv4, hlen int) bool {
	if pkt.TransportProtocol() != header.UDPProtocolNumber || pkt.More() || pkt.FragmentOffset() != 0 {
		return false
	}
	if len(pkt) < hlen+header.UDPMinimumSize {
		return false
	}
	udp := header.UDP(pkt[hlen:])
	return udp.SourcePort() == dhcpClientPort && udp.DestinationPort() == dhcpServerPort
}

func checkARP(payload []byte, mac net.HardwareAddr, ip netip.Addr) verdict {
	if len(payload) < header.ARPSize {
		return noise("short arp packet")
	}
	arp := header.ARP(payload)
	if !arp.IsValid() {
		return noise("arp not ethernet/ipv4")
	}
	if string(arp.HardwareAddressSender()) != string(mac) {
		return spoof("arp sender mac " + net.HardwareAddr(arp.HardwareAddressSender()).String())
	}
	sender, _ := netip.AddrFromSlice(arp.ProtocolAddressSender())
	if sender != ip && !sender.IsUnspecified() {
		return spoof("arp sender address " + sender.String())
	}
	return pass
}

// IMDSConn is a connection the IMDS listener accepted: VMID is the VM whose
// port the connection came through.
type IMDSConn struct {
	net.Conn
	VMID string
}

// imdsListener names the VM behind every IMDS connection: the frames of a
// connection's client address can only have come through the port leased
// that address, so the port's VM is the caller. A connection from an
// address no connected port holds (the host dialing in, say) is handed out
// as it is, without a VM, and gets nothing but a refusal.
type imdsListener struct {
	net.Listener
	n *Network
}

func (l imdsListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if vmID, ok := l.n.connectedPort(c.RemoteAddr()); ok {
		return &IMDSConn{Conn: c, VMID: vmID}, nil
	}
	l.n.log.Debug("imds connection from an address no connected VM holds", "client", c.RemoteAddr())
	return c, nil
}

// connectedPort returns the VM whose port holds addr's address and has a
// live QEMU connection.
func (n *Network) connectedPort(addr net.Addr) (string, bool) {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return "", false
	}
	ip := ap.Addr().Unmap()
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, p := range n.ports {
		if p.ip == ip && len(p.conns) > 0 {
			return p.vmID, true
		}
	}
	return "", false
}

type callerKey struct{}

// ConnContext is the http.Server ConnContext of an IMDS server: it puts the
// VM an IMDSConn came from into the context of every request on it.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if ic, ok := c.(*IMDSConn); ok {
		return context.WithValue(ctx, callerKey{}, ic.VMID)
	}
	return ctx
}

// CallerVM is the VM ConnContext found for a request's connection.
func CallerVM(ctx context.Context) (string, bool) {
	vmID, ok := ctx.Value(callerKey{}).(string)
	return vmID, ok && vmID != ""
}
