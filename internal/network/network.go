package network

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/containers/gvisor-tap-vsock/pkg/virtualnetwork"

	"github.com/giantswarm/vm-manager/internal/apierr"
)

// QEMU attachment parameters.
const (
	// mtu is the guest MTU announced over DHCP.
	mtu = 1500
	// loopback is what the host alias address translates to.
	loopback = "127.0.0.1"
	// maxSocketPath is the unix socket path limit minus the terminator.
	maxSocketPath = 107
	// acceptRetry is the pause after an unexpected Accept error.
	acceptRetry = 100 * time.Millisecond
)

// Attachment is a VM's seat on a network: the MAC the runtime gives the NIC,
// the IP DHCP will lease to it and the QEMU arguments that connect them.
type Attachment struct {
	VMID string     `json:"vmID"`
	MAC  string     `json:"mac"`
	IP   netip.Addr `json:"ip"`
	// SocketPath is the VM's own QEMU unix socket on the network, its
	// port: <network dir>/<n>.sock, n the host number of IP.
	SocketPath string `json:"socketPath"`
}

// Lease is one VM's address on a network.
type Lease struct {
	VMID string     `json:"vmID"`
	MAC  string     `json:"mac"`
	IP   netip.Addr `json:"ip"`
}

// Stats are the network's traffic counters.
type Stats struct {
	// BytesSent is the byte count delivered to VMs over their QEMU sockets.
	BytesSent uint64 `json:"bytesSent"`
	// BytesReceived is the byte count received from VMs over their QEMU sockets.
	BytesReceived uint64 `json:"bytesReceived"`
	// FramesDropped counts the frames VMs sent with another MAC or address
	// than their lease's, which port security dropped before the switch.
	FramesDropped uint64 `json:"framesDropped"`
	// Attachments is the number of VMs holding a lease.
	Attachments int `json:"attachments"`
}

// State is everything needed to rebuild a network after a restart.
type State struct {
	Spec Spec `json:"spec"`
	// Leases maps VM id to IP address.
	Leases map[string]string `json:"leases,omitempty"`
}

// Network is one L2 segment with its gateway stack.
type Network struct {
	spec   Spec
	layout layout
	log    *slog.Logger
	dir    string
	vn     *virtualnetwork.VirtualNetwork

	// ctx ends when the network closes; QEMU connections and forwards hang
	// off it.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// sent and received count frame bytes to and from VMs, including the
	// four-byte length prefix of every frame; dropped counts the frames
	// port security refused.
	sent, received, dropped atomic.Uint64

	mu     sync.Mutex
	leases map[string]netip.Addr
	// ports are the open ports by VM ID: one per lease.
	ports  map[string]*port
	closed bool
}

// countingConn tallies the bytes flowing through a QEMU connection.
type countingConn struct {
	net.Conn
	read, written *atomic.Uint64
}

func (c countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(uint64(n)) // #nosec G115 -- n is never negative
	return n, err
}

func (c countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(uint64(n)) // #nosec G115 -- n is never negative
	return n, err
}

// newNetwork validates spec and leases, builds the gateway stack and opens
// the port of every restored lease under dir.
func newNetwork(ctx context.Context, dir string, spec Spec, leases map[string]string, log *slog.Logger) (*Network, error) {
	l, err := resolve(spec)
	if err != nil {
		return nil, err
	}
	restored, err := parseLeases(l, leases)
	if err != nil {
		return nil, err
	}
	if longest := portSocket(dir, l, l.host); len(longest) > maxSocketPath {
		return nil, fmt.Errorf("%w: socket path %q exceeds %d bytes", apierr.ErrInvalid, longest, maxSocketPath)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create network dir: %w", err)
	}
	vn, err := virtualnetwork.New(configuration(spec, l))
	if err != nil {
		return nil, fmt.Errorf("create virtual network: %w", err)
	}
	serveCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	n := &Network{
		spec:   spec,
		layout: l,
		log:    log.With("network", spec.Name),
		dir:    dir,
		vn:     vn,
		ctx:    serveCtx,
		cancel: cancel,
		leases: restored,
		ports:  make(map[string]*port),
	}
	n.mu.Lock()
	for vmID, ip := range restored {
		if _, err := n.openPortLocked(vmID, ip); err != nil {
			n.mu.Unlock()
			_ = n.Close()
			return nil, err
		}
	}
	n.mu.Unlock()
	n.log.Info("network up", "cidr", l.prefix, "gateway", l.gateway, "host", l.host, "dir", dir, "imds", spec.EnableIMDS, "hostAlias", spec.EnableHostAlias)
	return n, nil
}

// configuration builds the gvisor-tap-vsock configuration: the gateway with
// its virtual IPs, the opt-in NAT of the host alias to loopback and the
// complete static lease table.
func configuration(spec Spec, l layout) *types.Configuration {
	static := make(map[string]string, l.poolSize()+2)
	l.eachPool(func(ip netip.Addr) bool {
		static[ip.String()] = macFor(spec.Name, ip).String()
		return true
	})
	// The library reserves the gateway itself but would lease the host alias
	// and even the broadcast address to a MAC it does not know; block both.
	static[l.host.String()] = macFor(spec.Name, l.host).String()
	static[l.broadcast.String()] = macFor(spec.Name, l.broadcast).String()
	virtualIPs := []string{l.host.String()}
	if spec.EnableIMDS {
		virtualIPs = append(virtualIPs, IMDSIP)
	}
	cfg := &types.Configuration{
		MTU:               mtu,
		Subnet:            l.prefix.String(),
		GatewayIP:         l.gateway.String(),
		GatewayMacAddress: macFor(spec.Name, l.gateway).String(),
		GatewayVirtualIPs: virtualIPs,
		DHCPStaticLeases:  static,
		Protocol:          types.QemuProtocol,
	}
	if spec.EnableHostAlias {
		cfg.NAT = map[string]string{l.host.String(): loopback}
	}
	if spec.DNSSearchDomain != "" {
		cfg.DNSSearchDomains = []string{spec.DNSSearchDomain}
	}
	return cfg
}

// parseLeases checks restored leases against the pool: every IP must be a
// pool address and held by one VM only.
func parseLeases(l layout, leases map[string]string) (map[string]netip.Addr, error) {
	out := make(map[string]netip.Addr, len(leases))
	used := make(map[netip.Addr]string, len(leases))
	for vmID, s := range leases {
		if vmID == "" {
			return nil, fmt.Errorf("%w: lease for %s has an empty vm id", apierr.ErrInvalid, s)
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%w: lease for %s: %v", apierr.ErrInvalid, vmID, err)
		}
		if !l.poolContains(ip) {
			return nil, fmt.Errorf("%w: lease %s for %s is outside the pool of %s", apierr.ErrInvalid, ip, vmID, l.prefix)
		}
		if other, dup := used[ip]; dup {
			return nil, fmt.Errorf("%w: lease %s held by both %s and %s", apierr.ErrInvalid, ip, other, vmID)
		}
		used[ip] = vmID
		out[vmID] = ip
	}
	return out, nil
}

// Name is the network name.
func (n *Network) Name() string { return n.spec.Name }

// Spec is the network's specification.
func (n *Network) Spec() Spec { return n.spec }

// GatewayIP is the gateway, DHCP and DNS address of the network.
func (n *Network) GatewayIP() netip.Addr { return n.layout.gateway }

// HostIP is the address on which guests reach the host's loopback services.
func (n *Network) HostIP() netip.Addr { return n.layout.host }

// Prefix is the network's CIDR.
func (n *Network) Prefix() netip.Prefix { return n.layout.prefix }

// State is a snapshot for persistence.
func (n *Network) State() State {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := State{Spec: n.spec, Leases: make(map[string]string, len(n.leases))}
	for vmID, ip := range n.leases {
		s.Leases[vmID] = ip.String()
	}
	return s
}

// Attach gives vmID the lowest free pool address and opens its port; a VM
// that already holds a lease gets it back. It fails with apierr.ErrConflict
// when the pool is exhausted or the network is closed, apierr.ErrInvalid for
// an empty ID.
func (n *Network) Attach(ctx context.Context, vmID string) (*Attachment, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if vmID == "" {
		return nil, fmt.Errorf("%w: vm id is empty", apierr.ErrInvalid)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, fmt.Errorf("%w: network %s is closed", apierr.ErrConflict, n.spec.Name)
	}
	ip, leased := n.leases[vmID]
	if !leased {
		var ok bool
		if ip, ok = n.freeAddrLocked(); !ok {
			return nil, fmt.Errorf("%w: network %s has no free address", apierr.ErrConflict, n.spec.Name)
		}
	}
	p, err := n.openPortLocked(vmID, ip)
	if err != nil {
		return nil, err
	}
	if !leased {
		n.leases[vmID] = ip
		n.log.Info("attached", "vm", vmID, "ip", ip, "mac", p.mac, "socket", p.socket)
	}
	return n.attachment(vmID, ip), nil
}

func (n *Network) freeAddrLocked() (netip.Addr, bool) {
	used := make(map[netip.Addr]struct{}, len(n.leases))
	for _, ip := range n.leases {
		used[ip] = struct{}{}
	}
	var free netip.Addr
	n.layout.eachPool(func(ip netip.Addr) bool {
		if _, taken := used[ip]; taken {
			return true
		}
		free = ip
		return false
	})
	return free, free.IsValid()
}

func (n *Network) attachment(vmID string, ip netip.Addr) *Attachment {
	return &Attachment{VMID: vmID, MAC: macFor(n.spec.Name, ip).String(), IP: ip, SocketPath: portSocket(n.dir, n.layout, ip)}
}

// Detach releases vmID's address and closes its port, dropping a QEMU
// connection that is still there; stop the VM first.
func (n *Network) Detach(vmID string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	ip, ok := n.leases[vmID]
	if !ok {
		return fmt.Errorf("%w: vm %s is not attached to %s", apierr.ErrNotFound, vmID, n.spec.Name)
	}
	delete(n.leases, vmID)
	if p, ok := n.ports[vmID]; ok {
		n.closePortLocked(p)
	}
	n.log.Info("detached", "vm", vmID, "ip", ip)
	return nil
}

// Leases lists the attached VMs ordered by address.
func (n *Network) Leases() []Lease {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]Lease, 0, len(n.leases))
	for vmID, ip := range n.leases {
		out = append(out, Lease{VMID: vmID, MAC: macFor(n.spec.Name, ip).String(), IP: ip})
	}
	slices.SortFunc(out, func(a, b Lease) int { return a.IP.Compare(b.IP) })
	return out
}

// Stats returns the traffic counters.
func (n *Network) Stats() Stats {
	n.mu.Lock()
	attached := len(n.leases)
	n.mu.Unlock()
	return Stats{BytesSent: n.sent.Load(), BytesReceived: n.received.Load(), FramesDropped: n.dropped.Load(), Attachments: attached}
}

// Dial opens a TCP connection from the host into the network; addr is
// "ip:port" of a guest.
func (n *Network) Dial(ctx context.Context, addr string) (net.Conn, error) {
	if n.isClosed() {
		return nil, fmt.Errorf("%w: network %s is closed", apierr.ErrConflict, n.spec.Name)
	}
	return n.vn.DialContextTCP(ctx, addr)
}

// ListenIMDS returns a TCP listener on 169.254.169.254:80 inside the network.
// Every accepted connection is an *IMDSConn naming the VM whose port it came
// through, which is how the metadata service identifies its caller (serve
// it with ConnContext; CallerVM reads it back); a connection no connected
// port can have sent names no VM. The listener is bound to the IMDS IP
// itself (not the unspecified address), so it never shadows other services
// on the gateway; the gateway stack accepts it because it runs with address
// spoofing enabled and answers ARP for the IMDS IP as a virtual address.
func (n *Network) ListenIMDS() (net.Listener, error) {
	if !n.spec.EnableIMDS {
		return nil, fmt.Errorf("%w: network %s has IMDS disabled", apierr.ErrUnsupported, n.spec.Name)
	}
	if n.isClosed() {
		return nil, fmt.Errorf("%w: network %s is closed", apierr.ErrConflict, n.spec.Name)
	}
	ln, err := n.vn.Listen("tcp", IMDSAddress)
	if err != nil {
		return nil, err
	}
	return imdsListener{Listener: ln, n: n}, nil
}

func (n *Network) isClosed() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.closed
}

// Close stops accepting QEMU connections, drops the existing ones and removes
// the port sockets. Leases are kept so State stays valid for persistence.
func (n *Network) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	for _, p := range n.ports {
		n.closePortLocked(p)
	}
	n.mu.Unlock()

	n.cancel()
	n.wg.Wait()
	n.log.Info("network down")
	return nil
}
