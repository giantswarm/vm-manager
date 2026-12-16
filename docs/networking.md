# Networking

Networks are rootless (`internal/network`, gvisor-tap-vsock): each is its own userspace
Ethernet switch with a gVisor TCP/IP stack as gateway, DHCP server, DNS forwarder and NAT,
so vm-manager needs no bridges, tap devices, iptables or `CAP_NET_ADMIN` and runs the same
way on a laptop and a CI runner. For a network `a.b.c.0/24`: `.1` is the gateway, `.2`-`.253`
the pool (MAC and IP derived from each other, so a lease is static for the VM's life and
survives restarts through `networks.json`), `.254` reserved, `.255` broadcast. VMs on
different networks never see each other, even with overlapping CIDRs; a VM reaches whatever
the host reaches. Every VM has its own port on its network's switch, a socket only its QEMU
connects to, and every frame it sends must carry its lease: its MAC as the source, its
address as the IPv4 source and the ARP sender (0.0.0.0 only for DHCP and address probes).
The rest, IPv6 included, is dropped, a frame with another MAC or address than the lease's
counted in `vm_manager_network_frames_dropped_total`, so a VM
cannot take a peer's address or MAC, or poison another VM's or the gateway's ARP. A CNI
therefore encapsulates pod traffic between nodes (Cilium's default VXLAN, which
cilium-app keeps) or masquerades it: pod addresses routed natively on the network, and
virtual addresses announced over ARP (kube-vip, MetalLB L2), are dropped.

The IMDS lives at `169.254.169.254:80` as a virtual IP of the gateway, inside the stack,
exactly where a cloud guest expects it; the guest is identified by the port its connection
came through on the network the request arrived on and nothing else (no token flow,
`X-Forwarded-For` ignored, anything else gets 403). Every network's IMDS has its own handler
that knows that network's VMs only, so networks with overlapping CIDRs never answer for
each other's VMs. No guest
address leads to the host's `127.0.0.1`, where vm-manager's own API listens: the last host
address of a network (`.254` in a /24) is reserved, never leased and not answered. In the
other direction `forward_port` binds a `127.0.0.1:<port>` on the host
and proxies it to the guest's port (6443 for `kubectl`); a forward lives until the VM is
deleted. `exec_vm` does not use the network: the guest's sshd listens on AF_VSOCK only, and
vm-manager dials it on the VM's vsock CID, which no other VM or pod can answer for. Expect hundreds
of Mbit/s, IPv4 only, no UDP or ICMP from the host into the network; a kernel tap/bridge
backend behind the same interface is a listed follow-up.
