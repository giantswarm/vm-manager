//go:build e2e

package e2e

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
)

// The guest image listens on no TCP port of its own on the VM network, so the
// forward_port checks serve their own greeting: forwardUnit runs
// systemd-socket-activate on forwardPort, which answers every connection with
// forwardGreeting.
const (
	forwardUnit     = "vm-manager-e2e-forward"
	forwardPort     = 8022
	forwardGreeting = "vm-manager e2e forward"
)

// unwantedListener matches a listening socket on the ports the guest image
// must not open on its addresses: sshd's TCP 22 (sshd answers on AF_VSOCK
// only), LLMNR's 5355 and mDNS's 5353. The local address is the fourth
// field of `ss -Hln`, port last.
var unwantedListener = regexp.MustCompile(`(?m)^\S+\s+\S+\s+\d+\s+\d+\s+\S*:(22|5353|5355)\s`)

// assertGuestNetworkSurface checks what a node exposes on its network: no TCP
// or UDP listener on 22, 5353 or 5355, sshd only behind systemd-ssh-generator's
// vsock socket, and sshd refusing passwords. exec_vm itself, which every
// check here runs through, is the proof that ssh over vsock works.
func assertGuestNetworkSurface(ctx context.Context, t *testing.T, g *guest) {
	t.Helper()
	listeners := g.sh(ctx, "ss -Hlntu")
	// resolved's stub listener proves ss sees the guest's sockets at all.
	assert.Regexp(t, `127\.0\.0\.53%lo:53\s|127\.0\.0\.53:53\s`, listeners, "systemd-resolved's stub listener among the guest's sockets")
	assert.NotRegexp(t, unwantedListener, listeners, "listeners on sshd's, LLMNR's or mDNS's port:\n%s", listeners)
	assert.Equal(t, "disabled", g.sh(ctx, "systemctl is-enabled sshd.service || true"), "sshd.service would listen on TCP 22")
	assert.Equal(t, "active", g.sh(ctx, "systemctl is-active sshd-vsock.socket || true"), "systemd-ssh-generator's AF_VSOCK socket")
	assert.Contains(t, g.sh(ctx, "systemctl show sshd-vsock.socket -p Listen --value"), "vsock::22", "the socket sshd answers on")
	assert.Equal(t, "masked", g.sh(ctx, "systemctl show sshd-unix-local.socket -p LoadState --value"), "no local AF_UNIX sshd")
	// systemctl show refuses the sshd@.service template; the instance that
	// serves this very exec_vm session carries the effective ExecStart.
	sshd := g.sh(ctx, "systemctl list-units --plain --no-legend --state=running 'sshd@*.service' | cut -d' ' -f1 | head -1")
	require.True(t, strings.HasPrefix(sshd, "sshd@"), "a running sshd@ instance behind sshd-vsock.socket, got %q", sshd)
	execStart := g.sh(ctx, fmt.Sprintf("systemctl show '%s' -p ExecStart --value", sshd))
	assert.Contains(t, execStart, "sshd -i", "%s runs sshd in inetd mode", sshd)
	assert.NotContains(t, execStart, "ephemeral", "%s reads no key from a credential", sshd)
	// sshd -T prints the effective configuration, keys in sshd_config's
	// spelling or in lower case depending on the release.
	config := strings.ToLower(g.sh(ctx, "sshd -T"))
	for _, want := range []string{"passwordauthentication no", "kbdinteractiveauthentication no", "allowusers root",
		"authenticationmethods publickey", "authorizedkeyscommand none", "disableforwarding yes", "permittunnel no", "permittty no"} {
		assert.Contains(t, config, want, "sshd -T")
	}
	resolve := g.sh(ctx, "resolvectl status --no-pager | grep -m1 Protocols")
	assert.Contains(t, resolve, "-LLMNR", "resolved global protocols")
	assert.Contains(t, resolve, "-mDNS", "resolved global protocols")
	t.Logf("guest listeners (TCP and UDP):\n%s\nresolved %s", listeners, resolve)
}

// assertForwardPort checks forward_port both ways: the greeting of a listener
// in the guest comes through a forward, and a forward of port 22 reaches no
// sshd.
func assertForwardPort(ctx context.Context, t *testing.T, m *mcpClient, g *guest, id string) {
	t.Helper()
	g.sh(ctx, fmt.Sprintf("systemctl is-active -q %[1]s || systemd-run --quiet --unit=%[1]s "+
		"/usr/bin/systemd-socket-activate --listen=%[2]d --accept --inetd /usr/bin/echo '%[3]s'", forwardUnit, forwardPort, forwardGreeting))
	var fwd api.ForwardResponse
	m.call(ctx, api.ToolForwardPort, map[string]any{"id": id, "port": forwardPort}, &fwd)
	assert.Equal(t, forwardPort, fwd.Port)
	var greeting string
	require.Eventually(t, func() bool {
		got, err := readGreeting(fwd.Address)
		greeting = got
		return err == nil && strings.TrimSpace(got) == forwardGreeting
	}, dialTimeout, pollEvery, "the greeting of guest port %d through %s: %q", forwardPort, fwd.Address, greeting)

	m.call(ctx, api.ToolForwardPort, map[string]any{"id": id, "port": 22}, &fwd)
	got, err := readGreeting(fwd.Address)
	assert.False(t, strings.HasPrefix(got, sshBanner), "sshd answered on TCP 22 through %s: %q", fwd.Address, got)
	t.Logf("forward_port %d: %q; forward_port 22: %q (%v)", forwardPort, greeting, got, err)
}

// readGreeting connects to address and returns what the peer sends first,
// until it closes the connection or dialTimeout passes.
func readGreeting(address string) (string, error) {
	conn, err := net.DialTimeout("tcp", address, dialTimeout)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(time.Now().Add(dialTimeout)); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, 256))
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return string(b), err
}
