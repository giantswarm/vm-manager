//go:build e2e

package e2e

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// nobody runs a command without capabilities: as the overflow user, which
// setuid() strips of root's capabilities (util-linux setpriv(1)).
const nobody = "setpriv --reuid=65534 --regid=65534 --clear-groups "

// assertKernelLockdown checks the settings that keep the running kernel out
// of root's and the pods' reach (images/README.md, Container confinement):
// lockdown at integrity, so that root cannot open /dev/port, and kernel
// pointers that read as zeros to a process without CAP_SYSLOG.
func assertKernelLockdown(ctx context.Context, t *testing.T, g *guest) {
	t.Helper()
	assert.Equal(t, "none [integrity] confidentiality", g.sh(ctx, "cat /sys/kernel/security/lockdown"), "lockdown mode")
	port := g.sh(ctx, "head -c1 /dev/port 2>&1 >/dev/null || true")
	assert.Contains(t, port, "Operation not permitted", "root opens /dev/port")

	assert.Equal(t, "1", g.sh(ctx, "cat /proc/sys/kernel/kptr_restrict"), "kernel.kptr_restrict")
	// /proc/net/unix prints each socket's address with %pK.
	addrs := strings.Fields(g.sh(ctx, nobody+"sed -n '2,6s/:.*//p' /proc/net/unix"))
	assert.NotEmpty(t, addrs, "sockets in /proc/net/unix")
	for _, a := range addrs {
		assert.Equal(t, "0000000000000000", a, "a %%pK address read without CAP_SYSLOG")
	}
	t.Logf("lockdown integrity: /dev/port %q; /proc/net/unix without CAP_SYSLOG: %v", port, addrs)
}
