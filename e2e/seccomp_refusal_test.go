//go:build e2e

package e2e

import (
	"context"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestSeccompRuntimeDefault proves that the server serves under the OCI
// runtime's default filter and that AF_VSOCK is refused in that container.
func TestSeccompRuntimeDefault(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), isolationBuildWithin+time.Minute)
	defer cancel()
	requireHost(t)
	if err := exec.CommandContext(ctx, "docker", "version").Run(); err != nil {
		t.Skipf("e2e: docker is not usable: %v", err)
	}
	c := runContainer(ctx, t, buildContainerImage(ctx, t), t.TempDir())
	require.True(t, c.logged(ctx, "seccomp filter in force"))
	out, err := exec.CommandContext(ctx, "docker", "exec", c.name, "perl", "-MSocket", "-e",
		`socket(my $s, 40, SOCK_STREAM, 0) and die "AF_VSOCK open"; die "$!" unless $!{EPERM}`).CombinedOutput() // #nosec G204 -- the test's container
	require.NoError(t, err, "%s", out)
	c.stop(ctx)
}
