//go:build e2e

package e2e

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestSeccompVsockRefused runs vm-manager in its container image the way the
// chart runs the pod but under the container runtime's default seccomp
// profile instead of Unconfined: that profile refuses AF_VSOCK, so
// vm-manager, which always installs its own filter and proves vsock open,
// refuses to start and names the cause instead of serving VMs whose READY=1
// can never arrive.
func TestSeccompVsockRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	requireHost(t)
	if err := exec.CommandContext(ctx, "docker", "version").Run(); err != nil {
		t.Skipf("e2e: docker is not usable: %v", err)
	}
	ref := buildContainerImage(ctx, t)

	// The pod's flags, the runtime's default seccomp profile in place of
	// seccomp=unconfined.
	flags := slices.Clone(isolationRunFlags)
	i := slices.Index(flags, "seccomp=unconfined")
	if i < 1 || flags[i-1] != "--security-opt" {
		t.Fatalf("the pod's flags carry no seccomp=unconfined to drop: %v", flags)
	}
	flags = slices.Delete(flags, i-1, i+1)
	args := append([]string{"run", "--rm", "--network", "none", "--tmpfs", isolationStateDir, "--tmpfs", "/tmp"}, flags...)
	// The options are complete, the suite's identity provider among them, so
	// the vsock probe is what refuses the start.
	args = append(args, "-v", idp(t).CAFile+":"+isolationIdPCA+":ro")
	args = append(args, ref, "serve", "--listen", "127.0.0.1:0", "--launcher", "process", "--state-dir", isolationStateDir)
	args = append(args, authFlags(t, "http://127.0.0.1:8080", isolationIdPCA)...)
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() // #nosec G204 -- arguments built above
	if err == nil {
		t.Fatalf("vm-manager served under a filter that refuses vsock:\n%s", out)
	}
	if !strings.Contains(string(out), "AF_VSOCK refused by a seccomp filter vm-manager did not install") {
		t.Fatalf("vm-manager did not name the refused vsock (%v):\n%s", err, out)
	}
	t.Logf("vm-manager refused to start: %s", lastLine(string(out)))
}

// lastLine is the last non-empty line of s.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}
