//go:build e2e

package e2e

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The IMDS as a pod would ask it, and the table that refuses forwarded
// traffic to it (images/README.md, Image content: vm-imds-filter.service).
const (
	imdsURL         = "http://169.254.169.254/giantswarm/v1"
	imdsFilterTable = "inet vm-manager-imds"
	// curlRefused is curl's exit code for a connection the peer refused.
	curlRefused = 7
)

// imdsFromPods is what the IMDS serves that must stay the node's: its
// bootstrap data, its attestation challenges and its report sink.
var imdsFromPods = []struct{ method, path string }{
	{"GET", "/user-data"},
	{"POST", "/attest/challenge"},
	{"POST", "/report"},
}

// assertIMDSRefusesPods requests the IMDS from the network namespace of a
// running pod on the worker, as the pod's own processes would: each request
// is refused on the node before it reaches the IMDS, by the base image's
// table, while the node itself still reaches it.
func assertIMDSRefusesPods(ctx context.Context, t *testing.T, worker *guest) {
	t.Helper()
	pid := worker.sh(ctx, "crictl inspect -o go-template --template '{{.info.pid}}' $(crictl ps -q --label io.kubernetes.pod.name="+podGiantSwarm+")")
	inPod := "nsenter --net=/proc/" + pid + "/ns/net "
	// "<index>: <link> inet <address>/<length> ...": the guest has no awk.
	addr := strings.Fields(worker.sh(ctx, inPod+"ip -4 -o addr show scope global"))
	require.GreaterOrEqual(t, len(addr), 4, "the %s pod's network namespace has an IPv4 address: %v", podGiantSwarm, addr)
	podIP := addr[3]
	require.True(t, strings.HasPrefix(podIP, strings.Split(podCIDR, ".")[0]+"."), "the %s pod's network namespace has a pod address, got %q", podGiantSwarm, podIP)
	before := imdsFilterPackets(ctx, t, worker)

	for _, r := range imdsFromPods {
		res, err := worker.run(ctx, inPod+"curl -sS -o /dev/null -w '%{http_code}' --max-time 5 -X "+r.method+" "+imdsURL+r.path)
		require.NoError(t, err)
		assert.Equal(t, "000", strings.TrimSpace(res.Stdout), "%s %s from the %s pod (%s) got an HTTP answer: %s", r.method, r.path, podGiantSwarm, podIP, res.Stderr)
		assert.Equal(t, curlRefused, res.ExitCode, "%s %s from the pod is refused at once: %s", r.method, r.path, res.Stderr)
		t.Logf("%s %s from pod %s: exit %d, %s", r.method, r.path, podIP, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	after := imdsFilterPackets(ctx, t, worker)
	assert.GreaterOrEqual(t, after-before, len(imdsFromPods), "the IMDS filter refused the pod's connections")
	assert.Equal(t, "200", worker.sh(ctx, "curl -s -o /dev/null -w '%{http_code}' --max-time 5 "+imdsURL+"/instance-id"), "the node itself reaches the IMDS")
}

// imdsFilterPackets sums the counters of the IMDS filter's rules.
func imdsFilterPackets(ctx context.Context, t *testing.T, g *guest) int {
	t.Helper()
	out := g.sh(ctx, "nft list table "+imdsFilterTable)
	total := 0
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "packets" {
				n, err := strconv.Atoi(fields[i+1])
				require.NoError(t, err, "nft counter in %q", line)
				total += n
			}
		}
	}
	return total
}
