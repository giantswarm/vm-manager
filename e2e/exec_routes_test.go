//go:build e2e

package e2e

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The routes to executable memory around IPE (images/README.md, IPE), tried
// by e2e/execroutes from a signed container layer: in an unprivileged pod on
// the worker, and from that layer as a host service.
const (
	execRoutesTag    = "exec-routes"
	execRoutesPod    = "exec-routes"
	execRoutesBinary = workloadDir + "/execroutes"
	execRoutesUnit   = "vm-manager-e2e-exec-routes"
	execRoutesPath   = "/run/vm-manager-e2e/exec-routes.yaml"
	// execRoutesManifest is a pod without any securityContext: the
	// kubelet's seccompDefault gives it RuntimeDefault, containerd.service
	// its MemoryDenyWriteExecute= and LockPersonality=. The sandbox image's
	// config runs it as 65535.
	execRoutesManifest = `apiVersion: v1
kind: Pod
metadata:
  name: %[1]s
  namespace: default
spec:
  nodeName: %[2]s
  restartPolicy: Never
  containers:
  - name: probe
    image: %[3]s
    command: ["/%[4]s", "hold"]
`
	execRoutesWithin = 2 * time.Minute
)

// execRouteRefusals is what refuses each route the probe tries, as the error
// it prints: proc_mem.force_override=never fails the write with EIO,
// MemoryDenyWriteExecute= both mprotect calls with EACCES, seccomp the
// personality switch and Yama's ptrace_scope 3 the attach with EPERM.
var execRouteRefusals = map[string]string{
	"proc-self-mem":      "refused: write own text at 0x",
	"mprotect-add-write": "refused: mprotect an executable mapping writable: permission denied",
	"mprotect-add-exec":  "refused: mprotect a read-only mapping executable: permission denied",
	"personality":        "refused: personality READ_IMPLIES_EXEC: operation not permitted",
	"ptrace":             "refused: ptrace attach to child",
}

// execRouteErrno completes execRouteRefusals where the line carries an
// address or a PID before the error.
var execRouteErrno = map[string]string{
	"proc-self-mem": "input/output error",
	"ptrace":        "operation not permitted",
}

// pushExecRoutes builds e2e/execroutes, pushes it on top of the sandbox image
// as workloadRepository:exec-routes and signs that with key; it returns the
// image's gsoci reference.
func (r *layerRegistry) pushExecRoutes(ctx context.Context, t *testing.T, key layerKey) string {
	t.Helper()
	bin := filepath.Join(r.tmp, "execroutes")
	build := exec.CommandContext(ctx, "go", "build", "-tags", "e2e", "-trimpath", "-o", bin, "./e2e/execroutes") // #nosec G204 -- the go toolchain, output under the test's state dir
	build.Dir = repoRoot(t)
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "go build ./e2e/execroutes: %s", out)
	data, err := os.ReadFile(bin) // #nosec G304 -- under the test's state dir
	require.NoError(t, err)

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	modTime := time.Unix(0, 0)
	require.NoError(t, tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: workloadDir + "/", Mode: 0o755, ModTime: modTime}))
	require.NoError(t, tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: execRoutesBinary, Mode: 0o755, Size: int64(len(data)), ModTime: modTime}))
	_, err = tw.Write(data)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	layer, err := tarballLayer(buf.Bytes())
	require.NoError(t, err)

	sandbox, err := name.ParseReference(r.host+"/"+strings.TrimPrefix(sandboxImage, gsoci+"/"), name.Insecure)
	require.NoError(t, err)
	base, err := remote.Image(sandbox, remote.WithContext(ctx))
	require.NoError(t, err, "the mirrored sandbox image")
	img, err := mutate.AppendLayers(base, layer)
	require.NoError(t, err)
	ref, err := name.ParseReference(r.host+"/"+workloadRepository+":"+execRoutesTag, name.Insecure)
	require.NoError(t, err)
	require.NoError(t, remote.Write(ref, img, remote.WithContext(ctx)), "push %s", ref)
	r.sign(ctx, t, workloadRepository+":"+execRoutesTag, key)
	image := gsociRepository + "/vm-manager-e2e:" + execRoutesTag
	t.Logf("exec routes probe: %s, signed by %s", image, key)
	return image
}

// assertExecRoutes proves every route to executable memory around IPE
// refused on the worker, in a pod without a securityContext and as a host
// service, and the settings that refuse them in place: the kernel's on the
// command line, the kubelet's seccompDefault from the Kubernetes sysext's
// drop-in, and MemoryDenyWriteExecute= and LockPersonality= on the services
// that start containers and on a transient one.
func assertExecRoutes(ctx context.Context, t *testing.T, cp, worker *guest, image string) {
	t.Helper()
	cmdline := worker.sh(ctx, "cat /proc/cmdline")
	assert.Contains(t, cmdline, "proc_mem.force_override=never", "kernel command line")
	assert.Equal(t, "3", worker.sh(ctx, "cat /proc/sys/kernel/yama/ptrace_scope"), "Yama ptrace_scope")

	var configz struct {
		KubeletConfig struct {
			SeccompDefault bool `json:"seccompDefault"`
		} `json:"kubeletconfig"`
	}
	raw := cp.sh(ctx, kubectlInGuest+" get --raw /api/v1/nodes/"+workerName+"/proxy/configz")
	require.NoError(t, json.Unmarshal([]byte(raw), &configz), "configz of %s: %s", workerName, raw)
	assert.True(t, configz.KubeletConfig.SeccompDefault, "the kubelet of %s defaults to RuntimeDefault (kubelet.conf.d drop-in)", workerName)
	for _, unit := range []string{"containerd.service", "kubelet.service"} {
		assert.Equal(t, "yes\nyes", worker.sh(ctx, "systemctl show "+unit+" -p MemoryDenyWriteExecute -p LockPersonality --value"),
			"%s: MemoryDenyWriteExecute= and LockPersonality= (service.d drop-in)", unit)
	}

	cp.put(ctx, execRoutesPath, []byte(fmt.Sprintf(execRoutesManifest, execRoutesPod, workerName, image, execRoutesBinary)))
	cp.sh(ctx, kubectlInGuest+" apply -f "+execRoutesPath)
	var logs string
	deadline := time.Now().Add(execRoutesWithin)
	for {
		res, err := cp.run(ctx, kubectlInGuest+" logs "+execRoutesPod)
		if err == nil && res.ExitCode == 0 && strings.Count(res.Stdout, "\n") >= len(execRouteRefusals) {
			logs = res.Stdout
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("exec routes pod within %s: %+v %v\n%s", execRoutesWithin, res, err, diagnostics(ctx, cp, []string{
				kubectlInGuest + " get pod " + execRoutesPod + " -o wide",
				kubectlInGuest + " get events --field-selector involvedObject.name=" + execRoutesPod,
			}))
		}
		time.Sleep(clusterPollEvery)
	}
	t.Logf("exec routes in an unprivileged pod:\n%s", logs)
	assertRoutesRefused(t, "the pod", logs)
	seccomp := worker.sh(ctx, "crictl inspect $(crictl ps -q --label io.kubernetes.pod.name="+execRoutesPod+") | jq -r '.info.runtimeSpec.linux.seccomp.defaultAction // \"none\"'")
	assert.Equal(t, "SCMP_ACT_ERRNO", seccomp, "the pod's container runs under RuntimeDefault")

	// The same file, from the pod's mounted layer, as a transient service:
	// a host service with the image's defaults, root, no container.
	mounts := worker.sh(ctx, `for m in $(findmnt -rn -t erofs -o TARGET); do test -x "$m/`+execRoutesBinary+`" && echo "$m"; done; true`)
	require.NotEmpty(t, mounts, "the exec routes pod's layer among the node's EROFS mounts")
	probe := strings.Fields(mounts)[0] + "/" + execRoutesBinary
	host := worker.sh(ctx, "systemd-run --quiet --wait --pipe --collect --unit="+execRoutesUnit+" "+probe)
	t.Logf("exec routes in a host service (%s):\n%s", probe, host)
	assertRoutesRefused(t, "a host service", host)
}

// assertRoutesRefused checks the probe's output: one line per route, each
// refused by what execRouteRefusals names.
func assertRoutesRefused(t *testing.T, where, out string) {
	t.Helper()
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		route, result, ok := strings.Cut(line, ": ")
		if ok {
			got[route] = result
		}
	}
	for route, want := range execRouteRefusals {
		result, ok := got[route]
		if !assert.True(t, ok, "%s: the probe printed no result for %s:\n%s", where, route, out) {
			continue
		}
		assert.Contains(t, route+": "+result, route+": "+want, "%s: route %s", where, route)
		if errno, ok := execRouteErrno[route]; ok {
			assert.Contains(t, result, errno, "%s: route %s", where, route)
		}
	}
}
