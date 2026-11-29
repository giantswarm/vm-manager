//go:build e2e

package e2e

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/runtime/qemu"
	"github.com/giantswarm/vm-manager/internal/vm"
)

// The container the test runs vm-manager in, as the chart runs it: root,
// --launcher=process, the state on a volume of its own.
const (
	isolationStateDir = "/var/lib/vm-manager"
	isolationImageDir = "/images"
	// isolationGoldenDir is where the container's `vm-manager image golden`
	// runs its reference VMs.
	isolationGoldenDir = "/golden"
	// isolationIdPCA is where the container sees the suite's identity
	// provider's CA, as the chart mounts the Dex CA.
	isolationIdPCA   = "/etc/vm-manager/idp-ca.crt"
	isolationTimeout = 25 * time.Minute
	// isolationBuildWithin bounds the image build: the binary plus, on a
	// cold cache, the Dockerfile's apt layers and its firmware stage, which
	// fetches the pinned OVMF.
	isolationBuildWithin = 8 * time.Minute
)

// isolationRunFlags are the docker run flags of the container besides its
// name, volumes and image: the chart's security context. The two device
// nodes are what the device plugin allocates (internal/deviceplugin), the
// capabilities and Unconfined with no_new_privs the container's
// securityContext; vm-manager filters itself, always.
var isolationRunFlags = []string{
	"--device", "/dev/kvm", "--device", "/dev/vhost-vsock",
	"--cap-drop", "ALL",
	"--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER", "--cap-add", "KILL",
	"--cap-add", "SETGID", "--cap-add", "SETUID", "--cap-add", "SETPCAP",
	"--security-opt", "seccomp=unconfined", "--security-opt", "no-new-privileges",
	// readOnlyRootFilesystem, with /tmp the chart's emptyDir.
	"--read-only", "--tmpfs", "/tmp",
}

// isolationCapBnd is the bounding set of those capabilities: CHOWN 0,
// DAC_OVERRIDE 1, FOWNER 3, KILL 5, SETGID 6, SETUID 7, SETPCAP 8.
const isolationCapBnd = "00000000000001eb"

// isolationVM is one VM of the test and its network.
type isolationVM struct {
	name, network, cidr string
	v                   vm.VM
	qemu, swtpm         procStatus
}

// TestHostIsolation runs vm-manager as root in its own container image, as
// the chart does, with three VMs, two of them on one network, and proves from /proc that
// each VM's QEMU and swtpm run as a user of the VM's own: unprivileged, with
// no capability in any set, no_new_privs, and QEMU under its -sandbox and
// vm-manager's io_uring filter. Both VMs reach READY=1, which needs a vTPM
// that answers (the io_uring filter keeps QEMU's TPM emulator path working)
// and the network. As one VM's user, inside the container, the other VMs'
// files, processes and network ports are out of reach, on another network
// and on its own, and so are vm-manager's own files of the VM.
func TestHostIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), isolationTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)
	if err := exec.CommandContext(ctx, "docker", "version").Run(); err != nil {
		t.Skipf("e2e: docker is not usable: %v", err)
	}
	// The artifacts are mounted where the build put them, read-only; the
	// test's own image directory links to them and carries the golden
	// values the container records for its own firmware, which differs
	// from the host's.
	artifacts := image.Artifacts
	requireSearchable(t, artifacts)
	imageDir := privateImageDir(t, artifacts, filepath.Join(dir, "images"))
	require.NoError(t, os.Chmod(imageDir, 0o755)) // #nosec G302 -- public image content QEMU reads as each VM's user

	ref := buildContainerImage(ctx, t)
	recordContainerGolden(ctx, t, ref, imageDir, artifacts)
	c := runContainer(ctx, t, ref, imageDir, artifacts)
	m := newMCPClient(ctx, t, c.url)

	vms := []*isolationVM{
		{name: "iso-a", network: "iso-a", cidr: "192.168.150.0/24"},
		{name: "iso-b", network: "iso-b", cidr: "192.168.151.0/24"},
		{name: "iso-c", network: "iso-a", cidr: "192.168.150.0/24"},
	}
	networks := map[string]bool{}
	for _, x := range vms {
		if !networks[x.network] {
			var n vm.NetworkInfo
			m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": x.network, "cidr": x.cidr}, &n)
			networks[x.network] = true
		}
		started := time.Now()
		m.call(ctx, api.ToolCreateVM, map[string]any{
			"name":     x.name,
			"hostname": x.name,
			"network":  x.network,
			"wait_for": string(vm.WaitReady),
		}, &x.v)
		require.Equal(t, vm.StateReady, x.v.State, "vm %s: lastError %q\n%s", x.name, x.v.LastError, c.logs(ctx))
		t.Logf("vm %s (%s) ready after %.1fs, uid %d", x.name, x.v.ID, time.Since(started).Seconds(), x.v.UID)
	}

	a, b, neighbour := vms[0], vms[1], vms[2]
	assert.GreaterOrEqual(t, a.v.UID, vm.DefaultUIDBase, "a VM gets a user of the per-VM range")
	assert.GreaterOrEqual(t, b.v.UID, vm.DefaultUIDBase)
	assert.NotEqual(t, a.v.UID, b.v.UID, "every VM gets a user of its own")
	assert.NotEqual(t, a.v.UID, neighbour.v.UID, "every VM gets a user of its own, on one network too")

	// vm-manager itself: unprivileged but for its seven capabilities, under
	// the filter it installed, which refused its keyctl probe.
	server := statusOf(t, c.pid(ctx))
	assert.Equal(t, "0 0 0 0", server.field("Uid"), "vm-manager runs as root, the per-VM users need it")
	assert.Equal(t, isolationCapBnd, server.field("CapBnd"), "vm-manager's bounding set is its seven capabilities")
	assert.Equal(t, "1", server.field("NoNewPrivs"))
	assert.Equal(t, "2", server.field("Seccomp"), "vm-manager runs under its own filter in an Unconfined container")
	assert.Equal(t, "1", server.field("Seccomp_filters"))
	assert.True(t, c.logged(ctx, "seccomp filter in force"), "vm-manager logs that the filter refused its probe")

	children := childrenOf(t, c.pid(ctx))
	for _, x := range vms {
		x.qemu = findChild(t, children, "guest="+x.v.ID)
		x.swtpm = findChild(t, children, "dir="+filepath.Join(isolationStateDir, "vms", x.v.ID, "tpm"))
		t.Logf("vm %s: qemu pid %d %s; swtpm pid %d %s", x.name, x.qemu.pid, x.qemu.summary(), x.swtpm.pid, x.swtpm.summary())
		for _, p := range []procStatus{x.qemu, x.swtpm} {
			id := strconv.FormatUint(uint64(x.v.UID), 10)
			assert.Equal(t, strings.Repeat(id+" ", 3)+id, p.field("Uid"), "pid %d (%s) runs as the VM's user, real, effective, saved and fs", p.pid, p.comm)
			assert.Equal(t, strings.Repeat(id+" ", 3)+id, p.field("Gid"), "pid %d (%s) runs with the VM's group", p.pid, p.comm)
			for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
				assert.Equal(t, "0000000000000000", p.field(set), "pid %d (%s): %s", p.pid, p.comm, set)
			}
			assert.Equal(t, "1", p.field("NoNewPrivs"), "pid %d (%s)", p.pid, p.comm)
		}
		assert.Empty(t, x.swtpm.field("Groups"), "swtpm has no supplementary group")
		assert.Len(t, strings.Fields(x.qemu.field("Groups")), 1, "QEMU has its network's group")
		assert.Equal(t, "2", x.qemu.field("Seccomp"), "QEMU runs under seccomp filters")
		filters, _ := strconv.Atoi(x.qemu.field("Seccomp_filters"))
		assert.GreaterOrEqual(t, filters, 3, "vm-manager's own filter, its io_uring filter and QEMU's -sandbox")
		assert.Contains(t, x.qemu.cmdline, "-sandbox\x00"+qemu.Sandbox+"\x00")
	}
	assert.NotEqual(t, a.qemu.field("Groups"), b.qemu.field("Groups"), "two networks, two groups")
	assert.Equal(t, a.qemu.field("Groups"), neighbour.qemu.field("Groups"), "one network, one group: it opens the network's directory, not a port")

	// Inside the container, as VM a's QEMU: its own files are there, b's
	// are not, nor vm-manager's record and keys of a itself.
	asA := func(script string) error { return c.runAs(ctx, a, script) }
	aDir, bDir := filepath.Join(isolationStateDir, "vms", a.v.ID), filepath.Join(isolationStateDir, "vms", b.v.ID)
	require.NoError(t, asA("test -r "+aDir+"/ovmf_vars.fd && test -w "+aDir+"/console.log && test -d "+aDir+"/tpm"), "VM a's user reaches its own files")
	require.NoError(t, asA("test -w "+a.v.Paths.Volume), "VM a's user reaches its disk")
	require.NoError(t, asA("test -w "+portSocket(t, a)), "VM a's QEMU reaches its own port")
	for what, script := range map[string]string{
		"b's variable store":                   "cat " + bDir + "/ovmf_vars.fd",
		"b's vTPM state":                       "ls " + bDir + "/tpm",
		"b's disk":                             "head -c1 " + b.v.Paths.Volume,
		"b's port, on another network":         "test -w " + portSocket(t, b),
		"the neighbour's port, on a's network": "test -w " + portSocket(t, neighbour),
		"b's QEMU process":                     "kill -0 " + strconv.Itoa(b.v.Processes.QEMU.PID),
		"b's swtpm process":                    "kill -0 " + strconv.Itoa(b.v.Processes.TPM.PID),
		"a's record":                           "cat " + aDir + "/vm.json",
		"a's ssh key":                          "cat " + aDir + "/ssh_key",
		"the VMs directory list":               "ls " + filepath.Join(isolationStateDir, "vms"),
	} {
		assert.Error(t, asA(script), "VM a's user must not reach %s (%s)", what, script)
	}

	var deleted api.DeletedResponse
	for _, x := range vms {
		m.call(ctx, api.ToolDeleteVM, map[string]any{"id": x.v.ID}, &deleted)
	}
	for name := range networks {
		m.call(ctx, api.ToolDeleteNetwork, map[string]any{"name": name}, &deleted)
	}
	c.stop(ctx)
}

// requireSearchable fails unless every user may enter dir and read the
// image files in it: QEMU opens the UKI and the disk image as the VM's user,
// and vm-manager adjusts directories inside its state dir only.
func requireSearchable(t *testing.T, dir string) {
	t.Helper()
	st, err := os.Stat(dir)
	require.NoError(t, err)
	if st.Mode().Perm()&0o005 != 0o005 {
		t.Fatalf("e2e: the image dir %s is %s; QEMU runs as each VM's own user and must read it: chmod o+rx it", dir, st.Mode().Perm())
	}
}

// buildContainerImage builds vm-manager for linux/amd64 and the repository's
// Dockerfile around it with the firmware sources it copies, as `make
// docker-build` does, under a tag of the test's own that cleanup removes.
func buildContainerImage(ctx context.Context, t *testing.T) string {
	t.Helper()
	bctx, cancel := context.WithTimeout(ctx, isolationBuildWithin)
	defer cancel()
	dir, err := os.MkdirTemp("", "vmm-e2e-image-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	root := repoRoot(t)

	build := exec.CommandContext(bctx, "go", "build", "-o", filepath.Join(dir, "vm-manager-linux-amd64"), ".") // #nosec G204 -- the go toolchain
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "go build: %s", out)
	df, err := os.ReadFile(filepath.Join(root, "Dockerfile")) // #nosec G304 -- the repository's Dockerfile
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Dockerfile"), df, 0o600))     // #nosec G703 -- the build context the test created
	cp := exec.CommandContext(bctx, "cp", "-r", filepath.Join(root, "firmware"), dir) // #nosec G204 -- the repository's firmware sources into the test's build context
	out, err = cp.CombinedOutput()
	require.NoError(t, err, "copy firmware/: %s", out)
	require.NoError(t, os.RemoveAll(filepath.Join(dir, "firmware", "build")), "a local build is not part of the context")

	ref := "vm-manager-e2e:" + randomHex(6)
	started := time.Now()
	out, err = exec.CommandContext(bctx, "docker", "build", "-q", "--build-arg", "TARGETOS=linux", "--build-arg", "TARGETARCH=amd64", "-t", ref, dir).CombinedOutput() // #nosec G204 -- fixed arguments
	require.NoError(t, err, "docker build: %s", out)
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", ref).Run() }) // #nosec G204 -- the tag built above
	t.Logf("container image %s built in %.1fs", ref, time.Since(started).Seconds())
	return ref
}

// container is a vm-manager serve in a container on the host's network.
type container struct {
	t    *testing.T
	name string
	url  string
}

// recordContainerGolden records the image's golden values into imageDir
// with the container image's own vm-manager, firmware, QEMU and swtpm, as
// the release pipeline does (hack/guest-image-golden.sh), under the
// container's security context; artifacts is mounted at its own path for
// the links in imageDir, and the reference VMs run on a volume of their own,
// as the server's state does (their QEMU and swtpm run as users of their
// own, which a host directory would not admit).
func recordContainerGolden(ctx context.Context, t *testing.T, ref, imageDir, artifacts string) {
	t.Helper()
	volume := "vmm-e2e-golden-" + randomHex(6)
	require.NoError(t, exec.CommandContext(ctx, "docker", "volume", "create", volume).Run()) // #nosec G204 -- generated name
	t.Cleanup(func() { _ = exec.Command("docker", "volume", "rm", "-f", volume).Run() })     // #nosec G204 -- generated name
	args := append([]string{"run", "--rm", "--network", "host"}, isolationRunFlags...)
	args = append(args,
		"-v", imageDir+":"+isolationImageDir,
		"-v", artifacts+":"+artifacts+":ro",
		"-v", volume+":"+isolationGoldenDir,
		ref, "image", "golden", imageID,
		"--image-dir", isolationImageDir,
		"--work-dir", isolationGoldenDir+"/w",
		"--launcher", "process",
	)
	started := time.Now()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() // #nosec G204 -- arguments built above
	t.Logf("vm-manager image golden in the container (%.1fs):\n%s", time.Since(started).Seconds(), out)
	require.NoError(t, err, "vm-manager image golden in the container")
}

func runContainer(ctx context.Context, t *testing.T, ref, imageDir, artifacts string) *container {
	t.Helper()
	name := "vmm-e2e-" + randomHex(6)
	volume := name + "-state"
	require.NoError(t, exec.CommandContext(ctx, "docker", "volume", "create", volume).Run()) // #nosec G204 -- generated name
	t.Cleanup(func() { _ = exec.Command("docker", "volume", "rm", "-f", volume).Run() })     // #nosec G204 -- generated name

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t)))
	args := append([]string{"run", "-d", "--name", name, "--network", "host"}, isolationRunFlags...)
	args = append(args,
		"-v", imageDir+":"+isolationImageDir+":ro",
		"-v", artifacts+":"+artifacts+":ro",
		"-v", volume+":"+isolationStateDir,
		"-v", idp(t).CAFile+":"+isolationIdPCA+":ro",
		"--tmpfs", "/tmp",
		ref, "-v", "serve",
		"--listen", addr,
		"--launcher", "process",
		"--state-dir", isolationStateDir,
		"--image-dir", isolationImageDir,
		"--stop-timeout", stopTimeout.String(),
	)
	args = append(args, authFlags(t, "http://"+addr, isolationIdPCA)...)
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() // #nosec G204 -- arguments built above
	require.NoError(t, err, "docker run: %s", out)
	c := &container{t: t, name: name, url: "http://" + addr}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("%s", c.logs(context.Background()))
		}
		_ = exec.Command("docker", "rm", "-f", name).Run() // #nosec G204 -- generated name
	})
	deadline := time.Now().Add(serverStartWithin)
	for {
		resp, err := http.Get(c.url + "/readyz") // #nosec G107 -- loopback URL built above
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				requireRefusesAnonymous(t, c.url)
				return c
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no 200 from /readyz within %s (last: %v)\n%s", serverStartWithin, err, c.logs(ctx))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// pid is vm-manager's pid in the host's namespace: QEMU and swtpm are its
// children (--launcher=process).
func (c *container) pid(ctx context.Context) int {
	c.t.Helper()
	out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Pid}}", c.name).Output() // #nosec G204 -- generated name
	require.NoError(c.t, err)
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	require.NoError(c.t, err)
	return pid
}

// runAs runs a shell script in the container as the VM's QEMU runs: its
// user and group, its network's group, no capabilities, no_new_privs.
func (c *container) runAs(ctx context.Context, x *isolationVM, script string) error {
	id := strconv.FormatUint(uint64(x.v.UID), 10)
	groups := strings.Join(strings.Fields(x.qemu.field("Groups")), ",")
	out, err := exec.CommandContext(ctx, "docker", "exec", c.name, "setpriv", // #nosec G204 -- the test's own script
		"--reuid="+id, "--regid="+id, "--groups="+groups,
		"--inh-caps=-all", "--bounding-set=-all", "--no-new-privs",
		"--", "sh", "-c", script).CombinedOutput()
	c.t.Logf("as uid %s: %s: %v %s", id, script, err, strings.TrimSpace(string(out)))
	return err
}

// stop sends SIGTERM through docker stop and requires a clean exit.
func (c *container) stop(ctx context.Context) {
	c.t.Helper()
	require.NoError(c.t, exec.CommandContext(ctx, "docker", "stop", "-t", strconv.Itoa(int(serverExitWithin.Seconds())), c.name).Run()) // #nosec G204 -- generated name
	out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.ExitCode}}", c.name).Output()                             // #nosec G204 -- generated name
	require.NoError(c.t, err)
	assert.Equal(c.t, "0", strings.TrimSpace(string(out)), "vm-manager's exit status after SIGTERM\n%s", c.logs(ctx))
}

// logs is the end of the container's log, labelled, for failure messages.
func (c *container) logs(ctx context.Context) string {
	out, _ := exec.CommandContext(ctx, "docker", "logs", "--tail", strconv.Itoa(consoleTailLines), c.name).CombinedOutput() // #nosec G204 -- generated name
	return fmt.Sprintf("--- last %d lines of container %s ---\n%s\n--- end container log ---", consoleTailLines, c.name, out)
}

// logged reports whether the container's whole log holds s.
func (c *container) logged(ctx context.Context, s string) bool {
	out, _ := exec.CommandContext(ctx, "docker", "logs", c.name).CombinedOutput() // #nosec G204 -- generated name
	return strings.Contains(string(out), s)
}

// portSocket is a VM's port on its network in the container
// (internal/network: <state>/networks/<name>/<n>.sock, n the host number of
// the VM's address).
func portSocket(t *testing.T, x *isolationVM) string {
	t.Helper()
	prefix := netip.MustParsePrefix(x.cidr).Masked()
	ip := netip.MustParseAddr(x.v.IP)
	require.True(t, prefix.Contains(ip), "%s on %s", ip, prefix)
	n := binary.BigEndian.Uint32(ip.AsSlice()) - binary.BigEndian.Uint32(prefix.Addr().AsSlice())
	return filepath.Join(isolationStateDir, "networks", x.network, strconv.FormatUint(uint64(n), 10)+".sock")
}

// procStatus is one process' /proc/<pid>/status and command line.
type procStatus struct {
	pid     int
	comm    string
	status  map[string]string
	cmdline string
}

func (p procStatus) field(key string) string { return p.status[key] }

func (p procStatus) summary() string {
	parts := make([]string, 0, 4)
	for _, k := range []string{"Uid", "Groups", "CapEff", "Seccomp_filters"} {
		parts = append(parts, k+"="+p.field(k))
	}
	return strings.Join(parts, " ")
}

// statusOf reads /proc/<pid>/status.
func statusOf(t *testing.T, pid int) procStatus {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)) // #nosec G304 -- /proc/<pid>/status
	require.NoError(t, err)
	return procStatus{pid: pid, status: parseStatus(string(raw))}
}

func parseStatus(raw string) map[string]string {
	status := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			status[k] = strings.Join(strings.Fields(v), " ")
		}
	}
	return status
}

// findChild is the one child of the server whose command line contains
// marker (a VM's id in QEMU's -name, its tpm dir in swtpm's arguments).
func findChild(t *testing.T, children map[int]string, marker string) procStatus {
	t.Helper()
	var found []procStatus
	for pid, comm := range children {
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)) // #nosec G304 -- /proc/<pid>/cmdline
		if err != nil || !strings.Contains(string(cmdline), marker) {
			continue
		}
		found = append(found, procStatus{pid: pid, comm: comm, status: statusOf(t, pid).status, cmdline: string(cmdline)})
	}
	require.Len(t, found, 1, "children of vm-manager with %q in their command line: %v", marker, children)
	return found[0]
}
