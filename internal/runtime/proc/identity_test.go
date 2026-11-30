package proc

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// statusHelperEnv makes TestStatusHelper the child: it prints the lines of
// /proc/self/status that say who it runs as and with which privileges.
const statusHelperEnv = "VM_MANAGER_TEST_STATUS_HELPER"

// statusKeys are the /proc/<pid>/status fields a restricted process is
// judged by.
var statusKeys = []string{"Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"}

func TestStatusHelper(t *testing.T) {
	if os.Getenv(statusHelperEnv) != "1" {
		t.Skip("helper process for TestOSExecUser")
	}
	status, err := os.ReadFile("/proc/self/status")
	require.NoError(t, err)
	for _, line := range strings.Split(string(status), "\n") {
		key, _, _ := strings.Cut(line, ":")
		for _, k := range statusKeys {
			if key == k {
				fmt.Println(strings.Join(strings.Fields(line), " "))
			}
		}
	}
	os.Exit(0)
}

// TestOSExecUser starts a process as an unprivileged identity, which takes
// root: it runs as that user and groups with no capability in any set and
// no_new_privs, and the io_uring filter still applies.
func TestOSExecUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("starting a process as another user needs root")
	}
	// The test binary must be reachable by the identity: copy it into a
	// directory every user may enter (t.TempDir's parent is 0700).
	dir, err := os.MkdirTemp("", "proc-user-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.NoError(t, os.Chmod(dir, 0o755)) // #nosec G302 -- entered by the test's identity
	bin := filepath.Join(dir, "proc.test")
	data, err := os.ReadFile(os.Args[0]) // #nosec G703 -- the test binary itself
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(bin, data, 0o755)) // #nosec G306 G703 -- executed by the test's identity

	out := NewTail(0)
	p, err := OSExec{}.Start(context.Background(), Cmd{
		Path:      bin,
		Args:      []string{"-test.run=^TestStatusHelper$"},
		Env:       []string{statusHelperEnv + "=1"},
		Stdout:    out,
		Stderr:    out,
		NoIOUring: true,
		User:      &Identity{UID: 65534, GID: 65533, Groups: []uint32{65532}},
	})
	require.NoError(t, err)
	require.Equal(t, 0, exitOf(t, p).Code, out.String())
	for _, want := range []string{
		"Uid: 65534 65534 65534 65534",
		"Gid: 65533 65533 65533 65533",
		"Groups: 65532",
		"CapInh: 0000000000000000",
		"CapPrm: 0000000000000000",
		"CapEff: 0000000000000000",
		"CapBnd: 0000000000000000",
		"CapAmb: 0000000000000000",
		"NoNewPrivs: 1",
		"Seccomp: 2",
	} {
		assert.Contains(t, out.String(), want)
	}

	var bnd uint64
	for c := 0; ; c++ {
		v, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0)
		if err != nil {
			break
		}
		bnd |= uint64(v) << c // #nosec G115 -- 0 or 1
	}
	assert.NotZero(t, bnd, "the restrictions stay with the child, the test keeps its bounding set")
}

// TestOSExecUserNeedsRoot: without CAP_SETPCAP the bounding set cannot be
// emptied, and the start fails rather than run the process with privileges
// it was meant not to have.
func TestOSExecUserNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("covers an unprivileged caller")
	}
	_, err := OSExec{}.Start(context.Background(), Cmd{Path: "true", User: &Identity{UID: 65534, GID: 65534}})
	require.ErrorContains(t, err, "must be root")
}

func TestSystemdRunArgsUser(t *testing.T) {
	x := &SystemdExec{}
	args := x.runArgs("u.service", "/bin/qemu", Cmd{Args: []string{"-S"}, User: &Identity{UID: 1879048193, GID: 1879048193, Groups: []uint32{1895825409, 108}}})
	assert.Subset(t, args, []string{
		"--uid=1879048193",
		"--gid=1879048193",
		"--property=SupplementaryGroups=1895825409 108",
		"--property=NoNewPrivileges=yes",
		"--property=CapabilityBoundingSet=",
		"--property=AmbientCapabilities=",
	})
	assert.Equal(t, []string{"--", "/bin/qemu", "-S"}, args[len(args)-3:], "command last")

	args = x.runArgs("u.service", "/bin/swtpm", Cmd{User: &Identity{UID: 7, GID: 7}})
	for _, a := range args {
		assert.NotContains(t, a, "SupplementaryGroups", "no groups, no property")
	}
	for _, a := range x.runArgs("u.service", "/bin/qemu", Cmd{}) {
		assert.NotContains(t, a, "--uid", "no identity, no user switch")
	}
}

func TestSystemdExecUserOnUserManager(t *testing.T) {
	x := newSystemdExec(newFakeSystemd(t))
	_, err := x.Start(context.Background(), Cmd{Path: "sleep", Unit: "u", User: &Identity{UID: 7, GID: 7}})
	require.ErrorContains(t, err, "cannot switch users")
}

func TestVerifyPeer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.Listen("unix", path)
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
		}
	}()
	conn, err := net.Dial("unix", path)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	uid, gid := uint32(os.Getuid()), uint32(os.Getgid()) // #nosec G115 -- ids
	var none *Identity
	require.NoError(t, none.VerifyPeer(conn), "no identity, no check")
	require.NoError(t, (&Identity{UID: uid, GID: gid}).VerifyPeer(conn))
	err = (&Identity{UID: uid + 1, GID: gid}).VerifyPeer(conn)
	require.ErrorIs(t, err, ErrForeignPeer)
	assert.ErrorContains(t, err, fmt.Sprintf("served by uid %d", uid))

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = tcp.Close() }()
	tc, err := net.Dial("tcp", tcp.Addr().String())
	require.NoError(t, err)
	defer func() { _ = tc.Close() }()
	require.ErrorContains(t, (&Identity{UID: uid}).VerifyPeer(tc), "not a unix socket")
}
