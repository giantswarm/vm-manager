package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeRunner answers by command name, or by name and first argument for a
// tool asked two different questions; unknown commands are "not found".
type fakeRunner map[string]string

func (f fakeRunner) Output(_ context.Context, name string, args ...string) (string, error) {
	if len(args) > 0 {
		if out, ok := f[name+" "+args[0]]; ok {
			return out, nil
		}
	}
	out, ok := f[name]
	if !ok {
		return "", errors.New(name + ": executable file not found in $PATH")
	}
	return out, nil
}

var allTools = fakeRunner{
	QEMUBinary:  "QEMU emulator version 11.1.1\nCopyright (c) 2003-2025 Fabrice Bellard and the QEMU Project developers\n",
	SwtpmBinary: "TPM emulator version 0.10.2, Copyright (c) 2014-2022 IBM Corp. and others\n",
	"systemctl": "systemd 261 (261.3-1-arch)\n+PAM +AUDIT -SELINUX\n",
}

// Firmware of the fixtures: vm-manager's own build where the container
// image ships it, its manifest next to it, and a local build without one.
const (
	ovmfCode   = "/usr/share/vm-manager/firmware/OVMF_CODE.fd"
	ovmfLocal  = "/home/dev/vm-manager/firmware/build/OVMF_CODE.fd"
	manifest   = "/usr/share/vm-manager/firmware/" + FirmwareManifest
	manifestV1 = `{"source":"https://github.com/giantswarm/edk2","artifact":"gsoci.azurecr.io/giantswarm/edk2-ovmf:edk2-stable202611-gs.5@sha256:22ca05b34bf0622b6bffe3557eebf5d04cb4ac2200212a5c3638f94771af0db6","version":"edk2-stable202611-gs.5","revision":"68ffd48a9f54a01175fa43c6345a8437c8372a9a","upstream":"edk2-stable202611"}`
)

func digest(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// fixture builds a fake root; each entry of files is created as a regular
// file with the given content.
func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	}
	return root
}

// fullHost is a root where every prerequisite is present.
func fullHost(t *testing.T) string {
	t.Helper()
	return fixture(t, map[string]string{
		"dev/kvm":                   "",
		"dev/vhost-vsock":           "",
		"proc/sys/kernel/osrelease": "7.2.4-arch1-2\n",
		"proc/meminfo":              "MemTotal:       65536000 kB\nMemFree:        1000 kB\n",
		ovmfCode[1:]:                "fw",
		manifest[1:]:                manifestV1,
		"run/systemd/io.systemd.StorageProvider/fs":    "",
		"run/systemd/io.systemd.StorageProvider/block": "",
	})
}

func TestGet(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	tests := []struct {
		name   string
		root   func(t *testing.T) string
		ovmf   string // the configured code image, ovmfCode when empty
		runner Runner
		check  func(t *testing.T, info *Info)
	}{
		{
			name:   "everything present",
			root:   fullHost,
			runner: allTools,
			check: func(t *testing.T, info *Info) {
				assert.True(t, info.Ready, "missing: %v", info.Missing)
				assert.Empty(t, info.Missing)
				assert.Equal(t, "7.2.4-arch1-2", info.Kernel)
				assert.Equal(t, uint64(65536000*1024), info.MemoryBytes)
				assert.Positive(t, info.CPUs)
				assert.NotEmpty(t, info.Hostname)
				assert.Equal(t, Device{Path: KVMDevice, Accessible: true}, info.KVM)
				assert.Equal(t, Device{Path: VsockDevice, Accessible: true}, info.VhostVsock)
				assert.Equal(t, Tool{Found: true, Version: "11.1.1"}, info.QEMU)
				assert.Equal(t, Tool{Found: true, Version: "0.10.2"}, info.Swtpm, "trailing comma dropped")
				assert.Equal(t, Tool{Found: true, Version: "261"}, info.Systemd)
				assert.Equal(t, ovmfCode, info.OVMFCode)
				assert.Equal(t, &Firmware{SHA256: digest("fw"), Package: "OVMF", Version: "edk2-stable202611-gs.5"}, info.Firmware, "the release its manifest names")
				assert.Equal(t, []string{"block", "fs"}, info.StorageProviders)
			},
		},
		{
			name:   "bare host",
			root:   func(t *testing.T) string { return t.TempDir() },
			runner: fakeRunner{},
			check: func(t *testing.T, info *Info) {
				assert.False(t, info.Ready)
				assert.Equal(t, []string{KVMDevice, VsockDevice, QEMUBinary, SwtpmBinary, "OVMF code image " + ovmfCode}, info.Missing)
				assert.Empty(t, info.OVMFCode)
				assert.Nil(t, info.Firmware)
				assert.Equal(t, "", info.Kernel)
				assert.Equal(t, uint64(0), info.MemoryBytes)
				assert.Equal(t, "no such file or directory", info.KVM.Error, "path errors carry the reason only")
				assert.False(t, info.QEMU.Found)
				assert.Contains(t, info.QEMU.Error, "not found")
				assert.Equal(t, []string{}, info.StorageProviders, "an empty list, not null")
			},
		},
		{
			name: "swtpm missing",
			root: fullHost,
			runner: fakeRunner{
				QEMUBinary:  allTools[QEMUBinary],
				"systemctl": allTools["systemctl"],
			},
			check: func(t *testing.T, info *Info) {
				assert.False(t, info.Ready)
				assert.Equal(t, []string{SwtpmBinary}, info.Missing)
			},
		},
		{
			name: "a local build without its manifest is named by its digest, and only the fs provider",
			root: func(t *testing.T) string {
				return fixture(t, map[string]string{
					"dev/kvm":                      "",
					"dev/vhost-vsock":              "",
					ovmfLocal[1:]:                  "local fw",
					StorageProviderDir[1:] + "/fs": "",
				})
			},
			ovmf:   ovmfLocal,
			runner: allTools,
			check: func(t *testing.T, info *Info) {
				assert.True(t, info.Ready, "an unnamed build does not block create_vm: %v", info.Missing)
				assert.Equal(t, ovmfLocal, info.OVMFCode)
				require.NotNil(t, info.Firmware)
				assert.Equal(t, digest("local fw"), info.Firmware.SHA256)
				assert.Empty(t, info.Firmware.Package)
				assert.Contains(t, info.Firmware.Error, FirmwareManifest)
				assert.Equal(t, []string{"fs"}, info.StorageProviders)
			},
		},
		{
			name: "a manifest without a version names nothing",
			root: func(t *testing.T) string {
				root := fullHost(t)
				require.NoError(t, os.WriteFile(filepath.Join(root, manifest), []byte(`{"source":"https://github.com/giantswarm/edk2"}`), 0o600))
				return root
			},
			runner: allTools,
			check: func(t *testing.T, info *Info) {
				require.NotNil(t, info.Firmware)
				assert.Empty(t, info.Firmware.Version)
				assert.Contains(t, info.Firmware.Error, "no version")
			},
		},
		{
			name: "a firmware path that is a directory is missing",
			root: func(t *testing.T) string {
				root := fixture(t, nil)
				require.NoError(t, os.MkdirAll(filepath.Join(root, ovmfLocal), 0o750))
				return root
			},
			ovmf:   ovmfLocal,
			runner: allTools,
			check: func(t *testing.T, info *Info) {
				assert.Contains(t, info.Missing, "OVMF code image "+ovmfLocal)
				assert.Nil(t, info.Firmware)
			},
		},
		{
			name: "without the fs provider the host is ready and reports what it has",
			root: func(t *testing.T) string {
				root := fullHost(t)
				require.NoError(t, os.Remove(filepath.Join(root, StorageProviderDir, "fs")))
				return root
			},
			runner: allTools,
			check: func(t *testing.T, info *Info) {
				assert.True(t, info.Ready, "missing: %v", info.Missing)
				assert.Equal(t, []string{"block"}, info.StorageProviders)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ovmf := tt.ovmf
			if ovmf == "" {
				ovmf = ovmfCode
			}
			svc := New(Options{Runner: tt.runner, Root: tt.root(t), OVMFCode: ovmf, Logger: quiet})
			info, err := svc.Get(context.Background())
			require.NoError(t, err)
			tt.check(t, info)
		})
	}
}

func TestFirmwareUnconfigured(t *testing.T) {
	_, err := New(Options{Root: t.TempDir()}).Firmware(context.Background())
	require.Error(t, err)
	info, err := New(Options{Runner: allTools, Root: t.TempDir()}).Get(context.Background())
	require.NoError(t, err)
	assert.Contains(t, info.Missing, "OVMF code image")
}

func TestFieldAfter(t *testing.T) {
	assert.Equal(t, "11.1.1", fieldAfter("QEMU emulator version 11.1.1 (qemu-11.1.1-1.fc42)", "version"))
	assert.Equal(t, "261", fieldAfter("systemd 261 (261.3-1-arch)", "systemd"))
	assert.Equal(t, "", fieldAfter("version", "version"), "marker last")
	assert.Equal(t, "", fieldAfter("", "version"))
}

func TestExecRunner(t *testing.T) {
	out, err := ExecRunner{}.Output(context.Background(), "sh", "-c", "echo hello")
	require.NoError(t, err)
	assert.Equal(t, "hello\n", out)

	_, err = ExecRunner{}.Output(context.Background(), "vm-manager-no-such-binary")
	require.ErrorIs(t, err, exec.ErrNotFound)
	assert.Contains(t, err.Error(), "vm-manager-no-such-binary: ")

	_, err = ExecRunner{}.Output(context.Background(), "sh", "-c", "echo boom >&2; exit 3")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "boom", "stderr is part of the error")
}

func TestDefaults(t *testing.T) {
	svc := New(Options{})
	assert.Equal(t, "/", svc.root)
	assert.IsType(t, ExecRunner{}, svc.run)
	assert.NotNil(t, svc.log)
}
