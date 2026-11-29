//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// goldenWithin bounds the suite's recording: two reference boots, each
// with its installer, and their retries.
const goldenWithin = 20 * time.Minute

// suiteGolden is the suite's copy of the image directory (dir) whose
// policy.json carries the golden values recorded for the firmware this host
// boots, or why there is none (err).
var suiteGolden struct {
	dir string
	err error
}

// TestMain records the image's golden values before any test runs, the way
// the build and release pipeline does: `vm-manager image golden` boots the
// image on this host's firmware, records the PCRs of its ready quote and
// verifies a fresh VM against them. serve has no mode that accepts a PCR
// without a golden value, so every test that boots a VM through vm-manager
// needs them. They go into a copy of the image directory (stageImageDir:
// policy.json copied, the artifacts linked) that locateImage hands out; the
// build directory is never written. A host without KVM or an image records
// nothing and its tests skip.
func TestMain(m *testing.M) {
	cleanup := recordSuiteGolden()
	code := m.Run()
	cleanup()
	os.Exit(code)
}

func recordSuiteGolden() (cleanup func()) {
	cleanup = func() {}
	root, err := moduleRoot()
	if err == nil {
		err = hostReady()
	}
	var img Image
	if err == nil {
		img, err = findImage(root)
	}
	if err != nil {
		suiteGolden.err = err
		return cleanup
	}
	base, err := os.MkdirTemp(tempBase(), "vmm-golden-")
	if err != nil {
		suiteGolden.err = err
		return cleanup
	}
	if os.Getenv(keepEnv) == "" {
		cleanup = func() { _ = os.RemoveAll(base) }
	}
	dir := filepath.Join(base, "images")
	if err := stageImageDir(img.Dir, dir); err != nil {
		suiteGolden.err = err
		return cleanup
	}
	ctx, cancel := context.WithTimeout(context.Background(), goldenWithin)
	defer cancel()
	if err := recordGolden(ctx, root, filepath.Join(base, "vm-manager"), dir, filepath.Join(base, "w"), os.Stderr); err != nil {
		suiteGolden.err = err
		_, _ = fmt.Fprintf(os.Stderr, "e2e: recording the golden values failed: %v\n", err)
		return cleanup
	}
	suiteGolden.dir = dir
	return cleanup
}

// recordGolden builds vm-manager into bin and runs `vm-manager image
// golden` on the image in imageDir with vm-manager's own firmware
// (firmwareFiles), its VMs below workDir, its output to out.
func recordGolden(ctx context.Context, root, bin, imageDir, workDir string, out io.Writer) error {
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, ".") // #nosec G204 -- the go toolchain, output under the suite's dir
	build.Dir = root
	if b, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("go build: %w: %s", err, b)
	}
	ovmfCode, ovmfVars, err := firmwareFiles(root)
	if err != nil {
		return err
	}
	started := time.Now()
	cmd := exec.CommandContext(ctx, bin, "image", "golden", imageID, "--image-dir", imageDir, "--work-dir", workDir, // #nosec G204 -- the binary built above
		"--ovmf-code", ovmfCode, "--ovmf-vars", ovmfVars)
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("vm-manager image golden: %w", err)
	}
	_, _ = fmt.Fprintf(out, "golden_seconds=%.1f\n", time.Since(started).Seconds())
	return nil
}
