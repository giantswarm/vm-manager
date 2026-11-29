//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/vm-manager/internal/api"
	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/imds"
	"github.com/giantswarm/vm-manager/internal/metrics"
	"github.com/giantswarm/vm-manager/internal/vm"
)

const (
	guestReportNetwork = "e2e-guest-report"
	guestReportCIDR    = "192.168.148.0/24"
	guestReportTimeout = 10 * time.Minute
	// postReport posts stdin to the IMDS /report as the guest does and prints
	// the status code.
	postReport = "curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data-binary @- http://169.254.169.254/giantswarm/v1/report"
)

// TestNetworkIMDSGuestReport proves the limits on what a guest puts into the
// platform's metrics, from a real guest through the IMDS (docs/guest-metrics.md):
// with its own report timer stopped, the guest posts a report whose one
// family maps to vm-manager's own vm_guest_report_series (dropped as
// reserved, the other exported), then an upload over imds.MaxReportBody
// (413) and one that is not JSON (400). get_vm_metrics counts both refusals
// and still shows the earlier report.
func TestNetworkIMDSGuestReport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), guestReportTimeout)
	defer cancel()
	requireHost(t)
	image := locateImage(t)
	dir := stateDir(t)
	_, testKey := generateSSHKey(t, dir)
	imageDir := privateImageDir(t, image.Dir, filepath.Join(dir, "images"), images.SysupdateDirName)
	srv := startServer(ctx, t, dir, imageDir, flagLearnGolden)
	m := newMCPClient(ctx, t, srv.URL)
	m.call(ctx, api.ToolCreateNetwork, map[string]any{"name": guestReportNetwork, "cidr": guestReportCIDR}, nil)

	var v vm.VM
	m.call(ctx, api.ToolCreateVM, map[string]any{
		"name":                "guest-report",
		"hostname":            "guest-report",
		"network":             guestReportNetwork,
		"ssh_authorized_keys": []string{testKey},
		"wait_for":            string(vm.WaitReady),
	}, &v)
	require.Equal(t, vm.StateReady, v.State, "create_vm: lastError %q\n%s", v.LastError, srv.logTail())
	g := &guest{m: m, id: v.ID}
	g.waitSSH(ctx)
	g.sh(ctx, "systemctl stop vm-report-upload.timer vm-report-upload.service")

	reserved := `{"metrics":[{"name":"report.series","value":99},{"name":"org.example.ok","value":1}]}`
	assert.Equal(t, "204", g.sh(ctx, fmt.Sprintf("printf '%%s' '%s' | %s", reserved, postReport)), "a report is stored")
	report := guestMetrics(ctx, t, m, v.ID)
	assert.Equal(t, 2, report.Series, "the report's entries")
	assert.Equal(t, 1, report.SeriesExported, "only the guest's own family is exported")
	assert.Equal(t, 1, report.SeriesDropped, "the family that maps to vm-manager's vm_guest_report_series is dropped")

	oversized := fmt.Sprintf(`{ printf '{"p":"'; head -c %d /dev/zero | tr '\0' x; printf '"}'; } | %s`, imds.MaxReportBody, postReport)
	assert.Equal(t, "413", g.sh(ctx, oversized), "an upload over the limit is refused")
	assert.Equal(t, "400", g.sh(ctx, "printf 'not json' | "+postReport), "an upload that is not JSON is refused")
	report = guestMetrics(ctx, t, m, v.ID)
	assert.Equal(t, map[string]int{imds.ReportTooLarge: 1, imds.ReportInvalid: 1}, report.ReportsRejected, "both refusals are counted against the VM")
	assert.Equal(t, 2, report.Series, "a refused upload does not replace the last report")

	var deleted api.DeletedResponse
	m.call(ctx, api.ToolDeleteVM, map[string]any{"id": v.ID}, &deleted)
	m.call(ctx, api.ToolDeleteNetwork, map[string]any{"name": guestReportNetwork}, &deleted)
	srv.stop()
}

// guestMetrics is get_vm_metrics' guest summary, which must be there.
func guestMetrics(ctx context.Context, t *testing.T, m *mcpClient, id string) *metrics.GuestMetrics {
	t.Helper()
	var resp api.MetricsResponse
	m.call(ctx, api.ToolGetVMMetrics, map[string]any{"id": id}, &resp)
	require.NotNil(t, resp.Guest, "no guest summary: %s", resp.Note)
	return resp.Guest
}
