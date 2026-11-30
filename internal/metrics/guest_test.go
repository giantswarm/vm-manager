package metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/giantswarm/vm-manager/internal/imds"
)

var t0 = time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)

// testClock is a settable Options.Now.
type testClock struct{ now time.Time }

func (c *testClock) Now() time.Time { return c.now }

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newTestRegistry(t *testing.T, opts Options) (*Registry, *testClock) {
	t.Helper()
	clock := &testClock{now: t0}
	opts.Now = clock.Now
	opts.Logger = quiet()
	if opts.ProcRoot == "" {
		opts.ProcRoot = t.TempDir()
	}
	return New(opts), clock
}

// gather indexes the exposition by family name.
func gather(t *testing.T, r *Registry) map[string]*dto.MetricFamily {
	t.Helper()
	families, err := r.Gatherer().Gather()
	require.NoError(t, err, "the exposition is consistent")
	out := make(map[string]*dto.MetricFamily, len(families))
	for _, f := range families {
		out[f.GetName()] = f
	}
	return out
}

func labelsOf(m *dto.Metric) map[string]string {
	out := make(map[string]string, len(m.GetLabel()))
	for _, l := range m.GetLabel() {
		out[l.GetName()] = l.GetValue()
	}
	return out
}

func TestGuestFixtureExposition(t *testing.T) {
	r, clock := newTestRegistry(t, Options{})
	require.NoError(t, r.StoreReport(context.Background(), "vm1", fixture(t)))
	clock.now = t0.Add(30 * time.Second)
	fams := gather(t, r)

	restarts := fams["vm_guest_io_systemd_manager_nrestarts_total"]
	require.NotNil(t, restarts, "a counter family gets the _total suffix")
	assert.Equal(t, dto.MetricType_COUNTER, restarts.GetType())
	assert.Equal(t, "Guest systemd-report family io.systemd.Manager.NRestarts.", restarts.GetHelp())
	assert.Len(t, restarts.GetMetric(), 8)
	// Gather sorts a family's series by label values.
	assert.Equal(t, map[string]string{"vm": "vm1", "object": "accounts-daemon.service"}, labelsOf(restarts.GetMetric()[0]))

	active := fams["vm_guest_io_systemd_manager_unit_active_state_info"]
	require.NotNil(t, active, "a string family becomes an info series")
	assert.Equal(t, dto.MetricType_GAUGE, active.GetType())
	assert.Equal(t, float64(1), active.GetMetric()[0].GetGauge().GetValue())
	assert.Contains(t, labelsOf(active.GetMetric()[0]), "value")
	assert.Equal(t, "vm1", labelsOf(active.GetMetric()[0])["vm"])

	stamps := fams["vm_guest_io_systemd_manager_active_timestamp"]
	require.NotNil(t, stamps)
	assert.Equal(t, dto.MetricType_GAUGE, stamps.GetType())
	assert.Equal(t, map[string]string{"vm": "vm1", "object": "initrd.target", "event": "enter"}, labelsOf(stamps.GetMetric()[0]), "fields are labels")
	assert.Equal(t, float64(1789199899473434), stamps.GetMetric()[0].GetGauge().GetValue())

	byLoad := fams["vm_guest_io_systemd_manager_units_by_load_state_total"]
	require.NotNil(t, byLoad)
	assert.Equal(t, dto.MetricType_GAUGE, byLoad.GetType(), "a gauge keeps its own Total suffix without becoming a counter")
	assert.Equal(t, map[string]string{"vm": "vm1", "object": "", "load_state": "bad-setting"}, labelsOf(byLoad.GetMetric()[0]), "object is empty for host-wide families")

	assert.NotNil(t, fams["vm_guest_io_systemd_network_ipv4_address_state_info"], "acronyms with digits snake-case as one word")

	expected := `
# HELP vm_guest_report_age_seconds Seconds since the VM's last systemd-report upload was received.
# TYPE vm_guest_report_age_seconds gauge
vm_guest_report_age_seconds{vm="vm1"} 30
# HELP vm_guest_report_series Series exported from the VM's last systemd-report upload.
# TYPE vm_guest_report_series gauge
vm_guest_report_series{vm="vm1"} 137
# HELP vm_guest_report_series_dropped_total Report entries not exported, by reason: limit (per-VM series cap), unsupported (value type), duplicate, reserved (a name of vm-manager's own series), oversized (name or fields beyond their bounds).
# TYPE vm_guest_report_series_dropped_total counter
vm_guest_report_series_dropped_total{reason="duplicate",vm="vm1"} 0
vm_guest_report_series_dropped_total{reason="limit",vm="vm1"} 0
vm_guest_report_series_dropped_total{reason="oversized",vm="vm1"} 0
vm_guest_report_series_dropped_total{reason="reserved",vm="vm1"} 0
vm_guest_report_series_dropped_total{reason="unsupported",vm="vm1"} 0
# HELP vm_guest_reports_total systemd-report uploads received from the VM.
# TYPE vm_guest_reports_total counter
vm_guest_reports_total{vm="vm1"} 1
`
	require.NoError(t, testutil.GatherAndCompare(r.Gatherer(), strings.NewReader(expected),
		"vm_guest_report_age_seconds", "vm_guest_report_series", "vm_guest_report_series_dropped_total", "vm_guest_reports_total"))
}

func TestGuestCardinalityCap(t *testing.T) {
	r, _ := newTestRegistry(t, Options{MaxGuestSeries: 10})
	require.NoError(t, r.StoreReport(context.Background(), "vm1", fixture(t)))
	fams := gather(t, r)
	total := 0
	for name, f := range fams {
		if strings.HasPrefix(name, "vm_guest_io_") {
			total += len(f.GetMetric())
		}
	}
	assert.Equal(t, 10, total, "the first entries in report order are kept")
	assert.Len(t, fams["vm_guest_io_systemd_manager_active_timestamp"].GetMetric(), 8)
	assert.Len(t, fams["vm_guest_io_systemd_manager_inactive_exit_timestamp"].GetMetric(), 2)

	// A second upload replaces the series; the dropped counter accumulates.
	require.NoError(t, r.StoreReport(context.Background(), "vm1", fixture(t)))
	expected := `
# HELP vm_guest_report_series Series exported from the VM's last systemd-report upload.
# TYPE vm_guest_report_series gauge
vm_guest_report_series{vm="vm1"} 10
# HELP vm_guest_report_series_dropped_total Report entries not exported, by reason: limit (per-VM series cap), unsupported (value type), duplicate, reserved (a name of vm-manager's own series), oversized (name or fields beyond their bounds).
# TYPE vm_guest_report_series_dropped_total counter
vm_guest_report_series_dropped_total{reason="duplicate",vm="vm1"} 0
vm_guest_report_series_dropped_total{reason="limit",vm="vm1"} 254
vm_guest_report_series_dropped_total{reason="oversized",vm="vm1"} 0
vm_guest_report_series_dropped_total{reason="reserved",vm="vm1"} 0
vm_guest_report_series_dropped_total{reason="unsupported",vm="vm1"} 0
# HELP vm_guest_reports_total systemd-report uploads received from the VM.
# TYPE vm_guest_reports_total counter
vm_guest_reports_total{vm="vm1"} 2
`
	require.NoError(t, testutil.GatherAndCompare(r.Gatherer(), strings.NewReader(expected),
		"vm_guest_report_series", "vm_guest_report_series_dropped_total", "vm_guest_reports_total"))

	m, ok := r.VM("vm1")
	assert.False(t, ok, "no source, no VM summary")
	assert.Nil(t, m.Guest)
}

// TestGuestOversizedEntries drops an entry beyond a bound on its name, its
// number of fields or a field's name whole and counts it; entries at the
// bounds are exported.
func TestGuestOversizedEntries(t *testing.T) {
	r, _ := newTestRegistry(t, Options{})
	fields := func(n, keyLen int) map[string]any {
		m := make(map[string]any, n)
		for i := range n {
			m[fmt.Sprintf("%s%02d", strings.Repeat("k", keyLen-2), i)] = "v"
		}
		return m
	}
	const prefix = "org.example."
	name := func(n int) string { return prefix + strings.Repeat("a", n-len(prefix)) }
	report, err := json.Marshal(Report{Metrics: []Entry{
		{Name: name(maxFamilyNameBytes), Value: 1},
		{Name: "org.example.Fields", Object: "at", Fields: fields(maxEntryFields, maxFieldNameBytes), Value: 1},
		{Name: name(maxFamilyNameBytes + 1), Value: 1},
		{Name: "org.example.Fields", Object: "many", Fields: fields(maxEntryFields+1, 8), Value: 1},
		{Name: "org.example.Fields", Object: "long", Fields: fields(1, maxFieldNameBytes+1), Value: 1},
	}})
	require.NoError(t, err)
	require.NoError(t, r.StoreReport(context.Background(), "vm1", report))
	fams := gather(t, r)
	assert.Len(t, fams["vm_guest_org_example_"+strings.Repeat("a", maxFamilyNameBytes-len(prefix))].GetMetric(), 1, "a name at the bound is exported")
	assert.Len(t, fams["vm_guest_org_example_fields"].GetMetric(), 1, "only the entry at the field bounds is exported")
	dropped := map[string]float64{}
	for _, m := range fams["vm_guest_report_series_dropped_total"].GetMetric() {
		dropped[labelsOf(m)["reason"]] = m.GetCounter().GetValue()
	}
	assert.Equal(t, float64(3), dropped[dropOversized], "the entries beyond a bound are dropped whole and counted")
}

func TestGuestUnsupportedDuplicateAndForget(t *testing.T) {
	r, _ := newTestRegistry(t, Options{})
	report := `{"metrics":[
		{"name":"org.example.Gauge","object":"a","value":1},
		{"name":"org.example.Gauge","object":"a","value":2},
		{"name":"org.example.Null","value":null},
		{"name":"org.example.List","value":[1,2]},
		{"name":"org.example.Flag","value":true}
	]}`
	require.NoError(t, r.StoreReport(context.Background(), "vm1", json.RawMessage(report)))
	fams := gather(t, r)
	require.Len(t, fams["vm_guest_org_example_gauge"].GetMetric(), 1)
	assert.Equal(t, float64(1), fams["vm_guest_org_example_gauge"].GetMetric()[0].GetGauge().GetValue(), "the first duplicate wins")
	assert.Equal(t, float64(1), fams["vm_guest_org_example_flag"].GetMetric()[0].GetGauge().GetValue())
	assert.Nil(t, fams["vm_guest_org_example_null"])
	assert.Nil(t, fams["vm_guest_org_example_list"])
	dropped := map[string]float64{}
	for _, m := range fams["vm_guest_report_series_dropped_total"].GetMetric() {
		dropped[labelsOf(m)["reason"]] = m.GetCounter().GetValue()
	}
	assert.Equal(t, map[string]float64{"duplicate": 1, "unsupported": 2, "limit": 0, "reserved": 0, "oversized": 0}, dropped)

	require.Error(t, r.StoreReport(context.Background(), "vm1", json.RawMessage(`nope`)), "an unparseable upload is reported")
	assert.Len(t, gather(t, r)["vm_guest_org_example_gauge"].GetMetric(), 1, "and keeps the previous report")

	r.ForgetVM("vm1")
	fams = gather(t, r)
	for name := range fams {
		assert.NotContains(t, name, "vm_guest_", "a deleted VM leaves no guest series behind")
	}
}

// TestGuestLabelsStayPerSeries: every series keeps its own labels, so one
// guest's fields never reach another VM's series of the same family, and two
// series of one VM that differ only by an empty field both gather.
func TestGuestLabelsStayPerSeries(t *testing.T) {
	r, _ := newTestRegistry(t, Options{})
	require.NoError(t, r.StoreReport(context.Background(), "vm1", json.RawMessage(`{"metrics":[{"name":"org.example.G","value":1,"fields":{"a":"x"}}]}`)))
	require.NoError(t, r.StoreReport(context.Background(), "vm2", json.RawMessage(`{"metrics":[
		{"name":"org.example.G","value":2,"fields":{"b":"y"}},
		{"name":"org.example.G","object":"o","value":3},
		{"name":"org.example.G","object":"o","value":4,"fields":{"c":""}}
	]}`)))
	fams := gather(t, r)
	g := fams["vm_guest_org_example_g"]
	require.Len(t, g.GetMetric(), 4, "different field sets for one family still gather")
	var got []map[string]string
	for _, m := range g.GetMetric() {
		got = append(got, labelsOf(m))
	}
	assert.ElementsMatch(t, []map[string]string{
		{"vm": "vm1", "object": "", "a": "x"},
		{"vm": "vm2", "object": "", "b": "y"},
		{"vm": "vm2", "object": "o"},
		{"vm": "vm2", "object": "o", "c": ""},
	}, got)
}

// TestGuestCannotWriteOwnSeries: a guest family that maps to one of
// vm-manager's own series about the reports is dropped and counted, so the
// bookkeeping of every VM stays intact and only carries the vm label; no
// guest name leaves the vm_guest_ prefix, and a field named like the vm
// label becomes a label of its own.
func TestGuestCannotWriteOwnSeries(t *testing.T) {
	r, _ := newTestRegistry(t, Options{})
	report := `{"metrics":[
		{"name":"report.age.seconds","value":1e9},
		{"name":"Report.Series","value":7},
		{"name":"report.series.dropped","value":3,"fields":{"reason":"limit"}},
		{"name":"reports","value":5},
		{"name":"reports.rejected","value":5,"fields":{"reason":"too_large"}},
		{"name":"vm.manager.vms","value":42,"fields":{"vm":"other","state":"ready"}}
	]}`
	require.NoError(t, r.StoreReport(context.Background(), "vm1", json.RawMessage(report)))
	r.RejectReport(context.Background(), "vm1", imds.ReportTooLarge)
	r.RejectReport(context.Background(), "vm2", imds.ReportInvalid)
	fams := gather(t, r)

	for _, name := range []string{"vm_guest_report_age_seconds", "vm_guest_report_series", "vm_guest_reports_total"} {
		for _, m := range fams[name].GetMetric() {
			assert.Equal(t, []string{"vm"}, labelNames(m), "%s keeps vm-manager's own shape", name)
		}
	}
	assert.Equal(t, float64(1), fams["vm_guest_reports_total"].GetMetric()[0].GetCounter().GetValue(), "the guest's 5 did not replace the upload count")
	dropped := map[string]float64{}
	for _, m := range fams["vm_guest_report_series_dropped_total"].GetMetric() {
		dropped[labelsOf(m)["reason"]] = m.GetCounter().GetValue()
	}
	assert.Equal(t, float64(5), dropped["reserved"], "the five reserved names are dropped and counted")

	g := fams["vm_guest_vm_manager_vms"]
	require.NotNil(t, g, "a vm_manager-like name stays under the guest prefix")
	require.Len(t, g.GetMetric(), 1)
	assert.Equal(t, "vm1", labelsOf(g.GetMetric()[0])["vm"], "the vm label is the reporting VM's")
	assert.Equal(t, "other", labelsOf(g.GetMetric()[0])["field_vm"])
	assert.Nil(t, fams["vm_manager_vms"], "the guest's vm.manager.vms is no vm_manager_ series")

	rejected := map[string]float64{}
	for _, m := range fams["vm_guest_reports_rejected_total"].GetMetric() {
		rejected[labelsOf(m)["vm"]+"/"+labelsOf(m)["reason"]] = m.GetCounter().GetValue()
	}
	assert.Equal(t, map[string]float64{"vm1/too_large": 1, "vm1/invalid": 0, "vm2/too_large": 0, "vm2/invalid": 1}, rejected,
		"refused uploads are counted per VM, also for a VM without a stored report")
	r.ForgetVM("vm2")
	for _, m := range gather(t, r)["vm_guest_reports_rejected_total"].GetMetric() {
		assert.NotEqual(t, "vm2", labelsOf(m)["vm"], "a deleted VM's refusals go with it")
	}
}

func labelNames(m *dto.Metric) []string {
	var out []string
	for _, l := range m.GetLabel() {
		out = append(out, l.GetName())
	}
	return out
}
