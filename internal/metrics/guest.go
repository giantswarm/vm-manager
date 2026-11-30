package metrics

import (
	"context"
	"encoding/json"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/giantswarm/vm-manager/internal/imds"
)

const guestPrefix = "vm_guest_"

// DefaultMaxGuestSeries is the per-VM series cap when Options leaves it 0,
// and its ceiling: a guest's reports are tenant data in the platform's
// metrics, so the cap can be lowered, never raised.
const DefaultMaxGuestSeries = 1000

// SampleSize is how many report entries GuestMetrics.Sample carries.
const SampleSize = 10

// Reasons of vm_guest_report_series_dropped_total.
const (
	dropLimit       = "limit"
	dropUnsupported = "unsupported"
	dropDuplicate   = "duplicate"
	// dropReserved is a guest family whose name is one of the collector's
	// own series (reservedNames): a guest never writes those.
	dropReserved = "reserved"
	// dropOversized is an entry beyond a bound on its name, its number of
	// fields or a field's name (oversized).
	dropOversized = "oversized"
)

var dropReasons = []string{dropLimit, dropUnsupported, dropDuplicate, dropReserved, dropOversized}

// rejectReasons are the reasons of vm_guest_reports_rejected_total, the
// uploads the IMDS refused before they reached the collector.
var rejectReasons = []string{imds.ReportTooLarge, imds.ReportInvalid}

// Names of the collector's own series about the guests' reports. A guest
// family that maps to one of them is dropped (dropReserved): it would share
// a family with vm-manager's bookkeeping, which carries the vm label alone,
// and replace or break it for every VM.
const (
	nameReportAge      = guestPrefix + "report_age_seconds"
	nameReportSeries   = guestPrefix + "report_series"
	nameSeriesDropped  = guestPrefix + "report_series_dropped_total"
	nameReports        = guestPrefix + "reports_total"
	nameReportsRefused = guestPrefix + "reports_rejected_total"
)

// reservedNames holds those names, and each counter's family name without
// its _total suffix, under which OpenMetrics exposes it.
var reservedNames = func() map[string]bool {
	m := make(map[string]bool)
	for _, n := range []string{nameReportAge, nameReportSeries, nameSeriesDropped, nameReports, nameReportsRefused} {
		m[n] = true
		m[strings.TrimSuffix(n, "_total")] = true
	}
	return m
}()

// guestReport is the parsed state of one VM's last upload. It is immutable
// once stored; the cumulative counters are carried over from the previous
// report of the same VM.
type guestReport struct {
	receivedAt  time.Time
	generatedAt time.Time
	families    int
	entries     int
	series      []series
	dropped     map[string]int
	sample      []Entry

	uploads      int
	droppedTotal map[string]int
}

// guestCollector exposes the last report of every VM as constant metrics.
// It is an unchecked collector: the families are whatever the guests sent.
type guestCollector struct {
	max int
	now func() time.Time
	log *slog.Logger

	ageDesc, seriesDesc, droppedDesc, uploadsDesc, rejectedDesc *prometheus.Desc

	mu  sync.Mutex
	vms map[string]*guestReport
	// rejected counts the refused uploads per VM and reason; it lives apart
	// from vms so a VM that never got an upload through is counted too.
	rejected map[string]map[string]int
}

func newGuestCollector(max int, now func() time.Time, log *slog.Logger) *guestCollector {
	vmLabel := []string{labelVM}
	return &guestCollector{
		max: max,
		now: now,
		log: log,
		ageDesc: prometheus.NewDesc(nameReportAge,
			"Seconds since the VM's last systemd-report upload was received.", vmLabel, nil),
		seriesDesc: prometheus.NewDesc(nameReportSeries,
			"Series exported from the VM's last systemd-report upload.", vmLabel, nil),
		droppedDesc: prometheus.NewDesc(nameSeriesDropped,
			"Report entries not exported, by reason: limit (per-VM series cap), unsupported (value type), duplicate, reserved (a name of vm-manager's own series), oversized (name or fields beyond their bounds).",
			[]string{labelVM, "reason"}, nil),
		uploadsDesc: prometheus.NewDesc(nameReports,
			"systemd-report uploads received from the VM.", vmLabel, nil),
		rejectedDesc: prometheus.NewDesc(nameReportsRefused,
			"systemd-report uploads the IMDS refused, by reason: too_large (over the per-upload limit), invalid (not JSON).",
			[]string{labelVM, "reason"}, nil),
		vms:      make(map[string]*guestReport),
		rejected: make(map[string]map[string]int),
	}
}

// store parses raw and replaces the VM's report.
func (g *guestCollector) store(vmID string, raw json.RawMessage) error {
	r, err := ParseReport(raw)
	if err != nil {
		return err
	}
	rep := &guestReport{
		receivedAt:   g.now(),
		families:     r.Families(),
		entries:      len(r.Metrics),
		dropped:      make(map[string]int),
		droppedTotal: make(map[string]int),
	}
	rep.generatedAt, _ = r.GeneratedAt()
	if n := min(len(r.Metrics), SampleSize); n > 0 {
		rep.sample = append([]Entry(nil), r.Metrics[:n]...)
	}
	seen := make(map[string]struct{}, len(r.Metrics))
	for _, e := range r.Metrics {
		if oversized(e) {
			rep.dropped[dropOversized]++
			continue
		}
		s, ok := convert(e)
		switch {
		case !ok:
			rep.dropped[dropUnsupported]++
			continue
		case reservedNames[s.name]:
			rep.dropped[dropReserved]++
			continue
		case len(rep.series) >= g.max:
			rep.dropped[dropLimit]++
			continue
		}
		if _, dup := seen[s.key()]; dup {
			rep.dropped[dropDuplicate]++
			continue
		}
		seen[s.key()] = struct{}{}
		rep.series = append(rep.series, s)
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if prev := g.vms[vmID]; prev != nil {
		rep.uploads = prev.uploads
		for k, v := range prev.droppedTotal {
			rep.droppedTotal[k] = v
		}
	}
	rep.uploads++
	for k, v := range rep.dropped {
		rep.droppedTotal[k] += v
	}
	g.vms[vmID] = rep
	if n := rep.dropped[dropLimit]; n > 0 {
		g.log.Warn("guest report exceeds the series limit", "vm", vmID, "limit", g.max, "dropped", n)
	}
	return nil
}

// rejectedOf copies the VM's refused uploads by reason, nil when none.
func (g *guestCollector) rejectedOf(vmID string) map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.rejected[vmID]) == 0 {
		return nil
	}
	out := make(map[string]int, len(g.rejected[vmID]))
	for k, v := range g.rejected[vmID] {
		out[k] = v
	}
	return out
}

// reject counts an upload the IMDS refused.
func (g *guestCollector) reject(vmID, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rejected[vmID] == nil {
		g.rejected[vmID] = make(map[string]int)
	}
	g.rejected[vmID][reason]++
}

func (g *guestCollector) forget(vmID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.vms, vmID)
	delete(g.rejected, vmID)
}

// report returns the VM's last report, nil when none.
func (g *guestCollector) report(vmID string) *guestReport {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.vms[vmID]
}

// snapshot copies the maps so Collect works without the lock.
func (g *guestCollector) snapshot() (ids []string, reports map[string]*guestReport, rejected map[string]map[string]int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	reports = make(map[string]*guestReport, len(g.vms))
	for id, r := range g.vms {
		reports[id] = r
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rejected = make(map[string]map[string]int, len(g.rejected))
	for id, byReason := range g.rejected {
		rejected[id] = make(map[string]int, len(byReason))
		for k, v := range byReason {
			rejected[id][k] = v
		}
	}
	return ids, reports, rejected
}

// Describe sends nothing: the collector is unchecked because the guest
// families are only known at collect time.
func (g *guestCollector) Describe(chan<- *prometheus.Desc) {}

// family groups the series of one metric name across VMs, which share its
// help and type. Each series keeps its own labels: padding every series with
// the labels of all others would let one guest's fields add (empty) labels
// to every other VM's series of that family.
type family struct {
	name  string
	help  string
	kind  kind
	items []familyItem
}

type familyItem struct {
	vm string
	s  series
}

func (g *guestCollector) Collect(ch chan<- prometheus.Metric) {
	ids, reports, rejected := g.snapshot()
	now := g.now()
	rejectedIDs := make([]string, 0, len(rejected))
	for id := range rejected {
		rejectedIDs = append(rejectedIDs, id)
	}
	sort.Strings(rejectedIDs)
	for _, id := range rejectedIDs {
		for _, reason := range rejectReasons {
			ch <- prometheus.MustNewConstMetric(g.rejectedDesc, prometheus.CounterValue, float64(rejected[id][reason]), id, reason)
		}
	}
	families := make(map[string]*family)
	for _, id := range ids {
		rep := reports[id]
		ch <- prometheus.MustNewConstMetric(g.ageDesc, prometheus.GaugeValue, now.Sub(rep.receivedAt).Seconds(), id)
		ch <- prometheus.MustNewConstMetric(g.seriesDesc, prometheus.GaugeValue, float64(len(rep.series)), id)
		ch <- prometheus.MustNewConstMetric(g.uploadsDesc, prometheus.CounterValue, float64(rep.uploads), id)
		for _, reason := range dropReasons {
			ch <- prometheus.MustNewConstMetric(g.droppedDesc, prometheus.CounterValue, float64(rep.droppedTotal[reason]), id, reason)
		}
		for _, s := range rep.series {
			f := families[s.name]
			if f == nil {
				f = &family{name: s.name, help: "Guest systemd-report family " + s.family + ".", kind: s.kind}
				families[s.name] = f
			}
			f.items = append(f.items, familyItem{vm: id, s: s})
		}
	}

	names := make([]string, 0, len(families))
	for name := range families {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		f := families[name]
		valueType := prometheus.GaugeValue
		if f.kind == kindCounter {
			valueType = prometheus.CounterValue
		}
		// One Desc per label set of the family; a guest's series mostly
		// share one.
		descs := make(map[string]*prometheus.Desc)
		for _, it := range f.items {
			keys := it.s.labelNames()
			set := strings.Join(keys, "\x00")
			desc := descs[set]
			if desc == nil {
				desc = prometheus.NewDesc(name, f.help, append([]string{labelVM}, keys...), nil)
				descs[set] = desc
			}
			values := make([]string, 0, len(keys)+1)
			values = append(values, it.vm)
			for _, k := range keys {
				values = append(values, it.s.labels[k])
			}
			m, err := prometheus.NewConstMetric(desc, valueType, it.s.value, values...)
			if err != nil {
				g.log.Warn("guest series not exported", "vm", it.vm, "family", it.s.family, "err", err)
				continue
			}
			ch <- m
		}
	}
}

// StoreReport implements the report sink the IMDS /report handler feeds
// (through the VM service, which persists the upload first).
func (r *Registry) StoreReport(_ context.Context, vmID string, report json.RawMessage) error {
	return r.guest.store(vmID, report)
}

// RejectReport counts an upload the IMDS refused (imds.ReportRejecter).
func (r *Registry) RejectReport(_ context.Context, vmID, reason string) { r.guest.reject(vmID, reason) }

// ForgetVM drops the guest series and counters of a deleted VM.
func (r *Registry) ForgetVM(vmID string) { r.guest.forget(vmID) }
