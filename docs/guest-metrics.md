# What a guest can put into the platform's metrics

A guest is customer-controlled: whatever it reports is tenant data. Every node posts its
`systemd-report upload` to the IMDS (`POST /report`), and vm-manager turns the entries of the
last upload into series on its `/metrics`, which the platform scrapes. This page is the
contract for that path; `internal/metrics` documents the mapping in detail.

## What a guest can do

- **Report its own series, under `vm_guest_`.** Every family name is snake-cased behind the
  `vm_guest_` prefix: `io.systemd.Manager.NRestarts` becomes
  `vm_guest_io_systemd_manager_nrestarts_total`. Numeric values are gauges (counters for the
  families the guest describes as counters), strings info-style series with the string in the
  `value` label. The entry's object is the `object` label, its fields become labels.
- **Replace its report.** An upload replaces the VM's previous one wholesale; a family it stops
  reporting disappears.

## What a guest cannot do

- **Write a series of vm-manager's.** No guest series leaves the `vm_guest_` prefix, so none is a
  `vm_manager_*` series. vm-manager's own series about the reports
  (`vm_guest_report_age_seconds`, `vm_guest_report_series`,
  `vm_guest_report_series_dropped_total`, `vm_guest_reports_total`,
  `vm_guest_reports_rejected_total`) are reserved: a guest family that maps to one of them, or
  to a counter's family name without `_total`, is dropped and counted with `reason="reserved"`.
- **Speak for another VM.** The `vm` label is the id of the VM whose connection the upload came
  through (the IMDS identifies the caller by its port on the network). A field named `vm`,
  `object` or `value` becomes `field_vm`, `field_object` or `field_value`. A series carries only
  its own entry's labels, so one guest's fields never appear on another VM's series of the same
  family.
- **Grow without bound.**
  - One upload is at most 8 MiB: a Kubernetes node's report passes 1 MiB at boot and grows with
    its pods. A larger one is refused with 413 and counted in
    `vm_guest_reports_rejected_total{vm,reason="too_large"}`; an upload that is not JSON is
    refused with 400 and counted with `reason="invalid"`. Neither replaces the last report.
  - At most 1,000 series per VM are kept from one upload, the first ones in report order; the
    rest are counted in `vm_guest_report_series_dropped_total{vm,reason="limit"}`. Entries whose
    value cannot be represented (null, arrays, objects) and duplicates are dropped and counted
    with `reason="unsupported"` and `reason="duplicate"`. An entry whose family name is over
    128 bytes, that has more than 8 fields or a field name over 64 bytes is dropped and counted
    with `reason="oversized"`; label values are cut at 128 bytes. A VM's series are therefore
    bounded in number and size, whatever the size of its upload.
  - `--metrics-guest-series-limit` (chart `metrics.guestSeriesLimit`) lowers the 1,000; nothing
    raises it.
- **Outlive its VM.** `delete_vm` removes the VM's guest series and counters.

## Reading it

`vm_guest_report_age_seconds{vm}` says how stale a guest's data is, `vm_guest_report_series{vm}`
how many series its last upload exported. A rising `vm_guest_reports_rejected_total` or
`vm_guest_report_series_dropped_total{reason=~"limit|reserved|oversized"}` is a node sending more, or other,
than a stock image does. `get_vm_metrics` is the per-VM summary; `GET /api/v1/vms/{id}/report` is
the raw last upload.
