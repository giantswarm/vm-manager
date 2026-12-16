# Metrics and traces

## Metrics

`GET /metrics` is the Prometheus exposition (`--metrics-enabled`, default on). It names
every VM, so it sits behind the same guard as the API, and no setting serves it without a
token: it accepts the OAuth tokens of [identity.md](identity.md) and the scrape token in
`--metrics-token-file`, a credential of the scraper's own (at least 32 bytes) that opens
`/metrics` and nothing else. The file is read on every scrape, so a rotated Secret takes
effect without a restart. The chart generates the token into the Secret
`<fullname>-metrics` and its ServiceMonitor presents it (`authorization` with that Secret).
Host side, per VM: `vm_manager_vm_state{vm,name,state}` (1/0), `vm_manager_vm_attestation`,
`vm_manager_vm_info`, `vm_manager_vm_created_timestamp_seconds`,
`vm_manager_vm_install_seconds`, `vm_manager_vm_boot_to_ready_seconds` (plus
`_duration_seconds` histograms), `vm_manager_vm_cpu_seconds_total` and
`vm_manager_vm_memory_rss_bytes` of the QEMU process, `vm_manager_vm_disk_bytes`; per
network `vm_manager_network_bytes_total{network,direction}`,
`vm_manager_network_frames_dropped_total{network}` (frames a VM sent with another MAC or
address than its lease's, which port security drops) and `vm_manager_network_leases`; `vm_manager_vms{state}` and `vm_manager_build_info`.

Guest side, every entry of the guest's last `systemd-report upload` becomes a series:
`io.systemd.Manager.UnitActiveState` for `systemd-networkd.service` is
`vm_guest_io_systemd_manager_unit_active_state_info{vm,object="systemd-networkd.service",value="active"} 1`,
`io.systemd.Manager.NRestarts` is `vm_guest_io_systemd_manager_nrestarts_total{vm,object}`,
the entry's `fields` are labels. Each upload replaces the previous one; an upload is at most
8 MiB (larger ones are refused and counted in `vm_guest_reports_rejected_total{vm,reason}`), at
most 1000 series are kept per VM (`--metrics-guest-series-limit` lowers it, nothing raises it),
the rest are counted in `vm_guest_report_series_dropped_total{vm,reason}`, and a guest cannot
write vm-manager's own series or another VM's `vm` label ([guest-metrics.md](guest-metrics.md));
`vm_guest_report_age_seconds` says how stale a guest's data is. `get_vm_metrics` is the per-VM summary of both sides;
`GET /api/v1/vms/{id}/report` is the raw upload. `internal/metrics` documents the mapping
and the cardinality policy.

## Traces

Traces go out over OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set (the chart's
`observability.otel.endpoint`); the standard `OTEL_*` variables configure the exporter and the
sampler. Spans: `POST /mcp`, `mcp.<method>` per JSON-RPC request (`gen_ai.tool.name` on
`mcp.tools/call`) and `tool.<name>` per tool handler.
