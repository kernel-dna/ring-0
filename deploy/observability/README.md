# Production observability

Grafana Alloy is the single production agent. It sends:

- Linux host, PSI, filesystem, network, and selected systemd metrics;
- per-service cgroup CPU, memory, disk I/O, throttling, task, and OOM metrics;
- Flask Prometheus metrics from `127.0.0.1:8000/metrics`;
- the existing Nginx exporter metrics and access logs.

`kernel-ai-systemd-metrics.timer` writes an atomic Prometheus textfile every
30 seconds from cgroup v2 counters. This attributes child processes to the
owning systemd service without running another resident exporter.

The production Alloy config is `alloy.config.alloy`. It expects
`GCLOUD_RW_API_KEY` from `/etc/alloy/grafana-cloud.env`; credentials must not
be embedded in the Alloy config or a world-readable systemd drop-in.

## Grafana

- Dashboard UID: `kernel-ai-performance`
- Folder UID: `kernel-ai-observability`
- Prometheus data source UID: `grafanacloud-prom`
- Host scrape interval: 30 seconds
- Service cgroup sampling interval: 30 seconds

Alert definitions in `kernel-ai-alert-rules.json` cover:

- missing host telemetry for two minutes;
- CPU steal above 15% for five minutes;
- one-minute load above 2 for ten minutes;
- API p95 latency above three seconds for five minutes.

Grafana currently has no contact point, so rules are evaluated and retained but
do not send notifications. Configure a contact point and notification policy
before relying on them for paging.

## Validate

```bash
GCLOUD_RW_API_KEY=validation-only alloy validate deploy/observability/alloy.config.alloy
```

Production backups created during the initial rollout are under
`/opt/backup/20260906-144353-grafana-monitoring`.
