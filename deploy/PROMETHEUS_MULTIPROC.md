# Prometheus multiprocess runbook

This project exposes metrics at `/metrics` and supports Gunicorn multiprocess mode.

## When this is needed

Use this setup when running more than one Gunicorn worker (for example `--workers 2`).

## Required environment

Set:

- `PROMETHEUS_MULTIPROC_DIR=/var/lib/kernel-ai/prometheus`

This directory is used by `prometheus_client` to aggregate worker metrics.

## Startup requirements

Before each service start, clear stale metric files from the directory.

Recommended pattern in systemd:

```ini
Environment=PROMETHEUS_MULTIPROC_DIR=/var/lib/kernel-ai/prometheus
ExecStartPre=/bin/sh -c 'rm -rf /var/lib/kernel-ai/prometheus/* || true'
ExecStart=/opt/ring0/kernel-ai/venv/bin/gunicorn -c /opt/ring0/kernel-ai/gunicorn.conf.py ...
```

## Why `gunicorn.conf.py` is important

`gunicorn.conf.py` contains `child_exit(...)` hook with `multiprocess.mark_process_dead(worker.pid)`.
Without it, stale worker metrics can remain after worker restarts.

## Quick check

1. Restart service.
2. Request `http://127.0.0.1:8000/metrics`.
3. Ensure metric `http_requests_total` is present and increasing.
