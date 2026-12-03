# Stage 1 — Statistical anomaly baseline (implemented)

This is the first, deliberately simple stage of the Kernel DNA anomaly pipeline
described in `KERNEL_DNA_AIML_ROADMAP.md`. It detects attack-shaped **bursts**
(sudden spikes of processes, syscalls, retransmits, page faults, IRQs, ...) by
comparing each live kernel metric against a slowly-adapting baseline.

No neural nets, no scikit-learn yet — just an online EWMA mean/variance and a
robust z-score, in pure Python. It runs in tens of MB, which is the point on a
small host. Heavier models (Isolation Forest + MLflow tracking) arrive at
Stage 2.

## Architecture

```
PROD host                                   shared store
┌──────────────────────────────┐
│ kernel-ai-ml worker (process) │            ┌────────────┐
│  features → baseline → score  │  writes →  │ PostgreSQL  │
│  (python -m kernel_ai.ml)     │            │ ml_*tables  │
└──────────────────────────────┘            └─────┬───────┘
┌──────────────────────────────┐                  │ reads
│ Flask app (gunicorn)          │  ────────────────┘
│  GET /api/ml-anomalies        │
└──────────────────────────────┘
```

The worker is a **separate systemd unit** (`deploy/kernel-ai-ml.service`) with a
`MemoryMax` cgroup cap, so it is fully isolated from the request path. Flask only
*reads* anomalies; it never computes them and degrades to an empty list if the
DB is down.

## Components (`kernel_ai/ml/`)

| File | Role |
|---|---|
| `config.py` | env-driven settings; `KERNEL_AI_ML_DSN` swaps local ↔ PROD |
| `features.py` | procfs → flat `{name: float}` vector; counters → per-sec rates; per-feature helix position/subsystem metadata |
| `baseline.py` | online EWMA mean/variance + robust z-score (warm-restart export/load) |
| `store.py` | Postgres schema + writes (worker) + `fetch_recent_anomalies` (API) |
| `worker.py` | the loop: collect → score → emit mutations → persist |
| `__main__.py` | `python -m kernel_ai.ml` |

## Data model

- `ml_feature_snapshots(ts, features jsonb)` — one row per tick (training/drift data).
- `ml_anomalies(ts, source, feature, subsystem, type, severity, score, value, baseline_mean, baseline_std, position, message, meta)` — served to the UI.
- `ml_baseline_state(name, mean, var, count, updated_at)` — EWMA state for warm restarts.

## How detection works

1. Each tick, read procfs and build ~19 features (rates for counters, gauges for PSI/load).
2. For every feature: score the value against its current EWMA baseline → z-score, **then** fold the value into the baseline (so a real spike is measured pre-absorption).
3. During `warmup` (first N samples) we only learn, never alert.
4. A feature with `z ≥ z_warn` and `value > mean` becomes a mutation (`medium`); `z ≥ z_crit` → `high`.
5. A per-feature `min_std` noise floor stops quiet, near-constant metrics firing on microscopic wiggles.

Each anomaly already carries a helix `position` + `subsystem`, so it maps
straight onto the Kernel DNA view (sched / net / fs / mm / drivers bands).

## Configuration (env)

| Var | Default | Meaning |
|---|---|---|
| `KERNEL_AI_ML_DSN` | local dev DSN | Postgres connection string |
| `KERNEL_AI_ML_INTERVAL_SEC` | `2.0` | seconds between samples |
| `KERNEL_AI_ML_BASELINE_WINDOW` | `60` | EWMA window (bigger = calmer) |
| `KERNEL_AI_ML_WARMUP` | `30` | samples before alerting |
| `KERNEL_AI_ML_Z_WARN` | `4.0` | medium threshold |
| `KERNEL_AI_ML_Z_CRIT` | `7.0` | high threshold |
| `KERNEL_AI_ML_STORE_FEATURES` | `true` | persist feature snapshots |

## Run

Local dev:

```bash
# one-off foreground run
venv/bin/python -m kernel_ai.ml

# read what it found
curl 'http://127.0.0.1:8000/api/ml-anomalies?since_seconds=300&limit=20'
```

Production (systemd):

```bash
sudo cp deploy/kernel-ai-ml.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now kernel-ai-ml
journalctl -u kernel-ai-ml -f
```

## Local Postgres (dev) bootstrap (already done on this host)

```bash
sudo apt-get install -y postgresql postgresql-contrib
sudo -u postgres psql -c "CREATE ROLE kernel_ai LOGIN PASSWORD 'kernel_ai_dev_pw';"
sudo -u postgres createdb -O kernel_ai kernel_ai_ml
# schema is created automatically by the worker on first run
```

## What's next (Stage 2 — implemented)

See `ML_STAGE2.md`. Adds a scikit-learn IsolationForest as a second opinion
alongside the z-score, with MLflow (sqlite backend) tracking training runs and a
model registry. The inference worker stays MLflow-free and just loads the saved
joblib artifact, hot-reloading it after each retrain.
