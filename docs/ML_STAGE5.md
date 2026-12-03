# Stage 5 — Per-process L1 features + lineage (implemented locally)

Status: **enabled on PROD** (`KERNEL_AI_ML_STAGE5=true`, cutover 2026-08-09).  
Default in code remains OFF for safety if env is missing. Continues `docs/ML_ROADMAP_STAGE5-8_RU.md` §Stage 5.

## Goal

Stages 1–2 see host aggregates. Stage 5 answers *which process* looks odd:

- unusual **parent → child** lineage (`bash→nc`, `nginx→sh`, …)
- **privilege** oddity (`euid=0` while `ruid≠0`)
- per-`comm` spikes in **fd_count / threads / RSS** (EWMA + z-score)

## Architecture

```
/proc/<pid>/{stat,status,comm,fd}
        │
        ▼
ProcFeatureExtractor  (≤ PROC_MAX_PIDS, interest-ranked)
        │
        ▼
ProcBaselineDetector
  ├─ LineageWhitelist (min_count poison guard)
  ├─ privesc rule
  └─ EwmaBaseline keyed by "{comm}::{feature}"
        │
        ▼
ml_anomalies (source=stage5_process) → Kernel DNA (cyan, position≈0.12)
ml_proc_lineage / ml_proc_snapshots     (whitelist + debug material)
```

Still **outside** the Flask request path. UI merge unchanged
(`telemetry_orchestration` → `source: "ml"`).

## Files

| Path | Role |
|---|---|
| `kernel_ai/ml/proc_features.py` | L1 sampler |
| `kernel_ai/ml/proc_baseline.py` | lineage + EWMA + anomaly records |
| `kernel_ai/ml/worker.py` | `_tick_process()` |
| `kernel_ai/ml/store.py` | `ml_proc_*` tables |
| `kernel_ai/ml/config.py` | `KERNEL_AI_ML_STAGE5*` |

## Config

| Env | Default | Meaning |
|---|---|---|
| `KERNEL_AI_ML_STAGE5` | `false` | master switch |
| `KERNEL_AI_ML_PROC_MAX_PIDS` | `80` | sample budget / tick |
| `KERNEL_AI_ML_PROC_LINEAGE_MIN` | `3` | whitelist threshold |
| `KERNEL_AI_ML_PROC_COOLDOWN_SEC` | `20` | per-key emit rate limit |
| `KERNEL_AI_ML_PROC_MAX_EMIT` | `4` | max Stage 5 anomalies / tick |
| `KERNEL_AI_ML_PROC_STORE` | `true` | write snapshots + lineage |
| `KERNEL_AI_ML_PROC_FLUSH_SEC` | `30` | snapshot/lineage flush |
| `KERNEL_AI_ML_PROC_PRIVESC_ALLOW` | `sudo,su,fusermount,…` | comms ignored for euid=0/ruid≠0 |

## Local enable (not PROD)

```bash
# in the ML worker environment
export KERNEL_AI_ML_STAGE5=true
python -m kernel_ai.ml
# or add to a local override env file — do not push to /etc/kernel-ai/ml.env on PROD yet
```

Quick lineage poke:

```bash
bash -c 'sleep 3' &
# expect (after warmup / first sightings): lineage:bash→sleep style mutation in ml_anomalies
```

## Mutation contract

```
source:   stage5_process
type:     lineage:<parent>→<child> | proc_anomaly:<feature> | proc_anomaly:euid_root
feature:  lineage:… | proc:<comm>:<feat> | privesc:<comm>
position: 0.12 (sched band)
meta:     {stage:5, pid, ppid, comm, parent_comm, ruid, euid, kind}
```

## DoD

- [x] Collector-free, no new caps on ML worker
- [x] Default off (safe if tree is synced accidentally)
- [x] Unit tests for lineage + scoring helpers
- [x] Local soak: alert budget acceptable on quiet host (post privesc allowlist)
- [x] Privesc allowlist for sudo/fusermount helpers
- [x] PROD cutover 2026-08-09 (modules + `STAGE5=true`; rollback in `backups/stage5-cutover-*/ROLLBACK.md`)

## Non-goals (this slice)

- Full TCP listen/connect inversion (hooks reserved; not required for v1)
- Per-process IsolationForest
- Deploy / enable on PROD
