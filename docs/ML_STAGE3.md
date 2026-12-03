# Stage 3 — Drift monitoring + auto-retrain (implemented)

Stage 2 trains a model once. Real systems change: a deploy, more traffic, a
busier time of day all shift what "normal" looks like. If the model keeps using
last week's normal it floods the Kernel DNA view with false mutations (or, worse,
adapts so slowly it misses real attacks). Stage 3 closes the MLOps loop:

```
worker collects features ──► drift monitor (flag_rate + distribution shift)
                                   │ drifted OR daily schedule
                                   ▼
                     retrain on clean recent data (poison-guarded)
                                   │  guardrail: reject degenerate models
                                   ▼
                     new MLflow version ──► worker hot-reloads artifact
```

## Pieces (`kernel_ai/ml/`)

| File | Role |
|---|---|
| `drift.py` | measure drift without labels; persist to `ml_drift` |
| `train.py` | now stores per-feature training stats, supports poison guard + guardrail |
| `retrain.py` | orchestrator: drift → decide → retrain → register (run by timer) |

## Drift, concretely

Two label-free signals (`compute_drift`):

1. **flag_rate** — fraction of recent snapshots the model flags. Compared to the
   model's `contamination`; drift trips if it exceeds it by `DRIFT_RATE_MULT`
   (default 5×). "The model and reality now disagree far more than expected."
2. **feature_drift** — mean shift of recent feature means vs the training means,
   in training-std units, floored by each feature's `min_std` noise floor and
   capped per feature so one quiet metric can't dominate. Trips above
   `DRIFT_FEATURE_Z` (default 3).

Every measurement is written to `ml_drift(ts, flag_rate, expected_rate,
feature_drift, n_recent, drifted, detail)`, where `detail.top_features` lists the
biggest-shifting features for explainability.

Run it manually:

```bash
venv/bin/python -m kernel_ai.ml.drift   # prints JSON, persists a row
```

## Auto-retrain with safety

`retrain.py`:

```bash
venv/bin/python -m kernel_ai.ml.retrain [--only-if-drift] [--min-samples 100]
```

- measures + stores drift,
- `--only-if-drift`: skip the refit when not drifted (for a frequent timer),
- otherwise retrains, then registers a new MLflow model version.

Two safety mechanisms (both in `train.py`):

- **Poison guard** — the training set excludes any snapshot within
  ±`POISON_GUARD_SEC` (default 120s) of a *high-severity* anomaly, so a real
  incident can't teach the model that the attack is "normal".
- **Degenerate-model guardrail** — if the retrained model's training flag rate
  falls outside `[RETRAIN_MIN_FLAG, RETRAIN_MAX_FLAG]` (default 0.001–0.30) it is
  rejected and the previous model is kept (no bad promotion).

The running worker hot-reloads the new artifact on its next housekeeping pass —
no restart needed.

## Scheduling (systemd timer)

```bash
sudo cp deploy/kernel-ai-ml-retrain.service /etc/systemd/system/
sudo cp deploy/kernel-ai-ml-retrain.timer   /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now kernel-ai-ml-retrain.timer
systemctl list-timers kernel-ai-ml-retrain.timer        # see next run
sudo systemctl start kernel-ai-ml-retrain.service       # run once now
journalctl -u kernel-ai-ml-retrain -f
```

Default cadence: daily at 03:30 (+ randomized delay), always retrain. For a
faster, drift-reactive loop, use a more frequent `OnCalendar` and append
`--only-if-drift` to `ExecStart`.

## Config (env, defaults in `config.py`)

| Var | Default | Meaning |
|---|---|---|
| `KERNEL_AI_ML_DRIFT_WINDOW_MIN` | `30` | recent window for drift |
| `KERNEL_AI_ML_DRIFT_RATE_MULT` | `5.0` | flag-rate drift multiple |
| `KERNEL_AI_ML_DRIFT_FEATURE_Z` | `3.0` | distribution-shift threshold |
| `KERNEL_AI_ML_POISON_GUARD_SEC` | `120` | exclude window around high anomalies |
| `KERNEL_AI_ML_RETRAIN_MIN_FLAG` | `0.001` | reject model flagging ~nothing |
| `KERNEL_AI_ML_RETRAIN_MAX_FLAG` | `0.30` | reject model flagging ~everything |

## Where to see it

- `ml_drift` table — drift history (could be charted later).
- MLflow **Models → `kernel_dna_isoforest`** — versions accumulate (v1, v2, ...),
  each retrain adds one; compare runs in the **Experiments** tab.
