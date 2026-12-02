# Stage 2 — IsolationForest + MLflow (implemented)

Stage 1 catches a single metric spiking past its own baseline. Stage 2 adds an
**unsupervised model** (scikit-learn `IsolationForest`) that learns the *shape*
of normal multivariate behaviour and flags unusual **combinations** of features
— e.g. high syscalls + low CPU + high retransmits — that no single z-score would
catch. The two run side by side; both feed the Kernel DNA view.

## Pieces (`kernel_ai/ml/`)

| File | Role |
|---|---|
| `model.py` | `IsolationForestModel`: fit / save / load / score. MLflow-free; tree-based so no feature scaling. |
| `train.py` | pull snapshots from Postgres → train → evaluate → log to **MLflow** → save artifact. |
| `worker.py` | loads the saved model and adds a second-opinion verdict each tick (rate-limited). |

## Data flow

```
ml_feature_snapshots (Postgres)
        │  train.py
        ▼
IsolationForest ──► models/isoforest_latest.joblib   (worker loads this)
        │
        └─► MLflow (sqlite) : params, metrics, registered model versions
```

The **inference worker never imports MLflow** — it only loads the joblib
artifact. MLflow is purely the training/experiment-tracking surface. sklearn is
imported by the worker only once a model file exists (~116 MB resident with the
model loaded, well under the 500 MB cgroup cap).

## Training

```bash
# needs enough collected snapshots (the worker fills ml_feature_snapshots)
venv/bin/python -m kernel_ai.ml.train --min-samples 100 \
    [--contamination 0.02] [--trees 200]
```

This:
1. loads snapshots into a matrix in a fixed feature order (`FEATURE_ORDER`),
2. fits IsolationForest,
3. evaluates on the training set (`flag_rate`, `score_mean`, `score_p95`, `score_max`),
4. logs params + metrics + the model to MLflow and **registers** a new version
   of `kernel_dna_isoforest`,
5. saves `models/isoforest_latest.joblib` (what the worker loads).

The running worker **hot-reloads** the artifact during housekeeping, so a
retrain is picked up without a restart.

## MLflow dashboard (on demand, not always-on)

```bash
venv/bin/mlflow ui --backend-store-uri sqlite:///mlflow.db --port 5000
# open http://127.0.0.1:5000  -> Experiments + Models tabs
```

- **Experiments → `kernel_dna_anomaly`**: every training run with its params and
  metrics, comparable side by side.
- **Models → `kernel_dna_isoforest`**: registered versions; you can move a
  version through `Staging → Production → Archived`.

Tracking store is sqlite (`mlflow.db`) — chosen over the file backend precisely
because the file backend does **not** support the model registry. Artifacts go
to `./mlruns`. All of it is gitignored.

## How a Stage 2 mutation is built

The forest judges the whole vector, so when it flags an anomaly the worker
borrows the Stage 1 z-scores to point at the single most-deviating feature for
the helix position / subsystem and a readable cause:

```
IsolationForest flagged an unusual system state
(top deviation: context switches/s, z=8.3, if_score=0.140)
```

Stored with `source = "stage2_isoforest"`, rate-limited to one per
`KERNEL_AI_ML_IF_COOLDOWN_SEC` (default 15s). In the Kernel DNA UI it renders as
an ML (cyan) mutation alongside Stage 1 and the rule-based ones.

## Config (env, defaults in `config.py`)

| Var | Default | Meaning |
|---|---|---|
| `KERNEL_AI_ML_STAGE2` | `true` | enable the second-opinion model |
| `KERNEL_AI_ML_MODEL_PATH` | `models/isoforest_latest.joblib` | artifact the worker loads |
| `KERNEL_AI_MLFLOW_URI` | `sqlite:///mlflow.db` | tracking + registry store |
| `KERNEL_AI_MLFLOW_EXPERIMENT` | `kernel_dna_anomaly` | experiment name |
| `KERNEL_AI_MLFLOW_MODEL` | `kernel_dna_isoforest` | registered model name |
| `KERNEL_AI_ML_IF_CONTAMINATION` | `0.02` | expected anomaly fraction |
| `KERNEL_AI_ML_IF_TREES` | `200` | number of trees |
| `KERNEL_AI_ML_IF_COOLDOWN_SEC` | `15` | min seconds between IF mutations |

## Retraining cadence

For now, retrain manually (or via cron) once enough fresh "normal" data has
accumulated. A natural next step is a scheduled retrain + drift check (Stage 3
in the roadmap).
