# Stage 7 — ATT&CK / Sigma-lite attribution (v1 local)

Status: **heuristic + Sigma-lite enricher**.  
Default **ON** (`KERNEL_AI_ML_STAGE7=true`) — only adds metadata, does not change
detection. **Enabled on PROD** (enrich-only; safe).

Supervised GB classifier and full Sigma engine remain roadmap items
(`classifier.py` stub; JSON “sigma-lite” rules instead of YAML).

## Goal

Turn «anomaly with score» into «likely ATT&CK technique»:

```json
"attack": {
  "family": "execution",
  "mitre": "T1059",
  "name": "Command and Scripting Interpreter",
  "label_confidence": 0.9,
  "cve": [],
  "source": "sigma|heuristic",
  "why": "..."
}
```

## Pipeline

```
Stages 1/2/4/5 anomalies
        │
        ▼
enrich_anomalies()
  1) sigma-lite JSON rules   (high precision)
  2) attack_map heuristics   (feature / lineage / source)
  3) classifier.predict()    (stub → None)
        │
        ▼
meta.attack persisted in ml_anomalies
        │
        ▼
/api/kernel-dna mutations include attack
kernel-dna.js label/tooltip use mitre + family color
```

## Files

| Path | Role |
|---|---|
| `kernel_ai/ml/attribution/attack_map.py` | technique catalogue + heuristics |
| `kernel_ai/ml/attribution/sigma_engine.py` | JSON rule matcher |
| `kernel_ai/ml/attribution/enrich.py` | precedence + confidence gate |
| `kernel_ai/ml/attribution/classifier.py` | future GB stub |
| `kernel_ai/ml/rules/sigma/*.json` | v1 rules (web→shell, bash→nc, privesc) |

## Config

| Env | Default | Meaning |
|---|---|---|
| `KERNEL_AI_ML_STAGE7` | `true` | enable enrichment |
| `KERNEL_AI_ML_ATTACK_MIN_CONF` | `0.35` | drop weak guesses |

## Local notes

- Stage 5 lineage gives the best attributions; enable `STAGE5=true` locally to see
  T1059 / T1071 style labels on odd children.
- Host Stage 1/2 spikes map conservatively to impact/DoS families (low confidence).
- UI: mutation tag becomes `ATT` + MITRE id when `attack.mitre` present; wire
  colour follows `attack.color`.

## Not in v1

- Polygon auto-labeling / ADFA-LD training
- Real Sigma YAML + pySigma
- Stage 8 deep sequence models
- Supervised GB classifier (stub remains)
