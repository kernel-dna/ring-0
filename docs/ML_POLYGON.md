# Local Stage 5 / 7 / 8 polygon (dev only)

Safe scenarios to exercise process lineage, ATT&CK attribution, and the Stage 8
mimicry gap **without deploying to PROD**.

See also: `ML_STAGE5.md`, `ML_STAGE7.md`, `ML_STAGE8.md`, roadmap Appendix A.

## Quick start

```bash
cd /opt/ring0/kernel-ai

# 1) Offline attribution self-test (no worker, no DB)
./venv/bin/python -m kernel_ai.ml.polygon dry-run
./venv/bin/python -m kernel_ai.ml.polygon list

# 2) Stage 8 mimicry: STIDE mismatch=0 on known-token odd order; Markov fires
./venv/bin/python -m kernel_ai.ml.polygon mimicry

# 2b) Stage 6 stream e2e: demo collector → unix socket → n-grams → STIDE/Markov
./venv/bin/python -m kernel_ai.ml.polygon stream

# 3) Live: start worker with Stage 5 (and Stage 7 default ON)
export KERNEL_AI_ML_STAGE5=true
export KERNEL_AI_ML_STAGE7=true
./venv/bin/python -m kernel_ai.ml &

# 4) Spawn short-lived renamed sleep binaries for the worker to sample
./venv/bin/python -m kernel_ai.ml.polygon live --all --duration 8

# 5) Inspect
curl -s 'http://127.0.0.1:8000/api/ml-anomalies?since_seconds=120' | python3 -m json.tool
# or open Kernel DNA — look for ATT / T10xx labels
```

## Mimicry mode (Stage 8)

| Window | STIDE | Markov |
|---|---|---|
| normal order | low mismatch | low neg-logprob |
| **mimicry** (only known tokens, weird order) | **miss** (0 mismatch) | **hit** (high neg-logprob) |
| novel tokens | hit | hit |

This is why Stage 8 exists: STIDE alone is blind to mimicry inside its vocabulary.

## Scenarios

| id | MITRE | live | How |
|---|---|---|---|
| `reverse_shell` | T1071 | yes | `bash` → binary named `nc` (copy of sleep) |
| `web_shell` | T1059 | yes | fake `nginx` wrapper → `bash -c sleep` |
| `miner_stub` | T1496 | yes | `bash` → binary named `xmrig` |
| `scanner` | T1046 | yes | `bash` → binary named `nmap` |
| `lineage_shell` | T1059 | yes | `bash` → `sleep` |
| `privesc` | T1548 | dry-only | synthetic euid=0 / ruid≠0 |

Dry-run also writes label JSONL under `mldata/polygon/` for a future supervised
classifier.

## What you are *not* doing

- No PROD deploy / no changes to `/etc/kernel-ai/ml.env` on AWS
- No real network reverse shells, nmap scans, or privilege exploits
- No Stage 6 audit/eBPF requirement

## Stream mode (Stage 6)

No auditd/root. Spawns the demo collector against a temp unix datagram socket,
drains via `SocketSyscallSource`, builds n-grams, trains Markov on `comm=demo`
only, then checks mimicry separation (same idea as `mimicry` mode).

```bash
./venv/bin/python -m kernel_ai.ml.polygon stream --bursts 9
```

## Pass criteria

- `dry-run` → all scenarios PASS
- `mimicry` / `stream` → PASS
- With live worker: at least one `source=stage5_process` anomaly carrying
  `attack.mitre` matching the spawned scenario within ~30s
