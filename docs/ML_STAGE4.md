# Stage 4 — Syscall sequence anomalies (STIDE) (implemented)

Stages 1–3 score the system on aggregate **features** (rates, pressures, the
feature vector as a whole). They are blind to the *order* of operations. A
classic host-IDS result (Forrest et al., *"A Sense of Self for Unix Processes"*,
1996) is that normal programs emit a small, stable vocabulary of short syscall
**sequences**; intrusions produce sequences never seen during normal operation.

Stage 4 implements **STIDE** (Sequence TIme-Delay Embedding): learn the set of
normal syscall n-grams, then flag windows where too many n-grams are *novel*.

```
worker tick ──► sample /proc/<pid>/syscall (burst) ──► per-pid n-grams
                     │                                      │
                     │ grow vocabulary (flush)              │ score recent window
                     ▼                                      ▼
            ml_syscall_ngrams (Postgres)        mismatch rate vs STIDE profile
                     │                                      │ > threshold
                     │ retrain (daily / on drift)           ▼
                     ▼                          stage4_sequence mutation → Kernel DNA
            build_profile() ──► stide_latest.joblib ──► worker hot-reloads
```

## Pieces (`kernel_ai/ml/`)

| File | Role |
|---|---|
| `sequence.py` | `SyscallSampler`, `NgramTracker`, `StideModel`, `build_profile()` |
| `worker.py` | burst-samples syscalls, grows vocab, scores window, emits mutation |
| `store.py` | `ml_syscall_ngrams` table + `upsert_ngram_counts` / `fetch_ngram_counts` |
| `train.py` | rebuilds the STIDE profile after each IsolationForest train (best-effort) |
| `retrain.py` | daily timer; always refreshes STIDE even if IF is skipped (`--stide-only`) |

## How it works

1. **Sample.** Each tick the worker reads `/proc/<pid>/syscall` for every process
   (the syscall a task is currently in). It takes a short *burst* of sub-samples
   (`seq_subsamples` × `seq_subsample_gap_ms`) so actively-working processes
   reveal real transitions, not just the syscall they are parked in.
2. **n-grams.** Per pid, consecutive samples form sliding `seq_n`-grams
   (default 3). Each n-gram is a stable token like `read|write|close`.
3. **Grow the vocabulary.** Observed n-gram counts are flushed to
   `ml_syscall_ngrams` every `seq_flush_sec`. This is the raw material the
   profile is built from.
4. **Build the profile.** `build_profile()` keeps n-grams seen at least
   `seq_min_ngram_count` times (frequency-based **poison guard**: a one-off
   attack sequence never becomes "normal") and requires at least
   `seq_min_vocab` distinct n-grams before it will produce a profile. Saved to
   `seq_model_path` (joblib) and rebuilt automatically by the daily retrain.
5. **Score.** The worker keeps a rolling window of the last `seq_window` n-grams.
   `mismatch_rate = (n-grams not in the profile) / window`. Above
   `seq_mismatch_warn` (and past a `seq_cooldown_sec` rate-limit) it emits a
   `stage4_sequence` mutation positioned in the scheduler/syscall region of the
   helix, with the most frequent novel sequences as the human-readable cause.

The worker **hot-reloads** the profile on its housekeeping cycle, so a retrain
takes effect without a restart (same mechanism as the Stage 2 model).

## Permissions (important)

`/proc/<pid>/syscall` files are mode `0400` owned by each process's user. With
`yama ptrace_scope >= 1`, a non-root worker only sees *its own* processes. To
introspect the whole system the worker unit grants two narrow capabilities:

| Capability | Why |
|---|---|
| `CAP_DAC_READ_SEARCH` | open the `0400` procfs files of other users |
| `CAP_SYS_PTRACE` | pass the `ptrace_may_access()` read check on the content |

These are far narrower than full root, **but `CAP_DAC_READ_SEARCH` lets the
worker read any file on the host.** If that is not acceptable on a given host,
set `KERNEL_AI_ML_STAGE4=false` and drop both capability lines from
`deploy/kernel-ai-ml.service`; Stages 1–3 keep working unchanged.

## Data fidelity (L0 today, L2 later)

This sampler is **L0**: it reads procfs at tick rate, so it captures a coarse
view — mostly the syscalls processes are *parked* in, with some transitions from
the per-tick burst. On a quiet host the normal vocabulary is small and grows
over hours (the daily retrain built a 54-n-gram profile from ~8h of idle
accumulation in testing). It is a working demonstrator of the sequence approach,
not a high-fidelity tracer.

The natural upgrade is an **L2** collector (eBPF or `auditd`) that sees ordered
syscalls. That changes only the *source* — the n-gram model, store, worker
integration, training and UI all stay the same. Skeleton + contract:
`docs/ML_STAGE6_L2_COLLECTOR.md` (`KERNEL_AI_ML_SEQ_SOURCE=socket`).

> Note: the syscall **name** table in `kernel_ai/services/kernel_maps.py` is
> accurate for low numbers but diverges for some high numbers (e.g. 202 shows as
> `sched_setaffinity` rather than `futex`). STIDE uses the name only as a
> *consistent token*, so detection is unaffected; it is a cosmetic labelling
> issue shared with the rest of the app.

## Configuration (`kernel_ai/ml/config.py`)

| Env | Default | Meaning |
|---|---|---|
| `KERNEL_AI_ML_STAGE4` | `true` | enable Stage 4 |
| `KERNEL_AI_ML_SEQ_N` | `3` | n-gram size |
| `KERNEL_AI_ML_SEQ_MAX_PIDS` | `512` | pids sampled per tick |
| `KERNEL_AI_ML_SEQ_SUBSAMPLES` | `4` | rapid sub-samples per tick |
| `KERNEL_AI_ML_SEQ_SUBSAMPLE_GAP_MS` | `40` | gap between sub-samples |
| `KERNEL_AI_ML_SEQ_WINDOW` | `400` | rolling n-grams scored |
| `KERNEL_AI_ML_SEQ_MIN_WINDOW` | `120` | n-grams before scoring starts |
| `KERNEL_AI_ML_SEQ_MISMATCH_WARN` | `0.30` | mismatch fraction → medium |
| `KERNEL_AI_ML_SEQ_MISMATCH_CRIT` | `0.55` | mismatch fraction → high |
| `KERNEL_AI_ML_SEQ_COOLDOWN_SEC` | `30` | min seconds between mutations |
| `KERNEL_AI_ML_SEQ_FLUSH_SEC` | `30` | vocabulary flush interval |
| `KERNEL_AI_ML_SEQ_MIN_COUNT` | `3` | min count to enter the profile |
| `KERNEL_AI_ML_SEQ_MIN_VOCAB` | `50` | min distinct n-grams to build a profile |

## Run

```bash
# Worker accumulates vocabulary + scores automatically (systemd).
sudo systemctl restart kernel-ai-ml

# Build the STIDE profile by hand (the daily retrain also does this):
sudo -u www-data env PATH=/opt/ring0/kernel-ai/venv/bin:/usr/bin \
    venv/bin/python -m kernel_ai.ml.sequence
```

Stage 4 mutations arrive in Kernel DNA via the same `/api/kernel-dna` merge as
Stages 1–2 (`source: "ml"`, `type: "syscall_seq"`).
