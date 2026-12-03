# Stage 8 — Deep sequence models (Markov)

Status: **Markov ON in PROD since 2026-08-13** (`KERNEL_AI_ML_STAGE8=true` in
`/etc/kernel-ai/ml.env`; default in code stays `false`). LSTM is still a stub.
The worker scores syscall tokens reconstructed from the Stage 4/6 n-gram windows
(see `ngrams_to_tokens`), **per pid**, and refreshes the artifact nightly through
`kernel_ai.ml.retrain`.

## Turning it on took three fixes (2026-08-13)

Enabling the stage as it stood would have produced a detector that cannot detect.
What the shadow measurement showed, and what changed:

| Problem | Evidence | Fix |
|---|---|---|
| The corpus ignored how often a chain occurs — `load_corpus_ngrams` capped repeats at 50, so `accept4\|accept4\|accept4` (256k observations) weighed the same as a chain seen 50 times | model believed everything was roughly equally likely; live windows scored 1.5–1.9 while hostile chains reached only 2.6–2.8 when embedded | `MarkovScorer.observe(..., weight=n)`; the corpus now carries true counts (16 994 → 791 222 transitions) |
| An unknown *source* token backed off to `1/vocab`, so a chain of never-seen syscalls looked **certain** (in a one-state model, probability 1.0) | a pure `memfd_create→execve→connect→ptrace` window scored `-0.0` | back off to the destination token's share of the whole corpus, so an unseen state is scored against everything ever observed |
| Scoring the *global* window averaged short bursts away | a 5-syscall hostile chain inside 64 normal tokens moved the average by 0.03–0.28 | `recent_tokens_by_pid` + per-pid scoring, the lesson Stage 4 already learned; the mutation now carries `meta.pid` |

## Thresholds come from measurement, not defaults

The shipped default (`SCORE_WARN=3.0`) was set against a synthetic prior. On PROD
it sat *below* the model's own idea of normal, so it would have fired constantly.
Procedure used instead, and worth repeating on any new host:

1. Enable with `SCORE_WARN=99` — the stage scores and logs but never emits.
2. Read `Stage 8 window score:` from the journal (`STAGE8_LOG_EVERY_SEC`), collect
   a few hundred samples across a quiet period.
3. Score hostile-shaped chains against the same artifact and place the threshold in
   the gap.

Measured here on 690 samples (2026-08-12 20:00 – 06:00): p50 **2.65**, p99 **3.03**,
max **3.03**, and the loudest window belonged to one of two long-lived daemons
(`bind→unlinkat`, `accept4→connect`). Hostile probes on the same artifact:

| Chain | neg_avg_logprob |
|---|---|
| privilege escalation (`setuid setresuid execve`) | 4.83 |
| exploit-ish (`openat mmap mprotect execve`) | 5.03 |
| fileless payload (`memfd_create execve connect`) | 5.25 |
| web shell spawn (`accept4 clone execve connect`) | 6.27 |
| mimicry (known tokens, odd order) | 10.08 |
| process injection (`ptrace process_vm_writev`) | 13.64 |

PROD therefore runs `SCORE_WARN=4.0`, `SCORE_CRIT=6.0`, `COOLDOWN_SEC=120`.
Verified end-to-end: a demo burst raised `stage8_sequence` at 5.34 with
`pid` attribution, and nothing from the demo entered the profile.

**Re-check after retrains.** The nightly job rebuilds the artifact from a growing
corpus, and thresholds are tuned against a scale. The retrain logs
`corpus_common` / `corpus_rare`, and the worker logs a periodic window score —
if p99 starts approaching `SCORE_WARN`, retune rather than wait for the noise.

## Why

STIDE (Stage 4) flags *unseen* n-grams. An attacker can stay inside the known
vocabulary (mimicry). Stage 8 learns transition *likelihood* and flags
grammatically odd but “known-token” chains.

Ladder (implement later, in order):

1. **Markov / HMM** — cheap, CPU, first real backend  
2. **LSTM LM** — perplexity on windows (`torch`, lazy)  
3. **small Transformer** — longer context / attention why  

## Stub layout

```
kernel_ai/ml/sequence_deep/
  encode.py     # token ↔ id
  markov.py     # order-1 table + score_window (works if trained in-memory)
  lstm.py       # torch placeholder (no import at load)
  scorer.py     # DeepSequenceScorer facade + mutation builder
  __main__.py   # python -m kernel_ai.ml.sequence_deep markov|lstm
```

Worker hook (`_tick_stage8`): if Stage 8 on **and** a Markov artifact exists,
score the Stage 4 rolling window → `source=stage8_sequence`. Without an
artifact → silent no-op.

## Config

| Env | Default | Meaning |
|---|---|---|
| `KERNEL_AI_ML_STAGE8` | `false` | master switch |
| `KERNEL_AI_ML_STAGE8_BACKEND` | `markov` | markov \| lstm \| transformer |
| `KERNEL_AI_ML_STAGE8_MARKOV_PATH` | `mldata/markov_latest.joblib` | artifact |
| `KERNEL_AI_ML_STAGE8_LSTM_PATH` | `mldata/lstm_latest.pt` | future |
| `KERNEL_AI_ML_STAGE8_WINDOW` | `64` | tokens scored |
| `KERNEL_AI_ML_STAGE8_SCORE_WARN` | `3.0` | neg-avg-logprob warn |
| `KERNEL_AI_ML_STAGE8_SCORE_CRIT` | `5.0` | high severity |
| `KERNEL_AI_ML_STAGE8_COOLDOWN_SEC` | `30` | emit rate limit |

## Mutation contract

```
source: stage8_sequence
type:   syscall_sequence_deep
feature: syscall_seq_deep
position: 0.18
meta: { stage:8, model, neg_avg_logprob, worst_tokens, ... }
```

Stage 7 maps this to ATT&CK **T1106** (heuristic).

## What works today

```bash
# Local/CI: train Markov on built-in normal sequences → mldata/markov_latest.joblib
python -m kernel_ai.ml.sequence_deep markov --synthetic

# Or from a text corpus (tokens space- or |-separated, one sequence per line):
python -m kernel_ai.ml.sequence_deep markov --corpus /path/to/normal_seqs.txt

# Or from Postgres n-grams accumulated by Stage 4/6 (default if DB reachable):
python -m kernel_ai.ml.sequence_deep markov

# Then run worker with Stage 8 (+ Stage 4 window source):
export KERNEL_AI_ML_STAGE8=true
export KERNEL_AI_ML_STAGE4=true
python -m kernel_ai.ml
```

Artifact shape (joblib): `{ "encoder": {...}, "markov": {...} }` — worker
hot-reloads on mtime like IsolationForest / STIDE.

## DoD for a real (non-stub) cut

- [x] Offline Markov train → joblib (`--synthetic` / `--corpus` / n-grams)  
- [x] Worker hot-reload path (`DeepSequenceScorer`)  
- [x] Beats STIDE on synthetic mimicry (`python -m kernel_ai.ml.polygon mimicry`)  
- [x] Same demo path wired to Stage 6 live stream (local `STAGE8=true`)  
- [x] Corpus keeps real frequencies; unseen states are surprising, not free  
- [x] Per-pid windows (a short chain is not averaged into daemon noise)  
- [x] Thresholds derived from the live distribution, not from defaults  
- [x] Nightly refresh wired into `kernel_ai.ml.retrain`  
- [x] Explicit PROD enable decision — on, 2026-08-13  
- [ ] A week of PROD data: how many `stage8_sequence` per day, and were they real  
- [ ] Optional LSTM only after Markov proves value on that week  

## Non-goals (stub)

- No `torch` / `hmmlearn` dependency added  
- No PROD deploy  
- No training on ADFA-LD yet  
