# Stage 6 — L2 syscall collector (design + skeleton)

Status: **skeleton / contract** · Continues Stage 4 STIDE without granting
`CAP_DAC_READ_SEARCH` to `kernel-ai-ml`.

Related: `docs/ML_STAGE4.md`, `docs/ML_ROADMAP_STAGE5-8_RU.md` §Stage 6.

## Problem

Stage 4 samples `/proc/<pid>/syscall` inside the ML worker. On PROD those files
are `0400` and `yama` blocks cross-uid reads, so the worker (www-data) sees ~1
pid. The STIDE profile stalls; `stage4_sequence` stays silent even when Stages
1–2 fire hard.

Granting `CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE` to `kernel-ai-ml` would “fix”
visibility but expands blast radius of the whole detector (DB writer + models).

## Decision

| Process | Privileges | Role |
|---|---|---|
| `kernel-ai-ml-syscall-collector` | root / `CAP_BPF`+`CAP_PERFMON` (v2) | emit ordered syscall events |
| `kernel-ai-ml` | www-data, **no** DAC/PTRACE caps | n-grams, STIDE score, Postgres, DNA |

Only the **sampler** moves. `NgramTracker`, `StideModel`, `ml_syscall_ngrams`,
retrain `build_profile()`, and Kernel DNA merge stay unchanged.

```
collector (root) ──sendto NDJSON──► /run/kernel-ai/ml-syscall.sock
                                              ▲ bind/recv
                                              │
                     ML worker www-data (SEQ_SOURCE=socket)
                              │
              NgramTracker → ml_syscall_ngrams → StideModel
                              │
                              ▼
                     stage4_sequence → Kernel DNA
```

## Event contract

One JSON object per syscall (UTF-8 NDJSON over the socket; one datagram may
carry one or many newline-separated events, max ~64 KiB):

```json
{"ts": 1721748000.123, "pid": 4421, "uid": 33, "comm": "nginx", "syscall": "connect"}
```

| Field | Type | Notes |
|---|---|---|
| `ts` | float | unix seconds (collector clock) |
| `pid` | int | |
| `uid` | int | best-effort |
| `comm` | string | ≤16 chars typical |
| `syscall` | string | stable token (`connect`, `execve`, or `sys_59`) |

## Socket

| | |
|---|---|
| Path | `/run/kernel-ai/ml-syscall.sock` (override `KERNEL_AI_ML_SEQ_SOCKET`) |
| Type | `SOCK_DGRAM` unix |
| Bind | **ML worker** (www-data) binds and receives |
| Send | **collector** (root) `sendto`s the path |
| Mode | socket file `0660` after bind; dir `/run/kernel-ai` group-writable |
| Backpressure | collector drops + increments counter when send fails / rate cap |

## Security-relevant allowlist (v1)

Full `sys_enter` is too hot for a small host. v1 filters to HIDS-shaped calls:

`execve`, `execveat`, `clone`, `clone3`, `fork`, `vfork`,
`connect`, `accept`, `accept4`, `bind`, `listen`,
`open`, `openat`, `creat`, `unlinkat`, `renameat`, `renameat2`,
`mmap`, `mprotect`, `pkey_mprotect`,
`setuid`, `setreuid`, `setresuid`, `setgid`, `setregid`, `setresgid`,
`ptrace`, `process_vm_writev`, `memfd_create`, `userfaultfd`

## Config (`KERNEL_AI_ML_*`)

| Env | Default | Meaning |
|---|---|---|
| `SEQ_SOURCE` | `procfs` | `procfs` \| `socket` \| `off` |
| `SEQ_SOCKET` | `/run/kernel-ai/ml-syscall.sock` | datagram path |
| `STAGE4` | `true` | master switch (off disables all sequence work) |

Recommended PROD: `SEQ_SOURCE=socket` + collector enabled; keep ML unit caps empty.

## Code map (skeleton)

| Path | Role |
|---|---|
| `kernel_ai/ml/collectors/base.py` | `SyscallEvent`, allowlist, framing helpers |
| `kernel_ai/ml/collectors/socket_source.py` | worker-side drain from datagram socket |
| `deploy/ebpf/syscall_stream_collector.py` | privileged emitter (audit / demo / **ebpf draft**) |
| `deploy/ebpf/run_ebpf_draft.sh` | local timed smoke for ebpf mode |
| `deploy/audit/ml-syscall.rules` | auditd rules for the allowlist |
| `deploy/kernel-ai-ml-syscall-collector.service` | systemd unit (default **audit**) |
| `deploy/tmpfiles.d/kernel-ai.conf` | `/run/kernel-ai` 0775 root:www-data |

## Local e2e (no root / no auditd)

```bash
# Demo collector → unix socket → n-grams → STIDE/Markov separation
./venv/bin/python -m kernel_ai.ml.polygon stream
```

Or finite demo bursts from the collector itself:

```bash
KERNEL_AI_ML_SEQ_COLLECTOR_MODE=demo \
KERNEL_AI_ML_SEQ_SOCKET=/tmp/kai-ml-syscall.sock \
KERNEL_AI_ML_SEQ_DEMO_BURSTS=6 \
KERNEL_AI_ML_SEQ_DEMO_EVERY=0.1 \
./venv/bin/python deploy/ebpf/syscall_stream_collector.py
# worker (other terminal): KERNEL_AI_ML_SEQ_SOURCE=socket KERNEL_AI_ML_SEQ_SOCKET=...
```

## Runtime directory

`ProtectSystem=strict` + `ReadWritePaths=/run/kernel-ai` requires the directory
to exist **before** the unit starts (otherwise `NAMESPACE` / exit 226). Install:

```bash
sudo cp deploy/tmpfiles.d/kernel-ai.conf /etc/tmpfiles.d/kernel-ai.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/kernel-ai.conf
# expect: drwxrwxr-x root www-data /run/kernel-ai
```

If the dir is `755 root:root`, the ML worker (**www-data**) cannot bind
`ml-syscall.sock`. The collector then logs `sent=0 dropped=…` forever. Fix with
the tmpfiles commands above, then `sudo systemctl restart kernel-ai-ml`.

## Phased rollout

1. Deploy skeleton: socket source in worker (`SEQ_SOURCE=socket`), collector off → Stage 4 dormant, Stage 1–2 unchanged.
2. Install audit rules + enable collector → vocab grows in `ml_syscall_ngrams`.
3. Daily retrain / `python -m kernel_ai.ml.sequence` → fresh `stide_latest.joblib`.
4. Validate with a reverse-shell / `execve` chain stub → `stage4_sequence` on DNA.
5. **Draft eBPF** (same event contract): see below — does not replace audit yet.

## eBPF draft (local, 2026-08-28)

Same collector binary, new mode. Emits the **same** `SyscallEvent` NDJSON into
`ml-syscall.sock`. Implementation: `bpftrace` on `raw_syscalls:sys_enter`,
filtered to the Stage 6 allowlist NRs for the host arch.

```bash
# one-shot smoke (keeps systemd collector on audit)
sudo ./deploy/ebpf/run_ebpf_draft.sh
# or:
sudo KERNEL_AI_ML_SEQ_COLLECTOR_MODE=ebpf KERNEL_AI_ML_EBPF_SECONDS=20 \
  ./venv/bin/python deploy/ebpf/syscall_stream_collector.py
```

| | |
|---|---|
| Default systemd mode | still **`audit`** |
| Needs | root + package `bpftrace` + BTF (`/sys/kernel/btf/vmlinux`) |
| Probe | several `raw_syscalls:sys_enter` chunks (OR filter ≤8 ids — bpftrace 0.14 rejects one huge OR) |
| Not yet | libbpf CO-RE binary, CAP_BPF-only unit, prod cutover |

Stop the audit collector before a long ebpf run if both would race the same
socket path; for a 20s draft smoke, brief dual-send is acceptable for wiring.
## Scoring note (2026-08-09)

STIDE scores **per-pid** rolling windows (`KERNEL_AI_ML_SEQ_PID_MIN_WINDOW`,
default 24), not only the global mix. High-volume `connect|connect|connect`
from one daemon previously diluted hostile short chains on other pids to below
`SEQ_MISMATCH_WARN`. Demo mode also emits a periodic **novel** chain
(`ptrace` / `memfd_create` / …) so Stage 4 can prove alive without auditd.

## Freshness guard + profile cleanup (2026-08-12)

Two defects found while reviewing the stages, both invisible from the outside:

**1. A dead feed looked like a busy detector.** The kernel audit switch was off from
08-11 06:38 to 08-12 13:02 (a `systemd` upgrade silently reset `auditctl -e`), so the
collector shipped nothing for 30 hours. The rolling windows in `NgramTracker` outlive
their source, so `_tick_sequence` kept scoring the same frozen window and reported it
once per `SEQ_COOLDOWN_SEC` — a flat **120 anomalies/hour, severity high, for 30 hours
with zero input**. Stage 4 now scores only when `NgramTracker.ingested` moved since the
last scoring, and says once per outage:

```
syscall stream silent for 400s (source=socket): sequence scoring paused until events resume
syscall stream resumed (source=socket)
```

`KERNEL_AI_ML_SEQ_STALE_WARN_SEC` (default 300) sets the silence worth reporting.
Stage 8 keeps its own mark for the same reason — both stages read the tracker per tick.

**The same trap exists per pid** (found on 2026-08-13, right after the stream guard
went in). A window outlives the process that filled it, so a short-lived pid that
ended on an odd chain stays the loudest candidate on the host and is re-reported
every cooldown — same score, same text, about a process that no longer exists. The
stream guard cannot see it: the feed is alive, just not for *that* pid. Fixed with
per-pid stamps (`NgramTracker.pid_stamps`) — a pid window is scored only after it
moved — plus `evict_idle` (`KERNEL_AI_ML_SEQ_PID_IDLE_EVENTS`, default 5000 events)
so dead pids also stop consuming memory. Verified: a demo burst now yields exactly
one Stage 4 and one Stage 8 mutation instead of one every 30 s indefinitely.

**2. The demo mode poisoned the production profile.** `run_demo` emits synthetic chains
with `comm` of `demo` / `mimic` / `novel`, and they were learned as normal:

| When | What it wrote | Effect |
|---|---|---|
| 07-31 08:22–08:47 (rollout) | 36 n-grams, 3 857 obs — `DEMO_NORMAL_CHAINS` + `DEMO_MIMICRY_CHAIN` | tokens (`read`, `futex`, `sendto`) the audit allowlist cannot even emit; the mimicry chain Stage 8 exists to catch was whitelisted |
| 08-03 11:40–11:41 (one minute) | 15 n-grams, 34 213 obs — `connect→vfork→memfd_create→userfaultfd` | made the fileless-payload syscalls the most "normal" chain on the host, ~142 events/s |

The frequency poison guard cannot help here: it drops *rare* n-grams, and these were the
most frequent ones after nginx. Fixed on both ends — `update_stream` no longer learns
from `DEMO_COMMS` (still scores them, so a demo can prove the wiring), and the 51
synthetic rows were deleted from `ml_syscall_ngrams`
(backup: `backups/ml-profile-cleanup-20260812T150308Z.json`). Profile after rebuild:
**292 of 375** n-grams, down from 333, no synthetic leftovers.

### Verified on PROD, 2026-08-12

| Check | Result |
|---|---|
| Collector stopped for 6 min | Stage 4 emitted **0** anomalies (before: 12, one per cooldown) |
| Silence reported | one `warning` at 301 s, one `info` on recovery; both arrive in SIEM via the journald input |
| Stage 4 still able to fire | demo burst → `stage4_sequence` at mismatch 0.64 / 0.70, novel `openat→read→read`, `openat→clone→sendto` |
| Demo events not learned | no demo-only token persisted; profile grew by 2 n-grams from the live feed only |
| Rate on live traffic (72 min) | Stage 4 **120/h → 0/h**; Stage 1 ~101/h and Stage 2 ~132/h are now the loudest and need their own tuning |

## DoD

- [x] `kernel-ai-ml` AmbientCapabilities empty
- [x] Under load, n-gram table grows from many pids (not 1)
- [x] `stide_latest.joblib` mtime moves after retrain
- [x] Synthetic novel demo chain produces `stage4_sequence` (local demo)
- [x] Collector CPU within budget; drop counters visible in logs
- [x] Stopping collector does not affect Stage 1–2
- [x] Local `auditd` mode (package/rules) — aarch64-safe rules + arch-aware nr map
- [x] A stopped collector makes Stage 4 fall silent (not repeat a frozen window)
- [x] Demo-mode events are scored but never persisted into the profile

## Explicit non-goals (v1)

- Caps on `kernel-ai-ml`
- Full unrestricted syscall stream
- New Postgres tables
- Sigma / ATT&CK (Stage 7)
- Deep sequence models (Stage 8)
