#!/usr/bin/env python3
"""Memory subsystem event collector (tracepoints, BCC).

Aggregates kernel page-allocator activity from ``kmem:mm_page_alloc`` and
``kmem:mm_page_free`` (plus ``vmscan`` / ``compaction`` when present):

- Per-interval counts and order histograms (orders 0..10).
- Top processes by allocated and freed pages (keyed by task ``comm``).
- A bounded sample of recent events with their real PFN, order, kind, and
  process name so the FIELD view can place spikes at the actual physical
  address instead of dealing them across the zone.

Publishes an unprivileged-readable JSON snapshot atomically to tmpfs
(``/run/kernel-ai/mem_events.json`` by default).
"""

import json
import os
import signal
import sys
import time

OUT_PATH = os.environ.get("MEM_EVENTS_OUT", "/run/kernel-ai/mem_events.json")
INTERVAL = float(os.environ.get("MEM_EVENTS_INTERVAL", "1.0"))
MAX_SAMPLES = 96
MAX_PROCS = 10
MAX_ORDER = 11

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#define MAX_ORDER 11
#define SAMPLE_RING 128

enum {
    STAT_ALLOC_EV = 0,
    STAT_ALLOC_PAGES = 1,
    STAT_FREE_EV = 2,
    STAT_FREE_PAGES = 3,
    STAT_RECLAIM_PAGES = 4,
    STAT_COMPACT_EV = 5,
    STAT_MAX = 6,
};

struct comm_key_t {
    char comm[TASK_COMM_LEN];
};

struct comm_val_t {
    u64 alloc_pages;
    u64 free_pages;
    u64 alloc_ev;
    u32 max_order;
    u32 pad;
};

struct sample_t {
    u64 pfn;
    u64 ts_ns;
    u32 order;
    u32 kind; /* 1=alloc, 2=free, 3=compact */
    char comm[TASK_COMM_LEN];
};

BPF_PERCPU_ARRAY(stats, u64, STAT_MAX);
BPF_PERCPU_ARRAY(alloc_orders, u64, MAX_ORDER);
BPF_PERCPU_ARRAY(free_orders, u64, MAX_ORDER);
BPF_HASH(proc_stats, struct comm_key_t, struct comm_val_t, 512);
BPF_ARRAY(samples, struct sample_t, SAMPLE_RING);
BPF_PERCPU_ARRAY(sample_idx, u64, 1);

static __always_inline void record_sample(u64 pfn, u32 order, u32 kind) {
    u32 zero = 0;
    u64 *idxp = sample_idx.lookup(&zero);
    if (!idxp) return;
    u64 seq = *idxp;
    *idxp = seq + 1;
    /* Keep every high-order / compact event; stride order-0 so 1s doesn't only show the last 2ms. */
    if (order == 0 && kind != 3 && (seq & 31) != 0) return;
    u32 slot = (u32)((seq + bpf_get_smp_processor_id() * 17) % SAMPLE_RING);
    struct sample_t *s = samples.lookup(&slot);
    if (!s) return;
    s->pfn = pfn;
    s->ts_ns = bpf_ktime_get_ns();
    s->order = order;
    s->kind = kind;
    bpf_get_current_comm(&s->comm, sizeof(s->comm));
}

TRACEPOINT_PROBE(kmem, mm_page_alloc) {
    u64 pfn = (u64)args->pfn;
    if (pfn == (u64)-1) return 0;
    u32 order = (u32)args->order;
    u64 pages = 1ULL << (order < 20 ? order : 20);

    u32 k0 = STAT_ALLOC_EV;
    u64 *v0 = stats.lookup(&k0);
    if (v0) (*v0) += 1;
    u32 k1 = STAT_ALLOC_PAGES;
    u64 *v1 = stats.lookup(&k1);
    if (v1) (*v1) += pages;

    u32 oidx = order < MAX_ORDER ? order : (MAX_ORDER - 1);
    u64 *ov = alloc_orders.lookup(&oidx);
    if (ov) (*ov) += 1;

    struct comm_key_t ck = {};
    bpf_get_current_comm(&ck.comm, sizeof(ck.comm));
    struct comm_val_t *cv = proc_stats.lookup(&ck);
    if (cv) {
        __sync_fetch_and_add(&cv->alloc_pages, pages);
        __sync_fetch_and_add(&cv->alloc_ev, 1);
        if (order > cv->max_order) cv->max_order = order;
    } else {
        struct comm_val_t init = {};
        init.alloc_pages = pages;
        init.alloc_ev = 1;
        init.max_order = order;
        proc_stats.update(&ck, &init);
    }

    record_sample(pfn, order, 1);
    return 0;
}

TRACEPOINT_PROBE(kmem, mm_page_free) {
    u64 pfn = (u64)args->pfn;
    if (pfn == (u64)-1) return 0;
    u32 order = (u32)args->order;
    u64 pages = 1ULL << (order < 20 ? order : 20);

    u32 k2 = STAT_FREE_EV;
    u64 *v2 = stats.lookup(&k2);
    if (v2) (*v2) += 1;
    u32 k3 = STAT_FREE_PAGES;
    u64 *v3 = stats.lookup(&k3);
    if (v3) (*v3) += pages;

    u32 oidx = order < MAX_ORDER ? order : (MAX_ORDER - 1);
    u64 *ov = free_orders.lookup(&oidx);
    if (ov) (*ov) += 1;

    struct comm_key_t ck = {};
    bpf_get_current_comm(&ck.comm, sizeof(ck.comm));
    struct comm_val_t *cv = proc_stats.lookup(&ck);
    if (cv) {
        __sync_fetch_and_add(&cv->free_pages, pages);
    } else {
        struct comm_val_t init = {};
        init.free_pages = pages;
        proc_stats.update(&ck, &init);
    }

    record_sample(pfn, order, 2);
    return 0;
}
"""

BPF_COMPACTION_SNIPPET = r"""
TRACEPOINT_PROBE(compaction, mm_compaction_begin) {
    u32 k5 = STAT_COMPACT_EV;
    u64 *v5 = stats.lookup(&k5);
    if (v5) (*v5) += 1;
    record_sample((u64)args->migrate_pfn, 0, 3);
    return 0;
}
"""

KIND_NAMES = {1: "alloc", 2: "free", 3: "compact"}


def _has_tracepoint(group, name):
    return os.path.exists(f"/sys/kernel/debug/tracing/events/{group}/{name}/format")


def build_program():
    src = BPF_PROGRAM
    probes = ["kmem:mm_page_alloc", "kmem:mm_page_free"]
    if _has_tracepoint("compaction", "mm_compaction_begin"):
        src += BPF_COMPACTION_SNIPPET
        probes.append("compaction:mm_compaction_begin")
    return src, probes


def write_snapshot(payload):
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    tmp = OUT_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, separators=(",", ":"))
    os.replace(tmp, OUT_PATH)
    os.chmod(OUT_PATH, 0o644)


def _sum_percpu(table, size):
    out = []
    for i in range(size):
        vals = table[i]
        out.append(int(sum(vals)))
    return out


def _decode_comm(raw):
    if isinstance(raw, bytes):
        return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip() or "?"
    return str(raw).strip() or "?"


def main():
    from bcc import BPF  # imported here so unit tests can import helpers without BCC

    running = True

    def _stop(_sig, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    src, probes = build_program()
    bpf = BPF(text=src)

    stats_tbl = bpf["stats"]
    alloc_ord_tbl = bpf["alloc_orders"]
    free_ord_tbl = bpf["free_orders"]
    proc_tbl = bpf["proc_stats"]
    samples_tbl = bpf["samples"]

    prev_stats = _sum_percpu(stats_tbl, 6)
    prev_alloc_ord = _sum_percpu(alloc_ord_tbl, MAX_ORDER)
    prev_free_ord = _sum_percpu(free_ord_tbl, MAX_ORDER)
    prev_t = time.monotonic()
    last_ts_ns = 0

    while running:
        time.sleep(INTERVAL)
        now_t = time.monotonic()
        dt = max(0.1, now_t - prev_t)
        prev_t = now_t

        cur_stats = _sum_percpu(stats_tbl, 6)
        cur_alloc_ord = _sum_percpu(alloc_ord_tbl, MAX_ORDER)
        cur_free_ord = _sum_percpu(free_ord_tbl, MAX_ORDER)

        d_stats = [max(0, cur_stats[i] - prev_stats[i]) for i in range(6)]
        d_alloc_ord = [max(0, cur_alloc_ord[i] - prev_alloc_ord[i]) for i in range(MAX_ORDER)]
        d_free_ord = [max(0, cur_free_ord[i] - prev_free_ord[i]) for i in range(MAX_ORDER)]

        prev_stats = cur_stats
        prev_alloc_ord = cur_alloc_ord
        prev_free_ord = cur_free_ord

        procs = []
        for k, v in proc_tbl.items():
            ap = int(v.alloc_pages)
            fp = int(v.free_pages)
            if ap == 0 and fp == 0:
                continue
            procs.append({
                "comm": _decode_comm(bytes(k.comm)),
                "alloc_pages": round(ap / dt, 1),
                "free_pages": round(fp / dt, 1),
                "alloc_ev": round(int(v.alloc_ev) / dt, 1),
                "max_order": int(v.max_order),
            })
        proc_tbl.clear()
        procs.sort(key=lambda r: r["alloc_pages"] + r["free_pages"], reverse=True)
        procs = procs[:MAX_PROCS]

        recent = []
        max_ns = last_ts_ns
        for i in range(len(samples_tbl)):
            s = samples_tbl[i]
            ts_ns = int(s.ts_ns)
            if ts_ns <= last_ts_ns or s.kind not in KIND_NAMES:
                continue
            if ts_ns > max_ns:
                max_ns = ts_ns
            recent.append({
                "pfn": int(s.pfn),
                "order": int(s.order),
                "kind": KIND_NAMES[int(s.kind)],
                "comm": _decode_comm(bytes(s.comm)),
                "ts_ns": ts_ns,
            })
        last_ts_ns = max_ns
        recent.sort(key=lambda r: r["ts_ns"])
        if len(recent) > MAX_SAMPLES:
            step = len(recent) / MAX_SAMPLES
            recent = [recent[int(i * step)] for i in range(MAX_SAMPLES)]
        for r in recent:
            r.pop("ts_ns", None)

        payload = {
            "ts": time.time(),
            "dt_s": round(dt, 3),
            "probes": probes,
            "rates": {
                "alloc_ev": round(d_stats[0] / dt, 1),
                "alloc_pages": round(d_stats[1] / dt, 1),
                "free_ev": round(d_stats[2] / dt, 1),
                "free_pages": round(d_stats[3] / dt, 1),
                "compact_ev": round(d_stats[5] / dt, 1),
            },
            "alloc_orders": d_alloc_ord,
            "free_orders": d_free_ord,
            "procs": procs,
            "samples": recent,
        }
        write_snapshot(payload)


if __name__ == "__main__":
    main()
