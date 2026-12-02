#!/usr/bin/env python3
"""Kernel crypto operations collector (Tier 3, kprobe/BCC).

Attaches kprobes/kretprobes to the Linux Crypto API entry points and aggregates,
per (operation, driver), the number of operations, bytes processed and latency.
A JSON snapshot is written atomically every interval so the web backend can read
real kernel crypto activity without any privileges of its own.

Requires: python3-bpfcc, root, kernel headers with crypto/*.h and BTF.

Data source: 100% real kernel crypto operations (no synthetic values here).
"""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from datetime import datetime, timezone

try:
    from bcc import BPF
except ImportError:  # pragma: no cover - only meaningful on the target host
    sys.stderr.write("python3-bpfcc (bcc) is required. Install with: apt install python3-bpfcc\n")
    sys.exit(1)

OUT_PATH = os.environ.get("CRYPTO_OPS_OUT", "/run/kernel-ai/crypto_ops.json")
INTERVAL_S = float(os.environ.get("CRYPTO_OPS_INTERVAL", "1.5"))

# op codes -> human labels (must match the enum in the BPF program below)
OP_LABELS = {
    0: "aead_encrypt",
    1: "aead_decrypt",
    2: "skcipher_encrypt",
    3: "skcipher_decrypt",
    4: "ahash",
    5: "shash",
}

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/crypto.h>
#include <crypto/aead.h>
#include <crypto/skcipher.h>
#include <crypto/hash.h>

#define OP_AEAD_ENC      0
#define OP_AEAD_DEC      1
#define OP_SKCIPHER_ENC  2
#define OP_SKCIPHER_DEC  3
#define OP_AHASH         4
#define OP_SHASH         5

#define DRV_LEN 40

struct key_t {
    u32 op;
    char drv[DRV_LEN];
};

struct val_t {
    u64 count;
    u64 bytes;
    u64 lat_ns;
};

struct scratch_t {
    u64 ts;
    u64 bytes;
    struct key_t key;
};

BPF_HASH(scratch, u64, struct scratch_t);
BPF_HASH(stats, struct key_t, struct val_t, 4096);

static __always_inline int do_entry(struct pt_regs *ctx, u32 op,
                                    struct crypto_tfm *tfm, u64 bytes) {
    u64 id = bpf_get_current_pid_tgid();
    struct scratch_t s = {};
    s.ts = bpf_ktime_get_ns();
    s.bytes = bytes;
    s.key.op = op;

    struct crypto_alg *alg = NULL;
    if (tfm != NULL) {
        bpf_probe_read_kernel(&alg, sizeof(alg), &tfm->__crt_alg);
    }
    if (alg != NULL) {
        bpf_probe_read_kernel_str(&s.key.drv, sizeof(s.key.drv), alg->cra_driver_name);
    } else {
        s.key.drv[0] = '?';
    }
    scratch.update(&id, &s);
    return 0;
}

int trace_ret(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    struct scratch_t *s = scratch.lookup(&id);
    if (s == NULL)
        return 0;
    u64 delta = bpf_ktime_get_ns() - s->ts;
    struct val_t zero = {};
    struct val_t *v = stats.lookup_or_try_init(&s->key, &zero);
    if (v != NULL) {
        v->count += 1;
        v->bytes += s->bytes;
        v->lat_ns += delta;
    }
    scratch.delete(&id);
    return 0;
}

int k_aead_enc(struct pt_regs *ctx, struct aead_request *req) {
    return do_entry(ctx, OP_AEAD_ENC, req->base.tfm, req->cryptlen);
}
int k_aead_dec(struct pt_regs *ctx, struct aead_request *req) {
    return do_entry(ctx, OP_AEAD_DEC, req->base.tfm, req->cryptlen);
}
int k_skcipher_enc(struct pt_regs *ctx, struct skcipher_request *req) {
    return do_entry(ctx, OP_SKCIPHER_ENC, req->base.tfm, req->cryptlen);
}
int k_skcipher_dec(struct pt_regs *ctx, struct skcipher_request *req) {
    return do_entry(ctx, OP_SKCIPHER_DEC, req->base.tfm, req->cryptlen);
}
int k_ahash_digest(struct pt_regs *ctx, struct ahash_request *req) {
    return do_entry(ctx, OP_AHASH, req->base.tfm, req->nbytes);
}
int k_ahash_update(struct pt_regs *ctx, struct ahash_request *req) {
    return do_entry(ctx, OP_AHASH, req->base.tfm, req->nbytes);
}
int k_shash_digest(struct pt_regs *ctx, struct shash_desc *desc,
                   const u8 *data, unsigned int len) {
    struct crypto_tfm *tfm = NULL;
    if (desc != NULL && desc->tfm != NULL)
        tfm = &desc->tfm->base;
    return do_entry(ctx, OP_SHASH, tfm, len);
}
"""

ATTACHMENTS = [
    ("crypto_aead_encrypt", "k_aead_enc"),
    ("crypto_aead_decrypt", "k_aead_dec"),
    ("crypto_skcipher_encrypt", "k_skcipher_enc"),
    ("crypto_skcipher_decrypt", "k_skcipher_dec"),
    ("crypto_ahash_digest", "k_ahash_digest"),
    ("crypto_ahash_update", "k_ahash_update"),
    ("crypto_shash_digest", "k_shash_digest"),
]

_running = True


def _stop(_signum, _frame):
    global _running
    _running = False


def _atomic_write(path, payload):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


def main():
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    bpf = BPF(text=BPF_PROGRAM)
    for symbol, fn in ATTACHMENTS:
        try:
            bpf.attach_kprobe(event=symbol, fn_name=fn)
            bpf.attach_kretprobe(event=symbol, fn_name="trace_ret")
        except Exception as exc:  # noqa: BLE001 - symbol may vary across kernels
            sys.stderr.write(f"warn: could not attach to {symbol}: {exc}\n")

    stats = bpf["stats"]
    cumulative = {}

    # Seed an empty snapshot immediately so consumers never see a missing file.
    _atomic_write(OUT_PATH, {
        "ts": datetime.now(timezone.utc).isoformat(),
        "window_s": INTERVAL_S,
        "source": "bcc-kprobe",
        "by_op": {},
        "by_driver": [],
        "totals": {"ops": 0, "bytes": 0, "ops_per_sec": 0.0, "mb_per_sec": 0.0},
    })

    while _running:
        time.sleep(INTERVAL_S)

        by_op = {}
        by_driver = []
        total_ops = 0
        total_bytes = 0
        total_lat = 0

        for key, val in stats.items():
            op_label = OP_LABELS.get(int(key.op), f"op{int(key.op)}")
            driver = key.drv.decode("utf-8", "replace").strip("\x00") or "?"
            ops = int(val.count)
            nbytes = int(val.bytes)
            lat_ns = int(val.lat_ns)
            if ops <= 0:
                continue

            total_ops += ops
            total_bytes += nbytes
            total_lat += lat_ns

            agg = by_op.setdefault(op_label, {"ops": 0, "bytes": 0, "lat_ns": 0})
            agg["ops"] += ops
            agg["bytes"] += nbytes
            agg["lat_ns"] += lat_ns

            ck = (op_label, driver)
            cval = cumulative.setdefault(ck, {"ops": 0, "bytes": 0})
            cval["ops"] += ops
            cval["bytes"] += nbytes

            by_driver.append({
                "op": op_label,
                "driver": driver,
                "ops": ops,
                "bytes": nbytes,
                "ops_per_sec": round(ops / INTERVAL_S, 1),
                "mb_per_sec": round(nbytes / INTERVAL_S / (1024.0 * 1024.0), 3),
                "avg_lat_us": round(lat_ns / ops / 1000.0, 2) if ops else 0.0,
                "total_ops": cval["ops"],
            })

        stats.clear()

        for label, agg in by_op.items():
            ops = agg["ops"]
            agg["ops_per_sec"] = round(ops / INTERVAL_S, 1)
            agg["mb_per_sec"] = round(agg["bytes"] / INTERVAL_S / (1024.0 * 1024.0), 3)
            agg["avg_lat_us"] = round(agg["lat_ns"] / ops / 1000.0, 2) if ops else 0.0

        by_driver.sort(key=lambda r: r["ops_per_sec"], reverse=True)

        snapshot = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "window_s": INTERVAL_S,
            "source": "bcc-kprobe",
            "by_op": by_op,
            "by_driver": by_driver[:24],
            "totals": {
                "ops": total_ops,
                "bytes": total_bytes,
                "ops_per_sec": round(total_ops / INTERVAL_S, 1),
                "mb_per_sec": round(total_bytes / INTERVAL_S / (1024.0 * 1024.0), 3),
                "avg_lat_us": round(total_lat / total_ops / 1000.0, 2) if total_ops else 0.0,
            },
        }
        _atomic_write(OUT_PATH, snapshot)


if __name__ == "__main__":
    main()
