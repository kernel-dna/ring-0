#!/usr/bin/env python3
"""Kernel crypto operations collector (Tier 3, kprobe/BCC).

Attaches kprobes/kretprobes to the Linux Crypto API entry points and aggregates,
per (operation, driver, consumer), the number of operations, bytes processed and
latency. The consumer is the kernel subsystem that issued the call (ext4, AF_ALG,
kTLS, dm-crypt, ...), classified from the kernel stack of the outermost API call.
tfm allocations and frees are counted the same way. For each consumer the busiest
stack of the last interval in which it called is kept as its sample call path,
together with the entry function of the driver that ran. A JSON snapshot is written
atomically every interval so the web backend can read real kernel crypto activity
without any privileges of its own.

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
# shash_update sits on filesystem metadata paths; past this many calls per second
# the shash probes are detached so tracing never costs more than it shows.
SHASH_MAX_RATE = float(os.environ.get("CRYPTO_OPS_SHASH_MAX_RATE", "20000"))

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
#define NAME_LEN 32
#define STACK_DEPTH 20

// Which ops-table entry of the algorithm the probed call dispatches to.
#define FN_NONE       0
#define FN_AEAD_ENC   1
#define FN_AEAD_DEC   2
#define FN_SK_ENC     3
#define FN_SK_DEC     4
#define FN_SH_UPDATE  5
#define FN_SH_DIGEST  6
#define FN_SH_FINUP   7
#define FN_AH_UPDATE  8
#define FN_AH_DIGEST  9
#define FN_AH_FINUP   10

// Addresses of the crypto_type objects, 0 when kallsyms does not list them.
#ifndef SKCIPHER_TYPE
#define SKCIPHER_TYPE 0ULL
#endif
#ifndef SHASH_TYPE
#define SHASH_TYPE 0ULL
#endif
#ifndef AHASH_TYPE
#define AHASH_TYPE 0ULL
#endif
// A scratch entry older than this lost its kretprobe; the next call starts fresh.
#define STALE_NS 100000000ULL

struct key_t {
    u32 op;
    int stack;
    char drv[DRV_LEN];
    char name[NAME_LEN];
};

struct val_t {
    u64 count;
    u64 bytes;
    u64 lat_ns;
};

struct scratch_t {
    u64 ts;
    u64 bytes;
    u32 depth;
    struct key_t key;
};

struct life_key_t {
    u32 kind;
    int stack;
    char name[NAME_LEN];
};

// The consumer frame is at most ~10 deep, so 20 frames keep the map small enough
// for 8192 slots; a collision returns -EEXIST and the call stays unattributed
// rather than inheriting another stack's consumer.
struct short_stack_t {
    u64 ip[STACK_DEPTH];
};

struct fn_key_t {
    u32 op;
    char drv[DRV_LEN];
};

BPF_HASH(scratch, u64, struct scratch_t);
BPF_HASH(stats, struct key_t, struct val_t, 4096);
BPF_HASH(life, struct life_key_t, u64, 2048);
BPF_HASH(fn_ptrs, struct fn_key_t, u64, 512);
BPF_TABLE("stacktrace", int, struct short_stack_t, stacks, 8192);

static __always_inline struct crypto_alg *read_alg(struct crypto_tfm *tfm, char *drv, char *name) {
    struct crypto_alg *alg = NULL;
    if (tfm != NULL)
        bpf_probe_read_kernel(&alg, sizeof(alg), &tfm->__crt_alg);
    if (alg != NULL) {
        bpf_probe_read_kernel_str(drv, DRV_LEN, alg->cra_driver_name);
        bpf_probe_read_kernel_str(name, NAME_LEN, alg->cra_name);
    } else {
        drv[0] = '?';
    }
    return alg;
}

// The driver function the call dispatches to, read from the algorithm's ops table.
// From 6.7 an skcipher tfm may front an lskcipher, and an ahash tfm is often served
// by an shash algorithm; those tables have other layouts, so cra_type picks the one
// to read and an unknown type reads none.
static __always_inline u64 driver_fn(struct crypto_alg *alg, u32 slot) {
    u64 fn = 0;
    void *p = NULL;
    if (alg == NULL)
        return 0;
    if (slot >= FN_AH_UPDATE) {
        u64 type = 0;
        bpf_probe_read_kernel(&type, sizeof(type), &alg->cra_type);
        if (type != 0 && type == SHASH_TYPE) {
            slot = slot == FN_AH_UPDATE ? FN_SH_UPDATE : (slot == FN_AH_DIGEST ? FN_SH_DIGEST : FN_SH_FINUP);
        } else if (type != 0 && type == AHASH_TYPE) {
            struct ahash_alg *a = (struct ahash_alg *)((void *)alg - offsetof(struct ahash_alg, halg.base));
            p = slot == FN_AH_UPDATE ? (void *)&a->update : (slot == FN_AH_DIGEST ? (void *)&a->digest : (void *)&a->finup);
            bpf_probe_read_kernel(&fn, sizeof(fn), p);
            return fn;
        } else {
            return 0;
        }
    }
    if (slot == FN_AEAD_ENC || slot == FN_AEAD_DEC) {
        struct aead_alg *a = (struct aead_alg *)((void *)alg - offsetof(struct aead_alg, base));
        p = slot == FN_AEAD_ENC ? (void *)&a->encrypt : (void *)&a->decrypt;
    } else if (slot == FN_SK_ENC || slot == FN_SK_DEC) {
        u64 type = 0;
        if (SKCIPHER_TYPE == 0)
            return 0;
        bpf_probe_read_kernel(&type, sizeof(type), &alg->cra_type);
        if (type != SKCIPHER_TYPE)
            return 0;
        struct skcipher_alg *a = (struct skcipher_alg *)((void *)alg - offsetof(struct skcipher_alg, base));
        p = slot == FN_SK_ENC ? (void *)&a->encrypt : (void *)&a->decrypt;
    } else if (slot >= FN_SH_UPDATE && slot <= FN_SH_FINUP) {
        struct shash_alg *a = (struct shash_alg *)((void *)alg - offsetof(struct shash_alg, base));
        p = slot == FN_SH_UPDATE ? (void *)&a->update : (slot == FN_SH_DIGEST ? (void *)&a->digest : (void *)&a->finup);
    }
    if (p != NULL)
        bpf_probe_read_kernel(&fn, sizeof(fn), p);
    return fn;
}

static __always_inline void note_fn(u32 op, const char *drv, struct crypto_alg *alg, u32 slot) {
    if (slot == FN_NONE)
        return;
    u64 fn = driver_fn(alg, slot);
    if (fn == 0)
        return;
    struct fn_key_t k = {};
    k.op = op;
    __builtin_memcpy(k.drv, drv, DRV_LEN);
    fn_ptrs.update(&k, &fn);
}

// Nested calls (a simd wrapper calling its internal driver, ahash over shash) are
// folded into the outermost one: it keeps its timer, byte count and caller stack,
// and the innermost driver - the code that actually ran - names the row.
static __always_inline int do_entry(struct pt_regs *ctx, u32 op,
                                    struct crypto_tfm *tfm, u64 bytes, u32 slot) {
    u64 id = bpf_get_current_pid_tgid();
    u64 now = bpf_ktime_get_ns();
    struct scratch_t *cur = scratch.lookup(&id);
    if (cur != NULL && now - cur->ts < STALE_NS) {
        struct key_t inner = {};
        struct crypto_alg *inner_alg = read_alg(tfm, inner.drv, inner.name);
        __builtin_memcpy(cur->key.drv, inner.drv, DRV_LEN);
        __builtin_memcpy(cur->key.name, inner.name, NAME_LEN);
        cur->depth += 1;
        note_fn(cur->key.op, inner.drv, inner_alg, slot);
        return 0;
    }
    struct scratch_t s = {};
    s.ts = now;
    s.bytes = bytes;
    s.depth = 1;
    s.key.op = op;
    s.key.stack = stacks.get_stackid(ctx, 0);
    struct crypto_alg *alg = read_alg(tfm, s.key.drv, s.key.name);
    scratch.update(&id, &s);
    note_fn(op, s.key.drv, alg, slot);
    return 0;
}

int trace_ret(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    struct scratch_t *s = scratch.lookup(&id);
    if (s == NULL)
        return 0;
    if (s->depth > 1) {
        s->depth -= 1;
        return 0;
    }
    u64 delta = bpf_ktime_get_ns() - s->ts;
    struct val_t zero = {};
    struct val_t *v = stats.lookup_or_try_init(&s->key, &zero);
    if (v != NULL) {
        __sync_fetch_and_add(&v->count, 1);
        __sync_fetch_and_add(&v->bytes, s->bytes);
        __sync_fetch_and_add(&v->lat_ns, delta);
    }
    scratch.delete(&id);
    return 0;
}

int k_aead_enc(struct pt_regs *ctx, struct aead_request *req) {
    return do_entry(ctx, OP_AEAD_ENC, req->base.tfm, req->cryptlen, FN_AEAD_ENC);
}
int k_aead_dec(struct pt_regs *ctx, struct aead_request *req) {
    return do_entry(ctx, OP_AEAD_DEC, req->base.tfm, req->cryptlen, FN_AEAD_DEC);
}
int k_skcipher_enc(struct pt_regs *ctx, struct skcipher_request *req) {
    return do_entry(ctx, OP_SKCIPHER_ENC, req->base.tfm, req->cryptlen, FN_SK_ENC);
}
int k_skcipher_dec(struct pt_regs *ctx, struct skcipher_request *req) {
    return do_entry(ctx, OP_SKCIPHER_DEC, req->base.tfm, req->cryptlen, FN_SK_DEC);
}
int k_ahash_update(struct pt_regs *ctx, struct ahash_request *req) {
    return do_entry(ctx, OP_AHASH, req->base.tfm, req->nbytes, FN_AH_UPDATE);
}
int k_ahash_digest(struct pt_regs *ctx, struct ahash_request *req) {
    return do_entry(ctx, OP_AHASH, req->base.tfm, req->nbytes, FN_AH_DIGEST);
}
int k_ahash_finup(struct pt_regs *ctx, struct ahash_request *req) {
    return do_entry(ctx, OP_AHASH, req->base.tfm, req->nbytes, FN_AH_FINUP);
}
static __always_inline int shash_entry(struct pt_regs *ctx, struct shash_desc *desc,
                                       unsigned int len, u32 slot) {
    struct crypto_tfm *tfm = NULL;
    struct crypto_shash *shash = NULL;
    if (desc != NULL)
        bpf_probe_read_kernel(&shash, sizeof(shash), &desc->tfm);
    if (shash != NULL)
        tfm = &shash->base;
    return do_entry(ctx, OP_SHASH, tfm, len, slot);
}
int k_shash_update(struct pt_regs *ctx, struct shash_desc *desc,
                   const u8 *data, unsigned int len) {
    return shash_entry(ctx, desc, len, FN_SH_UPDATE);
}
int k_shash_digest(struct pt_regs *ctx, struct shash_desc *desc,
                   const u8 *data, unsigned int len) {
    return shash_entry(ctx, desc, len, FN_SH_DIGEST);
}
int k_shash_finup(struct pt_regs *ctx, struct shash_desc *desc,
                  const u8 *data, unsigned int len) {
    return shash_entry(ctx, desc, len, FN_SH_FINUP);
}

static __always_inline int bump_life(struct pt_regs *ctx, struct life_key_t *k) {
    k->stack = stacks.get_stackid(ctx, 0);
    u64 zero = 0;
    u64 *v = life.lookup_or_try_init(k, &zero);
    if (v != NULL)
        __sync_fetch_and_add(v, 1);
    return 0;
}
int k_create_tfm(struct pt_regs *ctx, struct crypto_alg *alg) {
    struct life_key_t k = {};
    k.kind = 0;
    if (alg != NULL)
        bpf_probe_read_kernel_str(k.name, NAME_LEN, alg->cra_name);
    return bump_life(ctx, &k);
}
int k_destroy_tfm(struct pt_regs *ctx, void *mem, struct crypto_tfm *tfm) {
    struct life_key_t k = {};
    struct crypto_alg *alg = NULL;
    k.kind = 1;
    if (tfm != NULL)
        bpf_probe_read_kernel(&alg, sizeof(alg), &tfm->__crt_alg);
    if (alg != NULL)
        bpf_probe_read_kernel_str(k.name, NAME_LEN, alg->cra_name);
    return bump_life(ctx, &k);
}
"""

ATTACHMENTS = [
    ("crypto_aead_encrypt", "k_aead_enc"),
    ("crypto_aead_decrypt", "k_aead_dec"),
    ("crypto_skcipher_encrypt", "k_skcipher_enc"),
    ("crypto_skcipher_decrypt", "k_skcipher_dec"),
    ("crypto_ahash_digest", "k_ahash_digest"),
    ("crypto_ahash_update", "k_ahash_update"),
    ("crypto_ahash_finup", "k_ahash_finup"),
    # ahash requests served by an shash driver; on some kernels crypto_shash_update
    # is inlined into these and invisible on its own. shash_async_* exist before
    # 6.7, shash_ahash_* are exported on newer kernels.
    ("shash_ahash_update", "k_ahash_update"),
    ("shash_ahash_finup", "k_ahash_finup"),
    ("shash_ahash_digest", "k_ahash_digest"),
    ("shash_async_update", "k_ahash_update"),
    ("shash_async_finup", "k_ahash_finup"),
    ("shash_async_digest", "k_ahash_digest"),
    ("crypto_shash_digest", "k_shash_digest"),
    ("crypto_shash_update", "k_shash_update"),
    ("crypto_shash_finup", "k_shash_finup"),
]
SHASH_SYMBOLS = ("crypto_shash_digest", "crypto_shash_update", "crypto_shash_finup")
# Each group counts once: the first symbol present on this kernel is attached.
LIFE_ATTACHMENTS = [
    (("crypto_create_tfm_node",), "k_create_tfm"),
    (("__crypto_alloc_tfmgfp", "__crypto_alloc_tfm"), "k_create_tfm"),
    (("crypto_destroy_tfm",), "k_destroy_tfm"),
]

# First rule with a frame matching one of its prefixes names the consumer. Order
# matters: kTLS and the other socket users must win over the generic syscall frames
# that identify AF_ALG.
CONSUMER_RULES = [
    ("cryptd", ("cryptd_queue_worker",)),
    ("self-test", ("cryptomgr_test", "alg_test")),
    ("kTLS", ("tls_sw_", "tls_push_record", "tls_do_encryption", "tls_decrypt", "tls_rx_", "tls_tx_", "tls_device_", "tls_set_sw_offload")),
    ("IPsec/XFRM", ("esp_output", "esp_input", "esp6_", "esp4_", "ah_output", "ah_input", "ah6_", "ah4_", "xfrm_")),
    ("WireGuard", ("wg_",)),
    ("dm-crypt", ("crypt_convert", "kcryptd_", "crypt_iv_", "crypt_ctr", "crypt_set_key")),
    ("dm-verity", ("verity_",)),
    ("dm-integrity", ("integrity_sector_checksum", "dm_integrity_")),
    ("fscrypt", ("fscrypt_",)),
    ("fs-verity", ("fsverity_",)),
    ("IMA/EVM", ("ima_", "evm_")),
    ("module signing", ("mod_verify_sig", "module_sig_check")),
    ("keys", ("public_key_verify_signature", "pkcs7_", "asymmetric_", "x509_", "keyctl_", "big_key_", "encrypted_", "trusted_")),
    ("ext4", ("ext4_",)),
    ("jbd2", ("jbd2_", "kjournald2")),
    ("btrfs", ("btrfs_",)),
    ("f2fs", ("f2fs_",)),
    ("NFS/RPC", ("gss_", "rpc_", "nfs4_", "nfsd")),
    ("SMB", ("cifs_", "smb2_", "smb3_", "ksmbd_")),
    ("NVMe/iSCSI", ("nvme_tcp_", "iscsi_")),
    ("TCP-MD5/AO", ("tcp_md5_", "tcp_v4_md5", "tcp_v6_md5", "tcp_ao_")),
    ("SCTP", ("sctp_",)),
    ("RNG (drbg)", ("drbg_", "jent_", "crypto_rng_")),
    ("AF_ALG", ("af_alg_", "alg_bind", "alg_accept", "skcipher_recvmsg", "_skcipher_recvmsg", "skcipher_bind",
                "skcipher_release", "hash_sendmsg", "hash_recvmsg", "hash_bind", "hash_accept", "hash_release",
                "aead_recvmsg", "_aead_recvmsg", "aead_bind", "aead_release", "__sys_sendto", "__sys_recvfrom",
                "__sys_sendmsg", "__sys_recvmsg", "__sys_bind", "__sys_accept4", "sock_sendmsg", "sock_recvmsg",
                "sock_close", "__sock_release")),
]
# Frames that belong to the crypto layer itself and say nothing about the caller.
CRYPTO_FRAME_PREFIXES = ("crypto_", "__crypto", "shash_", "ahash_", "skcipher_walk", "simd_", "cryptd_",
                         "aesni_", "sha256_", "sha512_", "sha1_", "crc32c", "chksum_", "kernel_fpu_")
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


def classify_stack(symbols):
    """Return (consumer, call site) for a kernel stack listed innermost first."""
    for label, prefixes in CONSUMER_RULES:
        if any(sym.startswith(prefixes) for sym in symbols):
            return label, None
    site = next((sym for sym in symbols if not sym.startswith(CRYPTO_FRAME_PREFIXES)), None)
    return "other", site


def consumer_frame(symbols, consumer):
    """Index of the innermost frame that named the consumer, or None."""
    prefixes = dict(CONSUMER_RULES).get(consumer)
    if prefixes is None:
        return next((i for i, sym in enumerate(symbols) if not sym.startswith(CRYPTO_FRAME_PREFIXES)), None)
    return next((i for i, sym in enumerate(symbols) if sym.startswith(prefixes)), None)


def path_record(symbols, consumer, op, alg, driver, driver_fn, ops, consumer_ops, now_iso):
    """Sample call path of one consumer: frames innermost first, symbol names only."""
    return {
        "frames": list(symbols),
        "consumer_at": consumer_frame(symbols, consumer),
        "op": op,
        "alg": alg,
        "driver": driver,
        "driver_fn": driver_fn,
        "ops_per_sec": _rate(ops),
        "share": round(ops / consumer_ops, 2) if consumer_ops else None,
        "ts": now_iso,
    }


def kallsyms_addrs(names, path="/proc/kallsyms"):
    """Addresses of vmlinux symbols by name; BPF.ksymname resolves text symbols only."""
    wanted = set(names)
    found = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 3 and parts[2] in wanted:
                    found[parts[2]] = int(parts[0], 16)
    except OSError:
        pass
    return found


def _ksym_name(addr):
    name = BPF.ksym(addr).decode("utf-8", "replace")
    return None if not name or name.startswith("[unknown") else name


def _alg_name(raw):
    # Internal algorithms carry a "__" prefix ("__cbc(aes)" behind "cbc(aes)").
    name = raw.decode("utf-8", "replace").strip("\x00")
    return name[2:] if name.startswith("__") else (name or "?")


def _rate(n):
    return round(n / INTERVAL_S, 1)


def _mb_rate(nbytes):
    return round(nbytes / INTERVAL_S / (1024.0 * 1024.0), 3)


class StackClassifier:
    """Resolves stack ids within one interval; the map is emptied afterwards so a
    collision can only involve stacks of the same interval."""

    def __init__(self, bpf):
        self.stacks = bpf["stacks"]
        self.cache = {}
        self.symbols = {}

    def __call__(self, stack_id):
        stack_id = int(stack_id)
        if stack_id < 0:
            return "unattributed", None
        hit = self.cache.get(stack_id)
        if hit is None:
            try:
                leaf = self.stacks[self.stacks.Key(stack_id)]
                symbols = []
                for addr in leaf.ip:
                    if not addr:
                        break
                    symbols.append(BPF.ksym(addr).decode("utf-8", "replace"))
            except KeyError:
                symbols = []
            hit = classify_stack(symbols) if symbols else ("unattributed", None)
            self.cache[stack_id] = hit
            self.symbols[stack_id] = symbols
        return hit

    def frames(self, stack_id):
        return self.symbols.get(int(stack_id), [])

    def reset(self):
        self.stacks.clear()
        self.cache.clear()
        self.symbols.clear()


def main():
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    type_macros = {"crypto_skcipher_type": "SKCIPHER_TYPE", "crypto_shash_type": "SHASH_TYPE",
                   "crypto_ahash_type": "AHASH_TYPE"}
    type_addrs = kallsyms_addrs(type_macros)
    bpf = BPF(text=BPF_PROGRAM,
              cflags=[f"-D{macro}={type_addrs.get(symbol, 0)}ULL" for symbol, macro in type_macros.items()])
    attached, failed = [], []
    for symbol, fn in ATTACHMENTS:
        try:
            bpf.attach_kprobe(event=symbol, fn_name=fn)
            bpf.attach_kretprobe(event=symbol, fn_name="trace_ret")
            attached.append(symbol)
        except Exception as exc:  # noqa: BLE001 - symbol may vary across kernels
            failed.append(symbol)
            sys.stderr.write(f"warn: could not attach to {symbol}: {exc}\n")
    for symbols, fn in LIFE_ATTACHMENTS:
        for symbol in symbols:
            try:
                bpf.attach_kprobe(event=symbol, fn_name=fn)
                attached.append(symbol)
                break
            except Exception as exc:  # noqa: BLE001
                failed.append(symbol)
                sys.stderr.write(f"warn: could not attach to {symbol}: {exc}\n")
    detached = []

    stats = bpf["stats"]
    life = bpf["life"]
    fn_ptrs = bpf["fn_ptrs"]
    classify = StackClassifier(bpf)
    cumulative = {}
    seen = {}
    paths = {}
    started = datetime.now(timezone.utc).isoformat()

    # Seed an empty snapshot immediately so consumers never see a missing file.
    _atomic_write(OUT_PATH, {
        "ts": datetime.now(timezone.utc).isoformat(),
        "window_s": INTERVAL_S,
        "source": "bcc-kprobe",
        "version": 2,
        "by_op": {},
        "by_driver": [],
        "totals": {"ops": 0, "bytes": 0, "ops_per_sec": 0.0, "mb_per_sec": 0.0},
    })

    while _running:
        time.sleep(INTERVAL_S)
        now_iso = datetime.now(timezone.utc).isoformat()

        by_op = {}
        drivers = {}
        edges = {}
        consumers = {}
        other_sites = {}
        total_ops = 0
        total_bytes = 0
        total_lat = 0
        shash_ops = 0
        busiest = {}

        for key, val in stats.items():
            op_label = OP_LABELS.get(int(key.op), f"op{int(key.op)}")
            driver = key.drv.decode("utf-8", "replace").strip("\x00") or "?"
            alg = _alg_name(key.name)
            ops = int(val.count)
            nbytes = int(val.bytes)
            lat_ns = int(val.lat_ns)
            if ops <= 0:
                continue
            consumer, site = classify(key.stack)
            if site:
                other_sites[site] = other_sites.get(site, 0) + ops
            if ops > busiest.get(consumer, (0,))[0]:
                busiest[consumer] = (ops, int(key.stack), op_label, alg, driver)
            if op_label == "shash":
                shash_ops += ops

            total_ops += ops
            total_bytes += nbytes
            total_lat += lat_ns

            for bucket, bkey in ((by_op, op_label), (drivers, (op_label, driver)),
                                 (edges, (consumer, op_label, alg, driver)), (consumers, consumer)):
                agg = bucket.setdefault(bkey, {"ops": 0, "bytes": 0, "lat_ns": 0})
                agg["ops"] += ops
                agg["bytes"] += nbytes
                agg["lat_ns"] += lat_ns
            drv_agg = drivers[(op_label, driver)]
            drv_agg["alg"] = alg
            drv_agg.setdefault("consumers", {})
            drv_agg["consumers"][consumer] = drv_agg["consumers"].get(consumer, 0) + ops
            consumers[consumer].setdefault("apis", set()).add(op_label)

        stats.clear()

        if busiest:
            fn_addr = {(OP_LABELS.get(int(k.op)), k.drv.decode("utf-8", "replace").strip("\x00")): int(v.value)
                       for k, v in fn_ptrs.items()}
            for consumer, (ops, stack_id, op_label, alg, driver) in busiest.items():
                symbols = classify.frames(stack_id)
                if consumer == "unattributed" or not symbols:
                    continue
                addr = fn_addr.get((op_label, driver))
                paths[consumer] = path_record(symbols, consumer, op_label, alg, driver,
                                              _ksym_name(addr) if addr else None,
                                              ops, consumers[consumer]["ops"], now_iso)

        lifecycle = {"alloc": {"count": 0, "names": {}, "consumers": {}},
                     "destroy": {"count": 0, "names": {}, "consumers": {}}}
        for key, val in life.items():
            kind = "alloc" if int(key.kind) == 0 else "destroy"
            n = int(val.value)
            name = _alg_name(key.name)
            consumer, _site = classify(key.stack)
            row = lifecycle[kind]
            row["count"] += n
            row["names"][name] = row["names"].get(name, 0) + n
            row["consumers"][consumer] = row["consumers"].get(consumer, 0) + n
        life.clear()
        for row in lifecycle.values():
            row["per_sec"] = _rate(row["count"])
            row["names"] = dict(sorted(row["names"].items(), key=lambda kv: -kv[1])[:8])
        classify.reset()

        if shash_ops / INTERVAL_S > SHASH_MAX_RATE and not detached:
            for symbol in SHASH_SYMBOLS:
                if symbol in attached:
                    try:
                        bpf.detach_kprobe(event=symbol)
                        bpf.detach_kretprobe(event=symbol)
                        detached.append(symbol)
                    except Exception:  # noqa: BLE001
                        pass
            sys.stderr.write(f"warn: shash rate {shash_ops / INTERVAL_S:.0f}/s, shash probes detached\n")

        for label, agg in by_op.items():
            ops = agg["ops"]
            agg["ops_per_sec"] = _rate(ops)
            agg["mb_per_sec"] = _mb_rate(agg["bytes"])
            agg["avg_lat_us"] = round(agg["lat_ns"] / ops / 1000.0, 2) if ops else 0.0

        by_driver = []
        for (op_label, driver), agg in drivers.items():
            ck = (op_label, driver)
            cval = cumulative.setdefault(ck, {"ops": 0, "bytes": 0})
            cval["ops"] += agg["ops"]
            cval["bytes"] += agg["bytes"]
            by_driver.append({
                "op": op_label,
                "driver": driver,
                "alg": agg["alg"],
                "ops": agg["ops"],
                "bytes": agg["bytes"],
                "ops_per_sec": _rate(agg["ops"]),
                "mb_per_sec": _mb_rate(agg["bytes"]),
                "avg_lat_us": round(agg["lat_ns"] / agg["ops"] / 1000.0, 2),
                "total_ops": cval["ops"],
                "consumers": agg["consumers"],
            })
        by_driver.sort(key=lambda r: r["ops_per_sec"], reverse=True)

        edge_rows = [{
            "consumer": consumer,
            "op": op_label,
            "alg": alg,
            "driver": driver,
            "ops": agg["ops"],
            "bytes": agg["bytes"],
            "ops_per_sec": _rate(agg["ops"]),
            "mb_per_sec": _mb_rate(agg["bytes"]),
            "avg_lat_us": round(agg["lat_ns"] / agg["ops"] / 1000.0, 2),
        } for (consumer, op_label, alg, driver), agg in edges.items()]
        edge_rows.sort(key=lambda r: r["ops"], reverse=True)

        for consumer, n in ((c, a["ops"]) for c, a in consumers.items()):
            entry = seen.setdefault(consumer, {"total_ops": 0, "first_seen": now_iso})
            entry["total_ops"] += n
            entry["last_seen"] = now_iso
        for kind in ("alloc", "destroy"):
            for consumer, n in lifecycle[kind]["consumers"].items():
                entry = seen.setdefault(consumer, {"total_ops": 0, "first_seen": now_iso})
                entry[f"total_{kind}"] = entry.get(f"total_{kind}", 0) + n
                entry["last_seen"] = now_iso

        by_consumer = {
            consumer: {
                "ops": agg["ops"],
                "bytes": agg["bytes"],
                "ops_per_sec": _rate(agg["ops"]),
                "mb_per_sec": _mb_rate(agg["bytes"]),
                "avg_lat_us": round(agg["lat_ns"] / agg["ops"] / 1000.0, 2),
                "apis": sorted(agg["apis"]),
            }
            for consumer, agg in consumers.items()
        }

        snapshot = {
            "ts": now_iso,
            "window_s": INTERVAL_S,
            "source": "bcc-kprobe",
            "version": 2,
            "since": started,
            "by_op": by_op,
            "by_driver": by_driver[:24],
            "edges": edge_rows[:48],
            "by_consumer": by_consumer,
            "consumers_seen": seen,
            "lifecycle": lifecycle,
            "other_sites": dict(sorted(other_sites.items(), key=lambda kv: -kv[1])[:6]),
            "paths": paths,
            "probes": {"attached": attached, "failed": failed, "detached": detached},
            "totals": {
                "ops": total_ops,
                "bytes": total_bytes,
                "ops_per_sec": _rate(total_ops),
                "mb_per_sec": _mb_rate(total_bytes),
                "avg_lat_us": round(total_lat / total_ops / 1000.0, 2) if total_ops else 0.0,
            },
        }
        _atomic_write(OUT_PATH, snapshot)


if __name__ == "__main__":
    main()
