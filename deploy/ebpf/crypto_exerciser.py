#!/usr/bin/env python3
"""Kernel crypto exerciser (AF_ALG).

Periodically drives *real* Linux Crypto API operations through the AF_ALG
userspace interface (aead / skcipher / hash) so that the kprobe collector has
genuine kernel crypto activity to visualise on hosts where nothing else uses the
kernel crypto API (no kTLS / dm-crypt / IPsec).

This is a benchmark-style generator: the operations are real kernel crypto, but
they are self-generated. It is intentionally gentle (small bursts + sleeps).

Every cycle it also publishes one sample per algorithm to CRYPTO_SAMPLE_OUT: the
head of the random input, the head of what the kernel returned, and the fixed
test key/IV below, so the page can recompute the same blocks and compare.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import time

SOL_ALG = getattr(socket, "SOL_ALG", 279)
INTERVAL_S = float(os.environ.get("CRYPTO_EXERCISER_INTERVAL", "0.5"))
BURST = int(os.environ.get("CRYPTO_EXERCISER_BURST", "6"))
SAMPLE_OUT = os.environ.get("CRYPTO_SAMPLE_OUT", "/run/kernel-ai-crypto/sample.json")
SAMPLE_BYTES = 64
SIZES = [4096, 16384, 65536]

KEY16 = bytes(range(16))
KEY32 = bytes(range(32))
IV16 = bytes(range(16))
IV12 = bytes(range(12))
ASSOC = b"kernel-ai-aad-01"


def _hash(alg, data):
    s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
    try:
        s.bind(("hash", alg))
        op, _ = s.accept()
        try:
            op.sendall(data)
            return op.recv(64)
        finally:
            op.close()
    finally:
        s.close()


def _skcipher(alg, key, iv, data):
    s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
    try:
        s.bind(("skcipher", alg))
        s.setsockopt(SOL_ALG, socket.ALG_SET_KEY, key)
        op, _ = s.accept()
        try:
            op.sendmsg_afalg([data], op=socket.ALG_OP_ENCRYPT, iv=iv)
            return op.recv(len(data))
        finally:
            op.close()
    finally:
        s.close()


def _aead(alg, key, iv, assoc, data):
    s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
    try:
        s.bind(("aead", alg))
        s.setsockopt(SOL_ALG, socket.ALG_SET_KEY, key)
        s.setsockopt(SOL_ALG, socket.ALG_SET_AEAD_AUTHSIZE, None, 16)
        op, _ = s.accept()
        try:
            op.sendmsg_afalg([assoc + data], op=socket.ALG_OP_ENCRYPT, iv=iv, assoclen=len(assoc))
            return op.recv(len(assoc) + len(data) + 16)
        finally:
            op.close()
    finally:
        s.close()


# Each task is guarded so an unsupported alg on this kernel is skipped.
def _make_tasks():
    return [
        {"type": "aead", "alg": "gcm(aes)", "key": KEY16, "iv": IV12,
         "run": lambda d: _aead("gcm(aes)", KEY16, IV12, ASSOC, d)},
        {"type": "skcipher", "alg": "cbc(aes)", "key": KEY16, "iv": IV16,
         "run": lambda d: _skcipher("cbc(aes)", KEY16, IV16, d)},
        {"type": "skcipher", "alg": "xts(aes)", "key": KEY32, "iv": IV16,
         "run": lambda d: _skcipher("xts(aes)", KEY32, IV16, d)},
        {"type": "hash", "alg": "sha256", "run": lambda d: _hash("sha256", d)},
        {"type": "hash", "alg": "sha512", "run": lambda d: _hash("sha512", d)},
    ]


def _sample(task, data, out):
    row = {"alg": task["alg"], "type": task["type"], "bytes": len(data), "in": data[:SAMPLE_BYTES].hex()}
    if task["type"] == "hash":
        row["out"] = out.hex()
        row["userspace_match"] = hashlib.new(task["alg"], data).digest() == out
        return row
    row["key"] = task["key"].hex()
    row["iv"] = task["iv"].hex()
    if task["type"] == "aead":
        row["aad"] = ASSOC.hex()
        row["out"] = out[len(ASSOC):len(ASSOC) + SAMPLE_BYTES].hex()
        row["tag"] = out[-16:].hex()
    else:
        row["out"] = out[:SAMPLE_BYTES].hex()
    return row


def _message(seq, size):
    # Readable head so the page shows text turning into ciphertext; the counter
    # leads so AES block 0 differs every cycle.
    head = f"#{seq:08d} {time.strftime('%H:%M:%S', time.gmtime())}Z ring-0.sh AF_ALG exerciser test message"
    head = (head.encode() + b"." * SAMPLE_BYTES)[:SAMPLE_BYTES]
    return head + os.urandom(max(0, size - SAMPLE_BYTES))


def _publish(seq, samples):
    if not SAMPLE_OUT or not samples:
        return
    doc = {
        "ts": round(time.time(), 3),
        "seq": seq,
        "pid": os.getpid(),
        "interval_s": INTERVAL_S,
        "burst": BURST,
        "ops": samples,
    }
    tmp = SAMPLE_OUT + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, separators=(",", ":"))
        os.replace(tmp, SAMPLE_OUT)
    except OSError:
        pass


def run_cycle(tasks, disabled, payload):
    samples = []
    for t_i, task in enumerate(tasks):
        if t_i in disabled:
            continue
        try:
            samples.append(_sample(task, payload, task["run"](payload)))
            for _ in range(BURST - 1):
                task["run"](payload)
        except OSError:
            # Algorithm not available on this kernel/build -> stop trying it.
            disabled.add(t_i)
    return samples


def main():
    tasks = _make_tasks()
    disabled = set()
    idx = 0
    while True:
        payload = _message(idx, SIZES[idx % len(SIZES)])
        _publish(idx, run_cycle(tasks, disabled, payload))
        idx += 1
        time.sleep(INTERVAL_S)


if __name__ == "__main__":
    main()
