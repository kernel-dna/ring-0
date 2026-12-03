#!/usr/bin/env python3
"""Kernel crypto exerciser (AF_ALG).

Periodically drives *real* Linux Crypto API operations through the AF_ALG
userspace interface (aead / skcipher / hash) so that the kprobe collector has
genuine kernel crypto activity to visualise on hosts where nothing else uses the
kernel crypto API (no kTLS / dm-crypt / IPsec).

This is a benchmark-style generator: the operations are real kernel crypto, but
they are self-generated. It is intentionally gentle (small bursts + sleeps).
"""

from __future__ import annotations

import os
import socket
import time

SOL_ALG = getattr(socket, "SOL_ALG", 279)
INTERVAL_S = float(os.environ.get("CRYPTO_EXERCISER_INTERVAL", "0.5"))
BURST = int(os.environ.get("CRYPTO_EXERCISER_BURST", "6"))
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
            op.recv(64)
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
            op.recv(len(data))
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
            op.recv(len(assoc) + len(data) + 16)
        finally:
            op.close()
    finally:
        s.close()


# (label, callable) — each guarded so an unsupported alg on this kernel is skipped.
def _make_tasks():
    tasks = []

    def add(fn):
        tasks.append(fn)

    add(lambda d: _aead("gcm(aes)", KEY16, IV12, ASSOC, d))
    add(lambda d: _skcipher("cbc(aes)", KEY16, IV16, d))
    add(lambda d: _skcipher("xts(aes)", KEY32, IV16, d))
    add(lambda d: _hash("sha256", d))
    add(lambda d: _hash("sha512", d))
    return tasks


def main():
    tasks = _make_tasks()
    disabled = set()
    idx = 0
    while True:
        size = SIZES[idx % len(SIZES)]
        payload = os.urandom(size)
        for t_i, task in enumerate(tasks):
            if t_i in disabled:
                continue
            try:
                for _ in range(BURST):
                    task(payload)
            except OSError:
                # Algorithm not available on this kernel/build -> stop trying it.
                disabled.add(t_i)
        idx += 1
        time.sleep(INTERVAL_S)


if __name__ == "__main__":
    main()
