"""The AF_ALG exerciser sample: what it publishes, what the API lets through."""

import importlib.util
import json
import os
import socket
from pathlib import Path

import pytest

from kernel_ai.services.crypto import aes_math
from kernel_ai.services.crypto import helpers

ROOT = Path(__file__).resolve().parents[1]


def _exerciser():
    spec = importlib.util.spec_from_file_location("crypto_exerciser", ROOT / "deploy/ebpf/crypto_exerciser.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _xts_next(t):
    out, carry = bytearray(16), 0
    for i in range(16):
        out[i] = ((t[i] << 1) | carry) & 0xFF
        carry = t[i] >> 7
    if carry:
        out[0] ^= 0x87
    return bytes(out)


def _af_alg_ok():
    try:
        s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
        s.bind(("skcipher", "cbc(aes)"))
        s.close()
        return True
    except (AttributeError, OSError):
        return False


@pytest.mark.skipif(not _af_alg_ok(), reason="AF_ALG skcipher not available")
def test_kernel_output_in_the_sample_is_the_aes_the_page_recomputes(tmp_path, monkeypatch):
    ex = _exerciser()
    out = tmp_path / "sample.json"
    monkeypatch.setattr(ex, "SAMPLE_OUT", str(out))
    payload = ex._message(7, 4096)
    assert len(payload) == 4096 and payload.startswith(b"#00000007 ")
    ex._publish(7, ex.run_cycle(ex._make_tasks(), set(), payload))

    sample = helpers.read_kernel_crypto_sample(path=str(out))
    assert sample["available"] is True and sample["seq"] == 7 and sample["pid"] == os.getpid()
    ops = {op["alg"]: op for op in sample["ops"]}
    assert "gcm(aes)" not in ops or ops["gcm(aes)"]["tag"]

    cbc = ops["cbc(aes)"]
    key, prev = bytes.fromhex(cbc["key"]), bytes.fromhex(cbc["iv"])
    assert cbc["in"] == payload[:64].hex() and cbc["bytes"] == 4096
    kernel = bytes.fromhex(cbc["out"])
    for i in range(4):
        prev = aes_math.aes128_encrypt_block(_xor(payload[16 * i:16 * i + 16], prev), key)
        assert prev == kernel[16 * i:16 * i + 16]

    xts = ops["xts(aes)"]
    k = bytes.fromhex(xts["key"])
    tweak = aes_math.aes128_encrypt_block(bytes.fromhex(xts["iv"]), k[16:])
    kernel = bytes.fromhex(xts["out"])
    for i in range(4):
        block = _xor(aes_math.aes128_encrypt_block(_xor(payload[16 * i:16 * i + 16], tweak), k[:16]), tweak)
        assert block == kernel[16 * i:16 * i + 16]
        tweak = _xts_next(tweak)

    for alg in ("sha256", "sha512"):
        assert ops[alg]["userspace_match"] is True


def _write(path, doc, age_s=0.0):
    path.write_text(json.dumps(doc))
    if age_s:
        t = path.stat().st_mtime - age_s
        os.utime(path, (t, t))


def test_sample_reader_drops_anything_but_known_algs_and_bounded_hex(tmp_path):
    p = tmp_path / "sample.json"
    good = {"alg": "cbc(aes)", "type": "skcipher", "bytes": 16384, "key": "00" * 16, "iv": "00" * 16,
            "in": "ab" * 64, "out": "cd" * 64}
    _write(p, {"seq": 3, "pid": 41, "ts": 1.0, "ops": [
        good,
        dict(good, alg="ecb(cipher_null)"),
        dict(good, out="cd" * 65),
        dict(good, iv="zz" * 16),
        dict(good, note="<script>"),
        {"alg": "sha256", "in": "00", "out": "11" * 32, "userspace_match": "yes"},
    ]})
    out = helpers.read_kernel_crypto_sample(path=str(p))
    assert out["available"] is True
    assert [op["alg"] for op in out["ops"]] == ["cbc(aes)", "cbc(aes)", "sha256"]
    assert "note" not in out["ops"][1]
    assert out["ops"][2]["userspace_match"] is False

    _write(p, {"ops": [dict(good, alg="md4")]})
    assert helpers.read_kernel_crypto_sample(path=str(p))["reason"] == "malformed"
    _write(p, {"ops": [good]}, age_s=60)
    assert helpers.read_kernel_crypto_sample(path=str(p))["reason"] == "stale"
    assert helpers.read_kernel_crypto_sample(path=str(tmp_path / "none"))["reason"] == "no-exerciser"


def test_sample_names_the_driver_af_alg_gets_and_its_kprobe_rate():
    sample = {"available": True, "ops": [
        {"alg": "cbc(aes)", "type": "skcipher"},
        {"alg": "sha256", "type": "hash"},
    ]}
    entries = [
        {"name": "cbc(aes)", "driver": "cbc-aes-aesni", "priority": "400", "type": "skcipher", "module": "aesni_intel"},
        {"name": "cbc(aes)", "driver": "cbc(aes-generic)", "priority": "100", "type": "skcipher"},
        {"name": "__cbc(aes)", "driver": "__cbc-aes-aesni", "priority": "400", "type": "skcipher", "internal": "yes"},
        {"name": "cbc(aes)", "driver": "cbc-aes-hidden", "priority": "900", "type": "skcipher", "internal": "yes"},
        {"name": "sha256", "driver": "sha256-avx2", "priority": "170", "type": "shash"},
        {"name": "sha256", "driver": "sha256-generic", "priority": "100", "type": "shash"},
    ]
    rows = [
        {"driver": "__cbc-aes-aesni", "op": "skcipher_encrypt", "ops_per_sec": 12.0, "avg_lat_us": 42.8},
        {"driver": "sha512-avx2", "op": "ahash", "ops_per_sec": 12.0},
    ]
    out = helpers.resolve_sample_drivers(sample, entries, rows)
    cbc, sha = out["ops"]
    assert (cbc["driver"], cbc["driver_priority"], cbc["driver_module"]) == ("cbc-aes-aesni", 400, "aesni_intel")
    assert cbc["observed"]["driver"] == "__cbc-aes-aesni" and cbc["observed"]["ops_per_sec"] == 12.0
    assert sha["driver"] == "sha256-avx2" and sha["observed"] is None
    assert helpers.resolve_sample_drivers({"available": False}, entries, rows) == {"available": False}
