"""Consumer attribution in the crypto kprobe collector and the API view built on it."""

import importlib.util
import sys
import types
from pathlib import Path

from kernel_ai.services import crypto_security as svc
from kernel_ai.services.crypto import helpers

PATH = Path(__file__).parents[1] / "deploy" / "ebpf" / "crypto_ops_collector.py"


def _load_collector(monkeypatch):
    monkeypatch.setitem(sys.modules, "bcc", types.SimpleNamespace(BPF=object))
    spec = importlib.util.spec_from_file_location("crypto_ops_collector", PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_classify_stack_prefers_specific_consumer_over_syscall_frames(monkeypatch):
    collector = _load_collector(monkeypatch)

    ktls = ["crypto_aead_encrypt", "tls_push_record", "tls_sw_sendmsg", "sock_sendmsg", "__sys_sendto"]
    assert collector.classify_stack(ktls) == ("kTLS", None)

    af_alg = ["crypto_skcipher_encrypt", "_skcipher_recvmsg", "sock_recvmsg", "__sys_recvfrom"]
    assert collector.classify_stack(af_alg) == ("AF_ALG", None)

    ext4 = ["crypto_shash_update", "ext4_inode_csum", "ext4_mark_iloc_dirty", "__sys_sendmsg"]
    assert collector.classify_stack(ext4) == ("ext4", None)

    unknown = ["crypto_shash_update", "shash_ahash_update", "mystery_driver_fn", "worker_thread"]
    assert collector.classify_stack(unknown) == ("other", "mystery_driver_fn")


def test_path_record_marks_the_frame_that_named_the_consumer(monkeypatch):
    collector = _load_collector(monkeypatch)

    ext4 = ["crypto_shash_update", "ext4_inode_csum", "ext4_mark_iloc_dirty", "__sys_sendmsg"]
    rec = collector.path_record(ext4, "ext4", "shash", "crc32c", "crc32c-intel",
                                "crc32c_pcl_intel_update", 30, 120, "2026-12-05T00:00:00+00:00")
    assert rec["frames"] == ext4
    assert rec["consumer_at"] == 1
    assert rec["driver_fn"] == "crc32c_pcl_intel_update"
    assert rec["ops_per_sec"] == collector._rate(30)
    assert rec["share"] == 0.25

    # Unmapped callers point at the first frame outside the crypto layer.
    assert collector.consumer_frame(["crypto_shash_update", "shash_ahash_update", "mystery_fn"], "other") == 2
    assert collector.consumer_frame(["crypto_shash_update"], "ext4") is None


def test_kallsyms_addrs_reads_data_symbols_of_vmlinux_only(monkeypatch, tmp_path):
    collector = _load_collector(monkeypatch)
    table = tmp_path / "kallsyms"
    table.write_text(
        "ffffffff8a000010 d crypto_skcipher_type\n"
        "ffffffff8a000020 T crypto_shash_update\n"
        "ffffffffc0000030 d crypto_ahash_type\t[some_module]\n"
    )
    assert collector.kallsyms_addrs(["crypto_skcipher_type", "crypto_ahash_type"], str(table)) == {
        "crypto_skcipher_type": 0xFFFFFFFF8A000010
    }
    assert collector.kallsyms_addrs(["crypto_skcipher_type"], str(tmp_path / "missing")) == {}


def test_alg_name_drops_internal_prefix(monkeypatch):
    collector = _load_collector(monkeypatch)
    assert collector._alg_name(b"__cbc(aes)\x00\x00") == "cbc(aes)"
    assert collector._alg_name(b"sha256\x00") == "sha256"
    assert collector._alg_name(b"\x00") == "?"


V2_OPS = {
    "available": True,
    "version": 2,
    "totals": {"ops_per_sec": 130.0},
    "by_driver": [
        {"driver": "crc32c-generic", "ops_per_sec": 100.0},
        {"driver": "cryptd(__xts-aes-aesni)", "ops_per_sec": 10.0},
        {"driver": "sha256-avx2", "ops_per_sec": 20.0},
    ],
    "by_consumer": {
        "ext4": {"ops_per_sec": 90.0, "mb_per_sec": 0.1, "apis": ["shash"]},
        "jbd2": {"ops_per_sec": 10.0, "mb_per_sec": 0.01, "apis": ["shash"]},
        "AF_ALG": {"ops_per_sec": 30.0, "mb_per_sec": 1.0, "apis": ["ahash", "skcipher_encrypt"]},
        "unattributed": {"ops_per_sec": 0.7},
    },
    "consumers_seen": {
        "ext4": {"total_ops": 900, "last_seen": 1700000000.0},
        "dm-crypt": {"total_ops": 4, "last_seen": 1690000000.0},
    },
}


def test_kprobe_view_needs_consumer_attribution():
    assert helpers.build_kprobe_crypto_view({"available": False}, wireguard_ifaces=[]) is None
    v1 = {"available": True, "by_driver": [], "totals": {}}
    assert helpers.build_kprobe_crypto_view(v1, wireguard_ifaces=[]) is None


def test_kprobe_view_reports_real_consumers_and_idle_ones():
    view = helpers.build_kprobe_crypto_view(V2_OPS, wireguard_ifaces=["wg0"], tls_sessions=3)
    clients = {c["name"]: c for c in view["clients"]}

    assert clients["ext4"]["status"] == "active" and clients["ext4"]["ops_per_sec"] == 90.0
    assert clients["AF_ALG"]["apis"] == ["ahash", "skcipher_encrypt"]
    assert clients["kTLS"]["status"] == "idle"
    assert clients["WireGuard"]["status"] == "lib/crypto"
    assert clients["dm-crypt"]["status"] == "idle" and clients["dm-crypt"]["total_ops"] == 4
    assert "unattributed" not in clients
    assert all(c["source"] == "kprobe" for c in view["clients"])

    assert view["sync_async"] == {"sync_ops_per_sec": 120.0, "async_ops_per_sec": 10.0, "mode": "kprobe"}

    zones = view["zones"]
    assert zones["fs_csum"]["active"] is True
    assert zones["fs_csum"]["evidence"]["consumers"] == ["ext4", "jbd2"]
    assert zones["tls"]["active"] is False and zones["tls"]["status"] == "userspace TLS"
    assert zones["block"]["status"] == "idle"


def test_pipeline_uses_kprobe_view_when_collector_attributes(monkeypatch):
    monkeypatch.setattr(svc.psutil, "net_connections", lambda kind="inet": [])
    monkeypatch.setattr(svc.psutil, "process_iter", lambda attrs=None: [])
    monkeypatch.setattr(helpers, "_detect_wireguard_interfaces", lambda: [])

    heuristic = [{"name": "kTLS", "status": "active", "active_flows": 5}]
    out = svc.collect_crypto_realtime(
        crypto_prev={"timestamp": None, "active_flows": 0},
        callbacks={
            "read_kernel_crypto_ops": lambda: dict(V2_OPS),
            "read_kernel_crypto_sample": lambda: {"available": False},
            "collect_kernel_crypto_clients": lambda _items: heuristic,
            "collect_entropy_cloud_status": lambda: {"crng_state": "ready"},
            "parse_proc_crypto_entries": lambda: [],
        },
    )
    meta = out["meta"]
    clients = {c["name"]: c for c in meta["crypto_stage1"]["kernel_clients"]}
    assert clients["kTLS"]["status"] == "idle"
    assert clients["ext4"]["source"] == "kprobe"
    assert meta["crypto_stage1"]["sync_async"]["mode"] == "kprobe"
    assert meta["source"] == "kprobe + flow heuristics"
    zones = {z["id"]: z for z in out["protected_zones"]}
    assert zones["fs_csum"]["active"] is True
    assert zones["entropy"]["active"] is True


def test_flow_endpoints_never_carry_peer_addresses(monkeypatch):
    conn = types.SimpleNamespace
    connections = [
        conn(pid=0, status="ESTABLISHED", laddr=conn(ip="10.0.0.5", port=443), raddr=conn(ip="1.1.1.1", port=51234)),
        conn(pid=0, status="ESTABLISHED", laddr=conn(ip="10.0.0.5", port=40000), raddr=conn(ip="10.0.9.9", port=5432)),
        conn(pid=0, status="ESTABLISHED", laddr=conn(ip="127.0.0.1", port=40001), raddr=conn(ip="127.0.0.1", port=8000)),
    ]
    monkeypatch.setattr(svc.psutil, "net_connections", lambda kind="inet": connections)
    monkeypatch.setattr(svc.psutil, "process_iter", lambda attrs=None: [])
    out = svc.collect_crypto_realtime(
        crypto_prev={"timestamp": None, "active_flows": 0},
        callbacks={
            "infer_crypto_protocol": lambda _lp, _rp, _name: ("TLS", "AES-GCM/SHA256"),
            "is_likely_crypto_actor": lambda *_args: True,
            "read_kernel_crypto_ops": lambda: {"available": False},
            "read_kernel_crypto_sample": lambda: {"available": False},
            "collect_entropy_cloud_status": lambda: {},
            "parse_proc_crypto_entries": lambda: [],
        },
    )
    endpoints = sorted(i["endpoint"] for i in out["items"])
    assert endpoints == ["127.0.0.1:8000", "lan:5432", "net:51234"]


def test_pipeline_keeps_estimates_without_kprobe_attribution(monkeypatch):
    monkeypatch.setattr(svc.psutil, "net_connections", lambda kind="inet": [])
    monkeypatch.setattr(svc.psutil, "process_iter", lambda attrs=None: [])

    heuristic = [{"name": "kTLS", "status": "active", "active_flows": 5}]
    out = svc.collect_crypto_realtime(
        crypto_prev={"timestamp": None, "active_flows": 0},
        callbacks={
            "read_kernel_crypto_ops": lambda: {"available": False},
            "read_kernel_crypto_sample": lambda: {"available": False},
            "collect_kernel_crypto_clients": lambda _items: heuristic,
            "collect_entropy_cloud_status": lambda: {},
            "parse_proc_crypto_entries": lambda: [],
        },
    )
    assert out["meta"]["crypto_stage1"]["kernel_clients"] == heuristic
    assert out["meta"]["source"] == "live-heuristic-v2"
    assert all(z["id"] != "fs_csum" for z in out["protected_zones"])
