"""The descriptor counts the root maps collector publishes for the process ring.

The collector is a standalone script run by systemd, so it is loaded by path.
It reads this test process's own fd directory, which needs no root.
"""

import importlib.util
import json
import os
import socket

_BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("KERNEL_AI_BASE", _BASE)
_spec = importlib.util.spec_from_file_location(
    "maps_collector", os.path.join(_BASE, "deploy", "ebpf", "maps_collector.py")
)
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)


def test_fd_kinds_tells_each_kind_of_descriptor(tmp_path):
    before = collector.fd_kinds(os.getpid())
    left, right = socket.socketpair()
    inet = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    read_end, write_end = os.pipe()
    handle = open(tmp_path / "plain", "w", encoding="utf-8")
    null = open(os.devnull, "rb")
    try:
        after = collector.fd_kinds(os.getpid())
    finally:
        for sock in (left, right, inet):
            sock.close()
        os.close(read_end)
        os.close(write_end)
        handle.close()
        null.close()
    delta = {kind: after[kind] - before[kind] for kind in collector.FD_KINDS}
    assert delta["unix"] == 2 and delta["inet"] == 1
    assert delta["pipe"] == 2 and delta["file"] == 1 and delta["device"] == 1


def test_fd_kinds_of_a_missing_pid_is_unknown():
    assert collector.fd_kinds(2**22 + 7) is None


def test_fd_snapshot_publishes_counts_only():
    snap = collector.collect_fds()
    assert set(snap["processes"][str(os.getpid())]) == set(collector.FD_KINDS)
    text = json.dumps(snap)
    assert "socket:[" not in text and "pipe:[" not in text and "/" not in text
