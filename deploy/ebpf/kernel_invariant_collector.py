#!/usr/bin/env python3
"""Phase 1: kernel invariant recon collector (read-only, proc-based).

Watches for *new child processes* whose parent is a web stack component
(nginx / gunicorn / python workers). Emits ECS-style JSON lines for baseline
recon — no blocking, no alerts, no app changes.

Uses /proc scanning instead of eBPF on hosts where BTF/task_struct tracing
is unavailable (common on 2 GB AWS instances). Overhead: ~10 MB RAM,
negligible CPU. eBPF upgrade path: Phase 1b when BTF is enabled.

Requires: root (read all /proc), no extra packages.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from datetime import datetime, timezone

LOG_PATH = os.environ.get("KERNEL_EBPF_LOG", "/opt/ring0/kernel-ai/logs/ebpf-events.jsonl")
POLL_S = float(os.environ.get("KERNEL_EBPF_POLL", "2.0"))
HEARTBEAT_S = float(os.environ.get("KERNEL_EBPF_HEARTBEAT", "300"))
MAX_LOG_BYTES = int(os.environ.get("KERNEL_EBPF_MAX_LOG_MB", "10")) * 1024 * 1024
DATASET = "kernel_ai.ebpf"
HOST = os.environ.get("HOSTNAME") or os.uname().nodename

WEB_PARENT_COMMS = frozenset({"nginx", "gunicorn", "python", "python3"})

SUSPICIOUS_CHILD = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "csh",
    "curl", "wget", "nc", "ncat", "netcat",
    "perl", "ruby", "php", "lua",
    "nmap", "socat", "telnet",
})

SUSPICIOUS_PATH_MARKERS = (
    "/bin/sh", "/bin/bash", "/bin/dash",
    "cmd.exe", "powershell",
)

_stop = False


def _handle_stop(_signum, _frame):
    global _stop
    _stop = True


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


def _ensure_log_dir():
    d = os.path.dirname(LOG_PATH)
    if d:
        os.makedirs(d, exist_ok=True)


def _rotate_if_needed():
    try:
        if os.path.getsize(LOG_PATH) > MAX_LOG_BYTES:
            rotated = LOG_PATH + ".1"
            if os.path.exists(rotated):
                os.remove(rotated)
            os.rename(LOG_PATH, rotated)
    except OSError:
        pass


def _append_event(doc: dict):
    _ensure_log_dir()
    _rotate_if_needed()
    line = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def _read_comm(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _read_ppid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("PPid:"):
                    return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def _read_exe(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def _list_pids():
    try:
        return [int(name) for name in os.listdir("/proc") if name.isdigit()]
    except OSError:
        return []


def _is_web_parent(comm: str) -> bool:
    if comm in WEB_PARENT_COMMS:
        return True
    return comm.startswith("gunicorn")


def _is_suspicious(child_comm: str, filename: str) -> bool:
    if child_comm in SUSPICIOUS_CHILD:
        return True
    low = filename.lower()
    return any(m in low for m in SUSPICIOUS_PATH_MARKERS)


def _ecs_event(pid: int, ppid: int, parent: str, child: str, filename: str) -> dict:
    suspicious = _is_suspicious(child, filename)
    return {
        "@timestamp": _utc_now(),
        "event": {
            "dataset": DATASET,
            "kind": "event",
            "category": ["process"],
            "type": ["start"],
            "action": "web_stack_child_exec",
            "outcome": "unknown",
        },
        "host": {"name": HOST},
        "process": {
            "pid": pid,
            "name": child or None,
            "executable": filename or None,
            "parent": {"pid": ppid, "name": parent or None},
        },
        "labels": {
            "phase": "2-detect",
            "collector": "proc",
            "suspicious": suspicious,
        },
        "message": f"{parent}[{ppid}] child {child} pid={pid} ({filename})",
    }


def _heartbeat(events_seen: int, web_parents: int):
    _append_event({
        "@timestamp": _utc_now(),
        "event": {
            "dataset": DATASET,
            "kind": "metric",
            "category": ["host"],
            "type": ["info"],
            "action": "collector_heartbeat",
        },
        "host": {"name": HOST},
        "labels": {"phase": "2-detect", "collector": "proc"},
        "kernel_ai": {
            "ebpf_collector": {
                "events_total": events_seen,
                "web_parents": web_parents,
                "mode": "read-only-proc",
            },
        },
        "message": f"kernel invariant collector alive, exec_events={events_seen}",
    })


def _scan_once(seen: set[int], events_seen: int, *, emit: bool = True) -> tuple[set[int], int]:
    """Return updated seen-set and events_seen counter."""
    web_pids: dict[int, str] = {}
    for pid in _list_pids():
        comm = _read_comm(pid)
        if _is_web_parent(comm):
            web_pids[pid] = comm

    current_children: set[int] = set()
    for pid in _list_pids():
        ppid = _read_ppid(pid)
        if ppid is None or ppid not in web_pids:
            continue
        current_children.add(pid)
        if pid in seen:
            continue
        if emit:
            child = _read_comm(pid)
            parent = web_pids[ppid]
            filename = _read_exe(pid)
            doc = _ecs_event(pid, ppid, parent, child, filename)
            _append_event(doc)
            events_seen += 1
            if doc["labels"]["suspicious"]:
                sys.stderr.write(doc["message"] + "\n")

    # Drop exited children from seen so re-spawn is detected.
    seen.intersection_update(current_children)
    seen.update(current_children)
    return seen, events_seen


def main():
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    sys.stderr.write(
        f"kernel invariant collector: proc mode (log={LOG_PATH}, poll={POLL_S}s)\n"
    )
    seen: set[int] = set()
    events_seen = 0
    last_hb = time.monotonic()

    # Seed baseline — do not log children that already exist at startup.
    seen, _ = _scan_once(seen, 0, emit=False)
    _heartbeat(0, 0)
    sys.stderr.write(f"kernel invariant collector: running, seeded {len(seen)} existing children\n")

    while not _stop:
        time.sleep(POLL_S)
        seen, events_seen = _scan_once(seen, events_seen)
        if time.monotonic() - last_hb >= HEARTBEAT_S:
            web_n = sum(1 for pid in _list_pids() if _is_web_parent(_read_comm(pid)))
            _heartbeat(events_seen, web_n)
            last_hb = time.monotonic()

    _heartbeat(events_seen, 0)
    sys.stderr.write("kernel invariant collector: stopped\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.stderr.write(f"kernel invariant collector fatal: {exc!r}\n")
        sys.exit(1)
