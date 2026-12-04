"""The kernel's refusals the audit log holds: AppArmor's DENIED records and seccomp's.

The security page is public, so only counts leave this module: how many of each kind,
AppArmor's by operation, and how long ago the last one was. Never a path, a comm, a pid
or a profile.

The log is read once and then from where the last read stopped. On PROD auditd rotates
at 8 MB, about every three hours, so a first read takes in the rotated logs still inside
the window too, and a rotation keeps what was counted: the old file's tail is finished in
``audit.log.1`` and the new file read from its start. ``covered_s`` says how far back
the counts actually reach.
"""

from __future__ import annotations

import os
import re
import threading
import time
from collections import Counter, deque

AUDIT_LOG = os.environ.get("KERNEL_AI_AUDIT_LOG", "/var/log/audit/audit.log")
WINDOW_S = 86400
REFRESH_S = 5.0
# a first read takes in at most this much of the current and the rotated logs together
READ_MAX = 48 << 20
ROTATED_MAX = 9
_RECORD = re.compile(rb"^type=(AVC|SECCOMP) msg=audit\((\d{9,11})\.\d+:\d+\): ")
_DENIED_OP = re.compile(rb'apparmor="DENIED" operation="([a-z_]{1,32})"')
_STAMP = re.compile(rb"msg=audit\((\d{9,11})\.")
_SECCOMP_CODE = re.compile(rb" code=0x([0-9a-f]{1,8})")
# SECCOMP_RET_ACTION_FULL values that refuse the call; LOG, TRACE, USER_NOTIF and ALLOW
# records are the filter reporting, not refusing
_SECCOMP_REFUSALS = {0x80000000, 0x00000000, 0x00030000, 0x00050000}
ROWS_MAX = 100000

_lock = threading.Lock()
_state = {"ino": None, "offset": 0, "since": None, "checked": 0.0, "reason": None, "rows": deque(maxlen=ROWS_MAX)}


def _reset(ino):
    _state.update(ino=ino, offset=0, since=None)
    _state["rows"].clear()


def _scan(chunk):
    rows = _state["rows"]
    for line in chunk.split(b"\n"):
        if _state["since"] is None:
            stamp = _STAMP.search(line)
            if stamp:
                _state["since"] = int(stamp.group(1))
        match = _RECORD.match(line)
        if not match:
            continue
        ts = int(match.group(2))
        if match.group(1) == b"SECCOMP":
            code = _SECCOMP_CODE.search(line)
            if code and (int(code.group(1), 16) & 0xFFFF0000) in _SECCOMP_REFUSALS:
                rows.append((ts, "seccomp", None))
            continue
        op = _DENIED_OP.search(line)
        if op:
            rows.append((ts, "apparmor", op.group(1).decode()))


def _read_from(path, start, size, mid_line=False):
    """Scan ``path`` from ``start`` to its last complete line; the offset after it."""
    with open(path, "rb") as handle:
        handle.seek(start)
        chunk = handle.read(max(0, size - start))
    end = chunk.rfind(b"\n")
    if end < 0:
        return start
    body = chunk[:end]
    if mid_line:
        body = body[body.find(b"\n") + 1:] if b"\n" in body else b""
    _scan(body)
    return start + end + 1


def _rotated(now, budget):
    """The rotated logs still inside the window that fit the budget, oldest first."""
    found = []
    for i in range(1, ROTATED_MAX + 1):
        try:
            stat = os.stat(f"{AUDIT_LOG}.{i}")
        except OSError:
            break
        if stat.st_mtime < now - WINDOW_S or stat.st_size > budget:
            break
        found.append((f"{AUDIT_LOG}.{i}", stat.st_size))
        budget -= stat.st_size
    return found[::-1]


def _refresh(now):
    try:
        stat = os.stat(AUDIT_LOG)
    except FileNotFoundError:
        _state["reason"] = "absent"
        return
    except OSError:
        _state["reason"] = "unreadable"
        return
    mid_line = False
    try:
        if _state["ino"] is None:
            start = max(0, stat.st_size - READ_MAX)
            mid_line = start > 0
            for path, size in _rotated(now, READ_MAX - (stat.st_size - start)):
                try:
                    _read_from(path, 0, size)
                except OSError:
                    continue
            _state.update(ino=stat.st_ino, offset=start)
        elif stat.st_ino != _state["ino"]:
            try:
                old = os.stat(f"{AUDIT_LOG}.1")
                if old.st_ino == _state["ino"]:
                    _read_from(f"{AUDIT_LOG}.1", _state["offset"], old.st_size)
            except OSError:
                pass
            _state.update(ino=stat.st_ino, offset=0)
        elif stat.st_size < _state["offset"]:
            _state["offset"] = 0
        _state["offset"] = _read_from(AUDIT_LOG, _state["offset"], stat.st_size, mid_line)
    except OSError:
        _state["reason"] = "unreadable"
        return
    _state["reason"] = None
    rows = _state["rows"]
    while rows and rows[0][0] < now - WINDOW_S:
        rows.popleft()


def get_audit_denials(now=None):
    now = time.time() if now is None else now
    with _lock:
        if now - _state["checked"] >= REFRESH_S:
            _state["checked"] = now
            _refresh(now)
        if _state["reason"]:
            return {"available": False, "reason": _state["reason"]}
        rows = [row for row in _state["rows"] if row[0] >= now - WINDOW_S]
        since = _state["since"]
    by_op = Counter(op for _, kind, op in rows if kind == "apparmor")
    return {
        "available": True,
        "window_s": WINDOW_S,
        "covered_s": int(min(WINDOW_S, max(0, now - since))) if since else 0,
        "apparmor_denied": sum(by_op.values()),
        "seccomp": sum(1 for _, kind, _ in rows if kind == "seccomp"),
        "by_operation": dict(by_op.most_common(8)),
        "last_age_s": int(max(0, now - rows[-1][0])) if rows else None,
        "capped": len(rows) >= ROWS_MAX,
    }
