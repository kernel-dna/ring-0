"""A process's behavioural fingerprint, as the security names broker works it out
(Stage8.fingerprints in deploy/ebpf/sensor_broker.py): how alike the steps between its last
calls are to its unit's steps in training, the share of them its unit never took there, the
units they are most alike to, its window's
Stage 8 score, its unit's drift from training and its steps by call name. Whatever the file
holds, only those leave this module, each checked."""

from __future__ import annotations

import json
import os
import re
import time

FINGERPRINTS = os.environ.get(
    "KERNEL_SECURITY_FINGERPRINTS", "/run/kernel-ai/security-fingerprints.json"
)
# the broker writes every five seconds
MAX_AGE_S = 30
_SYSCALL_NAME = re.compile(r"[a-z0-9_]{1,32}")
_UNIT_NAME = re.compile(r"[A-Za-z0-9_.@:-]{1,64}")
_JUDGE_TEXT = re.compile(r"[A-Za-z0-9 ,.:=_-]{1,120}")
_SESSION = "user.slice"
_NEAREST_MAX = 3
_STEPS_MAX = 8
_WINDOW_MAX = 1024
# a window's score is a mean -ln p, and p is never under 1e-12
_SCORE_MAX = 28.0
_cache = {"mtime": None, "payload": None}


def _share(value):
    return float(value) if type(value) in (int, float) and 0.0 <= value <= 1.0 else None


def _unit(value):
    return value if isinstance(value, str) and _UNIT_NAME.fullmatch(value) else None


def _read():
    try:
        stat = os.stat(FINGERPRINTS)
    except OSError:
        return None, "no-broker"
    age = time.time() - stat.st_mtime
    if age > MAX_AGE_S:
        return None, "stale"
    if _cache["mtime"] != stat.st_mtime:
        try:
            with open(FINGERPRINTS, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError):
            return None, "invalid"
        if not isinstance(payload, dict) or not isinstance(payload.get("processes"), dict):
            return None, "invalid"
        _cache.update(mtime=stat.st_mtime, payload=payload)
    return _cache["payload"], None


def get_fingerprint(pid):
    pid = int(pid)
    payload, reason = _read()
    if payload is None:
        return {"available": False, "pid": pid, "reason": reason}
    out = {"available": False, "pid": pid}
    model = payload.get("model")
    if isinstance(model, str) and _JUDGE_TEXT.fullmatch(model):
        out["model"] = model
    window = payload.get("window")
    if type(window) is int and 2 <= window <= _WINDOW_MAX:
        out["window"] = window
    threshold = payload.get("threshold")
    if type(threshold) in (int, float) and 0 < threshold < _SCORE_MAX:
        out["threshold"] = float(threshold)
    entry = payload["processes"].get(str(pid))
    if not isinstance(entry, dict) or not _unit(entry.get("unit")):
        return {**out, "reason": "no-calls"}
    unit = entry["unit"]
    if unit == _SESSION:
        return {**out, "unit": unit, "reason": "session"}
    out.update(available=True, unit=unit)
    calls = entry.get("calls")
    if type(calls) is int and 2 <= calls <= _WINDOW_MAX:
        out["calls"] = calls
    score = entry.get("score")
    out["score"] = float(score) if type(score) in (int, float) and 0.0 <= score <= _SCORE_MAX else None
    out["similarity"] = _share(entry.get("similarity"))
    out["unseen"] = _share(entry.get("unseen"))
    out["nearest"] = [
        {"unit": u, "similarity": s}
        for u, s in (
            (_unit(row[0]), _share(row[1]))
            for row in (entry.get("nearest") or [])[:_NEAREST_MAX]
            if isinstance(row, list) and len(row) == 2
        )
        if u and s is not None
    ]
    out["steps"] = [
        {"from": a, "to": b, "process": p, "unit": q}
        for a, b, p, q in (
            (row[0], row[1], _share(row[2]), _share(row[3]))
            for row in (entry.get("steps") or [])[:_STEPS_MAX]
            if isinstance(row, list) and len(row) == 4
        )
        if isinstance(a, str) and isinstance(b, str) and _SYSCALL_NAME.fullmatch(a)
        and _SYSCALL_NAME.fullmatch(b) and p is not None and q is not None
    ]
    drift = (payload.get("units") or {}).get(unit) if isinstance(payload.get("units"), dict) else None
    out["drift"] = _share(drift.get("drift")) if isinstance(drift, dict) else None
    return out
