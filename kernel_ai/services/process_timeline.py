"""Process timeline data service: a process's life as the eBPF sensor saw it.

The events are the marks of the process's life in the names broker's journal
(kernel_ai/services/process_life.py), at the kernel's own timestamps.
"""

from __future__ import annotations

from datetime import datetime

import psutil

from kernel_ai.services import process_life

# the journal's marks under the event types this endpoint has always used
_TYPES = {
    "exec": "exec", "fork": "fork", "reach": "connect", "accept": "accept", "listen": "listen",
    "uid": "credentials", "gid": "credentials", "unlink": "unlink", "rename": "rename",
    "call": "syscall", "denied": "denied", "mutation": "mutation",
}


def _clamp_window_s(window_s: int | float | None) -> int:
    try:
        value = int(window_s or 30)
    except (TypeError, ValueError):
        value = 30
    return max(5, min(120, value))


def _mark_name(mark: dict) -> str:
    kind = mark.get("k")
    if kind in ("reach", "accept", "listen"):
        return f"{kind} {mark.get('to') or '?'}"
    if kind in ("uid", "gid"):
        return f"{kind} {mark.get('name') or mark.get('to')}"
    if kind == "fork":
        return "child"
    return str(mark.get("name") or kind)


def _end_name(end: dict) -> str:
    if end.get("unseen"):
        return "ended unseen"
    if end.get("signal"):
        return f"killed by signal {end['signal']}" + (" (OOM)" if end.get("oom") else "")
    return f"exit {end.get('code', 0)}"


def get_proc_timeline_data(pid, window_s: int = 30):
    """The marks of the life the pid runs now, or of the last one it ended, from its birth.
    ``window_s`` is accepted for old clients; a life is shown whole."""
    if not pid:
        raise ValueError("PID parameter required")
    try:
        found = process_life.life(pid=pid)
    except ProcessLookupError as e:
        raise ProcessLookupError(f"Process {pid} not found") from e
    life = found["life"]
    now = found["now"]
    end = life.get("end") or None
    marks = [(float(mark["t"]), _TYPES.get(mark.get("k"), str(mark.get("k"))), _mark_name(mark))
             for mark in life.get("marks") or [] if isinstance(mark.get("t"), (int, float))]
    start = life.get("born") if life.get("born_seen") else None
    if start is None:
        start = min([t for t, _, _ in marks] + [float(life.get("seen_from") or now)])
    events = ([(float(start), "fork", "born")] if life.get("born_seen") else []) + marks
    if end:
        events.append((float(end["t"]), "exit", _end_name(end)))
    timeline = [
        {"type": kind, "name": name, "pid": int(pid),
         "timestamp": datetime.fromtimestamp(at).isoformat(), "relative_s": round(at - float(start), 3)}
        for at, kind, name in events
    ]
    last = float(end["t"]) if end else now
    return {
        "timeline": timeline,
        "pid": int(pid),
        "name": life.get("name") or "unknown",
        "key": life.get("key"),
        "alive": found["alive"],
        "timestamp": datetime.now().isoformat(),
        "window_s": round(max(0.0, last - float(start)), 3),
        "timeline_time_basis": "Kernel timestamps of the process's life from the eBPF sensor: birth, exec, "
                               "credentials, peers by class, refusals, Stage 8 mutations and death. A process "
                               "running before the journal began is shown from when it was first seen.",
    }


def get_proc_timeline_branches_data(limit: int = 6, events: int = 10, window_s: int = 30):
    """Build process-branch timeline payload for multi-branch visualization."""
    limit = max(1, min(12, int(limit)))
    events = max(3, min(24, int(events)))
    window_s = _clamp_window_s(window_s)

    candidates = []
    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info"]):
        try:
            pid = int(proc.info.get("pid") or 0)
            if pid <= 1:
                continue
            name = str(proc.info.get("name") or "").strip()
            if not name:
                continue
            cpu = float(proc.info.get("cpu_percent") or 0.0)
            mem_info = proc.info.get("memory_info")
            mem_mb = float(getattr(mem_info, "rss", 0) or 0) / (1024 * 1024)
            score = cpu * 2.0 + (mem_mb / 256.0)
            candidates.append(
                {
                    "pid": pid,
                    "name": name,
                    "cpu_percent": round(cpu, 2),
                    "memory_mb": round(mem_mb, 1),
                    "score": score,
                }
            )
        except (psutil.Error, OSError, TypeError, ValueError):
            continue

    candidates.sort(key=lambda row: row.get("score", 0.0), reverse=True)
    branches = []
    for candidate in candidates[: max(limit * 4, limit)]:
        if len(branches) >= limit:
            break
        pid = int(candidate["pid"])
        try:
            timeline_data = get_proc_timeline_data(pid, window_s=window_s)
        except (ProcessLookupError, ValueError, psutil.Error, OSError):
            continue
        timeline = list(timeline_data.get("timeline") or [])[:events]
        if not timeline:
            continue
        branches.append(
            {
                "pid": pid,
                "name": str(timeline_data.get("name") or candidate["name"]),
                "cpu_percent": float(candidate.get("cpu_percent") or 0.0),
                "memory_mb": float(candidate.get("memory_mb") or 0.0),
                "timeline": timeline,
                "event_count": len(timeline),
            }
        )

    return {
        "branches": branches,
        "timestamp": datetime.now().isoformat(),
        "meta": {
            "limit": limit,
            "events_per_branch": events,
            "window_s": window_s,
            "branch_count": len(branches),
            "mode": "multi-branch-v1",
        },
    }
