"""Process Metro: the life of a process as a line of stations, with who stands at each now.

``/proc`` gives the fork counter, every task's state, who runs, who is a zombie and whose
child it is. The collectors' snapshots give what each sleeping thread waits in (tasks.json)
and how often threads are woken (wakeups.json). The life journal gives how the last processes
travelled: clone or vfork, exec or not, and how they ended.
"""

from __future__ import annotations

import json
import os
import threading
import time

from . import process_life

PROC = "/proc"
TASKS_SNAPSHOT = os.environ.get("TASKS_OUT", "/run/kernel-ai/tasks.json")
WAKEUPS_SNAPSHOT = os.environ.get("WAKEUPS_OUT", "/run/kernel-ai/wakeups.json")
SNAPSHOT_MAX_AGE_S = 15.0
USER_HZ = 100
PF_KTHREAD = 0x00200000
ROSTER_MAX = 6
NEWBORN_S = 60
JOURNEYS = 12
HOUR_S = 3600

# what a sleeping thread waits for, by the call it sleeps in
WAIT_KINDS = (
    ("futex", "a lock or a condition", ("futex", "futex_waitv")),
    ("poll", "a list of descriptors", ("poll", "ppoll", "select", "pselect6")),
    ("epoll", "a set of descriptors", ("epoll_wait", "epoll_pwait", "epoll_pwait2")),
    ("timer", "a timer", ("nanosleep", "clock_nanosleep")),
    ("read", "data on one descriptor",
     ("read", "readv", "pread64", "recvfrom", "recvmsg", "recvmmsg", "accept", "accept4")),
    ("child", "a child to exit", ("wait4", "waitid")),
    ("signal", "a signal", ("rt_sigsuspend", "rt_sigtimedwait", "pause")),
)
_KIND_OF = {call: kind for kind, _, calls in WAIT_KINDS for call in calls}


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _snapshot(path, now):
    try:
        if now - os.path.getmtime(path) > SNAPSHOT_MAX_AGE_S:
            return None
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def parse_stat_line(text):
    """(comm, state, ppid, flags, start ticks) of a /proc/<pid>/stat line, or None."""
    left, right = text.find("("), text.rfind(")")
    if left < 0 or right < left:
        return None
    rest = text[right + 2:].split()
    try:
        return text[left + 1:right], rest[0], int(rest[1]), int(rest[6]), int(rest[19])
    except (IndexError, ValueError):
        return None


def proc_counters(text):
    """The fork counter and the run/blocked gauges of /proc/stat."""
    out = {}
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        if key in ("processes", "procs_running", "procs_blocked"):
            try:
                out[key] = int(value)
            except ValueError:
                pass
    return out


def walk_tasks(uptime_s, self_pid=None, self_tid=None):
    """Every task's state, and the few worth naming at the stations."""
    states, leaders = {}, {}
    running, blocked, stopped = [], [], []
    processes = threads = kernel = 0
    try:
        pids = [int(name) for name in os.listdir(PROC) if name.isdigit()]
    except OSError:
        pids = []
    for pid in pids:
        lead = parse_stat_line(_read(f"{PROC}/{pid}/stat"))
        if lead is None:
            continue
        comm, state, ppid, flags, start = lead
        is_kernel = bool(flags & PF_KTHREAD)
        leaders[pid] = {"comm": comm, "state": state, "ppid": ppid, "start": start, "kernel": is_kernel}
        if is_kernel:
            kernel += 1
        else:
            processes += 1
        try:
            tids = [int(name) for name in os.listdir(f"{PROC}/{pid}/task") if name.isdigit()]
        except OSError:
            tids = [pid]
        for tid in tids:
            task = lead if tid == pid else parse_stat_line(_read(f"{PROC}/{pid}/task/{tid}/stat"))
            if task is None:
                continue
            if tid != pid:
                threads += 1
            t_comm, t_state = task[0], task[1]
            states[t_state] = states.get(t_state, 0) + 1
            row = {"pid": pid, "tid": tid, "comm": t_comm}
            if t_state == "R":
                if pid == self_pid and tid == self_tid:
                    row["self"] = True
                running.append(row)
            elif t_state == "D":
                blocked.append(row)
            elif t_state in ("T", "t"):
                stopped.append(row)
    zombies = []
    for pid, lead in leaders.items():
        if lead["state"] == "Z":
            parent = leaders.get(lead["ppid"]) or {}
            zombies.append({"pid": pid, "comm": lead["comm"], "ppid": lead["ppid"],
                            "parent": parent.get("comm"),
                            "age_s": round(max(0.0, uptime_s - lead["start"] / USER_HZ), 1)})
    newborn = sorted(
        ({"pid": pid, "comm": lead["comm"], "ppid": lead["ppid"],
          "parent": (leaders.get(lead["ppid"]) or {}).get("comm"),
          "age_s": round(max(0.0, uptime_s - lead["start"] / USER_HZ), 1)}
         for pid, lead in leaders.items() if not lead["kernel"]),
        key=lambda row: row["age_s"])
    running.sort(key=lambda row: not row.get("self"))
    return {
        "states": states,
        "processes": processes,
        "threads": threads,
        "kernel": kernel,
        "init_children": sum(1 for lead in leaders.values() if lead["ppid"] == 1 and not lead["kernel"]),
        "running": running[:ROSTER_MAX],
        "blocked": blocked[:ROSTER_MAX],
        "stopped": stopped[:ROSTER_MAX],
        "zombies": sorted(zombies, key=lambda row: -row["age_s"])[:ROSTER_MAX],
        "newborn": [row for row in newborn if row["age_s"] <= NEWBORN_S][:ROSTER_MAX],
    }


def wait_kinds(snapshot):
    """Sleeping threads counted by what they wait for, from the tasks collector."""
    tasks = (snapshot or {}).get("tasks")
    if not isinstance(tasks, dict):
        return {"available": False}
    counts = {kind: 0 for kind, _, _ in WAIT_KINDS}
    other = 0
    for task in tasks.values():
        kind = _KIND_OF.get((task or {}).get("name"))
        if kind:
            counts[kind] += 1
        else:
            other += 1
    return {
        "available": True,
        "total": len(tasks),
        "kinds": [{"kind": kind, "means": means, "count": counts[kind]} for kind, means, _ in WAIT_KINDS],
        "other": other,
    }


def wakeup_rate(snapshot):
    """Wakeups per second over the collector's last window, split by who did the waking."""
    try:
        window = float(snapshot["window_s"])
        events = int(snapshot["events"])
    except (TypeError, KeyError, ValueError):
        return {"available": False}
    if window <= 0:
        return {"available": False}
    contexts = snapshot.get("contexts") if isinstance(snapshot.get("contexts"), dict) else {}
    return {
        "available": True,
        "per_s": round(events / window),
        "by": {key: int(contexts.get(key) or 0) for key in ("task", "softirq", "hardirq")},
    }


def _journey(life):
    born, ended = life.get("born"), life.get("ended")
    return {
        "name": life.get("name"),
        "pid": life.get("pid"),
        "unit": life.get("unit"),
        "via": life.get("via"),
        "execs": life.get("execs") or 0,
        "born": born,
        "ended": ended,
        "lived_s": round(ended - born, 3) if born and ended else None,
        "end": {k: v for k, v in (life.get("end") or {}).items() if k != "of"},
    }


def journal(now):
    """The last journeys and the last hour of endings, from the life journal."""
    try:
        lives = process_life.ended_since(now - HOUR_S, now=now)
    except (OSError, ValueError):
        return {"available": False}
    hour = {"ended": len(lives), "clone": 0, "vfork": 0, "exec": 0,
            "code0": 0, "code": 0, "signal": 0, "asked": 0}
    for life in lives:
        via = life.get("via") or ""
        if via.startswith("clone"):
            hour["clone"] += 1
        elif via == "vfork":
            hour["vfork"] += 1
        if life.get("execs"):
            hour["exec"] += 1
        end = life.get("end") or {}
        if "signal" in end:
            hour["signal"] += 1
        elif end.get("code") == 0:
            hour["code0"] += 1
        elif "code" in end:
            hour["code"] += 1
        if "on" in end:
            hour["asked"] += 1
    return {"available": True, "hour": hour, "journeys": [_journey(life) for life in lives[:JOURNEYS]]}


def describe(now=None):
    now = time.time() if now is None else now
    counters = proc_counters(_read(f"{PROC}/stat"))
    try:
        uptime_s = float(_read(f"{PROC}/uptime").split()[0])
    except (IndexError, ValueError):
        uptime_s = 0.0
    tasks = walk_tasks(uptime_s, os.getpid(), threading.get_native_id())

    def _int(path):
        try:
            return int(_read(path).strip())
        except ValueError:
            return None

    return {
        "now": round(now, 3),
        "uptime_s": round(uptime_s, 1),
        "cpus": os.cpu_count(),
        "forks": counters.get("processes"),
        "procs_running": counters.get("procs_running"),
        "procs_blocked": counters.get("procs_blocked"),
        "pid_max": _int(f"{PROC}/sys/kernel/pid_max"),
        "last_pid": _int(f"{PROC}/sys/kernel/ns_last_pid"),
        **tasks,
        "waits": wait_kinds(_snapshot(TASKS_SNAPSHOT, now)),
        "wakeups": wakeup_rate(_snapshot(WAKEUPS_SNAPSHOT, now)),
        "journal": journal(now),
    }
