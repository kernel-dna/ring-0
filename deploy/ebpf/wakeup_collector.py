#!/usr/bin/env python3
"""Root-only collector for who wakes whom.

Everything else this project shows is a *state*: a task is parked in a call, a
thread sits in a run queue, a lock has waiters. A wakeup is not a state. It is
an instant — one task makes another runnable and the fact is gone — and no file
under ``/proc`` remembers it. The only place the kernel offers it is the
``sched_wakeup`` tracepoint.

So this collector opens a tracing instance of its own, turns that one event on
for a fraction of a second, reads what landed in the buffer and turns it off
again. A private instance matters: the global tracer belongs to whoever is
debugging this machine, and nothing here may disturb it.

A line in the buffer reads::

    kauditd-22  [000] d.... 2741591.914654: sched_wakeup: comm=systemd-journal pid=128826 …

The task on the left is the waker, the ``comm=``/``pid=`` on the right is the
one being woken, and the third flag says which context the wakeup came from:
``h`` a hard interrupt, ``s`` a softirq, ``.`` ordinary task code. That is the
whole causal edge, and it is what this publishes.

The window is a sample and is reported as one. Between windows the machine goes
on waking tasks unobserved, and the collector itself, being a task that reads
files, appears as a waker of the things it touches.
"""

import atexit
import json
import os
import re
import signal
import sys
import time

TRACE_ROOT = os.environ.get("TRACE_ROOT", "/sys/kernel/tracing")
INSTANCE = os.environ.get("WAKEUP_INSTANCE", "kernel-ai-wakeups")
OUT_PATH = os.environ.get("WAKEUPS_OUT", "/run/kernel-ai/wakeups.json")
INTERVAL = float(os.environ.get("WAKEUPS_INTERVAL", "5"))
WINDOW_S = float(os.environ.get("WAKEUPS_WINDOW", "0.25"))
BUFFER_KB = int(os.environ.get("WAKEUPS_BUFFER_KB", "512"))
# The card of who-wakes-whom only draws a dozen rows, but a wait card asking
# "who was seen waking *this* thread" needs the edge even when it is not among
# the busiest. Two hundred pairs is still a small JSON file.
MAX_EDGES = int(os.environ.get("WAKEUPS_MAX_EDGES", "200"))

EVENTS = ("sched_wakeup", "sched_wakeup_new", "sched_switch", "sched_migrate_task")

# kauditd-22  [000] d.... 2741591.914654: sched_wakeup: comm=x pid=1 prio=120 target_cpu=000
# The waker's name can hold spaces ("rs:main Q:Reg"), so the pid is matched as
# the last "-<digits>" before the cpu field rather than by splitting on space.
LINE_RE = re.compile(
    r"^\s*(?P<waker>.+)-(?P<waker_tid>\d+)\s+\[(?P<cpu>\d+)\]\s+(?P<flags>\S+)\s+"
    r"(?P<ts>[\d.]+):\s+(?P<event>sched_wakeup(?:_new)?):\s+"
    r"comm=(?P<comm>.*?)\s+pid=(?P<tid>\d+)\s+prio=(?P<prio>\d+)"
    r"(?:\s+target_cpu=(?P<target_cpu>\d+))?"
)
SWITCH_RE = re.compile(
    r"^\s*.+-\d+\s+\[(?P<cpu>\d+)\]\s+\S+\s+(?P<ts>[\d.]+):\s+sched_switch:\s+"
    r".*?==>\s+next_comm=(?P<comm>.*?)\s+next_pid=(?P<tid>\d+)\s+next_prio=\d+"
)
MIGRATE_RE = re.compile(
    r"^\s*.+-\d+\s+\[\d+\]\s+\S+\s+[\d.]+:\s+sched_migrate_task:\s+"
    r"comm=(?P<comm>.*?)\s+pid=(?P<tid>\d+)\s+prio=\d+\s+"
    r"orig_cpu=(?P<origin>\d+)\s+dest_cpu=(?P<destination>\d+)"
)
LOST_RE = re.compile(r"LOST\s+(\d+)\s+EVENTS")


def _path(*parts):
    return os.path.join(TRACE_ROOT, "instances", INSTANCE, *parts)


def _write(path, value):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(value)


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def setup():
    """Make the instance and size its buffer. Nothing is enabled yet."""
    os.makedirs(_path(), exist_ok=True)
    try:
        _write(_path("buffer_size_kb"), str(BUFFER_KB))
    except OSError:
        pass  # a kernel that refuses the size still traces at its default


def teardown():
    """Leave the machine exactly as it was found."""
    for event in EVENTS:
        try:
            _write(_path("events", "sched", event, "enable"), "0")
        except OSError:
            pass
    try:
        os.rmdir(_path())
    except OSError:
        pass


def context_of(flags):
    """The third latency flag says where the wakeup came from."""
    marker = flags[2] if len(flags) > 2 else "."
    if marker in ("h", "H"):
        return "hardirq"
    if marker == "s":
        return "softirq"
    return "task"


def parse(text):
    """Fold a window of trace lines into edges from waker to woken."""
    edges = {}
    contexts = {"task": 0, "softirq": 0, "hardirq": 0}
    events = 0
    lost = 0
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        missing = LOST_RE.search(line)
        if missing:
            lost += int(missing.group(1))
            continue
        found = LINE_RE.match(line)
        if not found:
            continue
        events += 1
        where = context_of(found.group("flags"))
        contexts[where] += 1
        key = (int(found.group("waker_tid")), int(found.group("tid")))
        edge = edges.get(key)
        if edge is None:
            edge = edges[key] = {
                "waker_tid": key[0],
                "waker_comm": found.group("waker").strip(),
                "tid": key[1],
                "comm": found.group("comm"),
                "count": 0,
                "contexts": {},
                "new": False,
            }
        edge["count"] += 1
        edge["contexts"][where] = edge["contexts"].get(where, 0) + 1
        if found.group("event") == "sched_wakeup_new":
            edge["new"] = True
    return edges, contexts, events, lost


def _percentile(values, fraction):
    """Nearest-rank percentile; the sample is deliberately kept unsmoothed."""
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int(len(ordered) * fraction + 0.999999) - 1))
    return ordered[index]


def parse_execution_distance(text):
    """Measure the runnable leg from sched_wakeup to the next sched_switch.

    The event that will wake a sleeping task is unknowable in advance. Once a
    wakeup happens, however, the task is runnable; matching its wakeup timestamp
    to the switch that puts it on a CPU gives an observed wake-to-run distance.
    """
    pending = {}
    latencies = []
    by_task = {}
    migrations = 0

    for line in text.splitlines():
        wake = LINE_RE.match(line)
        if wake:
            pending[int(wake.group("tid"))] = {
                "ts": float(wake.group("ts")),
                "comm": wake.group("comm"),
                "target_cpu": int(wake.group("target_cpu")) if wake.group("target_cpu") else None,
            }
            continue

        migrated = MIGRATE_RE.match(line)
        if migrated:
            migrations += 1
            continue

        switched = SWITCH_RE.match(line)
        if not switched:
            continue
        tid = int(switched.group("tid"))
        wakeup = pending.pop(tid, None)
        if not wakeup:
            continue
        latency_us = round((float(switched.group("ts")) - wakeup["ts"]) * 1_000_000)
        if latency_us < 0:
            continue
        latencies.append(latency_us)
        row = by_task.setdefault(tid, {
            "tid": tid,
            "comm": wakeup["comm"],
            "samples": [],
            "target_cpu": wakeup["target_cpu"],
            "ran_cpu": int(switched.group("cpu")),
        })
        row["samples"].append(latency_us)
        row["ran_cpu"] = int(switched.group("cpu"))

    task_rows = []
    for row in by_task.values():
        samples = row.pop("samples")
        row.update({
            "count": len(samples),
            "median_us": _percentile(samples, 0.5),
            "max_us": max(samples),
        })
        task_rows.append(row)
    task_rows.sort(key=lambda row: (-row["max_us"], -row["count"]))

    return {
        "samples": len(latencies),
        "median_us": _percentile(latencies, 0.5),
        "p95_us": _percentile(latencies, 0.95),
        "max_us": max(latencies) if latencies else None,
        "migrations": migrations,
        "tasks": task_rows[:8],
    }


def _top(rows, limit=8):
    return sorted(rows.values(), key=lambda row: -row["count"])[:limit]


def _tgid(tid, cache):
    """Which process a thread id belongs to, and whether it is a kernel one."""
    if tid in cache:
        return cache[tid]
    status = _read(f"/proc/{tid}/status")
    pid = None
    for line in status.splitlines():
        if line.startswith("Tgid:"):
            pid = int(line.split()[1])
            break
    kernel = not _read(f"/proc/{tid}/cmdline") if pid else None
    cache[tid] = (pid, kernel)
    return cache[tid]


def sample():
    """One window: turn the event on, wait, turn it off, read what landed."""
    for event in EVENTS:
        _write(_path("events", "sched", event, "enable"), "1")
    started = time.time()
    time.sleep(WINDOW_S)
    for event in EVENTS:
        _write(_path("events", "sched", event, "enable"), "0")
    window = time.time() - started

    text = _read(_path("trace"))
    try:
        _write(_path("trace"), "")
    except OSError:
        pass

    edges, contexts, events, lost = parse(text)
    execution_distance = parse_execution_distance(text)

    # Rolled up over every edge, not just the ones that survive the cap below:
    # a total taken from a truncated list would quietly understate whoever has
    # many small edges rather than a few large ones.
    wakers, wakees = {}, {}
    for edge in edges.values():
        side = wakers.setdefault(edge["waker_tid"], {"tid": edge["waker_tid"],
                                                     "comm": edge["waker_comm"],
                                                     "count": 0, "partners": 0})
        side["count"] += edge["count"]
        side["partners"] += 1
        side = wakees.setdefault(edge["tid"], {"tid": edge["tid"], "comm": edge["comm"],
                                               "count": 0, "partners": 0})
        side["count"] += edge["count"]
        side["partners"] += 1
    cache = {}
    rows = sorted(edges.values(), key=lambda e: -e["count"])[:MAX_EDGES]
    for row in rows:
        pid, kernel = _tgid(row["tid"], cache)
        row["pid"] = pid
        row["kernel"] = kernel
        waker_pid, waker_kernel = _tgid(row["waker_tid"], cache)
        row["waker_pid"] = waker_pid
        row["waker_kernel"] = waker_kernel

    return {
        "ts": time.time(),
        "window_s": round(window, 3),
        "events": events,
        "lost": lost,
        "distinct_edges": len(edges),
        "contexts": contexts,
        "edges": rows,
        "wakers": _top(wakers),
        "wakees": _top(wakees),
        "execution_distance": execution_distance,
        # The collector wakes what it reads, so it must be nameable as itself.
        "observer_tid": os.getpid(),
    }


def write_json(path, payload):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp, path)
    os.chmod(path, 0o644)


def main():
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    if not os.path.isdir(TRACE_ROOT):
        sys.stderr.write(f"no tracefs at {TRACE_ROOT}\n")
        return 1

    setup()
    atexit.register(teardown)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))

    while True:
        try:
            write_json(OUT_PATH, sample())
        except Exception as exc:  # noqa: BLE001 - keep the collector alive
            sys.stderr.write(f"wakeup collector error: {exc}\n")
            time.sleep(1)
        time.sleep(max(0.0, INTERVAL - WINDOW_S))


if __name__ == "__main__":
    sys.exit(main() or 0)
