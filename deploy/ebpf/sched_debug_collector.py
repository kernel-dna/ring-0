#!/usr/bin/env python3
"""Root-only collector for kernel-exact EEVDF fields.

The scheduler's eligibility (E/N), per-task virtual deadline and each runqueue's
``avg_vruntime`` (V) live only in ``/sys/kernel/debug/sched/debug``, which is
root-readable debugfs. The kernel-ai web app runs unprivileged, so this tiny
service parses that file every ``SCHED_DEBUG_INTERVAL`` seconds and writes a
compact JSON snapshot the app can read to fill in lag/eligibility for the
SCHEDULER visualisation.

It is strictly read-only: it never writes to the kernel or perturbs scheduling.
"""

import json
import os
import re
import sys
import time

DEBUG_PATH = os.environ.get("SCHED_DEBUG_PATH", "/sys/kernel/debug/sched/debug")
OUT_PATH = os.environ.get("SCHED_DEBUG_OUT", "/run/kernel-ai/sched_debug.json")
INTERVAL = float(os.environ.get("SCHED_DEBUG_INTERVAL", "1.5"))

# A row of the per-CPU task table (EEVDF, kernel 6.6+). print_task() writes two
# leading characters — ">R" when the task is the one on the CPU, else a space
# and the state letter — then the name in a fixed 15-wide field, then:
#
#   pid  vruntime  E/N  deadline  slice  sum-exec  switches  prio  …  <cgroup>
#
# Both leading edges are taken by position rather than by token, and each for a
# reason this machine demonstrates. Reading the first two characters as one
# non-space token swallows the "R" of ">R" and drops the row that matters most,
# the task actually on the CPU. Reading the name as a token loses every thread
# whose name contains a space — rsyslog's "rs:main Q:Reg" is one of them. The
# field is fixed-width because TASK_COMM_LEN caps a name at 15 characters, so
# slicing it is exact.
COMM_AT = 2
COMM_WIDTH = 15
LEGACY_COMM_AT = 3
EEVDF_ROW_TAIL_RE = re.compile(
    r"^\s*(\d+)\s+(-?[\d.]+)\s+([EN])\s+(-?[\d.]+)\s+(-?[\d.]+)"
    r"\s+(-?[\d.]+)\s+(-?\d+)\s+(\d+)"
)
LEGACY_ROW_TAIL_RE = re.compile(
    r"^\s*(\d+)\s+(-?[\d.]+)\s+(-?\d+)\s+(\d+)"
    r"\s+(-?[\d.]+)\s+(-?[\d.]+)\s+(-?[\d.]+)"
)
CPU_RE = re.compile(r"^cpu#(\d+)")
CFS_RQ_RE = re.compile(r"^cfs_rq\[\d+\]:(\S+)")
AVG_VRT_RE = re.compile(r"^\s*\.avg_vruntime\s*:\s*(-?[\d.]+)")
NR_RUNNING_RE = re.compile(r"^\s*\.nr_running\s*:\s*(\d+)")


def _avg_vruntime_by_cgroup(lines):
    """Each cfs_rq's avg_vruntime (V), the clock lag is measured against.

    On a single-CPU host the mapping is unambiguous; on SMP the last cfs_rq
    seen for a cgroup wins, which is best-effort but never invented.
    """
    out = {}
    cur = None
    for line in lines:
        m = CFS_RQ_RE.match(line)
        if m:
            cur = m.group(1)
            continue
        if cur is not None:
            a = AVG_VRT_RE.match(line)
            if a:
                out[cur] = float(a.group(1))
                cur = None
    return out


def parse_row(line):
    """One task row -> its fields, or None when the line is not a task row."""
    head = COMM_AT + COMM_WIDTH
    if len(line) <= head or line[0] not in " >":
        return None
    eevdf_common = {
        "comm": line[COMM_AT:head].strip(),
        "state": line[1],
        "current": line[0] == ">",
    }
    eevdf = EEVDF_ROW_TAIL_RE.match(line[head:])
    if eevdf:
        tid, vrt, elig, deadline, slice_ms, sum_exec, switches, prio = eevdf.groups()
        return {
            **eevdf_common,
            "tid": tid,
            "vruntime_v": round(float(vrt), 3),
            "eligible": elig == "E",
            "deadline_v": round(float(deadline), 3),
            "slice_ms": round(float(slice_ms), 3),
            "sum_exec_ms": round(float(sum_exec), 3),
            "switches": int(switches),
            "prio": int(prio),
        }
    legacy_head = LEGACY_COMM_AT + COMM_WIDTH
    legacy = LEGACY_ROW_TAIL_RE.match(line[legacy_head:])
    if not legacy:
        return None
    tid, tree_key, switches, prio, _wait, sum_exec, _sleep = legacy.groups()
    return {
        "comm": line[LEGACY_COMM_AT:legacy_head].strip(),
        "state": line[1],
        "current": line[0] == ">",
        "tid": tid,
        "vruntime_v": round(float(tree_key), 3),
        "sum_exec_ms": round(float(sum_exec), 3),
        "switches": int(switches),
        "prio": int(prio),
    }


def parse(text):
    lines = text.splitlines()
    avg_by_cgroup = _avg_vruntime_by_cgroup(lines)

    tasks = {}
    cpus = {}
    cpu = None
    in_table = False
    header_skipped = 0

    for line in lines:
        m_cpu = CPU_RE.match(line)
        if m_cpu:
            cpu = m_cpu.group(1)
            # The runqueue's own nr_running is printed right below the cpu
            # banner, before any cfs_rq block redefines the field.
            cpus.setdefault(cpu, {"nr_running": None, "current_tid": None})
            in_table = False
            continue
        if cpu is not None and cpus[cpu]["nr_running"] is None:
            m_nr = NR_RUNNING_RE.match(line)
            if m_nr:
                cpus[cpu]["nr_running"] = int(m_nr.group(1))

        if line.startswith("runnable tasks:"):
            in_table = True
            header_skipped = 0
            continue
        if not in_table:
            continue
        if header_skipped < 2:
            header_skipped += 1
            continue
        if not line.strip():
            in_table = False
            continue
        row = parse_row(line)
        if row is None:
            continue
        tid = row.pop("tid")
        if row["current"]:
            if cpu is not None:
                cpus[cpu]["current_tid"] = int(tid)
        else:
            # Only the one task on the CPU carries the flag; 200 explicit
            # "false" entries would be most of the snapshot.
            del row["current"]
        fields = line.split()
        cgroup = fields[-1] if fields else "/"
        row["cgroup"] = cgroup
        if cpu is not None:
            row["cpu"] = int(cpu)
        V = avg_by_cgroup.get(cgroup)
        if V is not None:
            row["avg_vruntime"] = round(V, 3)
            row["vlag_ms"] = round(V - row["vruntime_v"], 3)
        tasks[tid] = row
    return tasks, cpus


def _reader_tid():
    """This thread's id, which is what the task table lists — not the pid."""
    try:
        return os.readlink("/proc/thread-self").split("/")[-1]
    except OSError:
        return str(os.getpid())


def write_snapshot(tasks, cpus):
    tmp = OUT_PATH + ".tmp"
    # Reading this file is itself work, so the task holding the CPU at the
    # instant of the snapshot is nearly always this collector. Naming it lets
    # the queue say so instead of presenting the observer as the machine's load.
    payload = {"ts": time.time(), "tasks": tasks, "count": len(tasks),
               "cpus": cpus, "reader_tid": _reader_tid()}
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp, OUT_PATH)
    os.chmod(OUT_PATH, 0o644)


def main():
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    while True:
        try:
            with open(DEBUG_PATH, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
            write_snapshot(*parse(text))
        except FileNotFoundError:
            sys.stderr.write(f"sched_debug not found at {DEBUG_PATH}\n")
        except PermissionError:
            sys.stderr.write("permission denied reading sched_debug (need root)\n")
        except Exception as exc:  # noqa: BLE001 - keep the collector alive
            sys.stderr.write(f"sched_debug collector error: {exc}\n")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
