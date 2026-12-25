"""One task_struct and the kernel structures it is linked into, for the processes page.

A task is not kept in one table. The same task_struct sits in the circular list of every
process (``tasks``, in creation order, headed by init_task), in the family tree
(``real_parent``, ``children``, ``sibling``), in its thread group's list (``thread_node``,
headed in signal_struct), under its PID in the pid namespace's IDR, in a run queue while it is
runnable and on a wait queue while it sleeps. Memory, files, credentials and signal handlers
are separate objects it points to, the same ones from every thread of the process.

Everything is read from /proc and the root collectors' snapshots. No kernel address is read
or published: a pointer is drawn as an arrow, never as a number.
"""

from __future__ import annotations

import errno
import json
import os
import pwd
import grp
import time

from kernel_ai.services import clone_map

PROC = "/proc"
TASKS_SNAPSHOT = os.environ.get("TASKS_OUT", "/run/kernel-ai/tasks.json")
SCHED_SNAPSHOT = os.environ.get("SCHED_DEBUG_OUT", "/run/kernel-ai/sched_debug.json")
FDS_SNAPSHOT = os.environ.get("FDS_OUT", "/run/kernel-ai/fds.json")
ISOLATION_SNAPSHOT = os.environ.get("ISOLATION_OUT", "/run/kernel-ai/isolation.json")
SLAB_SNAPSHOT = os.environ.get("SLABINFO_OUT", "/run/kernel-ai/slabinfo.json")
SNAPSHOT_MAX_AGE_S = 30.0
USER_HZ = 100
PF_KTHREAD = 0x00200000
XA_CHUNK_SHIFT = 6
PICKER_MAX = 6
CHILDREN_MAX = 6
THREADS_MAX = 72
# THREAD_SIZE: the kernel stack every task has of its own
KERNEL_STACK = {"x86_64": 16384, "aarch64": 16384}
# What the kernel answers this worker about the open thread, in the order the page draws it.
# Nothing ptrace counts as an attach (syscall, mem): Yama logs every refused attach.
ACCESS = (("status", "file"), ("stat", "file"), ("sched", "file"), ("wchan", "file"),
          ("cmdline", "file"), ("maps", "file"), ("fd", "dir"), ("ns", "link"), ("io", "file"),
          ("stack", "file"), ("kcmp", "kcmp"))
# answered for everyone, with what needs ptrace read access written as 0
MASKED = ("stat", "wchan")


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _snapshot(path, now):
    try:
        age = now - os.path.getmtime(path)
        if age > SNAPSHOT_MAX_AGE_S:
            return None
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def parse_stat(text):
    """The fields of a /proc/<pid>/stat line this view uses, or None."""
    left, right = text.find("("), text.rfind(")")
    if left < 0 or right < left:
        return None
    rest = text[right + 2:].split()
    try:
        return {
            "comm": text[left + 1:right],
            "state": rest[0],
            "ppid": int(rest[1]),
            "flags": int(rest[6]),
            "utime": int(rest[11]),
            "stime": int(rest[12]),
            "priority": int(rest[15]),
            "nice": int(rest[16]),
            "threads": int(rest[17]),
            "start": int(rest[19]),
            "cpu": int(rest[36]),
            "rt_priority": int(rest[37]),
            "policy": int(rest[38]),
        }
    except (IndexError, ValueError):
        return None


def parse_status(text):
    out = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        out[key.strip()] = value.strip()
    return out


def parse_sched(text):
    """se.* and switch counts from /proc/<pid>/task/<tid>/sched."""
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip()
        if key in ("se.vruntime", "se.sum_exec_runtime", "se.slice", "nr_switches",
                   "nr_voluntary_switches", "nr_involuntary_switches"):
            try:
                out[key] = float(value.strip())
            except ValueError:
                pass
    return out


def popcount(mask):
    try:
        return bin(int(mask, 16)).count("1")
    except (TypeError, ValueError):
        return None


def _kib(value):
    try:
        return int(str(value).split()[0])
    except (IndexError, ValueError):
        return None


def walk():
    """Every process (by pid) with its threads, as /proc shows them now."""
    procs = {}
    try:
        pids = [int(name) for name in os.listdir(PROC) if name.isdigit()]
    except OSError:
        pids = []
    for pid in pids:
        lead = parse_stat(_read(f"{PROC}/{pid}/stat"))
        if lead is None:
            continue
        threads = []
        try:
            tids = sorted(int(name) for name in os.listdir(f"{PROC}/{pid}/task") if name.isdigit())
        except OSError:
            tids = [pid]
        for tid in tids:
            task = lead if tid == pid else parse_stat(_read(f"{PROC}/{pid}/task/{tid}/stat"))
            if task is not None:
                threads.append({"tid": tid, "comm": task["comm"], "state": task["state"], "start": task["start"]})
        threads.sort(key=lambda t: (t["start"], t["tid"]))
        procs[pid] = {**lead, "kernel": bool(lead["flags"] & PF_KTHREAD), "tasks": threads}
    return procs


def ring(procs, pid):
    """The tasks list: init_task, then every process in the order it was created."""
    order = sorted(procs, key=lambda p: (procs[p]["start"], p))
    members = [[0, "swapper/0", True]] + [[p, procs[p]["comm"], procs[p]["kernel"]] for p in order]
    index = next((i for i, m in enumerate(members) if m[0] == pid), None)
    return {"members": members, "index": index}


def family(procs, pid):
    """real_parent up to the top, the children list and this process's place among its siblings."""
    def name(p):
        return {"pid": p, "comm": procs[p]["comm"] if p in procs else ("swapper/0" if p == 0 else None)}

    ancestors, seen, parent = [], {pid}, procs[pid]["ppid"]
    while parent not in seen and len(ancestors) < 32:
        ancestors.append(name(parent))
        seen.add(parent)
        if parent not in procs:
            break
        parent = procs[parent]["ppid"]

    def kids(p):
        return sorted((c for c in procs if procs[c]["ppid"] == p and c != p), key=lambda c: (procs[c]["start"], c))

    children = kids(pid)
    siblings = kids(procs[pid]["ppid"])
    at = siblings.index(pid) if pid in siblings else None
    return {
        "ancestors": ancestors,
        "children": [name(c) for c in children[:CHILDREN_MAX]],
        "children_total": len(children),
        "siblings_total": len(siblings),
        "sibling_prev": name(siblings[at - 1]) if at else None,
        "sibling_next": name(siblings[at + 1]) if at is not None and at + 1 < len(siblings) else None,
    }


def idr_path(pid, ids):
    """The way from the IDR's root to ``pid``: 64 slots per node, 6 bits of the number per level,
    and which slots of each node on the way hold something, from every id allocated now."""
    top = max(ids) if ids else pid
    levels = max(1, -(-max(top, pid).bit_length() // XA_CHUNK_SHIFT))
    path = []
    for depth in range(levels):
        shift = XA_CHUNK_SHIFT * (levels - 1 - depth)
        span = 1 << (shift + XA_CHUNK_SHIFT)
        base = pid & ~(span - 1)
        used = sorted({(i - base) >> shift for i in ids if base <= i < base + span})
        path.append({"shift": shift, "slot": (pid >> shift) & 63, "used": used})
    return path


def _release():
    try:
        major, minor = os.uname().release.split(".")[:2]
        return int(major), int(minor)
    except ValueError:
        return 0, 0


def run_queue(snapshot, tid, release=None):
    """Where a thread stands in the fair scheduler: its cgroup's queue as the collector last saw it.
    EEVDF sorts that tree by virtual deadline from 6.8 on; CFS and EEVDF before 6.8 by vruntime."""
    tasks = (snapshot or {}).get("tasks")
    if not isinstance(tasks, dict):
        return {"available": False}
    me = tasks.get(str(tid))
    if not isinstance(me, dict):
        return {"available": True, "seen": False}
    deadline = "deadline_v" in me
    key = "deadline_v" if deadline and (release or _release()) >= (6, 8) else "vruntime_v"
    queued = [
        {"tid": int(t), "comm": row.get("comm"), "key": row.get(key), "vruntime": row.get("vruntime_v"),
         "eligible": row.get("eligible"), "current": bool(row.get("current")), "self": int(t) == tid}
        for t, row in tasks.items()
        if isinstance(row, dict) and row.get("state") == "R" and row.get("cgroup") == me.get("cgroup")
    ]
    queued.sort(key=lambda row: (row["key"] is None, row["key"] or 0))
    return {
        "available": True,
        "seen": True,
        "policy": "EEVDF" if deadline else "CFS",
        "key": "deadline" if key == "deadline_v" else "vruntime",
        "cgroup": me.get("cgroup"),
        "state": me.get("state"),
        "current": bool(me.get("current")),
        "vruntime": me.get("vruntime_v"),
        "deadline": me.get("deadline_v"),
        "eligible": me.get("eligible"),
        "queued": [row for row in queued if not row["current"]],
        "curr": next((row for row in queued if row["current"]), None),
        "age_s": round(time.time() - float(snapshot.get("ts") or 0), 1),
    }


def _wait_kind(entry):
    name = entry.get("name") or ""
    if name.startswith("epoll"):
        return "epoll"
    if name.startswith("futex"):
        return "futex"
    return name


def wait_of(snapshot, tid, tids):
    """The call a thread sleeps in, the object it waits on, and which threads of its process wait
    on the same one (one wait queue). Futex words and other addresses are left out."""
    tasks = (snapshot or {}).get("tasks")
    if not isinstance(tasks, dict):
        return {"available": False}
    entry = tasks.get(str(tid))
    if not isinstance(entry, dict):
        return {"available": True, "waiting": False}

    def same(other):
        if not isinstance(other, dict) or _wait_kind(other) != _wait_kind(entry):
            return False
        if _wait_kind(entry) == "futex":
            return other.get("word") is not None and other.get("word") == entry.get("word")
        if entry.get("fd") is not None:
            return other.get("fd") == entry.get("fd")
        return False

    waiters = [t for t in tids if t == tid or same(tasks.get(str(t)))]
    watching = entry.get("watching") if isinstance(entry.get("watching"), dict) else {}
    target = entry.get("fd_target")
    return {
        "available": True,
        "waiting": True,
        "call": entry.get("name"),
        "kind": _wait_kind(entry),
        "wchan": entry.get("wchan"),
        "fd": entry.get("fd"),
        "target": os.path.basename(target) if isinstance(target, str) and target.startswith("/") else target,
        "watching": watching.get("total"),
        "waiters": waiters,
    }


def _user(uid):
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, TypeError, ValueError):
        return None


def _group(gid):
    try:
        return grp.getgrgid(int(gid)).gr_name
    except (KeyError, TypeError, ValueError):
        return None


def namespaces(snapshot, pid):
    """Per namespace type: whether this process shares PID 1's, and how many processes share it."""
    out = []
    for ns in (snapshot or {}).get("namespaces") or []:
        if not isinstance(ns, dict):
            continue
        mine = first = None
        for world in ns.get("worlds") or []:
            pids = world.get("pids") or []
            if pid in pids:
                mine = world
            if 1 in pids:
                first = world
        if mine is not None:
            out.append({"type": ns.get("id"), "count": mine.get("count"), "host": mine is first})
    return out


def probe(path, kind):
    """(state, errno name) of one ask: a file is read for a byte that is dropped, a directory
    listed, a link read. Nothing read is kept."""
    try:
        if kind == "dir":
            os.listdir(path)
        elif kind == "link":
            os.readlink(path)
        else:
            with open(path, "rb") as fh:
                if not fh.read(1):
                    return "empty", None
        return "open", None
    except (FileNotFoundError, ProcessLookupError):
        return "gone", None
    except OSError as error:
        return ("denied" if error.errno in (errno.EACCES, errno.EPERM) else "unknown"), errno.errorcode.get(error.errno)


def access(pid, tid, probe_fn=None, kcmp_fn=None):
    """Every ACCESS entry as [name, state, errno]: open, empty, masked, denied, gone or unknown."""
    probe_fn = probe_fn or probe
    kcmp_fn = kcmp_fn or clone_map.kcmp
    base = f"{PROC}/{pid}/task/{tid}"
    out = []
    for name, kind in ACCESS:
        if kind == "kcmp":
            ret = kcmp_fn(tid, tid, "files")
            state = {"same": "open", "denied": "denied", "gone": "gone"}.get(clone_map.verdict(ret), "unknown")
            out.append([name, state, errno.errorcode.get(-ret) if isinstance(ret, int) and ret < 0 else None])
        else:
            out.append([name, *probe_fn(f"{base}/{'ns/mnt' if kind == 'link' else name}", kind)])
    # the namespace links take exactly the ptrace read check that masks stat and wchan
    ptrace = next(state for name, state, _ in out if name == "ns")
    if ptrace == "denied":
        for row in out:
            if row[0] in MASKED and row[1] == "open":
                row[1] = "masked"
    return {"as": _user(os.geteuid()), "probes": out}


def _cgroup(pid):
    for line in _read(f"{PROC}/{pid}/cgroup").splitlines():
        if line.startswith("0::"):
            return line[3:].strip()
    return None


def picker(procs, self_pid):
    """A few processes worth opening: PID 1, the one serving this page, the most threaded."""
    picks = [1, self_pid] if self_pid in procs else [1]
    ranked = sorted((p for p in procs if not procs[p]["kernel"] and p not in picks),
                    key=lambda p: (-len(procs[p]["tasks"]), p))
    picks += ranked[:max(0, PICKER_MAX - len(picks))]
    return [{"pid": p, "comm": procs[p]["comm"], "threads": len(procs[p]["tasks"]),
             "self": p == self_pid} for p in picks if p in procs]


def describe(pid=None, tid=None, now=None):
    now = time.time() if now is None else now
    procs = walk()
    self_pid = os.getpid()
    picks = picker(procs, self_pid)
    if pid is None and tid is not None:
        pid = next((p for p, v in procs.items() if any(t["tid"] == int(tid) for t in v["tasks"])), None)
        if pid is None:
            raise ProcessLookupError("no such thread")
    if pid is None:
        ranked = [p for p in picks if p["pid"] not in (1, self_pid)]
        pid = (ranked[0] if ranked else picks[0])["pid"]
    pid = int(pid)
    if pid not in procs:
        raise ProcessLookupError("no such process")
    proc = procs[pid]
    tids = [t["tid"] for t in proc["tasks"]]
    tid = int(tid) if tid is not None and int(tid) in tids else pid

    base = f"{PROC}/{pid}/task/{tid}"
    thread = parse_stat(_read(f"{base}/stat")) or proc
    status = parse_status(_read(f"{base}/status"))
    lead_status = parse_status(_read(f"{PROC}/{pid}/status"))
    sched = parse_sched(_read(f"{base}/sched"))
    try:
        uptime = float(_read(f"{PROC}/uptime").split()[0])
    except (IndexError, ValueError):
        uptime = 0.0

    tasks_snap = _snapshot(TASKS_SNAPSHOT, now)
    slab = next((c for c in ((_snapshot(SLAB_SNAPSHOT, now) or {}).get("caches") or [])
                 if isinstance(c, dict) and c.get("name") == "task_struct"), None)
    fds = (((_snapshot(FDS_SNAPSHOT, now) or {}).get("processes") or {}).get(str(pid)))
    uid = (lead_status.get("Uid") or "").split()
    gid = (lead_status.get("Gid") or "").split()
    all_ids = [t["tid"] for p in procs.values() for t in p["tasks"]]
    # a window of the thread list with the open thread in its middle
    at = tids.index(tid)
    threads_from = max(0, min(at - THREADS_MAX // 2, len(tids) - THREADS_MAX))

    return {
        "now": round(now, 3),
        "pid": pid,
        "tid": tid,
        "comm": proc["comm"],
        "kernel": proc["kernel"],
        "self": pid == self_pid,
        "picker": picks,
        "slab": {"object_size": slab.get("object_size"), "active": slab.get("active_objs")} if slab else None,
        "fields": {
            "state": thread["state"],
            "comm": thread["comm"],
            "cpu": thread["cpu"],
            # /proc shows prio - MAX_RT_PRIO
            "prio": thread["priority"] + 100,
            "nice": thread["nice"],
            "policy": thread["policy"],
            "rt_priority": thread["rt_priority"],
            "vruntime_ms": sched.get("se.vruntime"),
            "sum_exec_ms": sched.get("se.sum_exec_runtime"),
            "slice_ms": sched["se.slice"] / 1e6 if "se.slice" in sched else None,
            "utime_s": round(thread["utime"] / USER_HZ, 2),
            "stime_s": round(thread["stime"] / USER_HZ, 2),
            "nvcsw": int(sched.get("nr_voluntary_switches") or status.get("voluntary_ctxt_switches") or 0),
            "nivcsw": int(sched.get("nr_involuntary_switches") or status.get("nonvoluntary_ctxt_switches") or 0),
            "age_s": round(max(0.0, uptime - thread["start"] / USER_HZ), 1),
            "blocked": popcount(status.get("SigBlk")),
            "pending": (popcount(status.get("SigPnd")) or 0) + (popcount(status.get("ShdPnd")) or 0),
        },
        "ring": ring(procs, pid),
        "family": family(procs, pid),
        "threads": [{**t, "wait": ((tasks_snap or {}).get("tasks") or {}).get(str(t["tid"]), {}).get("name")}
                    for t in proc["tasks"][threads_from:threads_from + THREADS_MAX]],
        "threads_from": threads_from,
        "threads_total": len(proc["tasks"]),
        "pid_tree": {"path": idr_path(tid, all_ids), "levels_ns": len((status.get("NSpid") or str(tid)).split())},
        "runqueue": run_queue(_snapshot(SCHED_SNAPSHOT, now), tid),
        "wait": wait_of(tasks_snap, tid, tids),
        "stack_bytes": KERNEL_STACK.get(os.uname().machine),
        "access": access(pid, tid),
        "shared": {
            "mm": None if proc["kernel"] else {"vm_kib": _kib(lead_status.get("VmSize")),
                                              "rss_kib": _kib(lead_status.get("VmRSS"))},
            "files": {"total": sum(v for v in fds.values() if isinstance(v, int)),
                      "by": {k: v for k, v in fds.items() if isinstance(v, int) and v}} if isinstance(fds, dict) else None,
            "fs": {"umask": lead_status.get("Umask")},
            "cred": {"uid": _user(uid[1]) if len(uid) > 1 else None, "gid": _group(gid[1]) if len(gid) > 1 else None,
                     "caps": popcount(lead_status.get("CapEff")), "seccomp": lead_status.get("Seccomp")},
            "nsproxy": namespaces(_snapshot(ISOLATION_SNAPSHOT, now), pid),
            "signal": {"threads": len(proc["tasks"]), "sigq": lead_status.get("SigQ"),
                       "shared_pending": popcount(lead_status.get("ShdPnd"))},
            "sighand": {"caught": popcount(lead_status.get("SigCgt")), "ignored": popcount(lead_status.get("SigIgn"))},
        },
    }
