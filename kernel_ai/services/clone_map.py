"""clone(): one system call makes both processes and threads, and its flags decide which.

copy_process() builds the child's task_struct from the caller's. For each object a task
points to (address space, descriptor table, cwd and root, signal handlers, thread group,
namespaces) one flag says whether the child takes the caller's object, one reference more,
or gets a copy of its own. fork() passes none of them, pthread_create() nearly all.

On this server kcmp(2) asks the kernel whether two tasks point to the same object. It compares
the two pointers after scrambling them with a per-boot key, so no address leaves the kernel,
and it answers only for tasks the caller may ptrace-read: the service's own user's.
"""

from __future__ import annotations

import ctypes
import errno
import os
import time

PROC = "/proc"
PF_KTHREAD = 0x00200000
KCMP_NR = {"x86_64": 312, "aarch64": 272}
# enum kcmp_type
KCMP_TYPES = {"mm": 1, "files": 2, "fs": 3, "sighand": 4}
NAMESPACES = ("mnt", "pid", "net", "user", "uts", "ipc", "cgroup")
# the clone flag that gives a child a namespace of its own
NEW_FLAG = {"mnt": "NEWNS", "pid": "NEWPID", "net": "NEWNET", "user": "NEWUSER"}
SHARE_FLAG = {"mm": "VM", "files": "FILES", "fs": "FS", "sighand": "SIGHAND", "signal": "THREAD"}

_libc = None


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _syscall():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
    return _libc.syscall


def kcmp(a, b, kind):
    """0 when tasks a and b point to the same object of ``kind``, 1 or 2 when not (which pointer
    scrambles lower), -errno when the kernel will not say; None where kcmp has no number."""
    nr = KCMP_NR.get(os.uname().machine)
    if nr is None:
        return None
    ret = _syscall()(nr, a, b, KCMP_TYPES[kind], 0, 0)
    return int(ret) if ret >= 0 else -ctypes.get_errno()


def verdict(ret):
    if ret is None:
        return "unknown"
    if ret == 0:
        return "same"
    if ret > 0:
        return "own"
    if ret in (-errno.EPERM, -errno.EACCES):
        return "denied"
    if ret == -errno.ESRCH:
        return "gone"
    return "unknown"


def _status(tid):
    out = {}
    for line in _read(f"{PROC}/{tid}/status").splitlines():
        key, _, value = line.partition(":")
        out[key.strip()] = value.strip()
    return out


def task(tid):
    """Name, thread group and kind of one task, or None once it is gone."""
    status = _status(tid)
    if not status:
        return None
    stat = _read(f"{PROC}/{tid}/stat")
    try:
        flags = int(stat[stat.rfind(")") + 2:].split()[6])
    except (IndexError, ValueError):
        flags = 0
    try:
        tgid, ppid = int(status.get("Tgid")), int(status.get("PPid"))
    except (TypeError, ValueError):
        return None
    return {"tid": tid, "pid": tgid, "ppid": ppid, "comm": status.get("Name"), "kernel": bool(flags & PF_KTHREAD)}


DENIED = "denied"


def _ns(tid, name):
    try:
        return os.readlink(f"{PROC}/{tid}/ns/{name}")
    except PermissionError:
        return DENIED
    except OSError:
        return None


def compare(a, b, kcmp_fn=None, ns_fn=None):
    """What tasks a and b share now: per object same, own, denied or unknown; mm is null for
    a kernel thread, which has none. Namespaces by their /proc links, which kcmp has no type for."""
    kcmp_fn = kcmp_fn or kcmp
    ns_fn = ns_fn or _ns
    ta, tb = task(a), task(b)
    if ta is None or tb is None:
        return None
    objects = {}
    for kind in KCMP_TYPES:
        if kind == "mm" and (ta["kernel"] or tb["kernel"]):
            objects[kind] = "null"
        else:
            objects[kind] = verdict(kcmp_fn(a, b, kind))
    # one signal_struct per thread group
    objects["signal"] = "same" if ta["pid"] == tb["pid"] else "own"
    own, readable = [], True
    for name in NAMESPACES:
        x, y = ns_fn(a, name), ns_fn(b, name)
        if DENIED in (x, y):
            readable = False
            break
        if x is not None and y is not None and x != y:
            own.append(name)
    objects["ns"] = ("own" if own else "same") if readable else "denied"
    known = all(objects[k] in ("same", "own", "null") for k in ("mm", "files", "fs", "sighand", "signal"))
    flags = None
    if known and readable:
        flags = [SHARE_FLAG[k] for k in ("mm", "fs", "files", "sighand", "signal") if objects[k] == "same"]
        flags += [NEW_FLAG[n] for n in own if n in NEW_FLAG]
    return {"a": ta, "b": tb, "objects": objects, "ns_own": own if readable else None, "flags": flags}


def _other_thread(pid, not_tid):
    try:
        tids = sorted(int(t) for t in os.listdir(f"{PROC}/{pid}/task") if t.isdigit())
    except OSError:
        return None
    return next((t for t in tids if t != not_tid), None)


def _children(pid):
    try:
        return [int(c) for c in _read(f"{PROC}/{pid}/task/{pid}/children").split()]
    except ValueError:
        return []


def pairs(pid=None, tid=None):
    """This service as it was made: its parent and its first worker, that worker and its first
    thread, the same pair whichever worker answers; then the task asked for, against its parent,
    or against its group leader when it is a thread."""
    me = os.getpid()
    master = os.getppid()
    kids = _children(master)
    worker = kids[0] if me in kids else me
    thread = _other_thread(worker, worker)
    wanted = [("parent", master, worker)]
    if thread:
        wanted.append(("thread", worker, thread))
    if tid and pid and int(tid) != int(pid):
        wanted.append(("open", int(pid), int(tid)))
    elif pid:
        target = task(int(pid))
        if target is None:
            raise ProcessLookupError("no such process")
        if target["ppid"] > 0:
            wanted.append(("open", target["ppid"], target["tid"]))
        else:
            wanted.append(("open", None, target["tid"]))
    out, seen = [], set()
    for role, a, b in wanted:
        if (a, b) in seen:
            continue
        seen.add((a, b))
        if a is None:
            out.append({"role": role, "a": None, "b": task(b), "objects": None, "ns_own": None, "flags": None})
            continue
        got = compare(a, b)
        if got is not None:
            out.append({"role": role, **got})
    return out


def _forks():
    for line in _read(f"{PROC}/stat").splitlines():
        if line.startswith("processes "):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                return None
    return None


def sample(pid):
    """The worker's signal handler table and thread count, for the picture of a caller."""
    status = _status(pid)
    if not status:
        return None
    try:
        threads = int(status.get("Threads"))
    except (TypeError, ValueError):
        threads = None
    return {"comm": status.get("Name"), "threads": threads,
            "caught": status.get("SigCgt"), "ignored": status.get("SigIgn")}


def describe(pid=None, tid=None, now=None):
    now = time.time() if now is None else now
    found = pairs(pid, tid)
    worker = next((p["b"]["pid"] for p in found if p["role"] == "parent"), os.getpid())
    return {
        "now": round(now, 3),
        # copy_process() counts every task it makes, threads included
        "forks": _forks(),
        "kcmp": os.uname().machine in KCMP_NR,
        "pairs": found,
        "sample": sample(worker),
    }
