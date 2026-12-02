#!/usr/bin/env python3
"""Root-only collector for the calls tasks are parked in system-wide.

Reading ``/proc/<pid>/syscall`` of another user's task needs ptrace-level
access, and the kernel-ai backend runs as its own account with no capabilities
at all (see kernel-ai.service.d/hardening.conf). Left to itself the backend
therefore sees only its own gunicorn workers: one ``epoll_wait`` row instead of
the dozen calls the machine is really parked in.

So the sampling moves here, into a tiny read-only service that runs as root and
publishes a snapshot the backend just reads. Same shape as the hot-files and
sched_debug collectors.

Two things this collector does that the in-process fallback cannot:

* it walks **threads**, not just thread-group leaders, because that is where
  the waiting actually happens — futex and epoll_wait are thread states;
* it keeps the **arguments, the state and the wchan** of each parked task, so
  the UI can show which descriptor a task is blocked on and which kernel
  function it is sleeping in.

``/proc/<pid>/syscall`` prints: nr, six arguments, the stack pointer and the
program counter, all in hex. A task that is on a CPU prints "running", and one
that has no syscall in flight prints "-1".
"""

import importlib.util
import json
import os
import sys
import time

BASE = os.environ.get("KERNEL_AI_BASE", "/opt/ring0/kernel-ai")


def _load(module_name):
    """Load one leaf module of the app by path.

    Importing ``kernel_ai.services.…`` the normal way would run the package's
    __init__ and build the whole Flask app inside this root process. Both
    modules used here are leaves that import nothing from the package, so they
    can be loaded on their own — and the syscall table and the descriptor-
    argument map stay defined in exactly one place.
    """
    path = os.path.join(BASE, "kernel_ai", "services", f"{module_name}.py")
    spec = importlib.util.spec_from_file_location(f"_kai_{module_name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


get_syscall_names = _load("kernel_maps").get_syscall_names
_anatomy = _load("syscall_anatomy")
fd_argument = _anatomy.fd_argument

OUT_PATH = os.environ.get("SYSCALLS_OUT", "/run/kernel-ai/syscalls.json")
# Who is on the other side of the things tasks wait on. Anonymous pipes are
# named by inode and nothing else, so the only way to pair the two ends is to
# walk every descriptor on the machine and match — which the unprivileged
# backend cannot do, and which costs about five milliseconds here.
ENDPOINTS_PATH = os.environ.get("ENDPOINTS_OUT", "/run/kernel-ai/endpoints.json")
# The per-thread index goes in a file of its own. The panel re-reads the
# snapshot above every couple of seconds and only needs the grouped counts,
# while the index carries a row per parked task on the machine — on a busy host
# ten times the size, and read only when someone opens a threads card.
TASKS_PATH = os.environ.get("TASKS_OUT", "/run/kernel-ai/tasks.json")
KSYMS_PATH = os.environ.get("KSYMS_OUT", "/run/kernel-ai/ksyms.json")
INTERVAL = float(os.environ.get("SYSCALLS_INTERVAL", "1.5"))
TOP_N = int(os.environ.get("SYSCALLS_TOP_N", "20"))
MAX_WAITERS = int(os.environ.get("SYSCALLS_MAX_WAITERS", "12"))
ENDPOINTS_EVERY = max(1, int(os.environ.get("ENDPOINTS_EVERY", "4")))


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _task_state(task_dir):
    """The single-letter state from /proc/.../stat, or "" if it just exited."""
    line = _read(f"{task_dir}/stat")
    if not line:
        return ""
    # The command sits in parentheses and may itself contain spaces and
    # brackets, so the state is the first field after the last ")".
    _, _, tail = line.rpartition(") ")
    parts = tail.split()
    return parts[0] if parts else ""


def _as_int(value):
    try:
        return int(value, 16)
    except (TypeError, ValueError):
        return None


def _resolve_fd(pid, fd_value):
    """What the descriptor in an argument points at, as the kernel names it."""
    number = _as_int(fd_value)
    if number is None or number < 0 or number > 65535:
        return None
    try:
        return os.readlink(f"/proc/{pid}/fd/{number}")
    except OSError:
        return None


EPOLL_CALLS = {"epoll_wait", "epoll_pwait", "epoll_pwait2"}
MAX_WATCHED = int(os.environ.get("SYSCALLS_MAX_WATCHED", "24"))


def _epoll_watch(pid, epfd):
    """The descriptors an epoll set is watching, from its fdinfo.

    This is the one wait that says out loud what it is waiting for: the kernel
    prints a ``tfd:`` line per registered descriptor. Most threads on a machine
    are parked in epoll_wait, so without this the commonest wait of all is the
    one nothing can be said about.
    """
    total = 0
    watched = []
    for line in _read(f"/proc/{pid}/fdinfo/{epfd}").splitlines():
        if not line.startswith("tfd:"):
            continue
        total += 1
        if len(watched) >= MAX_WATCHED:
            continue
        fields = line.split()
        try:
            fd = int(fields[1])
            events = int(fields[3], 16)
        except (IndexError, ValueError):
            continue
        try:
            target = os.readlink(f"/proc/{pid}/fd/{fd}")
        except OSError:
            target = None
        watched.append({"fd": fd, "events": events, "target": target})
    if not total:
        return None
    return {"total": total, "watched": watched}


def _is_kernel_thread(pid):
    """Kernel threads have no command line, and no syscalls either.

    They still have a /proc/<pid>/syscall file, and it reads ``0 0x0 …`` — all
    zeros, because there is no userspace call in flight. Counted naively that
    turns into a phantom top row: syscall number 0 (``read`` on x86_64,
    ``io_setup`` on arm64) with every kthread on the box listed as waiting in
    it. They are excluded here, at the only place that can tell.
    """
    return not _read(f"/proc/{pid}/cmdline")


def _access_mode(pid, fd):
    """Which way this descriptor points, from the open flags in fdinfo.

    The low two bits of the flags are the access mode the file was opened
    with, and for a pipe that is the whole answer: one end reads, the other
    writes, and a descriptor is never both.
    """
    for line in _read(f"/proc/{pid}/fdinfo/{fd}").splitlines():
        if not line.startswith("flags:"):
            continue
        try:
            flags = int(line.split()[1], 8)
        except (IndexError, ValueError):
            return None
        return {0: "read", 1: "write", 2: "read+write"}.get(flags & 3)
    return None


def _walk_fds(lock_keys):
    """One pass over every descriptor on the machine, answering two questions.

    A pipe has no name: ``pipe:[208297781]`` is an inode, and two processes are
    talking to each other exactly when they hold descriptors on the same one.
    Both ends are collected, because "who is at the other end" is the question,
    and inherited descriptors mean several processes can share one end.

    ``/proc/locks`` has the same problem in reverse: it names the file a lock is
    held on by device and inode and nothing else. Any process holding a lock has
    the file open, so the path can be recovered by matching what is walked here.
    """
    holders = {}
    paths = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        fd_dir = f"/proc/{entry}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            full = f"{fd_dir}/{fd}"
            try:
                target = os.readlink(full)
            except OSError:
                continue
            if target.startswith("pipe:["):
                holders.setdefault(target[6:-1], []).append((entry, fd))
            elif lock_keys and target.startswith("/"):
                try:
                    info = os.stat(full)
                except OSError:
                    continue
                key = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"
                if key in lock_keys:
                    paths[key] = target

    index = {}
    for inode, held in holders.items():
        readers, writers = [], []
        for pid, fd in held:
            mode = _access_mode(pid, fd)
            row = {"pid": int(pid), "fd": int(fd), "comm": _read(f"/proc/{pid}/comm") or None}
            if mode == "write":
                writers.append(row)
            elif mode == "read":
                readers.append(row)
        if readers or writers:
            index[inode] = {"readers": readers, "writers": writers}
    return index, paths


def _locks():
    """``/proc/locks`` — the one wait-for edge the kernel publishes by itself.

    Each line names the pid holding a lock, and a line whose number repeats the
    one above it with "->" is a task blocked on that same lock. No such relation
    is published for futexes, which is why this file is worth having.
    """
    rows = []
    for line in _read("/proc/locks").splitlines():
        fields = line.split()
        if len(fields) < 6:
            continue
        # A blocked task repeats the holder's number and puts "->" in its own
        # field, shifting everything after it by one.
        waiting = fields[1] == "->"
        if waiting:
            fields = [fields[0]] + fields[2:]
        if len(fields) < 6:
            continue
        try:
            pid = int(fields[4])
        except ValueError:
            continue
        rows.append({
            "id": fields[0].rstrip(":->"),
            "kind": fields[1],
            "mode": fields[3],
            "pid": pid,
            "inode": fields[5],
            "waiting": waiting,
            "comm": _read(f"/proc/{pid}/comm") or None,
        })
    return rows


def _iter_tasks():
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        if _is_kernel_thread(entry):
            continue
        task_root = f"/proc/{entry}/task"
        try:
            tids = os.listdir(task_root)
        except OSError:
            # The process left between listing /proc and opening it.
            continue
        for tid in tids:
            if tid.isdigit():
                yield entry, tid, f"{task_root}/{tid}"


def build(names):
    counts = {}
    waiters = {}
    numbers = {}
    by_tid = {}
    tasks_total = 0
    unreadable = 0

    for pid, tid, task_dir in _iter_tasks():
        tasks_total += 1
        line = _read(f"{task_dir}/syscall")
        if not line:
            unreadable += 1
            continue
        if line in ("running", "-1"):
            continue
        parts = line.split()
        try:
            nr = int(parts[0])
        except (IndexError, ValueError):
            continue
        name = names.get(nr, f"syscall_{nr}")
        counts[name] = counts.get(name, 0) + 1
        numbers[name] = nr

        args = parts[1:7]
        wchan = _read(f"{task_dir}/wchan") or None
        fd = fd_target = None
        fd_index = fd_argument(name)
        if fd_index is not None and fd_index < len(args):
            fd = _as_int(args[fd_index])
            fd_target = _resolve_fd(pid, args[fd_index])

        # Per-thread index. The panel groups by call and needs only a sample of
        # each; the threads card asks the opposite question — what is *this*
        # thread parked in — so every parked task is indexed by its tid.
        entry = {"pid": int(pid), "nr": nr, "name": name}
        if wchan and wchan != "0":
            entry["wchan"] = wchan
        if fd is not None:
            entry["fd"] = fd
        if fd_target:
            entry["fd_target"] = fd_target
        if name in EPOLL_CALLS and fd is not None:
            watch = _epoll_watch(pid, fd)
            if watch:
                entry["watching"] = watch
        if name.startswith("futex"):
            # The first argument is the address of the futex word, and it is
            # what makes two waiting threads waiters on the same thing. The
            # second says which kind of wait it is, the third what value the
            # thread expects to find there.
            entry["word"] = args[0] if args else None
            entry["op"] = _as_int(args[1]) if len(args) > 1 else None
            entry["val"] = _as_int(args[2]) if len(args) > 2 else None
        by_tid[tid] = entry

        parked = waiters.setdefault(name, [])
        if len(parked) >= MAX_WAITERS:
            continue
        row = {
            "pid": int(pid),
            "tid": int(tid),
            "comm": _read(f"{task_dir}/comm") or None,
            "state": _task_state(task_dir),
            "wchan": wchan,
            "args": args,
        }
        if fd_index is not None and fd_index < len(args):
            row["fd"] = fd
            row["fd_target"] = fd_target
        parked.append(row)

    rows = []
    for name, count in sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:TOP_N]:
        rows.append({
            "name": name,
            "nr": numbers.get(name),
            "count": count,
            "waiters": waiters.get(name, []),
        })

    ts = time.time()
    snapshot = {
        "ts": ts,
        "source": "collector",
        "scope": "tasks",
        "tasks_total": tasks_total,
        "blocked_total": sum(counts.values()),
        "unreadable": unreadable,
        "syscalls": rows,
    }
    index = {"ts": ts, "count": len(by_tid), "tasks": by_tid}
    return snapshot, index


def build_endpoints():
    """Who is on the other side of the pipes, and what the file locks are on."""
    locks = _locks()
    pipes, lock_paths = _walk_fds({row["inode"] for row in locks})
    for row in locks:
        row["path"] = lock_paths.get(row["inode"])
    return {"ts": time.time(), "pipes": pipes, "locks": locks}


def write_json(path, payload):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp, path)
    os.chmod(path, 0o644)


def main():
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    # ProtectKernelTunables=yes closes /proc/kallsyms to the backend, so the
    # symbol names the syscall card checks its chain against are published from
    # here. They only change when the kernel does, hence once at startup.
    try:
        count = _anatomy.publish_symbols(KSYMS_PATH)
        sys.stderr.write(f"published {count} kernel symbols to {KSYMS_PATH}\n")
    except OSError as exc:
        sys.stderr.write(f"could not publish kernel symbols: {exc}\n")

    names = get_syscall_names()
    cycle = 0
    while True:
        try:
            snapshot, index = build(names)
            write_json(OUT_PATH, snapshot)
            write_json(TASKS_PATH, index)
            # Pipes and locks outlive many sampling cycles, and pairing them
            # means touching every descriptor on the machine. That is worth a
            # few tens of milliseconds now and then, not every pass.
            if cycle % ENDPOINTS_EVERY == 0:
                write_json(ENDPOINTS_PATH, build_endpoints())
            cycle += 1
        except Exception as exc:  # noqa: BLE001 - keep the collector alive
            sys.stderr.write(f"syscall snapshot collector error: {exc}\n")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
