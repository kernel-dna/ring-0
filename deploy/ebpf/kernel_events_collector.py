#!/usr/bin/env python3
"""Bounded eBPF event stream for the interactive Kernel Event Inspector.

This collector is deliberately separate from the ML unix datagram stream.
It traces a curated set of syscalls, pairs enter/exit in BPF, and only emits
completed calls that took long enough to be educational. ``sched_wakeup`` is
captured only while one of those calls is in flight, so the resulting edge is
causal rather than a machine-wide wakeup firehose.
"""

from __future__ import annotations

from collections import deque
import importlib.util
import json
import os
import selectors
import shutil
import signal
import subprocess
import tempfile
import time

BASE = os.environ.get("KERNEL_AI_BASE", "/opt/ring0/kernel-ai")
OUT_PATH = os.environ.get("KERNEL_EVENTS_OUT", "/run/kernel-ai/kernel-events.json")
BPFTRACE = os.environ.get("KERNEL_EVENTS_BPFTRACE", "bpftrace")
MAX_EVENTS = max(50, int(os.environ.get("KERNEL_EVENTS_MAX", "800")))
MAX_EPS = max(10, int(os.environ.get("KERNEL_EVENTS_MAX_EPS", "300")))
FLUSH_S = max(0.1, float(os.environ.get("KERNEL_EVENTS_FLUSH_S", "0.5")))
MIN_DURATION_US = max(1, int(os.environ.get("KERNEL_EVENTS_MIN_DURATION_US", "100000")))
OR_CHUNK = max(1, int(os.environ.get("KERNEL_EVENTS_OR_CHUNK", "8")))

DEFAULT_SYSCALLS = (
    "read,write,close,futex,epoll_wait,epoll_pwait,epoll_pwait2,"
    "poll,ppoll,pselect6,nanosleep,clock_nanosleep,"
    "accept,accept4,connect,recvfrom,recvmsg,sendto,sendmsg,"
    "openat,openat2,execve,clone,clone3,io_uring_enter"
)
SYSCALL_NAMES = tuple(
    name.strip()
    for name in os.environ.get("KERNEL_EVENTS_SYSCALLS", DEFAULT_SYSCALLS).split(",")
    if name.strip()
)
FD_ARG0_SYSCALLS = {
    "read", "write", "close", "epoll_wait", "epoll_pwait", "epoll_pwait2",
    "accept", "accept4", "connect", "recvfrom", "recvmsg",
    "sendto", "sendmsg", "io_uring_enter",
}


def _load_kernel_maps():
    path = os.path.join(BASE, "kernel_ai", "services", "kernel_maps.py")
    spec = importlib.util.spec_from_file_location("_kai_kernel_maps", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def syscall_table():
    module = _load_kernel_maps()
    table = module.get_syscall_names()
    reverse = {name: nr for nr, name in table.items()}
    selected = {reverse[name]: name for name in SYSCALL_NAMES if name in reverse}
    return selected, module.map_syscall_to_subsystem


def _enter_body():
    return """
    @start[tid] = nsecs;
    @nr[tid] = args->id;
    @tgid[tid] = pid;
    @uid[tid] = uid;
    @a0[tid] = args->args[0];
    @a1[tid] = args->args[1];
    @a2[tid] = args->args[2];
    @a3[tid] = args->args[3];
    @a4[tid] = args->args[4];
    @a5[tid] = args->args[5];
"""


def build_bpftrace_program(numbers):
    """Build syntax compatible with the local bpftrace 0.14."""
    ids = sorted(int(nr) for nr in numbers)
    probes = []
    for offset in range(0, len(ids), OR_CHUNK):
        chunk = ids[offset:offset + OR_CHUNK]
        predicate = " || ".join(f"args->id == {nr}" for nr in chunk)
        probes.append(
            "tracepoint:raw_syscalls:sys_enter\n"
            f"/comm != \"bpftrace\" && ({predicate})/\n"
            "{\n"
            f"{_enter_body()}"
            "}\n"
        )

    probes.append(
        "tracepoint:sched:sched_wakeup\n"
        "/@start[args->pid] && comm != \"bpftrace\"/\n"
        "{\n"
        "    @wake_ts[args->pid] = nsecs;\n"
        "    @waker_pid[args->pid] = pid;\n"
        "    @waker_tid[args->pid] = tid;\n"
        "    @waker_comm[args->pid] = comm;\n"
        "}\n"
    )
    threshold_ns = MIN_DURATION_US * 1000
    probes.append(
        "tracepoint:raw_syscalls:sys_exit\n"
        "/@start[tid] && @nr[tid] == args->id/\n"
        "{\n"
        "    $duration = nsecs - @start[tid];\n"
        f"    if ($duration >= {threshold_ns}) {{\n"
        "        if (@wake_ts[tid] >= @start[tid]) {\n"
        '            printf("C|%llu|%llu|%d|%d|%d|%s|%d|%d|%llu|%llu|%llu|%llu|%llu|%llu|%llu|%d|%d|%s\\n", '
        "nsecs, @start[tid], @tgid[tid], tid, @uid[tid], comm, @nr[tid], args->ret, "
        "@a0[tid], @a1[tid], @a2[tid], @a3[tid], @a4[tid], @a5[tid], "
        "@wake_ts[tid], @waker_pid[tid], @waker_tid[tid], @waker_comm[tid]);\n"
        "        } else {\n"
        '            printf("C|%llu|%llu|%d|%d|%d|%s|%d|%d|%llu|%llu|%llu|%llu|%llu|%llu|0|0|0|-\\n", '
        "nsecs, @start[tid], @tgid[tid], tid, @uid[tid], comm, @nr[tid], args->ret, "
        "@a0[tid], @a1[tid], @a2[tid], @a3[tid], @a4[tid], @a5[tid]);\n"
        "        }\n"
        "    }\n"
        "    delete(@start[tid]); delete(@nr[tid]); delete(@tgid[tid]); delete(@uid[tid]);\n"
        "    delete(@a0[tid]); delete(@a1[tid]); delete(@a2[tid]); delete(@a3[tid]);\n"
        "    delete(@a4[tid]); delete(@a5[tid]); delete(@wake_ts[tid]);\n"
        "    delete(@waker_pid[tid]); delete(@waker_tid[tid]); delete(@waker_comm[tid]);\n"
        "}\n"
    )
    # Kernels without BTF expose tracepoint fields through generated C
    # definitions; bpftrace 0.14 needs pid_t supplied explicitly there.
    return "#include <sys/types.h>\n\n" + "\n".join(probes)


def _integer(value):
    return int(str(value).strip(), 10)


def parse_line(line, names, subsystem_for, wall_offset):
    parts = line.rstrip("\n").split("|", 18)
    if len(parts) != 19 or parts[0] != "C":
        return None
    try:
        exit_ns = _integer(parts[1])
        enter_ns = _integer(parts[2])
        nr = _integer(parts[7])
        args = [_integer(value) for value in parts[9:15]]
        wake_ns = _integer(parts[15])
        event = {
            "kind": "syscall",
            "phase": "complete",
            "enter_ts": wall_offset + enter_ns / 1_000_000_000,
            "exit_ts": wall_offset + exit_ns / 1_000_000_000,
            "duration_us": max(0, (exit_ns - enter_ns) // 1000),
            "pid": _integer(parts[3]),
            "tid": _integer(parts[4]),
            "uid": _integer(parts[5]),
            "comm": parts[6] or "?",
            "nr": nr,
            "syscall": names.get(nr, f"syscall_{nr}"),
            "ret": _integer(parts[8]),
            "args": args,
        }
    except (TypeError, ValueError):
        return None
    event["subsystem"] = subsystem_for(event["syscall"])
    if wake_ns:
        event["wakeup"] = {
            "ts": wall_offset + wake_ns / 1_000_000_000,
            "waker_pid": _integer(parts[16]),
            "waker_tid": _integer(parts[17]),
            "waker_comm": parts[18] or "?",
            "wakee_tid": event["tid"],
        }
    if event["syscall"] in FD_ARG0_SYSCALLS and 0 <= args[0] <= 65535:
        event["fd"] = args[0]
        try:
            event["fd_target"] = os.readlink(f"/proc/{event['pid']}/fd/{args[0]}")
        except OSError:
            pass
    return event


def write_snapshot(events, *, seq, dropped, names, started_at):
    payload = {
        "ts": time.time(),
        "seq": seq,
        "dropped": dropped,
        "started_at": started_at,
        "min_duration_us": MIN_DURATION_US,
        "max_events": MAX_EVENTS,
        "sources": {"syscalls": "bpftrace", "wakeup": "sched_wakeup correlation"},
        "traced_syscalls": sorted(names.values()),
        "events": list(events),
    }
    directory = os.path.dirname(OUT_PATH)
    os.makedirs(directory, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".kernel-events-", dir=directory, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, OUT_PATH)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def run():
    names, subsystem_for = syscall_table()
    if not names:
        raise RuntimeError("none of the requested syscall names exist in the running kernel table")
    binary = shutil.which(BPFTRACE)
    if not binary:
        raise RuntimeError(f"bpftrace not found: {BPFTRACE}")
    program = build_bpftrace_program(names)
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        "w",
        suffix=".bt",
        prefix=".kernel-events-",
        dir=os.path.dirname(OUT_PATH),
        delete=False,
    )
    try:
        handle.write(program)
        handle.close()
        process = subprocess.Popen(
            [binary, handle.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        events = deque(maxlen=MAX_EVENTS)
        diagnostics = deque(maxlen=20)
        seq = 0
        dropped = 0
        window_started = time.monotonic()
        window_count = 0
        last_flush = 0.0
        started_at = time.time()
        wall_offset = time.time() - time.monotonic()
        stopping = False

        def stop(_signum, _frame):
            nonlocal stopping
            stopping = True

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        while not stopping:
            now = time.monotonic()
            if now - window_started >= 1:
                window_started = now
                window_count = 0
            for key, _mask in selector.select(timeout=min(FLUSH_S, 0.25)):
                line = key.fileobj.readline()
                if not line:
                    if process.poll() is not None:
                        detail = " | ".join(diagnostics)
                        raise RuntimeError(
                            f"bpftrace exited with status {process.returncode}"
                            + (f": {detail}" if detail else "")
                        )
                    continue
                event = parse_line(line, names, subsystem_for, wall_offset)
                if event is None:
                    if line.strip():
                        diagnostics.append(line.strip())
                    continue
                if window_count >= MAX_EPS:
                    dropped += 1
                    continue
                seq += 1
                window_count += 1
                event["seq"] = seq
                events.append(event)
            if now - last_flush >= FLUSH_S:
                write_snapshot(events, seq=seq, dropped=dropped, names=names, started_at=started_at)
                last_flush = now
        write_snapshot(events, seq=seq, dropped=dropped, names=names, started_at=started_at)
    finally:
        try:
            process.terminate()
            process.wait(timeout=3)
        except (NameError, OSError, subprocess.TimeoutExpired):
            try:
                process.kill()
            except (NameError, OSError):
                pass
        try:
            os.unlink(handle.name)
        except OSError:
            pass


if __name__ == "__main__":
    run()
