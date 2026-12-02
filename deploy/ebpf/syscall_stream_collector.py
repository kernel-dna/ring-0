#!/usr/bin/env python3
"""Privileged Stage 6 L2 syscall stream → unix datagram for kernel-ai-ml.

The ML worker (www-data) binds ``KERNEL_AI_ML_SEQ_SOCKET`` and scores STIDE;
this process only *emits* normalized events. Do not put CAP_DAC_READ_SEARCH on
the ML unit — keep privileges here.

Modes:
  audit  — follow ``/var/log/audit/audit.log`` for key=ml_syscall (v1)
  sensor — read the Go eBPF sensor's security socket (no auditd, no extra probes)
  demo   — emit a synthetic exec/connect-ish chain every few seconds (wiring test)
  ebpf   — draft: bpftrace ``raw_syscalls:sys_enter`` → same SyscallEvent contract

See docs/ML_STAGE6_L2_COLLECTOR.md
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

# Allow importing the shared contract when running from the project tree.
_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from kernel_ai.ml.collectors.base import (  # noqa: E402
    ALLOWED_SYSCALLS,
    SYSCALL_NR_TO_NAME,
    SyscallEvent,
    encode_events,
    resolve_syscall_name,
)
from kernel_ai.ml.normal_dataset import CgroupMap  # noqa: E402
from kernel_ai.ml.sequence_deep.judge import call_context, token_args  # noqa: E402

SOCKET_PATH = os.environ.get("KERNEL_AI_ML_SEQ_SOCKET", "/run/kernel-ai/ml-syscall.sock")
MODE = os.environ.get("KERNEL_AI_ML_SEQ_COLLECTOR_MODE", "audit").strip().lower()
AUDIT_LOG = os.environ.get("KERNEL_AI_ML_AUDIT_LOG", "/var/log/audit/audit.log")
BATCH_MAX = int(os.environ.get("KERNEL_AI_ML_SEQ_BATCH", "32"))
GLOBAL_RATE = float(os.environ.get("KERNEL_AI_ML_SEQ_MAX_EPS", "5000"))
DEMO_EVERY = float(os.environ.get("KERNEL_AI_ML_SEQ_DEMO_EVERY", "5.0"))
SENSOR_SOCKET = os.environ.get(
    "KERNEL_AI_ML_SENSOR_SOCKET", "/run/kernel-ai-sensor/sensor-security.sock"
)
BPFTRACE_BIN = os.environ.get("KERNEL_AI_ML_BPFTRACE", "bpftrace")
# Optional hard cap on how long the draft ebpf mode runs (seconds). 0 = forever.
EBPF_SECONDS = float(os.environ.get("KERNEL_AI_ML_EBPF_SECONDS", "0") or 0)

_SYSCALL_RE = re.compile(
    r"type=SYSCALL\s+msg=audit\((?P<ts>[0-9.]+):[0-9]+\):\s+"
    r"(?:.*?\s)?arch=(?P<arch>[0-9a-fA-Fx]+)\s+"
    r"(?:.*?\s)?syscall=(?P<nr>[0-9]+)\s+"
    r"(?:.*?\s)?pid=(?P<pid>[0-9]+)\s+"
    r"(?:.*?\s)?uid=(?P<uid>[0-9]+)\s+"
    r"(?:.*?\s)?comm=\"(?P<comm>[^\"]*)\""
)


class DatagramEmitter:
    def __init__(self, path: str) -> None:
        self.path = path
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sent = 0
        self.dropped = 0
        self._window_t = time.time()
        self._window_n = 0

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def emit(self, events: list[SyscallEvent]) -> None:
        if not events:
            return
        now = time.time()
        if now - self._window_t >= 1.0:
            self._window_t = now
            self._window_n = 0
        room = max(0, int(GLOBAL_RATE) - self._window_n)
        if room <= 0:
            self.dropped += len(events)
            return
        if len(events) > room:
            self.dropped += len(events) - room
            events = events[:room]
        payload = encode_events(events)
        try:
            self._sock.sendto(payload, self.path)
            self.sent += len(events)
            self._window_n += len(events)
        except OSError:
            self.dropped += len(events)


def _parse_audit_line(line: str) -> SyscallEvent | None:
    # Prefer key=ml_syscall lines when present; still accept any SYSCALL and
    # filter by allowlisted numbers (rules may omit key in the text body).
    # Numbers collide across arches (x86_64 56=clone vs aarch64 56=openat) —
    # always resolve via audit arch=.
    if "type=SYSCALL" not in line:
        return None
    m = _SYSCALL_RE.search(line)
    if not m:
        return None
    try:
        arch_raw = m.group("arch")
        # audit emits hex without 0x (e.g. c00000b7); tolerate 0x prefix too
        arch = int(arch_raw, 16) if not arch_raw.lower().startswith("0x") else int(arch_raw, 0)
    except ValueError:
        arch = None
    nr = int(m.group("nr"))
    name = resolve_syscall_name(nr, arch)
    if name is None:
        return None
    return SyscallEvent(
        ts=float(m.group("ts")),
        pid=int(m.group("pid")),
        uid=int(m.group("uid")),
        comm=m.group("comm") or "?",
        syscall=name,
    )


def run_audit(emitter: DatagramEmitter) -> None:
    """Follow ``AUDIT_LOG`` by name (survive logrotate → ``audit.log.N``)."""
    path = AUDIT_LOG
    print(f"[syscall-collector] mode=audit following {path} → {SOCKET_PATH}", flush=True)

    batch: list[SyscallEvent] = []
    last_flush = time.time()
    last_stat = time.time()
    fh = None
    followed_ino: int | None = None

    def _open_log(*, from_start: bool) -> None:
        """Open ``path`` by name. ``from_start`` after rotate; END only on first attach."""
        nonlocal fh, followed_ino
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
            fh = None
        while not os.path.exists(path):
            time.sleep(1.0)
        fh = open(path, "r", encoding="utf-8", errors="ignore")
        if from_start:
            fh.seek(0)
        else:
            fh.seek(0, os.SEEK_END)
        followed_ino = os.fstat(fh.fileno()).st_ino
        print(
            f"[syscall-collector] opened {path} ino={followed_ino} "
            f"from_start={from_start}",
            flush=True,
        )

    def _rotated() -> bool:
        try:
            return os.stat(path).st_ino != followed_ino
        except OSError:
            return True

    _open_log(from_start=False)
    assert fh is not None
    while True:
        if _rotated():
            if batch:
                emitter.emit(batch)
                batch = []
            # New inode after logrotate — read from byte 0 or we skip the burst
            # already written before we reopen.
            _open_log(from_start=True)
            assert fh is not None
        line = fh.readline()
        if not line:
            if batch and (time.time() - last_flush) >= 0.2:
                emitter.emit(batch)
                batch = []
                last_flush = time.time()
            if time.time() - last_stat >= 30:
                print(
                    f"[syscall-collector] sent={emitter.sent} dropped={emitter.dropped}",
                    flush=True,
                )
                last_stat = time.time()
            time.sleep(0.05)
            continue
        ev = _parse_audit_line(line)
        if ev is None:
            continue
        batch.append(ev)
        if len(batch) >= BATCH_MAX:
            emitter.emit(batch)
            batch = []
            last_flush = time.time()


# Quiet host-like chains for demo/e2e (also used by polygon stream).
DEMO_NORMAL_CHAINS = [
    ["openat", "read", "read", "close"],
    ["futex", "futex", "poll", "futex"],
    ["recvfrom", "recvfrom", "sendto", "recvfrom"],
    ["epoll_wait", "read", "write", "epoll_wait"],
]
# Known-token odd order (mimicry-shaped) — Stage 8 target (STIDE often blind).
DEMO_MIMICRY_CHAIN = ["openat", "clone", "sendto", "mmap", "write", "futex", "exit"]
# Novel allowlisted tokens — Stage 4 STIDE should fire (not in warm demo vocab).
DEMO_NOVEL_CHAIN = [
    "ptrace",
    "process_vm_writev",
    "memfd_create",
    "execve",
    "connect",
    "dup2",
    "setuid",
]


def _events_from_chain(chain: list[str], *, pid: int, comm: str, ts: float) -> list[SyscallEvent]:
    uid = os.getuid()
    return [
        SyscallEvent(ts=ts + i * 0.001, pid=pid, uid=uid, comm=comm, syscall=name)
        for i, name in enumerate(chain)
    ]


# The calls whose token carries an argument in Stage 8's richer alphabets.
_ARG_CALLS = frozenset({"execve", "execveat", "connect", "bind"})


def _parse_sensor_event(payload: dict, cgroups: CgroupMap | None = None) -> SyscallEvent | None:
    """KernelEventV1 (Go sensor) → the L2 SyscallEvent contract.

    With ``cgroups`` the event also carries Stage 8's context, resolved on receipt
    as the normal recorder resolves it: a job's scope may be gone by the time the
    worker reads the datagram.
    """
    if payload.get("kind") != "syscall_span":
        return None
    span = payload.get("syscall")
    if not isinstance(span, dict):
        return None
    name = str(span.get("name") or "").strip()
    if not name or name not in ALLOWED_SYSCALLS:
        return None
    # end_monotonic_ns is boot-relative; the contract wants wall seconds and
    # only uses it for ordering, so the receive clock is close enough.
    try:
        pid = int(payload.get("pid") or 0)
        comm = str(payload.get("comm") or "?")[:64]
        context = None
        if cgroups is not None:
            path = None
            cgroup_id = int(payload.get("cgroup_id") or 0)
            if cgroup_id:
                cgroups.observe(cgroup_id, pid)
                path = cgroups.seen.get(cgroup_id)
            context = call_context(path, comm)
        return SyscallEvent(
            ts=time.time(),
            pid=pid,
            uid=int(payload.get("uid") or 0),
            comm=comm,
            syscall=name[:64],
            context=context,
            args=token_args(span) if name in _ARG_CALLS else None,
        )
    except (TypeError, ValueError):
        return None


def run_sensor(emitter: DatagramEmitter) -> None:
    """Consume the Go sensor's security-class socket.

    The sensor already traces raw_syscalls for the visualisation; the security
    class rides the same two tracepoints with a zero duration floor, so this
    mode costs no extra probes and does not need auditd at all. Reconnects on
    its own because the sensor unit restarts independently of this one.
    """
    print(
        f"[syscall-collector] mode=sensor reading {SENSOR_SOCKET} → {SOCKET_PATH}",
        flush=True,
    )
    batch: list[SyscallEvent] = []
    last_flush = last_stat = time.time()
    sock: socket.socket | None = None
    buf = b""
    cgroups = CgroupMap()
    day = int(time.time() // 86400)

    while True:
        if int(time.time() // 86400) != day:
            # A finished job's scope never comes back; forget the day's ids as the recorder does.
            day = int(time.time() // 86400)
            cgroups.new_day()
        if sock is None:
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                sock.settimeout(1.0)
                sock.connect(SENSOR_SOCKET)
                buf = b""
                print(f"[syscall-collector] connected to {SENSOR_SOCKET}", flush=True)
            except OSError as exc:
                if sock is not None:
                    sock.close()
                sock = None
                print(f"[syscall-collector] sensor connect failed: {exc}", flush=True)
                time.sleep(2.0)
                continue

        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            chunk = b""
        except OSError as exc:
            print(f"[syscall-collector] sensor recv failed: {exc}", flush=True)
            sock.close()
            sock = None
            continue
        else:
            if not chunk:
                print("[syscall-collector] sensor closed the stream", flush=True)
                sock.close()
                sock = None
                continue

        if chunk:
            buf += chunk
            lines = buf.split(b"\n")
            buf = lines.pop()
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except (ValueError, TypeError):
                    continue
                if not isinstance(payload, dict):
                    continue
                ev = _parse_sensor_event(payload, cgroups)
                if ev is None:
                    continue
                batch.append(ev)
                if len(batch) >= BATCH_MAX:
                    emitter.emit(batch)
                    batch = []
                    last_flush = time.time()

        now = time.time()
        if batch and (now - last_flush) >= 0.2:
            emitter.emit(batch)
            batch = []
            last_flush = now
        if now - last_stat >= 30:
            print(
                f"[syscall-collector] sent={emitter.sent} dropped={emitter.dropped}",
                flush=True,
            )
            last_stat = now


def run_demo(emitter: DatagramEmitter, *, bursts: int | None = None) -> None:
    """Emit normal chains, then periodic mimicry bursts.

    ``bursts`` — if set, emit that many cycles and exit (e2e/tests). None = forever.
    """
    print(f"[syscall-collector] mode=demo → {SOCKET_PATH} every {DEMO_EVERY}s", flush=True)
    pid = os.getpid()
    cycle = 0
    while True:
        ts = time.time()
        chain = DEMO_NORMAL_CHAINS[cycle % len(DEMO_NORMAL_CHAINS)]
        # Every 3rd: mimicry (Stage 8). Every 6th: novel chain (Stage 4 STIDE).
        if cycle % 6 == 5:
            # Repeat so per-pid window reaches SEQ_PID_MIN_WINDOW quickly.
            chain = DEMO_NOVEL_CHAIN * 10
            comm = "novel"
            pid = os.getpid() + 17_000
        elif cycle % 3 == 2:
            chain = DEMO_MIMICRY_CHAIN
            comm = "mimic"
            pid = os.getpid()
        else:
            comm = "demo"
            pid = os.getpid()
        events = _events_from_chain(chain, pid=pid, comm=comm, ts=ts)
        emitter.emit(events)
        print(
            f"[syscall-collector] demo cycle={cycle} comm={comm} n={len(events)} "
            f"sent={emitter.sent} drop={emitter.dropped}",
            flush=True,
        )
        cycle += 1
        if bursts is not None and cycle >= bursts:
            return
        time.sleep(max(0.05, DEMO_EVERY))


def _ebpf_allowlist_nrs() -> list[int]:
    return sorted(SYSCALL_NR_TO_NAME.keys())


def _build_bpftrace_program() -> str:
    """Allowlisted sys_enter → one line per event.

    bpftrace 0.14 on this host rejects a single huge OR (≈20+ ids) at load
    time, so we emit several probes with small OR chunks. Userspace still
    filters via ``resolve_syscall_name`` / ``ALLOWED_SYSCALLS``.

    Format: ``nsecs pid uid comm nr``
    """
    nrs = _ebpf_allowlist_nrs()
    if not nrs:
        raise RuntimeError("empty host syscall allowlist map")
    chunk = max(1, int(os.environ.get("KERNEL_AI_ML_EBPF_OR_CHUNK", "8") or 8))
    blocks: list[str] = []
    for i in range(0, len(nrs), chunk):
        part = nrs[i : i + chunk]
        pred = " || ".join(f"args->id == {nr}" for nr in part)
        blocks.append(
            "tracepoint:raw_syscalls:sys_enter\n"
            f"/comm != \"bpftrace\" && ({pred})/\n"
            "{\n"
            '  printf("%lu %d %d %s %ld\\n", nsecs, pid, uid, comm, args->id);\n'
            "}\n"
        )
    return "\n".join(blocks)


def _ebpf_allowlist_predicate() -> tuple[str, int]:
    """Back-compat helper for logging (count of allowlisted NRs)."""
    nrs = _ebpf_allowlist_nrs()
    return "", len(nrs)


def _parse_ebpf_line(line: str) -> SyscallEvent | None:
    parts = line.strip().split()
    if len(parts) < 5:
        return None
    try:
        nsecs = int(parts[0])
        pid = int(parts[1])
        uid = int(parts[2])
        # comm is a single token from bpftrace %s on task->comm
        comm = parts[3][:64] or "?"
        nr = int(parts[4])
    except ValueError:
        return None
    name = resolve_syscall_name(nr)
    if name is None or name not in ALLOWED_SYSCALLS:
        return None
    return SyscallEvent(
        ts=nsecs / 1_000_000_000.0,
        pid=pid,
        uid=uid,
        comm=comm,
        syscall=name,
    )


def run_ebpf(emitter: DatagramEmitter) -> None:
    """Draft L3 path: bpftrace raw_syscalls → same datagram contract as audit.

    Requires root (or CAP_BPF/CAP_PERFMON) and ``bpftrace`` on PATH.
    Does not replace audit as the default systemd mode — opt-in via
    ``KERNEL_AI_ML_SEQ_COLLECTOR_MODE=ebpf``.
    """
    bin_path = shutil.which(BPFTRACE_BIN) or BPFTRACE_BIN
    if not shutil.which(BPFTRACE_BIN) and not os.path.isfile(bin_path):
        raise SystemExit(
            f"[syscall-collector] ebpf mode needs bpftrace ({BPFTRACE_BIN}); "
            "install package 'bpftrace' or set KERNEL_AI_ML_BPFTRACE"
        )
    program = _build_bpftrace_program()
    _, n_nrs = _ebpf_allowlist_predicate()
    n_probes = program.count("tracepoint:raw_syscalls:sys_enter")
    print(
        f"[syscall-collector] mode=ebpf (draft) bpftrace={bin_path} "
        f"allowlist_nrs={n_nrs} probes={n_probes} → {SOCKET_PATH}",
        flush=True,
    )
    # Write program to a temp file — long -e strings + many probes are fragile.
    with tempfile.NamedTemporaryFile("w", suffix=".bt", delete=False) as fh:
        fh.write(program)
        bt_path = fh.name
    cmd = [bin_path, "-q", bt_path]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdout is not None
    batch: list[SyscallEvent] = []
    last_flush = time.time()
    last_stat = time.time()
    started = time.time()

    def _stop(*_args: object) -> None:
        try:
            proc.send_signal(signal.SIGINT)
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    try:
        while True:
            if EBPF_SECONDS > 0 and (time.time() - started) >= EBPF_SECONDS:
                print("[syscall-collector] ebpf time box reached, exiting", flush=True)
                break
            if proc.poll() is not None:
                err = ""
                if proc.stderr is not None:
                    err = proc.stderr.read() or ""
                raise RuntimeError(
                    f"bpftrace exited code={proc.returncode}: {err.strip()[:500]}"
                )
            line = proc.stdout.readline()
            if not line:
                if batch and (time.time() - last_flush) >= 0.2:
                    emitter.emit(batch)
                    batch = []
                    last_flush = time.time()
                if time.time() - last_stat >= 30:
                    print(
                        f"[syscall-collector] sent={emitter.sent} dropped={emitter.dropped}",
                        flush=True,
                    )
                    last_stat = time.time()
                time.sleep(0.01)
                continue
            ev = _parse_ebpf_line(line)
            if ev is None:
                continue
            batch.append(ev)
            if len(batch) >= BATCH_MAX:
                emitter.emit(batch)
                batch = []
                last_flush = time.time()
    finally:
        if batch:
            emitter.emit(batch)
        _stop()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        try:
            os.unlink(bt_path)
        except OSError:
            pass
        print(
            f"[syscall-collector] ebpf stopped sent={emitter.sent} dropped={emitter.dropped}",
            flush=True,
        )


def main() -> int:
    os.makedirs(os.path.dirname(SOCKET_PATH) or ".", exist_ok=True)
    emitter = DatagramEmitter(SOCKET_PATH)
    bursts_env = os.environ.get("KERNEL_AI_ML_SEQ_DEMO_BURSTS", "").strip()
    bursts = int(bursts_env) if bursts_env.isdigit() else None
    try:
        if MODE == "demo":
            run_demo(emitter, bursts=bursts)
        elif MODE == "ebpf":
            run_ebpf(emitter)
        elif MODE == "audit":
            run_audit(emitter)
        elif MODE == "sensor":
            run_sensor(emitter)
        else:
            print(
                f"[syscall-collector] unknown mode={MODE!r} (use audit|sensor|demo|ebpf)",
                flush=True,
            )
            return 2
    except KeyboardInterrupt:
        pass
    finally:
        emitter.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
