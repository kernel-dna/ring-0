#!/usr/bin/env python3
"""Record the sensor's security syscall stream to disk (frozen normal dataset).

A second, passive subscriber on the sensor's security socket, next to
kernel-ai-ml-syscall-collector. It never talks to the ML worker, so it records
the same events whether Stage 4 is on or off.

The sensor gives each subscriber a 64-message queue and drops for any client
that falls behind, so the receive loop only copies bytes; see
kernel_ai/ml/normal_dataset.py for the layout and the replay reader.
"""

from __future__ import annotations

import importlib.util
import os
import signal
import socket
import sys
import time

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# Loaded by path: importing it as kernel_ai.ml.* runs kernel_ai/__init__.py,
# which builds the Flask app (~40 MB RSS) under this unit's MemoryMax=64M.
_spec = importlib.util.spec_from_file_location(
    "normal_dataset", os.path.join(_ROOT, "kernel_ai", "ml", "normal_dataset.py")
)
assert _spec is not None and _spec.loader is not None
_normal_dataset = importlib.util.module_from_spec(_spec)
sys.modules["normal_dataset"] = _normal_dataset
_spec.loader.exec_module(_normal_dataset)
HourlyRecorder = _normal_dataset.HourlyRecorder
CgroupMap = _normal_dataset.CgroupMap

SENSOR_SOCKET = os.environ.get(
    "KERNEL_AI_NORMAL_SENSOR_SOCKET", "/run/kernel-ai-sensor/sensor-security.sock"
)
SENSOR_BINARY = os.environ.get(
    "KERNEL_AI_NORMAL_SENSOR_BINARY", "/opt/ring0/kernel-ai/bin/kernel-ai-sensor"
)
OUT_DIR = os.environ.get("KERNEL_AI_NORMAL_DIR", "/var/lib/kernel-ai-normal")
MAX_BYTES = int(float(os.environ.get("KERNEL_AI_NORMAL_MAX_GB", "3")) * (1 << 30))
MIN_FREE_BYTES = int(float(os.environ.get("KERNEL_AI_NORMAL_MIN_FREE_GB", "4")) * (1 << 30))
FLUSH_SEC = float(os.environ.get("KERNEL_AI_NORMAL_FLUSH_SEC", "30"))
# Empty disables the cgroup_id → unit mapping (cgroups.json per day).
CGROUP_ROOT = os.environ.get("KERNEL_AI_NORMAL_CGROUP_ROOT", "/sys/fs/cgroup")
STAT_EVERY = 60.0

_stop = False


def _on_signal(*_args: object) -> None:
    global _stop
    _stop = True


def main() -> int:
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    rec = HourlyRecorder(
        OUT_DIR,
        sensor_socket=SENSOR_SOCKET,
        sensor_binary=SENSOR_BINARY,
        flush_sec=FLUSH_SEC,
        max_bytes=MAX_BYTES,
        min_free_bytes=MIN_FREE_BYTES,
        cgroups=CgroupMap(CGROUP_ROOT) if CGROUP_ROOT else None,
    )
    print(
        f"[normal-recorder] {SENSOR_SOCKET} -> {OUT_DIR} "
        f"max={MAX_BYTES >> 20}MiB min_free={MIN_FREE_BYTES >> 20}MiB",
        flush=True,
    )
    sock: socket.socket | None = None
    buf = b""
    total = 0
    last_stat = time.time()

    try:
        while not _stop:
            if sock is None:
                try:
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                    sock.settimeout(1.0)
                    sock.connect(SENSOR_SOCKET)
                    buf = b""
                    rec.connected()
                    print(f"[normal-recorder] connected to {SENSOR_SOCKET}", flush=True)
                except OSError as exc:
                    if sock is not None:
                        sock.close()
                    sock = None
                    print(f"[normal-recorder] sensor connect failed: {exc}", flush=True)
                    rec.tick()
                    time.sleep(2.0)
                    continue

            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                chunk = None
            except OSError as exc:
                print(f"[normal-recorder] sensor recv failed: {exc}", flush=True)
                chunk = b""
            if chunk == b"":
                print("[normal-recorder] sensor closed the stream", flush=True)
                sock.close()
                sock = None
                rec.disconnected()
                continue

            if chunk:
                buf += chunk
                *lines, buf = buf.split(b"\n")
                for line in lines:
                    if line:
                        rec.write(line)
                        total += 1
            rec.tick()

            now = time.time()
            if now - last_stat >= STAT_EVERY:
                st = rec.stats
                print(
                    f"[normal-recorder] recorded={total} hour={st.hour if st else '-'} "
                    f"hour_events={st.events if st else 0} "
                    f"skipped_low_disk={st.skipped_low_disk if st else 0} "
                    f"cgroups={len(rec.cgroups.seen) if rec.cgroups else '-'}"
                    f"/scans={rec.cgroups.scans if rec.cgroups else '-'}",
                    flush=True,
                )
                for day in rec.removed_days:
                    print(f"[normal-recorder] budget: removed {day}", flush=True)
                rec.removed_days.clear()
                last_stat = now
    finally:
        rec.close()
        if sock is not None:
            sock.close()
        print(f"[normal-recorder] stopped recorded={total}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
