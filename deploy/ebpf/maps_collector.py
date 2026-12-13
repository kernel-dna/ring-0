#!/usr/bin/env python3
"""Root-only collector for the address-space map of every process.

``/proc/<pid>/maps`` is gated by ``PTRACE_MODE_READ_FSCREDS``. The kernel-ai
web app runs as its own account with no capabilities, so left to itself it
sees the map of its own gunicorn workers and nothing else. This service reads
the maps as root and publishes a compact summary the backend just reads.

The snapshot is world-readable on purpose — same mode as the other collectors
— and therefore must not carry a virtual address. Kinds, library basenames,
stack tids and sizes are what the MEMORY card draws. ASLR slides stay here,
inside ``parse_maps``, and are discarded before the file is written.

A datagram on ``maps.sock`` asks for one pid immediately, so a click on a
process the last walk missed still gets a map instead of status totals.

It never reads ``smaps`` (the per-VMA file is huge). ``smaps_rollup`` and
``status`` give the resident totals. It never writes to the kernel.

The same walk counts every process's open descriptors by kind into
``fds.json`` for the process ring on the main page. The fd directory is gated
like the map. Only the counts leave: link targets, paths and socket addresses
stay here.
"""

import importlib.util
import json
import os
import socket
import stat
import sys
import time

BASE = os.environ.get("KERNEL_AI_BASE", "/opt/ring0/kernel-ai")
OUT_PATH = os.environ.get("MAPS_OUT", "/run/kernel-ai/maps.json")
SOCK_PATH = os.environ.get("MAPS_SOCK", "/run/kernel-ai/maps.sock")
FDS_PATH = os.environ.get("FDS_OUT", "/run/kernel-ai/fds.json")
INTERVAL = float(os.environ.get("MAPS_INTERVAL", "3"))
FD_KINDS = ("inet", "unix", "netlink", "socket", "pipe", "file", "device", "anon")


def _load(module_name):
    """Load one leaf module of the app by path.

    Importing ``kernel_ai.services.…`` the normal way would run the package's
    __init__ and build the whole Flask app inside this root process. ``memory``
    imports nothing from the package, so the classification of a VMA stays
    defined in exactly one place.
    """
    path = os.path.join(BASE, "kernel_ai", "services", f"{module_name}.py")
    spec = importlib.util.spec_from_file_location(f"_kai_{module_name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


memory = _load("memory")


def write_json(path, payload):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp, path)
    os.chmod(path, 0o644)


def _socket_kind(path):
    try:
        proto = os.getxattr(path, "system.sockprotoname").rstrip(b"\0").decode("ascii", "replace")
    except OSError:
        return "socket"
    if proto.startswith("UNIX"):
        return "unix"
    if proto.startswith(("TCP", "UDP", "SCTP", "MPTCP")):
        return "inet"
    if proto == "NETLINK":
        return "netlink"
    return "socket"


def fd_kinds(pid, proc="/proc"):
    """Open descriptors of one process counted by kind, or None if unreadable."""
    base = f"{proc}/{pid}/fd"
    try:
        names = os.listdir(base)
    except OSError:
        return None
    counts = dict.fromkeys(FD_KINDS, 0)
    for name in names:
        path = f"{base}/{name}"
        try:
            target = os.readlink(path)
        except OSError:
            continue
        if target.startswith("socket:["):
            counts[_socket_kind(path)] += 1
        elif target.startswith("pipe:"):
            counts["pipe"] += 1
        elif target.startswith("anon_inode:"):
            counts["anon"] += 1
        else:
            try:
                mode = os.stat(path).st_mode
            except OSError:
                continue
            if stat.S_ISREG(mode):
                counts["file"] += 1
            elif stat.S_ISFIFO(mode):
                counts["pipe"] += 1
            else:
                counts["device"] += 1
    return counts


def collect_fds(proc="/proc"):
    processes = {}
    try:
        names = os.listdir(proc)
    except OSError:
        names = []
    for name in names:
        if name.isdigit():
            counts = fd_kinds(name, proc)
            if counts is not None:
                processes[name] = counts
    return {"ts": time.time(), "processes": processes}


def write_fds():
    try:
        write_json(FDS_PATH, collect_fds())
    except Exception as exc:  # noqa: BLE001 - the map snapshot must not stop for this
        sys.stderr.write(f"fd collector error: {exc}\n")


def open_sock():
    try:
        os.unlink(SOCK_PATH)
    except OSError:
        pass
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.bind(SOCK_PATH)
    os.chmod(SOCK_PATH, 0o666)
    sock.setblocking(False)
    return sock


def collect_requested(sock, processes, threads):
    """Pids the backend asked for because a click missed the last walk."""
    changed = False
    while True:
        try:
            data, _addr = sock.recvfrom(64)
        except BlockingIOError:
            break
        except OSError as exc:
            sys.stderr.write(f"maps collector socket: {exc}\n")
            break
        try:
            pid = int(data.strip())
        except (TypeError, ValueError):
            continue
        row = memory.collect_one(pid)
        key = str(pid)
        if not row:
            status = memory._read(f"{memory.PROC}/{pid}/status") or ""
            tgid = memory._status_tgid(status, pid)
            if tgid != pid:
                row = memory.collect_one(tgid)
                key = str(tgid)
                if row:
                    threads[str(pid)] = key
        if row:
            processes[key] = row
            changed = True
    return changed


def main():
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    sock = open_sock()
    processes = {}
    last_full = 0.0
    while True:
        now = time.time()
        if now - last_full >= INTERVAL:
            try:
                payload = memory.collect_all(previous=processes)
                processes = payload.get("processes") or {}
                write_json(OUT_PATH, payload)
                last_full = now
                write_fds()
            except Exception as exc:  # noqa: BLE001 - keep the collector alive
                sys.stderr.write(f"maps collector error: {exc}\n")
        try:
            payload = None
            if os.path.exists(OUT_PATH):
                # threads from the last full walk, so an on-demand write keeps them
                pass
            threads = {}
            # Re-read threads from the last payload we wrote if we have it
            # via collect_all next time; for on-demand, rebuild aliases of
            # the pid we just added is enough (collect_requested updates threads).
            if collect_requested(sock, processes, threads):
                # merge any new thread aliases into a thin payload
                current_threads = {}
                try:
                    with open(OUT_PATH, "r", encoding="utf-8") as fh:
                        current_threads = json.load(fh).get("threads") or {}
                except (OSError, ValueError):
                    current_threads = {}
                current_threads.update(threads)
                write_json(OUT_PATH, {
                    "ts": time.time(),
                    "processes": processes,
                    "threads": current_threads,
                })
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"maps collector request error: {exc}\n")
        time.sleep(0.05)


if __name__ == "__main__":
    main()
