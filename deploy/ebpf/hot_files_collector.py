#!/usr/bin/env python3
"""Root-only collector for system-wide filesystem write activity.

The kernel-ai web app runs unprivileged (User=kernel-ai, no capabilities), so it
can only read ``/proc/<pid>/io`` for its own processes. To show *all* writers (nginx, root
daemons, databases, ...) this tiny service runs as root, samples every process's
I/O counters every ``HOTFILES_INTERVAL`` seconds, computes per-process write
rates, and writes a compact JSON snapshot the app reads for the LIVE WRITERS
visualisation.

Strictly read-only: it only reads procfs and never writes to the kernel.

Fields from /proc/<pid>/io:
  wchar       - bytes handed to write()/pwrite() (may land in the page cache)
  rchar       - bytes handed to read()/pread()
  write_bytes - bytes actually issued to the block device
"""

import json
import os
import pwd
import sys
import time

OUT_PATH = os.environ.get("HOTFILES_OUT", "/run/kernel-ai/hotfiles.json")
INTERVAL = float(os.environ.get("HOTFILES_INTERVAL", "1.5"))
TOP_N = int(os.environ.get("HOTFILES_TOP_N", "14"))

_UID_CACHE = {}


def _uid_name(uid):
    if uid not in _UID_CACHE:
        try:
            _UID_CACHE[uid] = pwd.getpwuid(uid).pw_name
        except (KeyError, OSError):
            _UID_CACHE[uid] = str(uid)
    return _UID_CACHE[uid]


def _read_io(pid):
    out = {}
    try:
        with open(f"/proc/{pid}/io", "r", encoding="utf-8") as fh:
            for line in fh:
                k, _, v = line.partition(":")
                try:
                    out[k.strip()] = int(v.strip())
                except ValueError:
                    pass
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
        return None
    return out


def _proc_meta(pid):
    name = "?"
    uid = 0
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as fh:
            name = fh.read().strip() or "?"
    except OSError:
        pass
    try:
        st = os.stat(f"/proc/{pid}")
        uid = st.st_uid
    except OSError:
        pass
    return name, uid


def _open_files(pid, limit=3):
    files = []
    fd_dir = f"/proc/{pid}/fd"
    try:
        for fd in os.listdir(fd_dir):
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if not target.startswith("/"):
                continue
            if target.startswith(("/proc", "/sys", "/dev")):
                continue
            # skip sockets/pipes/anon which readlink renders in brackets
            if target.startswith(("socket:", "pipe:", "anon_inode:", "[")):
                continue
            files.append(target)
            if len(files) >= limit:
                break
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
        pass
    return files


def build(prev, prev_ts):
    now = time.time()
    dt = max(0.001, now - prev_ts) if prev_ts else 1.0
    cur = {}
    rows = []
    total = 0
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        io = _read_io(entry)
        if io is None:
            continue
        total += 1
        wchar = io.get("wchar", 0)
        rchar = io.get("rchar", 0)
        wbytes = io.get("write_bytes", 0)
        cur[entry] = (wchar, rchar, wbytes)
        pv = prev.get(entry)
        if not pv:
            continue
        w_rate = max(0.0, (wchar - pv[0]) / dt)
        r_rate = max(0.0, (rchar - pv[1]) / dt)
        wb_rate = max(0.0, (wbytes - pv[2]) / dt)
        if w_rate < 1 and r_rate < 1 and wb_rate < 1:
            continue
        name, uid = _proc_meta(entry)
        rows.append({
            "pid": int(entry),
            "name": name,
            "user": _uid_name(uid),
            "write_bps": round(w_rate, 1),
            "read_bps": round(r_rate, 1),
            "disk_write_bps": round(wb_rate, 1),
            "_uid": uid,
        })

    rows.sort(key=lambda r: r["write_bps"] + r["disk_write_bps"], reverse=True)
    top = rows[:TOP_N]
    # Resolve open files only for the top writers (keeps the scan cheap).
    for r in top:
        r["files"] = _open_files(r["pid"])
        r.pop("_uid", None)
    payload = {
        "ts": now,
        "writers": top,
        "accessible_procs": total,
        "visible_user": "ALL",
        "source": "collector",
        "note": "system-wide via root collector (/proc/*/io)",
    }
    return payload, cur, now


def write_snapshot(payload):
    tmp = OUT_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp, OUT_PATH)
    os.chmod(OUT_PATH, 0o644)


def main():
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    # First pass seeds the counter baseline; its rate rows are discarded.
    _payload, prev, prev_ts = build({}, None)
    time.sleep(INTERVAL)
    while True:
        try:
            payload, cur, ts = build(prev, prev_ts)
            write_snapshot(payload)
            prev = cur
            prev_ts = ts
        except Exception as exc:  # noqa: BLE001 - keep the collector alive
            sys.stderr.write(f"hotfiles collector error: {exc}\n")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
