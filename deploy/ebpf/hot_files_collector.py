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

It also reports which parts of the writers' files and a few landmark files sit in
the page cache. Only root sees that truthfully: for a file the caller neither owns
nor may write, mincore() reports every page resident and cachestat() fails with
EPERM. Neither call reads file data or changes the cache.
"""

import ctypes
import ctypes.util
import errno
import json
import mmap
import os
import pwd
import stat
import sys
import time

OUT_PATH = os.environ.get("HOTFILES_OUT", "/run/kernel-ai/hotfiles.json")
INTERVAL = float(os.environ.get("HOTFILES_INTERVAL", "1.5"))
TOP_N = int(os.environ.get("HOTFILES_TOP_N", "14"))
PAGECACHE_FILES = [p for p in os.environ.get(
    "HOTFILES_PAGECACHE_FILES",
    "/var/log/syslog:/var/log/nginx/json_access.log:/var/log/nginx/access.log"
    ":/usr/bin/python3:/opt/ring0/kernel-ai/index.html",
).split(":") if p]
PAGECACHE_MAX_FILES = 24
# The web app caches its file list for 20 s; keep a writer's file sampled
# well past the cycle in which it stopped writing.
PAGECACHE_WRITER_MEMORY_S = 60.0
PAGECACHE_BUCKETS = 64
PAGECACHE_MAX_BYTES = 4 << 30
_HEX = "0123456789abcdef"
_PAGE = os.sysconf("SC_PAGE_SIZE")
# cachestat(2), Linux 6.5+; new syscalls share one number on every architecture.
_SYS_CACHESTAT = 451
_CAP_DAC_OVERRIDE = 1
_CAP_FOWNER = 3

_UID_CACHE = {}
_LIBC = None
_RECENT_WRITER_FILES = {}


class _CachestatRange(ctypes.Structure):
    _fields_ = [("off", ctypes.c_uint64), ("len", ctypes.c_uint64)]


class _Cachestat(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in (
        "nr_cache", "nr_dirty", "nr_writeback", "nr_evicted", "nr_recently_evicted")]


def _libc():
    global _LIBC
    if _LIBC is None:
        lib = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        lib.syscall.restype = ctypes.c_long
        lib.mmap.restype = ctypes.c_void_p
        lib.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        lib.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
        _LIBC = lib
    return _LIBC


def _cachestat(fd, offset, length):
    rng, out = _CachestatRange(offset, length), _Cachestat()
    rc = _libc().syscall(ctypes.c_long(_SYS_CACHESTAT), ctypes.c_int(fd), ctypes.byref(rng),
                         ctypes.byref(out), ctypes.c_uint(0))
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return out.nr_cache, out.nr_dirty, out.nr_writeback


def _mincore(fd, size):
    lib = _libc()
    addr = lib.mmap(None, size, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
    if addr is None or addr == ctypes.c_void_p(-1).value:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    try:
        pages = (size + _PAGE - 1) // _PAGE
        vec = (ctypes.c_ubyte * pages)()
        if lib.mincore(ctypes.c_void_p(addr), ctypes.c_size_t(size), vec) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        return [v & 1 for v in vec]
    finally:
        lib.munmap(ctypes.c_void_p(addr), ctypes.c_size_t(size))


def _effective_caps():
    try:
        with open("/proc/self/status", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("CapEff:"):
                    return int(line.split()[1], 16)
    except (OSError, ValueError):
        pass
    return 0


def mincore_is_truthful(st, caps=None):
    """Since Linux 5.0 mincore() reports every page as resident unless the caller
    owns the file or could open it for writing (the same rule cachestat() enforces
    with EPERM)."""
    if st.st_uid == os.geteuid():
        return True
    caps = _effective_caps() if caps is None else caps
    if caps & ((1 << _CAP_FOWNER) | (1 << _CAP_DAC_OVERRIDE)):
        return True
    if st.st_mode & stat.S_IWOTH:
        return True
    in_group = st.st_gid == os.getegid() or st.st_gid in os.getgroups()
    return bool(st.st_mode & stat.S_IWGRP and in_group)


def hex_map(counts, sizes):
    """One hex digit per bucket: share of its pages, never 0 when any page counts."""
    out = []
    for n, size in zip(counts, sizes):
        level = round(15 * n / size) if size else 0
        out.append(_HEX[max(1, level) if n else 0])
    return "".join(out)


def page_cache_state(path, buckets=PAGECACHE_BUCKETS, cachestat=_cachestat, mincore=_mincore):
    """Page-cache residency of one regular file, split into up to ``buckets`` slices."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= PAGECACHE_MAX_BYTES:
            return None
        pages = (st.st_size + _PAGE - 1) // _PAGE
        n = min(buckets, pages)
        bounds = [pages * i // n for i in range(n + 1)]
        sizes = [bounds[i + 1] - bounds[i] for i in range(n)]
        denied = {"path": path, "pages": pages, "page_size": _PAGE, "cached": None, "dirty": None,
                  "writeback": None, "method": "denied", "cache_map": None, "dirty_map": None}
        try:
            rows = [cachestat(fd, bounds[i] * _PAGE, sizes[i] * _PAGE) for i in range(n)]
            cached, dirty, writeback = ([r[k] for r in rows] for k in range(3))
            method = "cachestat"
        except OSError as exc:
            if exc.errno == errno.EPERM:
                return denied
            if exc.errno not in (errno.ENOSYS, errno.EINVAL):
                raise
            if not mincore_is_truthful(st):
                return denied
            vec = mincore(fd, st.st_size)
            cached = [sum(vec[bounds[i]:bounds[i + 1]]) for i in range(n)]
            dirty = writeback = None
            method = "mincore"
        return {
            "path": path,
            "pages": pages,
            "page_size": _PAGE,
            "cached": sum(cached),
            "dirty": sum(dirty) if dirty is not None else None,
            "writeback": sum(writeback) if writeback is not None else None,
            "method": method,
            "cache_map": hex_map(cached, sizes),
            "dirty_map": hex_map(dirty, sizes) if dirty is not None else None,
        }
    finally:
        os.close(fd)


def page_cache_snapshot(paths):
    out, seen = [], set()
    for path in paths:
        if len(out) >= PAGECACHE_MAX_FILES:
            break
        real = os.path.realpath(path)
        if real in seen or not os.path.isfile(real):
            continue
        seen.add(real)
        try:
            state = page_cache_state(real)
        except OSError:
            continue
        if state:
            out.append(state)
    return out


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


def recent_writer_files(files, now, memory=_RECENT_WRITER_FILES):
    """Files written in the last PAGECACHE_WRITER_MEMORY_S seconds, newest first."""
    for f in files:
        if not f.endswith(" (deleted)"):
            memory[f] = now
    for f, seen in list(memory.items()):
        if now - seen > PAGECACHE_WRITER_MEMORY_S:
            del memory[f]
    return sorted(memory, key=memory.get, reverse=True)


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
    writer_files = recent_writer_files([f for r in top for f in r["files"]], now)
    payload = {
        "ts": now,
        "writers": top,
        "accessible_procs": total,
        "visible_user": "ALL",
        "source": "collector",
        "note": "system-wide via root collector (/proc/*/io)",
        "pagecache": page_cache_snapshot(PAGECACHE_FILES + writer_files),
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
