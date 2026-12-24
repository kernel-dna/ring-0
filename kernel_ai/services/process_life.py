"""Process Life Trace: lives as the names broker's journal keeps them (deploy/ebpf/life_journal.py).

Open lives come from the broker's snapshot, rewritten every few seconds; ended ones from the
journal, a line per life in ``<dir>/<YYYY-MM-DD>/<HH>.jsonl`` by the UTC hour it ended. A life
is named ``<pid>:<start>``, the start in USER_HZ ticks since boot as /proc/<pid>/stat counts it.
"""

from __future__ import annotations

import grp
import json
import logging
import os
import pwd
import re
import socket
import threading
import time

from . import life_follow
from .syscall_genome import public_unit

LIVES_SNAPSHOT = os.environ.get("KERNEL_PROCESS_LIVES_SNAPSHOT", "/run/kernel-ai/process-lives.json")
LIVES_DIR = os.environ.get("KERNEL_PROCESS_LIVES_DIR", "/var/lib/kernel-ai-lives")
FOLLOW_SOCKET = os.environ.get("KERNEL_SENSOR_FOLLOW_SOCKET", "/run/kernel-ai/sensor-follow.sock")
FOLLOW_TIMEOUT_S = 1.0
# the sensor keeps a reply under 192 KiB
_FOLLOW_REPLY_BYTES = 1 << 18
PROC = "/proc"
USER_HZ = 100
KEEP_S = 48 * 3600
# the broker writes every 5 s; a snapshot this old means no broker is writing it
SNAPSHOT_STALE_S = 30
ENDED_MAX = 300
LIFE_KEY = re.compile(r"[1-9]\d{0,9}:\d{1,20}")
_HOUR_FILE = re.compile(r"\d{4}-\d{2}-\d{2}/\d{2}\.jsonl")

_log = logging.getLogger(__name__)
_lock = threading.Lock()
# path → (mtime, size, [(summary, offset)]), oldest first in the file
_hours = {}


def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _snapshot(now):
    payload = _read_json(LIVES_SNAPSHOT)
    if not isinstance(payload, dict) or not isinstance(payload.get("lives"), list):
        return None
    payload["stale"] = now - float(payload.get("ts") or 0) > SNAPSHOT_STALE_S
    return payload


def _summary(record):
    end = record.get("end") or None
    return {
        "key": record.get("key"),
        "pid": record.get("pid"),
        "name": record.get("exe") or record.get("comm") or "?",
        "unit": record.get("unit"),
        "born": record.get("born"),
        "ended": end.get("t") if end else None,
        "end": end,
        "marks": len(record.get("marks") or []) + int(record.get("skipped") or 0),
        "mutations": int((record.get("counts") or {}).get("mutation") or 0),
        "via": record.get("via"),
        "execs": int((record.get("counts") or {}).get("exec") or 0),
        "ppid": record.get("ppid"),
    }


def _hour_files(now):
    """The journal's hour files within the keep, newest first."""
    try:
        days = sorted(os.listdir(LIVES_DIR), reverse=True)
    except OSError:
        return []
    files = []
    for day in days:
        try:
            names = sorted(os.listdir(os.path.join(LIVES_DIR, day)), reverse=True)
        except OSError:
            continue
        for name in names:
            relative = f"{day}/{name}"
            if not _HOUR_FILE.fullmatch(relative):
                continue
            path = os.path.join(LIVES_DIR, relative)
            try:
                stat = os.stat(path)
            except OSError:
                continue
            if now - stat.st_mtime <= KEEP_S:
                files.append((path, stat))
    return files


def _index(path, stat):
    """An hour file's lives as summaries with the offset of each line, read again only once
    the file has grown."""
    with _lock:
        cached = _hours.get(path)
        if cached and cached[0] == stat.st_mtime and cached[1] == stat.st_size:
            return cached[2]
    rows = []
    try:
        with open(path, "rb") as handle:
            offset = 0
            for line in handle:
                try:
                    record = json.loads(line)
                except ValueError:
                    record = None
                if isinstance(record, dict) and record.get("key"):
                    rows.append((_summary(record), offset))
                offset += len(line)
    except OSError:
        return []
    with _lock:
        _hours[path] = (stat.st_mtime, stat.st_size, rows)
        for stale in [p for p in _hours if not os.path.exists(p)]:
            del _hours[stale]
    return rows


def _ended(now):
    """(summary, path, offset) of every ended life in the journal, the latest death first."""
    rows = []
    for path, stat in _hour_files(now):
        rows.extend((summary, path, offset) for summary, offset in reversed(_index(path, stat)))
    rows.sort(key=lambda row: row[0]["ended"] or 0, reverse=True)
    return rows


def ended_since(since, now=None):
    """Summaries of the lives that ended at ``since`` or later, the latest first."""
    now = time.time() if now is None else now
    return [row[0] for row in _ended(now) if (row[0]["ended"] or 0) >= since]


def _record_at(path, offset):
    try:
        with open(path, "rb") as handle:
            handle.seek(offset)
            return json.loads(handle.readline())
    except (OSError, ValueError):
        return None


def proc_key(pid):
    """The key of the life a pid runs now, or None."""
    try:
        with open(f"{PROC}/{int(pid)}/stat", "rb") as handle:
            data = handle.read()
        return f"{int(pid)}:{int(data[data.rindex(b')') + 2:].split()[19])}"
    except (OSError, ValueError, IndexError):
        return None


def _boot():
    try:
        with open(f"{PROC}/stat", "r", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("btime "):
                    return float(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def _born(start, snapshot):
    """Wall time of a start tick. btime is wall time less the boot clock, and a pause of the
    machine moves it on; the broker's snapshot holds the btimes it saw, by the tick each began."""
    boots = (snapshot or {}).get("boots")
    try:
        steps = [(int(since), float(btime)) for since, btime in boots] if boots else []
    except (TypeError, ValueError):
        steps = []
    if steps:
        btime = next((btime for since, btime in reversed(steps) if since <= start), steps[0][1])
    else:
        btime = _boot()
    return None if not btime else round(btime + start / USER_HZ, 3)


def _comm(pid):
    try:
        with open(f"{PROC}/{int(pid)}/comm", "r", encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()[:16] or None
    except (OSError, ValueError):
        return None


def _proc_facts(pid):
    """(ppid, uid, unit) of a running pid; None where /proc does not say."""
    ppid = uid = unit = None
    try:
        with open(f"{PROC}/{pid}/stat", "rb") as handle:
            data = handle.read()
        ppid = int(data[data.rindex(b")") + 2:].split()[1]) or None
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open(f"{PROC}/{pid}/status", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    break
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open(f"{PROC}/{pid}/cgroup", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("0::"):
                    unit = public_unit(line[3:].strip())
                    break
    except OSError:
        pass
    return ppid, uid, unit


def _folded(unit, snapshot):
    """Whether the broker folds this unit's lives into one, by the rule its snapshot carries."""
    rule = (snapshot or {}).get("folding")
    if not unit or not isinstance(rule, dict) or unit in (rule.get("except") or ()):
        return False
    prefix = rule.get("prefix")
    return bool(prefix and unit.startswith(prefix)) or unit in (rule.get("units") or ())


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


def _find(key, now, snapshot=None):
    """(record, open) of a life by key, from the snapshot or the journal."""
    snapshot = snapshot if snapshot is not None else _snapshot(now)
    if snapshot:
        for record in snapshot["lives"]:
            if isinstance(record, dict) and record.get("key") == key:
                return record, True
    for summary, path, offset in _ended(now):
        if summary["key"] == key:
            record = _record_at(path, offset)
            if isinstance(record, dict):
                return record, False
    return None, False


def _named(record, now, snapshot):
    """The life as the page reads it: names for its user, the users and groups it became and
    its parent."""
    life = dict(record)
    life["name"] = life.get("exe") or life.get("comm") or "?"
    life["user"] = _user(life.get("uid"))
    marks = []
    for mark in life.get("marks") or []:
        mark = dict(mark)
        if mark.get("k") == "uid":
            mark["name"] = _user(mark.get("to"))
        elif mark.get("k") == "gid":
            mark["name"] = _group(mark.get("to"))
        marks.append(mark)
    life["marks"] = marks
    parent_key = life.get("parent")
    parent = None
    if parent_key and LIFE_KEY.fullmatch(str(parent_key)):
        found, _ = _find(parent_key, now, snapshot)
        if found:
            parent = {"key": parent_key, "pid": found.get("pid"),
                      "name": found.get("exe") or found.get("comm"), "ended": bool(found.get("end"))}
        else:
            pid = int(str(parent_key).split(":", 1)[0])
            alive = proc_key(pid) == parent_key
            parent = {"key": parent_key, "pid": pid, "name": _comm(pid) if alive else None, "ended": not alive}
    life["parent"] = parent
    return life


def life(pid=None, key=None, now=None):
    """One life by key, or the life a pid runs now (else the last that pid ended)."""
    now = time.time() if now is None else now
    if key is not None:
        key = str(key)
        if not LIFE_KEY.fullmatch(key):
            raise ValueError("key is <pid>:<start ticks>")
    elif pid is not None:
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            raise ValueError("pid must be a number") from None
        if pid <= 0:
            raise ValueError("pid must be positive")
    else:
        raise ValueError("pid or key required")
    snapshot = _snapshot(now)
    journal = {
        "since": snapshot.get("started_at") if snapshot else None,
        "keep_h": KEEP_S // 3600,
        "running": bool(snapshot) and not snapshot.get("stale"),
    }
    running = proc_key(pid) if key is None else (key if proc_key(int(key.split(":", 1)[0])) == key else None)
    wanted = key or running
    record, is_open = _find(wanted, now, snapshot) if wanted else (None, False)
    if record is None and key is None and running is None:
        # the pid runs no process now: the last life it ended
        latest = next((row for row in _ended(now) if row[0]["pid"] == pid), None)
        if latest is not None:
            record = _record_at(latest[1], latest[2])
    if record is None and running is not None:
        # running, and silent on the security stream since the journal began
        number, start = (int(part) for part in running.split(":", 1))
        ppid, uid, unit = _proc_facts(number)
        record = {
            "key": running, "pid": number, "born": _born(start, snapshot),
            "born_seen": False, "seen_from": journal["since"], "parent": proc_key(ppid) if ppid else None,
            "ppid": ppid, "uid": uid, "comm": _comm(number), "exe": None, "unit": unit, "lane": None,
            "marks": [], "skipped": 0, "counts": {}, "children": [], "end": None, "quiet": True,
            "folded": _folded(unit, snapshot),
        }
    if record is None:
        raise ProcessLookupError("no such life in the journal")
    alive = record.get("key") == running and not record.get("end")
    return {"available": True, "alive": alive, "now": round(now, 3), "journal": journal,
            "life": _named(record, now, snapshot)}


def _ask_sensor(request):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    sock.settimeout(FOLLOW_TIMEOUT_S)
    try:
        sock.connect(FOLLOW_SOCKET)
        sock.send(json.dumps(request).encode())
        answer = json.loads(sock.recv(_FOLLOW_REPLY_BYTES) or b"null")
    except (OSError, ValueError):
        answer = None
    finally:
        sock.close()
    return answer if isinstance(answer, dict) else None


def _own(line, hop, client, mine, conns):
    """A line's mark as the asker's own: one hop of a request of theirs (``mine``, the ports
    their requests reached the app from), or nginx's accept of their connection (``conns``);
    a browser on this host reaches nginx over loopback, so its accept's peer is a hop."""
    if hop and hop in mine:
        return "request", hop
    peer = client or hop
    if line.get("call") in ("accept", "accept4") and peer and peer in conns:
        return "connection", peer
    return None, None


def follow(key, after=0, visitor=None, release=False, mine=(), conns=()):
    """The calls a running life made after line ``after``, as the sensor follows it: only
    while someone asks, a few processes at a time, never one in a person's session, and one
    a visitor (life_follow.lease; None, this machine, holds any). ``release``: the visitor has
    left it, and the sensor lets it go if no one else holds it. The ports the sensor reads a
    connect or accept by mark the asker's own (``mine``, ``conns``: _own) and go no further,
    to the asker or the tape."""
    key = str(key or "")
    if not LIFE_KEY.fullmatch(key):
        raise ValueError("key is <pid>:<start ticks>")
    try:
        after = max(0, int(after or 0))
    except (TypeError, ValueError):
        after = 0
    pid, start = (int(part) for part in key.split(":", 1))
    refused = {"following": False, "lines": [], "next": after}
    if release:
        if life_follow.unlease(visitor, key):
            _ask_sensor({"pid": pid, "start_ticks": start, "release": True})
        return {**refused, "reason": "released"}
    if proc_key(pid) != key:
        return {**refused, "reason": "gone"}
    _, _, unit = _proc_facts(pid)
    if unit in (None, "user.slice"):
        return {**refused, "reason": "private"}
    if _folded(unit, _snapshot(time.time())):
        return {**refused, "reason": "folded"}
    if visitor is not None:
        held = life_follow.lease(visitor, key)
        if held is not None:
            return {**refused, "reason": "yours", "held": held}
    answer = _ask_sensor({"pid": pid, "start_ticks": start, "after": after})
    if visitor is not None and not (answer and answer.get("following")):
        life_follow.unlease(visitor, key)
    if answer is None:
        return {**refused, "reason": "sensor"}
    lines = answer.get("lines") if isinstance(answer.get("lines"), list) else []
    lines = [line for line in lines if isinstance(line, dict)]
    ports = [(line.pop("hop", None), line.pop("client", None)) for line in lines]
    if answer.get("following") and lines:
        try:
            life_follow.record(key, unit, _comm(pid), {**answer, "lines": lines})
        except (OSError, ValueError, KeyError, TypeError):
            _log.warning("follow_record_failed", exc_info=True)
    mine, conns = frozenset(mine or ()), frozenset(conns or ())
    if mine or conns:
        for line, (hop, client) in zip(lines, ports):
            kind, port = _own(line, hop, client, mine, conns)
            if kind:
                line["mine"], line["port"] = kind, port
    return {
        "following": bool(answer.get("following")),
        "reason": answer.get("reason"),
        "lines": lines,
        "next": int(answer.get("next") or 0),
        "skipped": int(answer.get("skipped") or 0),
        "per_s": answer.get("per_s"),
    }


def ended(limit=ENDED_MAX, unit=None, now=None, q=None):
    """The lives that ended within the keep, the latest first, and the units folded into one;
    ``q`` keeps those whose name, pid or unit holds it."""
    now = time.time() if now is None else now
    try:
        limit = max(1, min(ENDED_MAX, int(limit)))
    except (TypeError, ValueError):
        limit = ENDED_MAX
    rows = _ended(now)
    total = len(rows)
    if unit:
        rows = [row for row in rows if row[0]["unit"] == unit]
    q = str(q or "").strip().lower()[:64]
    if q:
        rows = [row for row in rows
                if q in str(row[0]["name"] or "").lower() or q in str(row[0]["pid"]) or q in str(row[0]["unit"] or "").lower()]
    snapshot = _snapshot(now)
    return {
        "lives": [row[0] for row in rows[:limit]],
        "total": total,
        "folded": (snapshot or {}).get("folded") or {},
        "journal": {
            "since": snapshot.get("started_at") if snapshot else None,
            "keep_h": KEEP_S // 3600,
            "running": bool(snapshot) and not snapshot.get("stale"),
        },
        "now": round(now, 3),
    }
