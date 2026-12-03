"""Following a life from the public page: whose follow holds a sensor slot, the follow's
recording, and the kinds of turn each unit has been seen making.

The sensor follows a handful of processes at a time (followMax) and keeps each followTTL past
its last ask. A visitor holds one: their lease on a process lasts LEASE_S past their last ask
of it, and while it does any other process the sensor would start following for them is
refused; one someone else already holds costs no slot and is theirs to read too. A visitor is
a hash of their address, never the address.

Every line a follow brings is written once, whoever asked: ``tape/<YYYY-MM-DD>/<HHMM>/
<pid>_<start>.jsonl.gz`` by the UTC minute its reply began, a gzip member a reply, kept
KEEP_S and TAPE_MAX_BYTES at most, the oldest minutes going first. ``lives/<pid>_<start>.json``
holds a life's recorded spans, its open turns and its own kinds of turn, LIFE_KINDS_MAX at
most; the turns folded (turn_fold) go into ``catalog/<unit>.json`` too, the unit's kinds of
turn, CATALOG_MAX at most, the longest unmade
forgotten first. A kind a unit first makes once it has been followed NOVEL_AFTER_S is news,
a line in ``novel.jsonl``. All of it under FOLLOW_DIR, for the web's workers to share.
"""

from __future__ import annotations

import calendar
import fcntl
import gzip
import hashlib
import json
import os
import re
import secrets
import shutil
import time
from contextlib import contextmanager

from . import turn_fold

FOLLOW_DIR = os.environ.get("KERNEL_AI_FOLLOW_DIR", "/var/lib/kernel-ai-follow")
LEASE_S = 30  # followTTL in the sensor's follow.go
KEEP_S = 48 * 3600
TAPE_MAX_BYTES = 200 << 20
# a reply this long after a life's last recorded line begins another span
SPAN_GAP_S = 60
CATALOG_MAX = 1024
LIFE_KINDS_MAX = 256
NOVEL_AFTER_S = 300
PRUNE_EVERY_S = 60
REPLAY_MAX = 1500  # followReplyMax
_MINUTE = re.compile(r"\d{4}-\d{2}-\d{2}/\d{4}")
_UNIT_FILE = re.compile(r"[^A-Za-z0-9@._-]")
_minutes = {}  # path → ((mtime, size), lines): the last few minutes read back


@contextmanager
def _locked(name):
    """The file FOLLOW_DIR/<name> read and written by one worker at a time; None when the
    directory is not there to write."""
    path = os.path.join(FOLLOW_DIR, name)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        handle = open(f"{path}.lock", "a+")
    except OSError:
        yield None
        return
    with handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield path


def _read(path, empty):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, type(empty)) else empty
    except (OSError, ValueError):
        return empty


def _write(path, data):
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, separators=(",", ":"))
    os.replace(tmp, path)


def visitor(address):
    """A visitor's name for the leases: their address hashed with a salt the directory keeps."""
    if not address:
        return None
    path = os.path.join(FOLLOW_DIR, "salt")
    try:
        with open(path, "r", encoding="ascii") as handle:
            salt = handle.read().strip()
    except OSError:
        salt = ""
    if not salt:
        salt = secrets.token_hex(16)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(salt)
        except FileExistsError:
            with open(path, "r", encoding="ascii") as handle:
                salt = handle.read().strip()
        except OSError:
            pass
    return hashlib.sha256(f"{salt}{address}".encode()).hexdigest()[:16]


def _live(leases, now):
    return {who: held for who, held in leases.items()
            if isinstance(held, list) and len(held) == 2 and held[1] > now}


def lease(who, key, now=None):
    """Lease ``key`` to ``who`` for LEASE_S more; None when it is theirs, else what they hold:
    {"pid": the process they follow, "in": seconds until their lease on it ends}."""
    now = time.time() if now is None else now
    with _locked("leases.json") as path:
        if path is None:
            return None
        leases = _live(_read(path, {}), now)
        held = leases.get(who)
        if held and held[0] != key and not any(h[0] == key for w, h in leases.items() if w != who):
            return {"pid": int(held[0].split(":", 1)[0]), "in": max(1, round(held[1] - now))}
        leases[who] = [key, now + LEASE_S]
        _write(path, leases)
    return None


def unlease(who, key, now=None):
    """``who`` leaves ``key``: True when no one else holds it, for the sensor to let it go."""
    now = time.time() if now is None else now
    with _locked("leases.json") as path:
        if path is None:
            return True
        leases = _live(_read(path, {}), now)
        if who in leases and leases[who][0] == key:
            del leases[who]
        _write(path, leases)
    return not any(held[0] == key for held in leases.values())


def _life_name(key):
    return key.replace(":", "_")


def _unit_name(unit):
    return _UNIT_FILE.sub("_", unit or "?")[:120]


def _minute_dir(t):
    return time.strftime("%Y-%m-%d/%H%M", time.gmtime(t))


def record(key, unit, name, answer, now=None):
    """Write the lines of a sensor's answer for ``key`` that are not written yet, and fold
    them into the unit's catalog; the turns they closed, or None with nothing new."""
    now = time.time() if now is None else now
    lines = [line for line in answer.get("lines") or [] if isinstance(line, dict)]
    with _locked(f"lives/{_life_name(key)}.json") as path:
        if path is None:
            return None
        state = _read(path, {})
        seq = int(state.get("seq") or 0)
        fold = turn_fold.Folder(state.get("fold"))
        # the sensor began again, or let the life go and followed it anew: its seq starts over
        if int(answer.get("next") or 0) < seq:
            seq = 0
            fold.drop()
        new = [line for line in lines if int(line.get("seq") or 0) > seq]
        if not new:
            return None
        gap = seq > 0 and int(new[0]["seq"]) > seq + 1
        first, last = float(new[0].get("t") or now), float(new[-1].get("t") or now)
        tape = os.path.join(FOLLOW_DIR, "tape", _minute_dir(first))
        try:
            os.makedirs(tape, exist_ok=True)
            with open(os.path.join(tape, f"{_life_name(key)}.jsonl.gz"), "ab") as raw:
                with gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=6) as handle:
                    handle.write("".join(json.dumps(line, separators=(",", ":")) + "\n" for line in new).encode())
        except OSError:
            return None
        spans = [span for span in state.get("spans") or [] if span[1] > now - KEEP_S]
        if spans and not gap and first - spans[-1][1] <= SPAN_GAP_S:
            seen = max(0.0, last - spans[-1][1])
            spans[-1] = [spans[-1][0], last, spans[-1][2] + len(new)]
        else:
            seen = max(0.0, last - first)
            spans.append([first, last, len(new)])
        turns = fold.feed(new, skipped=gap)
        kinds, alias = state.get("kinds") or {}, state.get("alias") or {}
        for turn in turns:
            _file(kinds, alias, turn)
        _forget(kinds, alias, LIFE_KINDS_MAX)
        state.update(key=key, unit=unit, name=name, seq=int(new[-1]["seq"]), spans=spans, fold=fold.state(),
                     kinds=kinds, alias=alias)
        _write(path, state)
    _catalog(unit, turns, seen, now)
    _prune(now)
    return turns


def _file(kinds, alias, turn):
    """File a turn among ``kinds`` (sig → kind) as its own kind, or one alike, which ``alias``
    remembers; None when it was not there, the kind it was filed as otherwise."""
    sig = turn["sig"]
    known = sig if sig in kinds else alias.get(sig) if alias.get(sig) in kinds else None
    if known is None:
        known = turn_fold.alike(turn["head"], turn["calls"], kinds)
        if known is not None:
            alias[sig] = known
    if known is None:
        kinds[sig] = {"head": turn["head"], "calls": sorted(set(turn["calls"])), "first": turn["at"], "last": turn["at"], "n": 1}
        return None
    kind = kinds[known]
    kind["n"] += 1
    kind["last"] = max(kind["last"], turn["at"])
    return kind


def _forget(kinds, alias, most):
    """Past ``most`` kinds, the longest unmade go first."""
    while len(kinds) > most:
        gone = min(kinds, key=lambda s: kinds[s]["last"])
        del kinds[gone]
        for variant in [v for v, s in alias.items() if s == gone]:
            del alias[variant]
    while len(alias) > 4 * most:
        del alias[next(iter(alias))]


def _catalog(unit, turns, seen, now):
    with _locked(f"catalog/{_unit_name(unit)}.json") as path:
        if path is None:
            return
        catalog = _read(path, {})
        catalog.setdefault("unit", unit)
        catalog.setdefault("since", now)
        kinds = catalog.setdefault("kinds", {})
        alias = catalog.setdefault("alias", {})
        followed = float(catalog.get("seen_s") or 0)
        catalog["seen_s"] = round(followed + seen, 1)
        news = []
        for turn in turns:
            if _file(kinds, alias, turn) is None and followed >= NOVEL_AFTER_S:
                kinds[turn["sig"]]["novel"] = True
                news.append({"t": round(turn["at"], 3), "unit": unit, "sig": turn["sig"]})
        _forget(kinds, alias, CATALOG_MAX)
        catalog["novel"] = int(catalog.get("novel") or 0) + len(news)
        _write(path, catalog)
    if news:
        try:
            with open(os.path.join(FOLLOW_DIR, "novel.jsonl"), "a", encoding="utf-8") as handle:
                handle.write("".join(json.dumps(item, separators=(",", ":")) + "\n" for item in news))
        except OSError:
            pass


def _prune(now):
    """Past KEEP_S, or past TAPE_MAX_BYTES the oldest first: minutes of tape, the lives
    recorded in none of what is left, the news. At most once in PRUNE_EVERY_S."""
    mark = os.path.join(FOLLOW_DIR, "tape", ".pruned")
    try:
        if now - os.stat(mark).st_mtime < PRUNE_EVERY_S:
            return
    except OSError:
        pass
    with _locked("tape/.prune") as path:
        if path is None:
            return
        try:
            open(mark, "a").close()
            os.utime(mark, (now, now))
        except OSError:
            return
        root = os.path.join(FOLLOW_DIR, "tape")
        minutes = []
        for day in sorted(os.listdir(root)) if os.path.isdir(root) else ():
            if not os.path.isdir(os.path.join(root, day)):
                continue
            for minute in sorted(os.listdir(os.path.join(root, day))):
                where = os.path.join(root, day, minute)
                if not _MINUTE.fullmatch(f"{day}/{minute}"):
                    continue
                size = sum(entry.stat().st_size for entry in os.scandir(where) if entry.is_file())
                minutes.append((day, minute, where, size))
        total = sum(size for *_, size in minutes)
        floor = None
        for day, minute, where, size in minutes:
            t = calendar.timegm(time.strptime(f"{day} {minute}", "%Y-%m-%d %H%M"))
            if t >= now - KEEP_S and total <= TAPE_MAX_BYTES:
                break
            shutil.rmtree(where, ignore_errors=True)
            total -= size
            floor = t + 60
        for day in os.listdir(root):
            if os.path.isdir(os.path.join(root, day)) and not os.listdir(os.path.join(root, day)):
                os.rmdir(os.path.join(root, day))
        if floor is not None:
            _write(os.path.join(root, "floor.json"), {"t": floor})
        lives = os.path.join(FOLLOW_DIR, "lives")
        for entry in os.scandir(lives) if os.path.isdir(lives) else ():
            if entry.name.endswith(".json") and entry.stat().st_mtime < now - KEEP_S:
                for stale in (entry.path, f"{entry.path}.lock"):
                    try:
                        os.remove(stale)
                    except OSError:
                        pass
        news = os.path.join(FOLLOW_DIR, "novel.jsonl")
        try:
            with open(news, "r", encoding="utf-8") as handle:
                kept = [line for line in handle if json.loads(line).get("t", 0) >= now - KEEP_S]
            with open(f"{news}.tmp", "w", encoding="utf-8") as handle:
                handle.writelines(kept)
            os.replace(f"{news}.tmp", news)
        except (OSError, ValueError):
            pass


def _floor():
    data = _read(os.path.join(FOLLOW_DIR, "tape", "floor.json"), {})
    return float(data.get("t") or 0)


def spans(key, now=None):
    """A life's recorded spans, [from, to, lines], within what the tape still keeps."""
    now = time.time() if now is None else now
    state = _read(os.path.join(FOLLOW_DIR, "lives", f"{_life_name(key)}.json"), {})
    floor = max(_floor(), now - KEEP_S)
    kept = [[max(a, floor), b, n] for a, b, n in state.get("spans") or [] if b >= floor]
    return {"key": key, "unit": state.get("unit"), "name": state.get("name"), "spans": kept}


def recorded_lives(unit, now=None, limit=32):
    """The lives of ``unit`` with a recorded follow the tape still keeps, the latest first."""
    now = time.time() if now is None else now
    root = os.path.join(FOLLOW_DIR, "lives")
    found = []
    for entry in os.scandir(root) if os.path.isdir(root) else ():
        if not entry.name.endswith(".json"):
            continue
        state = _read(entry.path, {})
        if state.get("unit") != unit or not state.get("key"):
            continue
        kept = spans(state["key"], now)
        if kept["spans"]:
            found.append({"key": state["key"], "pid": int(state["key"].split(":", 1)[0]), "name": state.get("name"),
                          "spans": kept["spans"], "kinds": len(state.get("kinds") or {})})
    found.sort(key=lambda life: life["spans"][-1][1], reverse=True)
    return {"unit": unit, "lives": found[:limit]}


def life_kinds(key, now=None):
    """The kinds of turn a life was recorded making, the first made first."""
    state = _read(os.path.join(FOLLOW_DIR, "lives", f"{_life_name(key)}.json"), {})
    kinds = [{"sig": sig, **kind} for sig, kind in (state.get("kinds") or {}).items()]
    kinds.sort(key=lambda kind: kind["first"])
    return {**spans(key, now), "kinds": kinds}


def _minute_lines(path):
    try:
        stat = os.stat(path)
    except OSError:
        return []
    stamp = (stat.st_mtime, stat.st_size)
    cached = _minutes.get(path)
    if cached and cached[0] == stamp:
        return cached[1]
    try:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            lines = [json.loads(line) for line in handle if line.strip()]
    except (OSError, ValueError, EOFError):
        lines = []
    _minutes[path] = (stamp, lines)
    while len(_minutes) > 4:
        del _minutes[next(iter(_minutes))]
    return lines


def recorded(key, start, seconds):
    """The recorded lines of ``key`` that began in [start, start + seconds), the first
    REPLAY_MAX: {"lines", "skipped": how many more the span held}."""
    start = float(start)
    end = start + max(0.0, min(float(seconds), 600.0))
    name = f"{_life_name(key)}.jsonl.gz"
    root = os.path.join(FOLLOW_DIR, "tape")
    out = []
    # a reply's lines are filed by the minute it began: one may run into the next minute
    minute = (int(start) // 60 - 1) * 60
    while minute < end:
        out.extend(line for line in _minute_lines(os.path.join(root, _minute_dir(minute), name))
                   if start <= float(line.get("t") or 0) < end)
        minute += 60
    out.sort(key=lambda line: (line.get("t") or 0, line.get("seq") or 0))
    return {"key": key, "from": start, "to": end, "lines": out[:REPLAY_MAX], "skipped": max(0, len(out) - REPLAY_MAX)}


def catalog(unit):
    """The kinds of turn ``unit`` has been seen making: their wait and calls, when first and
    last, how often; the news; how long it has been followed and the file's size."""
    path = os.path.join(FOLLOW_DIR, "catalog", f"{_unit_name(unit)}.json")
    data = _read(path, {})
    try:
        size = os.stat(path).st_size
    except OSError:
        size = 0
    kinds = [{"sig": sig, **kind} for sig, kind in (data.get("kinds") or {}).items()]
    kinds.sort(key=lambda kind: kind["first"])
    return {"unit": unit, "since": data.get("since"), "seen_s": data.get("seen_s") or 0, "novel_after_s": NOVEL_AFTER_S,
            "count": len(kinds), "novel": data.get("novel") or 0, "bytes": size, "kinds": kinds,
            "alias": data.get("alias") or {}}
