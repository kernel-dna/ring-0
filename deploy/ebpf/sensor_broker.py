#!/usr/bin/env python3
"""Unprivileged bridge from KernelEvent v1 packets to the bounded UI snapshot."""

from __future__ import annotations

import bisect
from collections import Counter, OrderedDict, deque
from datetime import datetime
import gzip
import http.client
import json
import math
import os
import re
import signal
import socket
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit


_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SOCKET_PATH = os.environ.get(
    "KERNEL_SENSOR_SOCKET", "/run/kernel-ai-sensor/sensor.sock"
)
OUT_PATH = os.environ.get(
    "KERNEL_SENSOR_EVENTS_OUT", "/run/kernel-ai-sensor/kernel-events.json"
)
MAX_EVENTS = max(50, int(os.environ.get("KERNEL_SENSOR_MAX_EVENTS", "800")))
MAX_EPS = max(10, int(os.environ.get("KERNEL_SENSOR_MAX_EPS", "300")))
MIN_DURATION_US = max(
    1, int(os.environ.get("KERNEL_SENSOR_MIN_DURATION_US", "100000"))
)
FLUSH_S = max(0.1, float(os.environ.get("KERNEL_SENSOR_FLUSH_S", "1.0")))
RECONNECT_S = max(0.1, float(os.environ.get("KERNEL_SENSOR_RECONNECT_S", "1")))
FSYNC_SNAPSHOT = os.environ.get("KERNEL_SENSOR_FSYNC", "false").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
# The security socket carries execve paths, socket addresses and ppids. A public
# snapshot of it may keep the syscall name, the systemd unit, the broker's own
# order, a lane number per process that is not its pid, how surprising Stage 8 found
# the call and, for the call at which its process's window rises over Stage 8's
# threshold, the names of that window's least likely step; nothing else leaves the
# API. Stage 8 reads the arguments, the snapshot never does. The snapshot also keeps
# a loopback hop's port and the port an outside peer connected from, which the API
# only compares with the requester's own and never passes on.
NAMES_ONLY = os.environ.get("KERNEL_SENSOR_NAMES_ONLY", "false").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
MARKOV_PATH = os.environ.get(
    "KERNEL_SENSOR_MARKOV", os.path.join(_ROOT, "mldata", "markov_latest.joblib")
)
PROFILE_CHECK_S = 60
MAX_STRANDS = 4096
LANES_PER_UNIT = 1000
_SYSCALL_NAME = re.compile(r"[a-z0-9_]{1,32}")
_LOOPBACK = re.compile(r"(?:::ffff:)?127\.\d{1,3}\.\d{1,3}\.\d{1,3}|::1")
_DIGITS = re.compile(r"\d+")
_INSTANCE = re.compile(r"-(?:[0-9a-f]{32,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?=\.[a-z]+$)")
_UNIT_SUFFIXES = (".service", ".scope", ".socket", ".mount", ".swap", ".slice")
# The refusals that say the kernel would not do it: permissions, a seccomp filter (EPERM
# by its SystemCallErrorNumber, or ENOSYS), a syscall it lacks. On PROD's 27 Nov 462 calls
# of 8.7M, every one sshd's privilege drop checking it cannot get root back.
_DENIED = {-1: "EPERM", -13: "EACCES", -38: "ENOSYS"}
# A SIEM alert names no unit; the prefix of its rule says which units were attacked.
# Their calls are kept by arrival for a quarter of an hour: Elastic raises an alert up
# to two minutes after the attack, and the broker asks for alerts every half minute.
IMMUNE_TARGETS = (
    ("Web:", ("nginx.service", "kernel-ai.service")),
    ("SSH:", ("ssh.service",)),
)
ALERTS_URL = os.environ.get(
    "KERNEL_SENSOR_ALERTS_URL", "http://127.0.0.1:8000/api/siem-alerts?hours=1&limit=300"
).strip()
IMMUNE_OUT = os.environ.get(
    "KERNEL_SENSOR_IMMUNE_OUT", os.path.join(os.path.dirname(OUT_PATH), "security-immune.json")
)
ALERTS_POLL_S = 30
HISTORY_S = 900
# A kept call costs about 190 bytes. Under a flood the cap, not the quarter hour, bounds
# a unit: three full units add ~9 MB to a broker near 31 MB under MemoryMax=64M, and at
# 55 calls/s it still holds 4.5 minutes, past the two-minute lag of the SSH rule.
HISTORY_MAX = 15000
# A fragment is the attacked units' calls nearest the attack, up to this many on each
# side and no further than the reach from it; it is cut once the reach has passed.
FRAGMENT_SIDE = 12
FRAGMENT_REACH_S = 60
IMMUNE_KEEP_S = 86400
IMMUNE_MAX = 600
# The public view by UTC minute, for the page to play back: a call's name, unit, lane and
# mutation as they were when it was made, and its wall time. Never a hop or a client
# port: they mean something only to the requester who made them, and only now.
TAPE_DIR = os.environ.get("KERNEL_SENSOR_TAPE_DIR", "").strip()
TAPE_KEEP_S = max(3600, int(float(os.environ.get("KERNEL_SENSOR_TAPE_KEEP_H", "48")) * 3600))
TAPE_FIELDS = ("seq", "syscall", "unit", "lane", "denied", "bits", "novel", "ngram", "seen", "kin", "cause")
TAPE_PRUNE_S = 600
# Process Life Trace (life_journal.py): births and deaths from the sensor's life socket,
# what each process did between from this stream. Open lives go to LIVES_OUT, ended ones
# to the journal in LIVES_DIR, kept as long as the tape.
LIFE_SOCKET = os.environ.get("KERNEL_SENSOR_LIFE_SOCKET", "").strip()
LIVES_DIR = os.environ.get("KERNEL_SENSOR_LIVES_DIR", "").strip()
LIVES_OUT = os.environ.get(
    "KERNEL_SENSOR_LIVES_OUT", os.path.join(os.path.dirname(OUT_PATH), "process-lives.json")
)
LIVES_FLUSH_S = 5
# What else the machine was doing when Stage 8 marked a call. PROD's journal is volatile
# and its audit lines leave it about two hours, so a cause is told at the verdict, from
# what the broker sees, and kept with the mutation on the tape.
CAUSE_START_S = 180       # a call this soon after its unit started may be the start's doing
CAUSE_ADMIN_LEAD_S = 30   # a unit started this soon after a call in user.slice was the admin's
CAUSE_PACKAGE_S = 600     # dpkg wrote its log this recently: packages were being changed
CAUSE_GRACE_S = 30        # a cgroup first seen this soon after the broker started has no known age
CAUSE_MAX = 4096
TIMERS_REFRESH_S = 3600
TIMER_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
DPKG_LOG = "/var/log/dpkg.log"
# A process's behavioural fingerprint: the steps between its last calls (the window Stage 8
# keeps for it anyway) against the steps each unit took in training, alike by 1 - their
# Jensen-Shannon distance. On PROD's 28 Nov, a day the artifact never saw, a process's own
# unit was the nearest for 94% of its 64-token windows outside the crypto exerciser (all of
# the exerciser's); units that only accept (kernel-ai, dbus) or only connect to the app
# (nginx, the names broker) read alike. Tokens stay in here: what leaves is how alike, the
# nearest units, the window's score and its steps by call name.
FINGERPRINTS_OUT = os.environ.get(
    "KERNEL_SENSOR_FINGERPRINTS_OUT", os.path.join(os.path.dirname(OUT_PATH), "security-fingerprints.json")
)
FP_EVERY_S = 5
FP_RECENT_S = 900         # a process silent this long is left out
FP_MAX = 256              # processes in the file, the most recently active first
# processes worked out again in one pass, the most recent first, the rest keep their last:
# 256 at once took 187 ms, past what CPUQuota=5% lets the broker spend without stalling
FP_WORK = 32
FP_MIN_TRAIN = 200        # steps a unit took in training before it has a fingerprint
FP_NEAREST = 3
FP_STEPS = 8              # steps by call name for the page, the largest of the process's or its unit's
FP_HALF_LIFE_S = 3600     # a unit's live steps, for its drift from training, weigh half an hour on
FP_MIN_LIVE = 200         # live steps before a unit's drift is told
FP_SESSION = "user.slice"  # a login session's processes get no fingerprint: admin work stays unnamed


def similarity(p, q):
    """1 - the Jensen-Shannon distance (base 2) of two shares: 1 the same, 0 nothing shared.
    Only p's keys are walked; q's share outside them adds half of log2 2 for each."""
    jsd = inside = 0.0
    for key, a in p.items():
        b = q.get(key, 0.0)
        inside += b
        jsd += a * math.log2(2 * a / (a + b))
        if b:
            jsd += b * math.log2(2 * b / (a + b))
    jsd = 0.5 * jsd + 0.5 * max(0.0, 1.0 - inside)
    return 1.0 - math.sqrt(min(1.0, max(0.0, jsd)))


def _shares(pairs):
    counts = Counter(pairs)
    total = sum(counts.values())
    return {key: n / total for key, n in counts.items()} if total else {}


def _wall_seconds(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return time.time()


def _alert_seconds(value):
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def adapt_event(payload):
    """Validate and flatten KernelEvent v1 for the existing Inspector API."""
    if not isinstance(payload, dict) or payload.get("schema") != "kernel.event/v1":
        return None
    span = payload.get("syscall")
    if payload.get("kind") != "syscall_span" or not isinstance(span, dict):
        return None
    try:
        duration_us = max(0, int(span["duration_us"]))
        exit_ts = _wall_seconds(payload.get("timestamp"))
        event = {
            "schema": payload["schema"],
            "kind": "syscall",
            "phase": "complete",
            "seq": int(payload["seq"]),
            "enter_ts": exit_ts - duration_us / 1_000_000,
            "exit_ts": exit_ts,
            "duration_us": duration_us,
            "pid": int(payload["pid"]),
            "tid": int(payload["tid"]),
            "uid": int(payload["uid"]),
            "cpu": int(payload["cpu"]),
            "cgroup_id": int(payload.get("cgroup_id", 0)),
            "comm": str(payload.get("comm") or "?"),
            "nr": int(span["nr"]),
            "syscall": str(span["name"]),
            "ret": int(span["return"]),
            "args": [int(value) for value in span.get("args", [])][:6],
            "subsystem": str(payload.get("subsystem") or "kernel"),
        }
    except (KeyError, TypeError, ValueError):
        return None
    if span.get("fd") is not None:
        event["fd"] = int(span["fd"])
    if span.get("fd_target"):
        event["fd_target"] = str(span["fd_target"])
    wakeup = payload.get("wakeup")
    if isinstance(wakeup, dict):
        event["wakeup"] = {
            "waker_pid": wakeup.get("waker_pid"),
            "waker_tid": wakeup.get("waker_tid"),
            "waker_comm": wakeup.get("waker_comm"),
            "wakee_tid": wakeup.get("wakee_tid"),
            "target_cpu": wakeup.get("target_cpu"),
        }
    return event


def public_unit(cgroup_path):
    """The systemd unit a public snapshot may name for a cgroup path.

    Same folding as ``unit_context`` in kernel_ai/ml/sequence_deep/judge.py
    (innermost unit, instances into templates, a run's id and digits dropped), kept here so
    the broker runs on the system python alone. Everything under user.slice is
    one name: session numbers and desktop app scopes stay off the page.
    """
    if cgroup_path is None:
        return None
    parts = [p for p in str(cgroup_path).split("/") if p]
    if parts and parts[0] == "user.slice":
        return "user.slice"
    for name in reversed(parts):
        if name.endswith(_UNIT_SUFFIXES):
            if "@" in name:
                name = name.split("@", 1)[0] + "@" + name[name.rindex("."):]
            return _DIGITS.sub("", _INSTANCE.sub("", name))
    return _DIGITS.sub("", parts[-1]) if parts else "-.slice"


def _load_by_path(name, *parts):
    """A stdlib-only module of the project, by path: importing kernel_ai.ml.* builds the
    Flask app, far past MemoryMax."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, os.path.join(_ROOT, *parts))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class Stage8:
    """Marks the call at which its process's window rises over Stage 8's threshold.

    The verdict is the ML worker's: the same judge (kernel_ai/ml/sequence_deep/judge.py)
    over the same artifact, in its token alphabet and unit context, by the threshold
    replay chose for that artifact. Without a calibrated artifact nothing is marked.
    Pids and arguments stay in here; the snapshot gets each call's surprise in bits,
    the verdict and the names of the window's least likely step.
    """

    def __init__(self, path, max_lanes=MAX_STRANDS):
        self.path = path
        self.max_lanes = max_lanes
        self.judge = None
        self.description = None
        self.mtime = None
        self.procs = OrderedDict()  # pid -> [public unit, last token, window score, last call, lane count seen]
        self.live = {}              # public unit -> {token step: weight}, for its drift
        self.live_at = None
        self.base = ({}, {}, {})    # unit -> training step shares by token, by call name; token step -> units
        self.cache = {}             # pid -> (lane count, fingerprint)
        self.mod = _load_by_path("judge", "kernel_ai", "ml", "sequence_deep", "judge.py")
        self.refresh()

    def refresh(self):
        """Reload the artifact when its file changed, as the ML worker does."""
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError:
            mtime = None
        if mtime == self.mtime:
            return
        self.mtime = mtime
        state = self.mod.load_state(self.path) if mtime is not None else None
        threshold = self.mod.calibrated_threshold(state.get("meta")) if state else None
        if threshold is None:
            print(f"sensor_broker: no calibrated Stage 8 artifact at {self.path}, no mutations",
                  file=sys.stderr, flush=True)
            self.judge = self.description = None
            return
        transitions = self.mod.Transitions(state)
        self.judge = self.mod.Judge(transitions, threshold=threshold, max_lanes=self.max_lanes)
        context = ", by unit" if transitions.ctx_counts else ""
        self.description = f"stage8 markov, {transitions.tokens} tokens{context}, threshold {threshold:g}"
        self.base = self._baselines(transitions)
        self.procs.clear()
        self.cache.clear()
        self.live = {}

    def _baselines(self, transitions):
        """Each public unit's training steps as shares, by token and folded to call names; a
        login's scope and the user's manager are one, user.slice, as on the page."""
        counts = {}
        for context, rows in transitions.ctx_counts.items():
            unit = self.mod.public_context(context)
            if not unit:
                continue
            steps = counts.setdefault(unit, {})
            for prev, row in rows.items():
                for nxt, n in row.items():
                    steps[(prev, nxt)] = steps.get((prev, nxt), 0) + int(n)
        tokens, names, index = {}, {}, {}
        for unit, steps in counts.items():
            total = sum(steps.values())
            if total < FP_MIN_TRAIN:
                continue
            tokens[unit] = {step: n / total for step, n in steps.items()}
            folded = names[unit] = {}
            for (prev, nxt), n in steps.items():
                key = (self.mod.call_name(prev), self.mod.call_name(nxt))
                folded[key] = folded.get(key, 0.0) + n / total
                index.setdefault((prev, nxt), []).append(unit)
        return tokens, names, index

    def observe(self, span, name, path, pid, comm):
        """(bits, the verdict if this call is one, else None). A verdict names the window's
        least likely step, how many times training saw that step and whose habit it is."""
        if self.judge is None:
            return None, None
        token = self.mod.arg_token(span, name, self.judge.tokens)
        context = self.mod.call_context(path, comm)
        bits, score, verdict = self.judge.observe(pid, token, context)
        # named as on the page: a desktop app's scope inside a login is user.slice there
        self._remember(pid, public_unit(path), token, score)
        if verdict is None:
            return bits, None
        seen, kin = self.judge.t.kin(*verdict.worst, own=context)
        out = {"ngram": [self.mod.call_name(t) for t in verdict.worst], "seen": seen}
        kin = self.mod.public_context(kin)
        if kin:
            out["kin"] = kin
        return bits, out

    def _remember(self, pid, unit, token, score):
        entry = self.procs.get(pid)
        if entry is None:
            entry = self.procs[pid] = [unit, None, None, 0.0]
            if len(self.procs) > self.max_lanes:
                gone, _ = self.procs.popitem(last=False)
                self.cache.pop(gone, None)
        else:
            self.procs.move_to_end(pid)
        if unit and entry[1] is not None and entry[0] == unit:
            steps = self.live.setdefault(unit, {})
            step = (entry[1], token)
            steps[step] = steps.get(step, 0.0) + 1.0
        entry[0], entry[1], entry[2], entry[3] = unit, token, score, time.monotonic()

    def _fingerprint(self, unit, score, lane):
        j = self.judge
        tokens, names, index = self.base
        n = min(lane.count, j.window)
        calls = [lane.calls[i % j.window] for i in range(lane.count - n, lane.count)]
        p = _shares(zip(calls, calls[1:]))
        # a unit that never took one of these steps is 0 alike: only the others are worked out
        near = {u for step in p for u in index.get(step, ())}
        alike = sorted(((similarity(p, tokens[u]), u) for u in near), reverse=True)
        out = {
            "unit": unit,
            "calls": n,
            "score": None if score is None else round(score, 2),
            "nearest": [[u, round(s, 3)] for s, u in alike[:FP_NEAREST]],
        }
        if unit in tokens:
            own = tokens[unit]
            out["similarity"] = round(similarity(p, own) if unit in near else 0.0, 3)
            # steps the unit never took in training: Stage 8 scores them by the whole machine
            out["unseen"] = round(sum(a for step, a in p.items() if step not in own), 3)
        folded = [self.mod.call_name(t) for t in calls]
        mine = _shares(zip(folded, folded[1:]))
        trained = names.get(unit, {})
        keys = set(mine) | set(sorted(trained, key=trained.get, reverse=True)[:FP_STEPS])
        keys = sorted(keys, key=lambda k: (-max(mine.get(k, 0.0), trained.get(k, 0.0)), k))[:FP_STEPS]
        out["steps"] = [[a, b, round(mine.get((a, b), 0.0), 3), round(trained.get((a, b), 0.0), 3)] for a, b in keys]
        return out

    def fingerprints(self, now):
        """The fingerprints of the processes heard from lately, keyed by pid, and each trained
        unit's drift: its live steps of about the last hour against its training. None
        without a judge. A process is worked out again only once it has made new calls."""
        j = self.judge
        if j is None:
            return None
        recent = time.monotonic() - FP_RECENT_S
        procs = {}
        work = FP_WORK
        for pid in reversed(self.procs):
            unit, _, score, last = self.procs[pid]
            if last < recent or len(procs) >= FP_MAX:
                break
            if unit == FP_SESSION:
                procs[str(pid)] = {"unit": FP_SESSION}
                continue
            lane = j.lanes.get(pid)
            if not unit or lane is None or min(lane.count, j.window) < j.min_tokens:
                continue
            cached = self.cache.get(pid)
            if (cached is None or cached[0] != lane.count) and work > 0:
                work -= 1
                cached = self.cache[pid] = (lane.count, self._fingerprint(unit, score, lane))
            if cached is not None:
                procs[str(pid)] = cached[1]
        for pid in [p for p in self.cache if str(p) not in procs]:
            del self.cache[pid]
        if self.live_at is not None:
            fade = 0.5 ** (max(0.0, now - self.live_at) / FP_HALF_LIFE_S)
            for steps in self.live.values():
                for step in list(steps):
                    steps[step] *= fade
                    if steps[step] < 0.05:
                        del steps[step]
        self.live_at = now
        units = {}
        for unit, steps in self.live.items():
            total = sum(steps.values())
            if unit in self.base[0] and unit != FP_SESSION and total >= FP_MIN_LIVE:
                live = {step: n / total for step, n in steps.items()}
                units[unit] = {"drift": round(1.0 - similarity(live, self.base[0][unit]), 3), "steps": int(total)}
        return {"ts": now, "model": self.description, "threshold": j.threshold, "window": j.window,
                "processes": procs, "units": units}


def load_timers(dirs=TIMER_DIRS):
    """Public unit → the timer that starts it, from the timers' unit files; a file in an
    earlier directory hides one of the same name in a later, as for systemd."""
    timers, loaded = {}, set()
    for directory in dirs:
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            continue
        for name in names:
            if not name.endswith(".timer") or name in loaded:
                continue
            loaded.add(name)
            target, section = name[: -len(".timer")] + ".service", None
            try:
                with open(os.path.join(directory, name), encoding="utf-8", errors="replace") as handle:
                    for line in handle:
                        line = line.strip()
                        if line.startswith("["):
                            section = line
                        elif section == "[Timer]" and line.startswith("Unit="):
                            target = line[len("Unit="):].strip() or target
            except OSError:
                continue
            timers.setdefault(public_unit(target), name)
    return timers


class Causes:
    """What started the unit of a marked call, or what else was going on, from the stream.

    systemd starts a unit in a new cgroup, and on cgroup v2 a cgroup's id is its
    directory's inode, new on every start; a process forked inside a running unit keeps
    the id. So a cgroup first seen lately is a unit just (re)started, unlike a shell an
    exploit spawned in nginx. What started it: a timer whose unit file names it or its
    first process's parent (snap's run scope comes from the renew service), else the
    admin if a call in user.slice came just before, else systemd on its own.
    """

    def __init__(self, started, *, timer_dirs=TIMER_DIRS, dpkg_log=DPKG_LOG, proc_root="/proc",
                 max_cgroups=CAUSE_MAX):
        self.started = started
        self.timer_dirs = timer_dirs
        self.timers = load_timers(timer_dirs)
        self.timers_at = started
        self.dpkg_log = dpkg_log
        self.proc_root = proc_root
        self.max_cgroups = max_cgroups
        # cgroup id → (when its unit started, None if not known; unit; kind; via)
        self.born = OrderedDict()
        self.session_at = None

    def observe(self, cgroup_id, pid, unit, at):
        if unit == "user.slice":
            self.session_at = at
        if not cgroup_id or cgroup_id in self.born:
            return
        if at - self.started < CAUSE_GRACE_S:
            self._keep(cgroup_id, (None, unit, None, None))
            return
        if at - self.timers_at >= TIMERS_REFRESH_S:
            self.timers, self.timers_at = load_timers(self.timer_dirs), at
        parent = self._parent_unit(pid)
        timer = self.timers.get(unit) or (self.timers.get(parent) if parent != "init.scope" else None)
        if timer:
            kind, via = "timer", timer
        elif parent == "user.slice" or (self.session_at is not None and at - self.session_at <= CAUSE_ADMIN_LEAD_S):
            kind, via = "deploy", unit
        else:
            kind, via = "start", unit
        self._keep(cgroup_id, (at, unit, kind, via))

    def _keep(self, cgroup_id, entry):
        self.born[cgroup_id] = entry
        if len(self.born) > self.max_cgroups:
            self.born.popitem(last=False)

    def _parent_unit(self, pid):
        try:
            with open(f"{self.proc_root}/{pid}/stat", "rb") as handle:
                stat = handle.read().decode("utf-8", "replace")
            ppid = int(stat[stat.rindex(")") + 2:].split()[1])
            with open(f"{self.proc_root}/{ppid}/cgroup", encoding="utf-8") as handle:
                for line in handle:
                    if line.startswith("0::"):
                        return public_unit(line[3:].strip())
        except (OSError, ValueError, IndexError):
            pass
        return None

    def explain(self, cgroup_id, unit, at):
        """The cause of a call marked at ``at``, as the page may say it: its kind (session,
        package, timer, deploy, start or none), the timer or unit started and how many
        seconds before."""
        if unit == "user.slice":
            return {"kind": "session"}
        try:
            log = os.stat(self.dpkg_log)
        except OSError:
            log = None
        # logrotate leaves an empty log behind, which is no package's doing
        if log is not None and log.st_size and -5 <= at - log.st_mtime <= CAUSE_PACKAGE_S:
            return {"kind": "package", "ago": max(0, int(at - log.st_mtime))}
        entry = self.born.get(cgroup_id)
        if unit == "init.scope":
            # systemd itself: the unit it started last
            entry = next((e for e in reversed(self.born.values())
                          if e[0] is not None and e[1] not in ("init.scope", "user.slice")), None)
        if entry is not None and entry[0] is not None and at - entry[0] <= CAUSE_START_S:
            return {"kind": entry[2], "unit": entry[3], "ago": max(0, int(at - entry[0]))}
        if unit == "init.scope" and self.session_at is not None and at - self.session_at <= CAUSE_START_S:
            return {"kind": "deploy", "ago": max(0, int(at - self.session_at))}
        return {"kind": "none"}


class Lanes:
    """A short number for each process within its unit, so the page can keep one
    process's calls together without its pid. Numbers count up per unit from the
    broker's start and wrap at LANES_PER_UNIT."""

    def __init__(self, max_pids=MAX_STRANDS):
        self.max_pids = max_pids
        self.of_pid = OrderedDict()
        self.next = {}

    def lane(self, pid, unit):
        known = self.of_pid.get(pid)
        if known is not None and known[0] == unit:
            self.of_pid.move_to_end(pid)
            return known[1]
        lane = self.next.get(unit, 0)
        self.next[unit] = (lane + 1) % LANES_PER_UNIT
        self.of_pid[pid] = (unit, lane)
        self.of_pid.move_to_end(pid)
        if len(self.of_pid) > self.max_pids:
            self.of_pid.popitem(last=False)
        return lane


class Immune:
    """The calls of the units an alert can name, by arrival, and the fragment of them
    each alert captured. A fragment keeps what the names-only snapshot keeps: names,
    units, the broker's order, lanes and mutations, never a call's time."""

    def __init__(self, path, started, targets=IMMUNE_TARGETS):
        self.path = path
        self.started = started
        self.targets = targets
        self.history = {unit: deque(maxlen=HISTORY_MAX) for _, units in targets for unit in units}
        self.alerts = self._load()
        self.inbox = None
        self.lock = threading.Lock()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                alerts = json.load(handle).get("alerts")
        except (OSError, ValueError, AttributeError):
            return {}
        return alerts if isinstance(alerts, dict) else {}

    def keep(self, event, at):
        history = self.history.get(event.get("unit"))
        if history is None:
            return
        history.append((at, event["seq"], event["syscall"], event.get("lane"), event.get("ngram")))
        while history[0][0] < at - HISTORY_S:
            history.popleft()

    def deliver(self, alerts):
        with self.lock:
            self.inbox = alerts

    def take(self):
        with self.lock:
            alerts, self.inbox = self.inbox, None
        return alerts

    def _kept_since(self, unit, now):
        history = self.history[unit]
        if len(history) == history.maxlen:
            return history[0][0]
        return max(self.started, now - HISTORY_S)

    def capture(self, alerts, now):
        """Cut the fragment of every alert that has none and whose attack the history spans.
        Returns how many alerts got one."""
        cut = {}
        count = 0
        for alert in alerts if isinstance(alerts, list) else ():
            if not isinstance(alert, dict):
                continue
            key, rule = alert.get("id"), alert.get("rule")
            if not isinstance(key, str) or not isinstance(rule, str) or key in self.alerts:
                continue
            units = next((units for prefix, units in self.targets if rule.startswith(prefix)), None)
            # the attack's own time; the alert's is up to two minutes later
            at = _alert_seconds(alert.get("event_time"))
            if units is None or at is None or now - at < FRAGMENT_REACH_S:
                continue
            if any(self._kept_since(unit, now) > at - FRAGMENT_REACH_S for unit in units):
                continue
            if (units, at) not in cut:
                cut[(units, at)] = self._fragment(units, at)
            self.alerts[key] = {"rule": rule[:120], "t": round(at, 3), **cut[(units, at)]}
            count += 1
        if count:
            self._prune(now)
        return count

    def _fragment(self, units, at):
        calls = []
        firsts = []
        for k, unit in enumerate(units):
            history = self.history[unit]
            split = bisect.bisect_left(history, at, key=lambda entry: entry[0])
            lo = split
            while lo > 0 and split - lo < FRAGMENT_SIDE and history[lo - 1][0] >= at - FRAGMENT_REACH_S:
                lo -= 1
            hi = split
            while hi < len(history) and hi - split < FRAGMENT_SIDE and history[hi][0] <= at + FRAGMENT_REACH_S:
                hi += 1
            if hi > split:
                firsts.append(history[split][1])
            for i in range(lo, hi):
                _, seq, name, lane, ngram = history[i]
                calls.append([seq, name, k, lane] + ([ngram] if ngram else []))
        calls.sort()
        return {"units": list(units), "calls": calls, "at": min(firsts) if firsts else None}

    def _prune(self, now):
        fresh = {key: entry for key, entry in self.alerts.items()
                 if isinstance(entry, dict) and isinstance(entry.get("t"), (int, float))
                 and entry["t"] >= now - IMMUNE_KEEP_S}
        if len(fresh) > IMMUNE_MAX:
            fresh = dict(sorted(fresh.items(), key=lambda item: item[1]["t"])[-IMMUNE_MAX:])
        self.alerts = fresh

    def write(self):
        _write_json(self.path, {"ts": time.time(), "alerts": self.alerts}, prefix=".security-immune-")


class Tape:
    """``<dir>/<YYYY-MM-DD>/<HHMM>.jsonl.gz``, one file per UTC minute. A minute is written
    under a temporary name and appears whole once it has passed, so a reader never sees
    half of one; the minute in progress is the live stream's."""

    def __init__(self, root, keep_s=TAPE_KEEP_S):
        self.root = root
        self.keep_s = keep_s
        self.minute = None
        self.raw = self.gz = None
        self.tmp = self.final = None
        self.pruned = 0.0
        self.failed_at = None

    def write(self, event, at):
        if self.failed_at is not None and at - self.failed_at < 60:
            return
        try:
            minute = int(at // 60)
            if minute != self.minute:
                self.close()
                self._open(minute)
            record = {"t": round(at, 3)}
            record.update((key, event[key]) for key in TAPE_FIELDS if key in event)
            self.gz.write((json.dumps(record, separators=(",", ":")) + "\n").encode())
            self.failed_at = None
        except OSError as error:
            # a full disk costs the tape a minute, never the stream its connection
            print(f"sensor_broker: tape write failed: {error}", file=sys.stderr, flush=True)
            self.failed_at = at
            self._drop()

    def tick(self, now):
        if self.minute is not None and int(now // 60) != self.minute:
            try:
                self.close()
            except OSError as error:
                print(f"sensor_broker: tape close failed: {error}", file=sys.stderr, flush=True)
                self._drop()
        if now - self.pruned >= TAPE_PRUNE_S:
            self.pruned = now
            self.prune(now)

    def _open(self, minute):
        stamp = time.gmtime(minute * 60)
        day = os.path.join(self.root, time.strftime("%Y-%m-%d", stamp))
        os.makedirs(day, exist_ok=True)
        self.final = os.path.join(day, time.strftime("%H%M", stamp) + ".jsonl.gz")
        fd, self.tmp = tempfile.mkstemp(prefix=".tape-", dir=day)
        self.raw = os.fdopen(fd, "wb")
        self.gz = gzip.GzipFile(fileobj=self.raw, mode="wb", compresslevel=3)
        self.minute = minute

    def close(self):
        if self.gz is None:
            return
        self.gz.close()
        self.raw.close()
        os.chmod(self.tmp, 0o644)
        os.replace(self.tmp, self.final)
        self.gz = self.raw = self.tmp = None
        self.minute = None

    def _drop(self):
        for handle in (self.gz, self.raw):
            try:
                if handle is not None:
                    handle.close()
            except OSError:
                pass
        if self.tmp:
            try:
                os.unlink(self.tmp)
            except OSError:
                pass
        self.gz = self.raw = self.tmp = None
        self.minute = None

    def prune(self, now):
        """Minutes past the keep, and temporary files a killed broker left behind."""
        try:
            days = sorted(os.listdir(self.root))
        except OSError:
            return
        for day in days:
            path = os.path.join(self.root, day)
            try:
                names = os.listdir(path)
            except OSError:
                continue
            for name in names:
                file = os.path.join(path, name)
                if file == self.tmp:
                    continue
                try:
                    age = now - os.stat(file).st_mtime
                    if age > self.keep_s or (name.startswith(".tape-") and age > 180):
                        os.unlink(file)
                except OSError:
                    pass
            try:
                if not os.listdir(path):
                    os.rmdir(path)
            except OSError:
                pass


def poll_alerts(immune, url, stop):
    """Hands the broker the last hour of alerts every ALERTS_POLL_S, from the web app,
    which asks Elastic; an unreachable app just means no alerts this time."""
    parts = urlsplit(url)
    target = parts.path + (f"?{parts.query}" if parts.query else "")
    while not stop.is_set():
        connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=10)
        try:
            connection.request("GET", target)
            response = connection.getresponse()
            payload = json.loads(response.read(8_000_000)) if response.status == 200 else None
        except (OSError, http.client.HTTPException, ValueError):
            payload = None
        finally:
            connection.close()
        alerts = payload.get("alerts") if isinstance(payload, dict) else None
        if isinstance(alerts, list):
            immune.deliver(alerts)
        stop.wait(ALERTS_POLL_S)


def loopback_hop(span):
    """The port both ends of a loopback TCP hop share: the local port of a connect to
    loopback, the peer port of an accept from it. Behind nginx it is the app's
    REMOTE_PORT, so it ties one request to the two calls that carried it."""
    address = span.get("sockaddr")
    if not isinstance(address, dict) or not _LOOPBACK.fullmatch(str(address.get("addr") or "")):
        return None
    name = span.get("name")
    if name == "connect":
        port = span.get("local_port")
    elif name in ("accept", "accept4"):
        port = address.get("port")
    else:
        return None
    return port if type(port) is int and 0 < port < 65536 else None


def client_port(span):
    """The port an outside peer connected from, on an accept whose peer address the
    sensor did not keep. In nginx it is the $remote_port of a visitor's connection."""
    address = span.get("sockaddr")
    if span.get("name") not in ("accept", "accept4") or not isinstance(address, dict):
        return None
    if address.get("family") not in ("inet", "inet6") or address.get("addr"):
        return None
    port = address.get("port")
    return port if type(port) is int and 0 < port < 65536 else None


def names_view(payload, path_of=None, stage8=None, lanes=None, causes=None, lives=None):
    """Reduce KernelEvent v1 to the syscall name, its unit if known, the errno the kernel
    refused it with, its process's lane, how surprising Stage 8 found it and whether it
    is a Stage 8 verdict (with whose habit its worst step is and what else was going
    on), the port of a loopback hop and the port an outside peer connected from.

    ``path_of(cgroup_id, pid)`` is the call's cgroup path: the page gets its public
    unit, Stage 8 the unit context it was trained with. ``lives`` is told the call with
    all of that, and keeps what it means for the life of its process."""
    if not isinstance(payload, dict) or payload.get("schema") != "kernel.event/v1":
        return None
    span = payload.get("syscall")
    if payload.get("kind") != "syscall_span" or not isinstance(span, dict):
        return None
    name = span.get("name")
    if not isinstance(name, str) or not _SYSCALL_NAME.fullmatch(name):
        return None
    event = {"syscall": name}
    path = None
    try:
        cgroup_id = int(payload.get("cgroup_id") or 0)
    except (TypeError, ValueError):
        cgroup_id = 0
    if path_of is not None:
        try:
            path = path_of(cgroup_id, int(payload.get("pid") or 0))
        except (TypeError, ValueError):
            path = None
        unit = public_unit(path)
        if unit:
            event["unit"] = unit
    ret = span.get("return")
    if type(ret) is int and ret in _DENIED:
        event["denied"] = _DENIED[ret]
    hop = loopback_hop(span)
    if hop:
        event["hop"] = hop
    client = client_port(span)
    if client:
        event["client"] = client
    if stage8 is not None or lanes is not None or causes is not None:
        try:
            pid = int(payload.get("pid") or 0)
        except (TypeError, ValueError):
            pid = 0
        at = time.time()
        if causes is not None and pid > 0:
            causes.observe(cgroup_id, pid, event.get("unit"), at)
        if lanes is not None and pid > 0:
            event["lane"] = lanes.lane(pid, event.get("unit", ""))
        if stage8 is not None and stage8.judge is not None and pid > 0:
            bits, verdict = stage8.observe(span, name, path, pid, str(payload.get("comm") or "?")[:64])
            # null: a process's first call, with no step before it to judge
            event["bits"] = None if bits is None else round(bits, 1)
            if verdict:
                event["novel"] = True
                event.update(verdict)
                if causes is not None:
                    event["cause"] = causes.explain(cgroup_id, event.get("unit"), at)
    if lives is not None:
        lives.observe(payload, event)
    return event


def _cgroup_paths():
    """cgroup id → cgroup path, resolved through the recorder's CgroupMap."""
    cgroups = _load_by_path("normal_dataset", "kernel_ai", "ml", "normal_dataset.py").CgroupMap()

    def path_of(cgroup_id, pid):
        cgroups.observe(cgroup_id, pid)
        return cgroups.seen.get(cgroup_id)

    return path_of


def write_snapshot(events, *, seq, dropped, started_at, stage8=None, lanes=None, causes=None):
    if not NAMES_ONLY:
        fields = {"wakeup": "sched_wakeup correlation"}
    else:
        names = ["names", "units", "denials", "hops", "clients"] + (["lanes"] if lanes is not None else [])
        fields = {}
        if stage8 is not None and stage8.judge is not None:
            names += ["bits", "mutations", "kin"] + (["causes"] if causes is not None else [])
            fields["mutations"] = stage8.description
        fields["fields"] = ", ".join(names)
    payload = {
        "ts": time.time(),
        "seq": seq,
        "dropped": dropped,
        "started_at": started_at,
        "min_duration_us": MIN_DURATION_US,
        "max_events": MAX_EVENTS,
        "sources": {
            "contract": "kernel.event/v1",
            "syscalls": "kernel-ai-sensor",
            **fields,
        },
        "traced_syscalls": sorted(
            {event["syscall"] for event in events if event.get("syscall")}
        ),
        "events": list(events),
    }
    _write_json(OUT_PATH, payload, prefix=".sensor-events-")


def _write_json(path, payload, *, prefix):
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=prefix, dir=directory, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"))
            handle.flush()
            # The snapshot lives in volatile /run and is replaced atomically.
            # Durability across a power loss has no value here; fsync twice per
            # second only consumed scarce CPU and I/O budget on burstable hosts.
            if FSYNC_SNAPSHOT:
                os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def run():
    stopping = False

    def stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    started_at = time.time()
    stage8 = lanes = immune = tape = causes = lives = feed = None
    polling = threading.Event()
    if NAMES_ONLY:
        path_of = _cgroup_paths()
        stage8 = Stage8(MARKOV_PATH)
        lanes = Lanes()
        causes = Causes(started_at)
        if TAPE_DIR:
            tape = Tape(TAPE_DIR)
        if ALERTS_URL:
            immune = Immune(IMMUNE_OUT, started_at)
            threading.Thread(target=poll_alerts, args=(immune, ALERTS_URL, polling), daemon=True).start()
        if LIFE_SOCKET:
            journal = _load_by_path("life_journal", "deploy", "ebpf", "life_journal.py")
            lives = journal.Lives(LIVES_DIR or None, started_at=started_at, keep_s=TAPE_KEEP_S)
            lives.load()
            feed = journal.Feed(LIFE_SOCKET, RECONNECT_S)

        def adapt(payload):
            return names_view(payload, path_of, stage8, lanes, causes, lives)

        def born_or_died(payload):
            try:
                path = path_of(int(payload.get("cgroup_id") or 0), int(payload.get("pid") or 0))
            except (AttributeError, TypeError, ValueError):
                return
            lives.life(payload, public_unit(path))
    else:
        adapt = adapt_event
    events = deque(maxlen=MAX_EVENTS)
    seq = 0
    dropped = 0
    window_started = time.monotonic()
    window_count = 0
    last_flush = 0.0
    last_fingerprints = 0.0
    last_lives = 0.0
    last_profile_check = time.monotonic()

    while not stopping:
        stream = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        stream.settimeout(min(FLUSH_S, 0.5))
        try:
            stream.connect(SOCKET_PATH)
            while not stopping:
                now = time.monotonic()
                if now - window_started >= 1:
                    window_started = now
                    window_count = 0
                try:
                    packet = stream.recv(65535)
                except socket.timeout:
                    packet = None
                if packet == b"":
                    break
                if feed is not None:
                    # births first: a child's first calls must find it born
                    feed.drain(born_or_died, time.time())
                if packet:
                    try:
                        normalized = adapt(json.loads(packet))
                    except (UnicodeDecodeError, ValueError, TypeError):
                        normalized = None
                    if normalized is None:
                        dropped += 1
                    elif window_count >= MAX_EPS:
                        dropped += 1
                    else:
                        seq += 1
                        window_count += 1
                        normalized["seq"] = seq
                        events.append(normalized)
                        if immune is not None:
                            immune.keep(normalized, time.time())
                        if tape is not None:
                            tape.write(normalized, time.time())
                if tape is not None:
                    tape.tick(time.time())
                if lives is not None:
                    lives.tick(time.time())
                    if now - last_lives >= LIVES_FLUSH_S:
                        last_lives = now
                        try:
                            _write_json(LIVES_OUT, lives.snapshot(time.time()), prefix=".process-lives-")
                        except OSError as error:
                            print(f"sensor_broker: cannot write {LIVES_OUT}: {error}",
                                  file=sys.stderr, flush=True)
                if immune is not None and immune.inbox is not None:
                    if immune.capture(immune.take(), time.time()):
                        try:
                            immune.write()
                        except OSError as error:
                            # a lost fragment store must not cost the stream its connection
                            print(f"sensor_broker: cannot write {immune.path}: {error}",
                                  file=sys.stderr, flush=True)
                if stage8 is not None and now - last_profile_check >= PROFILE_CHECK_S:
                    stage8.refresh()
                    last_profile_check = now
                if stage8 is not None and now - last_fingerprints >= FP_EVERY_S:
                    last_fingerprints = now
                    prints = stage8.fingerprints(time.time())
                    if prints is not None:
                        try:
                            _write_json(FINGERPRINTS_OUT, prints, prefix=".sensor-fingerprints-")
                        except OSError as error:
                            print(f"sensor_broker: cannot write {FINGERPRINTS_OUT}: {error}",
                                  file=sys.stderr, flush=True)
                if now - last_flush >= FLUSH_S:
                    write_snapshot(
                        events, seq=seq, dropped=dropped, started_at=started_at,
                        stage8=stage8, lanes=lanes, causes=causes,
                    )
                    last_flush = now
        except OSError:
            time.sleep(RECONNECT_S)
        finally:
            stream.close()

    polling.set()
    if tape is not None:
        try:
            tape.close()
        except OSError:
            pass
    if lives is not None:
        lives.save()
    write_snapshot(
        events, seq=seq, dropped=dropped, started_at=started_at,
        stage8=stage8, lanes=lanes, causes=causes,
    )


if __name__ == "__main__":
    run()
