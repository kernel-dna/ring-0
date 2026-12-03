"""Process Life Trace: one process from its birth to its death, as the kernel saw it.

The sensor's life socket says when a process was born and how it died (kernel.life/v1),
the signals it was sent and by whom, and each change of its credentials, whatever made
it (a set*id call, an execve of a set-id or file-capability binary, capset); the security
stream says what it did in between: what it became (execve), whose it was (set*uid,
set*gid), whom it reached and who reached it, what it listened on, what it removed and
renamed, the calls that reach into another process, the calls the kernel refused and the
calls Stage 8 found improbable.

A life is named by its pid and its start time in USER_HZ ticks, which is how
/proc/<pid>/stat counts it, so a process already running when the journal started is
named the same way as one it saw born.

What leaves here is public: an executable's basename, never its directory or arguments;
a peer as a class (loopback, near, outside, unix, netlink), never an address or a port.
Stdlib only, like the broker that runs it.
"""

from __future__ import annotations

from collections import Counter, OrderedDict, deque
import ipaddress
import json
import os
import socket
import sys
import time


LIFE_SCHEMA = "kernel.life/v1"
USER_HZ = 100
MARKS_HEAD = 24           # a life keeps its first marks
MARKS_TAIL = 40           # and its latest, counting what fell between
CHILDREN_MAX = 32
OPEN_MAX = 4096
# The life socket and the security socket are drained apart, so a process's last calls
# can arrive after its death: a life stays open this long past it.
EXIT_GRACE_S = 3.0
ORPHANS_MAX = 512
ORPHAN_CALLS = 16
# Deaths the stream never delivered (a full ring, a broker restart) are found by asking
# /proc after every open life on this period.
CHECK_S = 60
PRUNE_S = 600
KEEP_S = 48 * 3600
# Our own apparatus is one life per unit, not tens of thousands a day (PROD's 30 Nov:
# 34k of 38k execs were kernel-ai-* units). Same units as role() in
# kernel_ai/services/organism.py. Admin sessions fold too: their lives are what the
# admin typed.
FOLDED_PREFIX = "kernel-ai-"
FOLDED_UNITS = frozenset({
    "alloy.service", "filebeat.service", "nginx-prometheus-exporter.service", "es-tunnel.service",
    "user.slice",
})
STIMULUS = frozenset({"kernel-ai-crypto-exerciser.service"})
OPEN_FILE = "open.json"
# btime moves by whole seconds as NTP slews the wall clock; a step this large is a pause
BTIME_STEP_S = 2.0
# An exit with a code this soon after one of these signals is the process winding itself
# down on being asked to; a later one, or after another signal, is its own.
STOP_SIGNALS = frozenset({1, 2, 3, 15})
STOP_WINDOW_S = 90.0
SETTLE_S = 0.1
# include/uapi/linux/capability.h, by bit
CAP_NAMES = (
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid",
    "setpcap", "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw",
    "ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
    "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod",
    "lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
    "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
)
CAPS_NAMED = 6

_UID_CALLS = frozenset({"setuid", "setreuid", "setresuid"})
_GID_CALLS = frozenset({"setgid", "setregid", "setresgid"})
_RARE_CALLS = frozenset({"ptrace", "process_vm_writev", "memfd_create", "userfaultfd"})
_EXEC_CALLS = frozenset({"execve", "execveat"})
_ID_UNSET = 0xFFFFFFFF
_EINPROGRESS = -115


def folded(unit):
    unit = str(unit or "")
    if unit in STIMULUS:
        return False
    return unit.startswith(FOLDED_PREFIX) or unit in FOLDED_UNITS


def boot_time(path="/proc/stat"):
    try:
        with open(path, "r", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("btime "):
                    return float(line.split()[1])
    except (OSError, ValueError):
        pass
    return 0.0


def boot_id(proc="/proc"):
    try:
        with open(f"{proc}/sys/kernel/random/boot_id", "r", encoding="ascii") as handle:
            return handle.read().strip() or None
    except OSError:
        return None


def boottime_ticks():
    return int(time.clock_gettime(time.CLOCK_BOOTTIME) * USER_HZ)


def proc_start(pid, proc="/proc"):
    """starttime of a running pid, or None once it is gone."""
    try:
        with open(f"{proc}/{pid}/stat", "rb") as handle:
            data = handle.read()
        # comm may hold spaces and parentheses; the fields after its last ")" start at state
        return int(data[data.rindex(b")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def proc_parent(pid, proc="/proc"):
    try:
        with open(f"{proc}/{pid}/stat", "rb") as handle:
            data = handle.read()
        return int(data[data.rindex(b")") + 2:].split()[1]) or None
    except (OSError, ValueError, IndexError):
        return None


def _at(mark):
    return mark.get("t") or 0


def peer_class(address, *, bound=False):
    """loopback, near (private or link-local), outside, unix or netlink; None when the
    call carried no address. An accepted visitor arrives without its address, which the
    sensor drops off loopback, so an inet peer with none is outside. Bound to any
    address is listening for the outside."""
    if not isinstance(address, dict):
        return None
    family = address.get("family")
    if family in ("unix", "netlink"):
        return family
    if family not in ("inet", "inet6"):
        return None
    addr = address.get("addr")
    if not addr:
        return "outside"
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return "outside" if bound else "loopback"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "near"
    return "outside"


def _target_id(name, args):
    """The id a set*id call asks for: the effective one where the call has two or three."""
    try:
        values = [int(value) & _ID_UNSET for value in list(args)[:3]]
    except (TypeError, ValueError):
        return None
    if len(values) < 3:
        return None
    picks = values[:1] if name in ("setuid", "setgid") else (values[1], values[0])
    return next((value for value in picks if value != _ID_UNSET), None)


def _basename(path):
    if not isinstance(path, str) or not path:
        return None
    name = path.rstrip("/").rsplit("/", 1)[-1]
    return name[:64] or None


def _call(told):
    """The call a life event was named by: a birth's, a sender's, a change of credentials'."""
    return str(told.get("call") or "")[:32] or None


def _cap_names(mask):
    bits = [bit for bit in range(64) if mask >> bit & 1]
    return [CAP_NAMES[bit] if bit < len(CAP_NAMES) else str(bit) for bit in bits[:CAPS_NAMED]], len(bits)


def _caps_change(was, now, via):
    gained, n_gained = _cap_names(now & ~was)
    lost, n_lost = _cap_names(was & ~now)
    return {"gained": gained or None, "n_gained": n_gained or None, "lost": lost or None,
            "n_lost": n_lost or None, "held": bin(now).count("1"), "via": via}


def exit_label(end):
    if not end:
        return "open"
    if end.get("unseen"):
        return "unseen"
    if end.get("signal"):
        return f"signal {end['signal']}"
    return f"code {end.get('code', 0)}"


class Life:
    __slots__ = (
        "key", "pid", "start", "born", "born_seen", "seen_from", "parent", "ppid", "via", "uid", "uid_now",
        "gid_now", "comm", "exe", "unit", "lane", "head", "tail", "skipped", "counts", "children",
        "firsts", "bound", "signaled", "settling", "end",
    )

    def __init__(self, pid, start, born, *, born_seen, seen_from):
        self.key = f"{pid}:{start}"
        self.pid = pid
        self.start = start
        self.born = born
        self.born_seen = born_seen
        self.seen_from = seen_from
        self.parent = self.ppid = self.uid = self.uid_now = self.gid_now = None
        self.via = None               # the call its parent forked it by
        self.comm = self.exe = self.unit = self.lane = None
        self.head = []
        self.tail = deque(maxlen=MARKS_TAIL)
        self.skipped = 0
        self.counts = Counter()
        self.children = []
        self.firsts = set()
        self.bound = None
        self.signaled = None          # [at, number, by, of] of the latest signal
        self.settling = {}            # kind → [its latest mark, the value it began from, at]
        self.end = None

    def mark(self, at, kind, **fields):
        mark = {"t": round(at, 3), "k": kind}
        mark.update((key, value) for key, value in fields.items() if value is not None)
        if len(self.head) < MARKS_HEAD:
            self.head.append(mark)
            return mark
        if len(self.tail) == self.tail.maxlen:
            self.skipped += 1
        self.tail.append(mark)
        return mark

    def change(self, at, kind, was, now, via, describe):
        """A mark for a change of identity. Changes of a kind within SETTLE_S of the last
        are one, from where the first began to where the last ended, with how many steps
        it took: systemd, before it runs a unit's User=, switches between root and the user
        back and forth within a millisecond. An exec's change is its own: what the file
        gave, not what the parent set up."""
        held = self.settling.get(kind)
        exec_ = via in _EXEC_CALLS
        if held is not None and at - held[2] <= SETTLE_S and held[3] == exec_:
            mark, was = held[0], held[1]
            steps = mark.get("n", 1) + 1
            for key in [key for key in mark if key not in ("t", "k")]:
                del mark[key]
            mark.update((key, value) for key, value in describe(was, now).items() if value is not None)
            mark["n"] = steps
            held[2] = at
            return
        self.settling[kind] = [self.mark(at, kind, **describe(was, now)), was, at, exec_]

    def first(self, at, kind, label, **fields):
        """A mark for the first of a kind and label; every one is counted."""
        self.counts[f"{kind}:{label}" if label else kind] += 1
        if (kind, label) not in self.firsts:
            self.firsts.add((kind, label))
            self.mark(at, kind, **fields)

    def marks(self):
        """In time order, as two sockets do not quite deliver them; where the latest pushed
        marks out, a gap mark says how many."""
        head, tail = sorted(self.head, key=_at), sorted(self.tail, key=_at)
        gap = [{"t": tail[0]["t"], "k": "gap", "n": self.skipped}] if self.skipped and tail else []
        return head + gap + tail

    def record(self):
        return {
            "key": self.key,
            "pid": self.pid,
            "born": None if self.born is None else round(self.born, 3),
            "born_seen": self.born_seen,
            "seen_from": round(self.seen_from, 3),
            "parent": self.parent,
            "ppid": self.ppid,
            "via": self.via,
            "uid": self.uid,
            "comm": self.comm,
            "exe": self.exe,
            "unit": self.unit,
            "lane": self.lane,
            "marks": self.marks(),
            "skipped": self.skipped,
            "counts": dict(self.counts),
            "children": list(self.children),
            "end": self.end,
        }

    def state(self):
        """record() and what it takes to go on where it stopped."""
        out = self.record()
        out.update(start=self.start, uid_now=self.uid_now, gid_now=self.gid_now, bound=self.bound,
                   signaled=self.signaled, firsts=sorted([kind, label] for kind, label in self.firsts))
        return out

    @classmethod
    def from_state(cls, state):
        life = cls(int(state["pid"]), int(state["start"]), state.get("born"),
                   born_seen=bool(state.get("born_seen")), seen_from=float(state["seen_from"]))
        for name in ("parent", "ppid", "via", "uid", "uid_now", "gid_now", "comm", "exe", "unit", "lane", "bound",
                     "signaled"):
            setattr(life, name, state.get(name))
        marks = [mark for mark in state.get("marks") or [] if mark.get("k") != "gap"]
        life.head = marks[:MARKS_HEAD]
        life.tail.extend(marks[MARKS_HEAD:])
        life.skipped = int(state.get("skipped") or 0)
        life.counts.update(state.get("counts") or {})
        life.children = list(state.get("children") or [])[:CHILDREN_MAX]
        life.firsts = {(kind, label) for kind, label in state.get("firsts") or []}
        life.end = state.get("end")
        return life


class Lives:
    """The open lives and, through ``journal_dir``, the ended ones: a line per life in
    ``<dir>/<YYYY-MM-DD>/<HH>.jsonl`` by the UTC hour it ended, kept ``keep_s``."""

    def __init__(self, journal_dir=None, *, started_at=None, boot=None, proc="/proc", keep_s=KEEP_S,
                 offset=None):
        self.dir = journal_dir or None
        # wall time less CLOCK_MONOTONIC, the clock of bpf_ktime_get_ns and time.monotonic()
        self.fixed_offset = offset
        self.offset = time.time() - time.monotonic() if offset is None else offset
        self.proc = proc
        self.keep_s = keep_s
        self.boot = boot_time(f"{proc}/stat") if boot is None else boot
        self.boot_id = boot_id(proc)
        # btime is wall time less CLOCK_BOOTTIME, so a pause of the machine that the boot clock
        # does not count moves it on: a start tick is read in the btime it began under,
        # (from tick, btime) in order
        self.boots = [(0, self.boot)]
        self.started_at = time.time() if started_at is None else started_at
        self.open = OrderedDict()     # key → Life, the least recently active first
        self.by_pid = {}              # pid → the key of its current life
        self.ending = deque()         # (close at, key)
        self.folded = {}              # unit → Counter of lives by how they ended
        # Calls of a pid neither open nor in /proc: a process that lived and died before
        # its birth was read off the other socket. Its birth or death opens it.
        self.orphans = OrderedDict()  # pid → (first held at, [(payload, event)])
        self.written = 0
        self.checked = self.pruned = 0.0
        self.failed_at = None

    def _when(self, payload, field, now):
        ns = payload.get(field)
        return ns / 1e9 + self.offset if type(ns) is int and ns > 0 else now

    def _born_at(self, ticks):
        btime = next((btime for since, btime in reversed(self.boots) if since <= ticks), self.boots[0][1])
        return btime + ticks / USER_HZ if btime else None

    def _follow_btime(self, btime):
        if btime and abs(btime - self.boots[-1][1]) >= BTIME_STEP_S:
            self.boots.append((boottime_ticks(), btime))
        if btime:
            self.boot = btime

    def _add(self, life):
        self.open[life.key] = life
        self.by_pid[life.pid] = life.key
        while len(self.open) > OPEN_MAX:
            _, oldest = self.open.popitem(last=False)
            if self.by_pid.get(oldest.pid) == oldest.key:
                del self.by_pid[oldest.pid]

    def _running(self, pid, at):
        """The open life of a pid that made a call at ``at``; one already running is named
        from /proc and kept from then on."""
        key = self.by_pid.get(pid)
        life = self.open.get(key) if key else None
        if life is not None:
            self.open.move_to_end(key)
            return life
        start = proc_start(pid, self.proc)
        if start is None:
            return None
        life = Life(pid, start, self._born_at(start), born_seen=False, seen_from=at)
        life.ppid = proc_parent(pid, self.proc)
        self._parent_from_proc(life)
        self._add(life)
        return life

    def _parent_from_proc(self, life):
        if life.ppid:
            started = proc_start(life.ppid, self.proc)
            if started is not None:
                life.parent = f"{life.ppid}:{started}"

    def life(self, payload, unit, now=None):
        """A birth, a death, a signal or a change of credentials from the life socket;
        False for anything else."""
        if not isinstance(payload, dict) or payload.get("schema") != LIFE_SCHEMA:
            return False
        now = time.time() if now is None else now
        try:
            pid = int(payload["pid"])
            start = int(payload["start_ticks"])
            ppid = int(payload.get("ppid") or 0)
            uid = int(payload.get("uid") or 0)
        except (KeyError, TypeError, ValueError):
            return False
        if pid <= 0:
            return False
        at = self._when(payload, "monotonic_ns", now)
        comm = str(payload.get("comm") or "")[:16] or None
        kind = payload.get("kind")
        key = f"{pid}:{start}"
        life = self.open.get(key)
        if kind in ("fork", "exit") and pid in self.orphans:
            held = self.orphans.pop(pid)[1]
        else:
            held = ()
        try:
            return self._life(kind, pid, start, key, life, ppid, uid, comm, at, payload, unit, now)
        finally:
            for call, event in held:
                self.observe(call, event, now)

    def _life(self, kind, pid, start, key, life, ppid, uid, comm, at, payload, unit, now):
        if kind == "fork":
            if life is None:
                life = Life(pid, start, at, born_seen=True, seen_from=at)
                self._add(life)
            else:
                # its first calls came first, on the other socket
                life.born, life.born_seen, life.seen_from = at, True, min(life.seen_from, at)
                self.by_pid[pid] = key
            parent_start = payload.get("parent_start_ticks")
            life.ppid = ppid
            life.parent = f"{ppid}:{parent_start}" if ppid and type(parent_start) is int else None
            life.uid = life.uid_now = uid
            life.comm = comm
            life.unit = unit or life.unit
            life.via = _call(payload)
            parent = self.open.get(life.parent) if life.parent else None
            if parent is not None:
                parent.first(at, "fork", "", child=key, via=life.via)
                if len(parent.children) < CHILDREN_MAX:
                    parent.children.append(key)
            return True
        if kind in ("signal", "creds"):
            told = payload.get(kind)
            if not isinstance(told, dict):
                return False
            life = self._subject(pid, start, key, life, ppid, uid, comm, at, unit)
            if life is None or life.end is not None:
                return False  # it is gone, or going
            return self._signal(life, told, at) if kind == "signal" else self._creds(life, told, at)
        if kind != "exit":
            return False
        if life is None:
            # running before the journal began and silent since: named by its death
            life = Life(pid, start, self._born_at(start), born_seen=False, seen_from=at)
            life.ppid, life.uid, life.uid_now, life.comm = ppid, uid, uid, comm
            self._parent_from_proc(life)
            self._add(life)
        if life.end is not None:
            return False  # the second of two threads that died together
        status = payload.get("exit") if isinstance(payload.get("exit"), dict) else {}
        end = {"t": round(at, 3)}
        if type(status.get("signal")) is int and status["signal"] > 0:
            end["signal"] = status["signal"]
            if status.get("core") is True:
                end["core"] = True
        else:
            end["code"] = status.get("code") if type(status.get("code")) is int else 0
        if status.get("oom") is True:
            end["oom"] = True
        told = life.signaled
        if told and end.get("signal") == told[1]:
            end["by"] = told[2]
        elif told and "code" in end and told[1] in STOP_SIGNALS and at - told[0] <= STOP_WINDOW_S:
            end["on"], end["by"] = told[1], told[2]
        if "by" in end and told[3]:
            end["of"] = told[3]
        life.end = end
        life.unit = unit or life.unit
        life.comm = comm or life.comm
        self.ending.append((now + EXIT_GRACE_S, key))
        return True

    def _subject(self, pid, start, key, life, ppid, uid, comm, at, unit):
        """The life a signal or a change of credentials is of; one running since before the
        journal began is opened by its start ticks, if /proc still has it."""
        if life is None:
            if proc_start(pid, self.proc) != start:
                return None
            life = Life(pid, start, self._born_at(start), born_seen=False, seen_from=at)
            life.ppid, life.uid, life.uid_now, life.comm = ppid or None, uid, uid, comm
            self._parent_from_proc(life)
            self._add(life)
        else:
            self.open.move_to_end(key)
        life.unit = unit or life.unit
        return life

    def _signal(self, life, told, at):
        number = told.get("number")
        if type(number) is not int or number <= 0:
            return False
        sender = told.get("from")
        via = _call(told)
        of = None
        if told.get("kernel") or not isinstance(sender, dict):
            by = "kernel"
        else:
            try:
                of = f"{int(sender['pid'])}:{int(sender['start_ticks'])}"
            except (KeyError, TypeError, ValueError):
                return False
            source = self.open.get(of)
            if of == life.key:
                by, of = "self", None
            else:
                by = (source and (source.exe or source.comm)) or str(sender.get("comm") or "")[:16] or "?"
            if source is not None and source is not life and source.end is None:
                name = life.exe or life.comm or "?"
                source.first(at, "sent", f"{number}:{name}", sig=number, name=name, to=life.key, via=via)
        life.first(at, "signal", f"{number}:{by}", sig=number, by=by, of=of, via=via)
        life.signaled = [round(at, 3), number, by, of]
        return True

    def _creds(self, life, told, at):
        before, after = told.get("before"), told.get("after")
        if not isinstance(before, dict) or not isinstance(after, dict):
            return False
        via = _call(told)
        for field, kind, now in (("euid", "uid", "uid_now"), ("egid", "gid", "gid_now")):
            target = after.get(field)
            if type(target) is not int or target == before.get(field):
                continue
            # the security stream may have told the same set*id call first
            if target != getattr(life, now):
                life.change(at, kind, getattr(life, now), target, via, lambda was, to: {"to": to, "via": via})
            setattr(life, now, target)
        had, has = before.get("caps"), after.get("caps")
        if type(had) is int and type(has) is int and had != has:
            life.change(at, "caps", had, has, via, lambda was, now: _caps_change(was, now, via))
        return True

    def observe(self, payload, event, now=None):
        """A security call, after the broker has named its unit and lane, its refusal and
        Stage 8's verdict on it (``event`` from names_view)."""
        span = payload.get("syscall") if isinstance(payload, dict) else None
        if not isinstance(span, dict) or not isinstance(event, dict):
            return
        try:
            pid = int(payload.get("pid") or 0)
        except (TypeError, ValueError):
            return
        if pid <= 0:
            return
        now = time.time() if now is None else now
        at = self._when(payload, "end_monotonic_ns", now)
        life = self._running(pid, at)
        if life is None:
            held = self.orphans.get(pid)
            if held is None:
                held = self.orphans[pid] = (now, [])
                while len(self.orphans) > ORPHANS_MAX:
                    self.orphans.popitem(last=False)
            if len(held[1]) < ORPHAN_CALLS:
                held[1].append((payload, event))
            return
        name = event.get("syscall")
        ret = span.get("return")
        ok = type(ret) is int and ret >= 0
        if event.get("unit"):
            life.unit = event["unit"]
        if event.get("lane") is not None:
            life.lane = event["lane"]
        if life.uid is None and type(payload.get("uid")) is int:
            life.uid = life.uid_now = payload["uid"]
        if life.comm is None:
            life.comm = str(payload.get("comm") or "")[:16] or None
        if event.get("denied"):
            life.first(at, "denied", name, name=name, errno=event["denied"])
        elif name in _EXEC_CALLS:
            if ok:
                life.exe = _basename(span.get("path")) or str(payload.get("comm") or "")[:16] or None
                life.comm = str(payload.get("comm") or "")[:16] or life.comm
                life.counts["exec"] += 1
                life.mark(at, "exec", name=life.exe, via=name)
            else:
                life.counts["exec_failed"] += 1
        elif name in _UID_CALLS or name in _GID_CALLS:
            target = _target_id(name, span.get("args") or ()) if ok else None
            field = "uid_now" if name in _UID_CALLS else "gid_now"
            if target is not None and target != getattr(life, field):
                life.change(at, "uid" if name in _UID_CALLS else "gid", getattr(life, field), target, name,
                            lambda was, now: {"to": now, "via": name})
                setattr(life, field, target)
        elif name == "connect":
            if ok or ret == _EINPROGRESS:
                peer = peer_class(span.get("sockaddr"))
                if peer:
                    life.first(at, "reach", peer, to=peer)
        elif name in ("accept", "accept4"):
            if ok:
                peer = peer_class(span.get("sockaddr")) or "unknown"
                life.first(at, "accept", peer, to=peer)
        elif name == "bind":
            if ok:
                life.bound = peer_class(span.get("sockaddr"), bound=True)
        elif name == "listen":
            if ok:
                where = life.bound or "unknown"
                life.first(at, "listen", where, to=where)
        elif name == "unlinkat":
            if ok:
                life.first(at, "unlink", "")
        elif name in ("renameat", "renameat2"):
            if ok:
                life.first(at, "rename", "")
        elif name in _RARE_CALLS:
            life.first(at, "call", name, name=name)
        if event.get("novel"):
            life.counts["mutation"] += 1
            cause = event.get("cause")
            life.mark(at, "mutation", name=name, bits=event.get("bits"),
                      ngram=event.get("ngram"), cause=cause.get("kind") if isinstance(cause, dict) else None)

    def tick(self, now):
        if self.fixed_offset is None:
            self.offset = time.time() - time.monotonic()
        self._follow_btime(boot_time(f"{self.proc}/stat"))
        while self.orphans and now - next(iter(self.orphans.values()))[0] > EXIT_GRACE_S:
            self.orphans.popitem(last=False)
        while self.ending and self.ending[0][0] <= now:
            _, key = self.ending.popleft()
            life = self.open.pop(key, None)
            if life is None:
                continue
            if self.by_pid.get(life.pid) == key:
                del self.by_pid[life.pid]
            self._close(life)
        if now - self.checked >= CHECK_S:
            self.checked = now
            for key, life in list(self.open.items()):
                if life.end is None and proc_start(life.pid, self.proc) != life.start:
                    life.end = {"t": round(now, 3), "unseen": True}
                    self.ending.append((now, key))
        if self.dir and now - self.pruned >= PRUNE_S:
            self.pruned = now
            self.prune(now)

    def _close(self, life):
        if folded(life.unit):
            self.folded.setdefault(life.unit, Counter())[exit_label(life.end)] += 1
            return
        if not self.dir:
            return
        at = (life.end or {}).get("t") or time.time()
        if self.failed_at is not None and at - self.failed_at < 60:
            return
        stamp = time.gmtime(at)
        day = os.path.join(self.dir, time.strftime("%Y-%m-%d", stamp))
        try:
            os.makedirs(day, exist_ok=True)
            with open(os.path.join(day, time.strftime("%H", stamp) + ".jsonl"), "a", encoding="utf-8") as handle:
                handle.write(json.dumps(life.record(), separators=(",", ":")) + "\n")
            self.written += 1
            self.failed_at = None
        except OSError as error:
            # a full disk costs the journal a minute of deaths, never the stream
            print(f"life_journal: cannot write {day}: {error}", file=sys.stderr, flush=True)
            self.failed_at = at

    def prune(self, now):
        try:
            days = sorted(os.listdir(self.dir))
        except OSError:
            return
        for day in days:
            path = os.path.join(self.dir, day)
            if not os.path.isdir(path):
                continue
            try:
                names = os.listdir(path)
            except OSError:
                continue
            for name in names:
                file = os.path.join(path, name)
                try:
                    if now - os.stat(file).st_mtime > self.keep_s:
                        os.unlink(file)
                except OSError:
                    pass
            try:
                if not os.listdir(path):
                    os.rmdir(path)
            except OSError:
                pass

    def snapshot(self, now):
        """The open lives of the body, the folded units and how many ended lives the
        journal holds since the broker started."""
        return {
            "ts": round(now, 3),
            "started_at": round(self.started_at, 3),
            "boot": self.boot,
            "boots": [list(step) for step in self.boots],
            "journal": bool(self.dir),
            "keep_s": self.keep_s,
            "written": self.written,
            "lives": [life.record() for life in self.open.values() if not folded(life.unit)],
            "folded": {unit: dict(counts) for unit, counts in sorted(self.folded.items())},
            "folding": {"prefix": FOLDED_PREFIX, "units": sorted(FOLDED_UNITS), "except": sorted(STIMULUS)},
        }

    def save(self):
        """Open lives for the next broker to go on with; the journal dir holds them."""
        if not self.dir:
            return
        path = os.path.join(self.dir, OPEN_FILE)
        temporary = path + ".tmp"
        try:
            os.makedirs(self.dir, exist_ok=True)
            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump({"boot": self.boot, "boot_id": self.boot_id, "boots": self.boots,
                           "lives": [life.state() for life in self.open.values()]},
                          handle, separators=(",", ":"))
            os.replace(temporary, path)
        except OSError as error:
            print(f"life_journal: cannot save {path}: {error}", file=sys.stderr, flush=True)

    def load(self):
        """The lives a stopped broker left open whose process still runs as the same life."""
        if not self.dir:
            return 0
        path = os.path.join(self.dir, OPEN_FILE)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                saved = json.load(handle)
        except (OSError, ValueError):
            return 0
        if not isinstance(saved, dict):
            return 0
        if saved.get("boot_id") and self.boot_id:
            if saved["boot_id"] != self.boot_id:
                return 0
        elif saved.get("boot") != self.boot:
            # no boot id to go by: a file written before btime, as it reads now, is another
            # boot's; a pause only moves btime later, so this can refuse this boot's, not take one
            try:
                if os.path.getmtime(path) <= self.boot:
                    return 0
            except OSError:
                return 0
        try:
            history = [(int(since), float(btime)) for since, btime in saved.get("boots") or [(0, saved["boot"])]]
        except (KeyError, TypeError, ValueError):
            history = []
        if history:
            self.boots = history
            self._follow_btime(self.boot)
        kept = 0
        for state in saved.get("lives") or []:
            try:
                life = Life.from_state(state)
            except (KeyError, TypeError, ValueError):
                continue
            if life.end is None and proc_start(life.pid, self.proc) == life.start:
                self._add(life)
                kept += 1
        return kept


class Feed:
    """The sensor's life socket, drained without blocking between the security stream's
    packets; a sensor without one, or restarting, is asked again every ``retry_s``."""

    def __init__(self, path, retry_s=1.0):
        self.path = path
        self.retry_s = retry_s
        self.sock = None
        self.tried = None

    def drain(self, handle, now, limit=1024):
        if self.sock is None:
            if self.tried is not None and now - self.tried < self.retry_s:
                return 0
            self.tried = now
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                sock.connect(self.path)
                sock.setblocking(False)
            except OSError:
                sock.close()
                return 0
            self.sock = sock
        count = 0
        while count < limit:
            try:
                packet = self.sock.recv(65535)
            except BlockingIOError:
                break
            except OSError:
                self.close()
                break
            if not packet:
                self.close()
                break
            count += 1
            try:
                payload = json.loads(packet)
            except ValueError:
                continue
            handle(payload)
        return count

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None
