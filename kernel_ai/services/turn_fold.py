"""Turns of a followed process, folded as the page folds them (static/js/kernel-dna.js,
_foldCall, _closeTurn, _foldTokens, _alikeKind): a turn begins with a wait and runs to the
next; a thread's first calls, before its first wait, are the end of a turn begun before them;
a turn of TURN_MAX calls without a wait ends there; calls lost, or a reply that skipped some,
start every thread again at its next wait; a thread no call joined for a whole reply ends its
turn. A turn is its calls, one to three made over and over read once, marked repeated; what
they returned is not part of it. Change one side, change the other.
"""

from __future__ import annotations

TURN_MAX = 32  # _FOLD.turnMax
ALIKE = 0.7  # _FOLD.alike
IDLE_MAX = 600
WAITS = frozenset("""epoll_wait epoll_pwait epoll_pwait2 select pselect6 poll ppoll nanosleep clock_nanosleep
    futex wait4 waitid rt_sigtimedwait rt_sigsuspend pause io_getevents io_pgetevents io_uring_enter
    accept accept4 msgrcv semtimedop""".split())


def fold_tokens(tokens):
    """[(unit, repeated)]: one to three calls made two times or more in a row read once."""
    groups = []
    i = 0
    while i < len(tokens):
        best = None
        for k in range(1, 4):
            if i + 2 * k > len(tokens):
                break
            copies = 1
            while i + (copies + 1) * k <= len(tokens) and tokens[i + copies * k:i + (copies + 1) * k] == tokens[i:i + k]:
                copies += 1
            if copies >= 2 and (best is None or copies * k > best[0] * best[1]):
                best = (copies, k)
        if best:
            groups.append((tuple(tokens[i:i + best[1]]), True))
            i += best[1] * best[0]
        else:
            groups.append(((tokens[i],), False))
            i += 1
    return groups


def signature(head, calls):
    groups = fold_tokens(list(calls))
    body = " ".join(f"({' '.join(unit)})+" if rep else unit[0] for unit, rep in groups)
    return f"{head or ''}|{body}"


def returned(line):
    """When a line's call returned: a turn happens when its wait returns."""
    return float(line.get("t") or 0) if line.get("resumed") else float(line.get("t") or 0) + (line.get("us") or 0) / 1e6


def alike(head, calls, kinds):
    """The kind of ``kinds`` (sig → {"head", "calls"}) whose wait is ``head`` and whose calls,
    as a set, are nearest ``calls`` at ALIKE or more (Jaccard); None if none is."""
    wanted = set(calls)
    best, score = None, ALIKE
    for sig, kind in kinds.items():
        if kind.get("head") != head:
            continue
        theirs = set(kind.get("calls") or ())
        shared = len(wanted & theirs)
        union = len(wanted) + len(theirs) - shared
        s = shared / union if union else 1.0
        if s >= score:
            best, score = sig, s
    return best


class Folder:
    """Lines in, turns out: feed() one reply's lines, and the turns it closed come back as
    {"sig", "head", "calls", "at", "tid"}. state() and Folder(state) carry the open turns from
    one reply to the next."""

    def __init__(self, state=None):
        self.lanes = {}
        for tid, lane in ((state or {}).get("lanes") or {}).items():
            self.lanes[str(tid)] = {"head": lane.get("head"), "at": lane.get("at"),
                                    "turn": [tuple(step) for step in lane.get("turn") or []],
                                    "synced": bool(lane.get("synced")), "unsynced": int(lane.get("unsynced") or 0),
                                    "idle": int(lane.get("idle") or 0)}

    def state(self):
        return {"lanes": self.lanes}

    def drop(self):
        for lane in self.lanes.values():
            lane.update(head=None, at=None, turn=[], synced=False, unsynced=0)

    def _close(self, tid, lane, out):
        head, turn, at = lane["head"], lane["turn"], lane["at"]
        lane.update(head=None, at=None, turn=[])
        if head is None and not turn:
            return
        out.append({"sig": signature(head, [call for call, _ in turn]), "head": head,
                    "calls": [call for call, _ in turn], "at": at if head is not None else turn[0][1], "tid": tid})

    def feed(self, lines, skipped=False):
        out = []
        if skipped:
            self.drop()
        fresh = set()
        for line in lines:
            if line.get("lost"):
                self.drop()
            tid = str(line.get("tid"))
            lane = self.lanes.setdefault(tid, {"head": None, "at": None, "turn": [], "synced": False, "unsynced": 0, "idle": 0})
            fresh.add(tid)
            call = line.get("call")
            wait = call in WAITS
            if not lane["synced"]:
                lane["unsynced"] += 1
                if not wait and lane["unsynced"] < TURN_MAX:
                    continue
                lane["synced"] = True
            if wait:
                self._close(tid, lane, out)
                lane["head"], lane["at"] = call, returned(line)
                continue
            lane["turn"].append((call, float(line.get("t") or 0)))
            if len(lane["turn"]) >= TURN_MAX:
                self._close(tid, lane, out)
        for tid, lane in self.lanes.items():
            if tid in fresh:
                lane["idle"] = 0
            else:
                self._close(tid, lane, out)
                lane["idle"] = lane.get("idle", 0) + 1
        # a thread silent IDLE_MAX replies keeps no lane: likely gone
        for tid in [tid for tid, lane in self.lanes.items() if lane["idle"] > IDLE_MAX]:
            del self.lanes[tid]
        return out
