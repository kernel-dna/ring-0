"""Stage 8's verdict on a live stream, call by call.

One judge for the page and the ML. The broker marks a call as a mutation, and the
worker raises a Stage 8 anomaly, when the same thing happens: a process's window of
its last calls, scored by the same artifact in the same alphabet and unit context,
crosses the same threshold. Replay runs the recorded days through it as well, which
is where the threshold comes from.

The broker runs on the system python and loads this file by path, since importing
``kernel_ai`` builds the Flask app: nothing here may import from the project.
"""

from __future__ import annotations

import math
import pickle
import re
from array import array
from collections import OrderedDict

# ---- tokens ---------------------------------------------------------------------
#
# Token alphabets. "name" is the syscall alone. "class" adds where a connect or bind goes
# and where an exec comes from, read from the security socket's sockaddr and path (recorded
# since 2026-11-21 16:37 on PROD); "port" adds the port below the ephemeral range as well.
# accept/accept4 stay bare: their peer is only published since 2026-11-24.
TOKENS = ("name", "class", "port")
_EPHEMERAL = 32768
_FAMILIES = {"unix": "unix", "netlink": "nl", "38": "alg", "unspec": "unspec", "packet": "packet"}
_EXEC_DIRS = (
    (("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"), "sys"),
    (("/usr/local/",), "local"),
    (("/usr/lib/", "/usr/libexec/", "/lib/", "/usr/share/"), "lib"),
    (("/proc/", "/dev/fd/", "memfd:"), "fd"),
    (("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/"), "tmp"),
    (("/home/", "/root/"), "home"),
    (("/etc/",), "etc"),
    (("/opt/", "/snap/"), "opt"),
)


def _loopback(addr: str) -> bool:
    return addr.startswith(("127.", "::ffff:127.")) or addr == "::1"


def exec_class(path) -> str:
    """Where a program comes from; an exec without a path (execveat on an fd) is ``fd``."""
    if not path:
        return "fd"
    path = str(path)
    for prefixes, name in _EXEC_DIRS:
        if path.startswith(prefixes):
            return name
    return "other" if path.startswith("/") else "rel"


def arg_token(span: dict | None, name: str, tokens: str) -> str:
    if tokens == "name":
        return name
    span = span or {}
    if name in ("execve", "execveat"):
        return f"{name}:{exec_class(span.get('path'))}"
    if name not in ("connect", "bind"):
        return name
    sa = span.get("sockaddr")
    if not isinstance(sa, dict):
        return name
    family = str(sa.get("family") or "")
    if family not in ("inet", "inet6"):
        return f"{name}:{_FAMILIES.get(family, 'other')}"
    addr = str(sa.get("addr") or "")
    where = "lo" if _loopback(addr) else "any" if addr in ("", "0.0.0.0", "::") else "out"
    if tokens != "port":
        return f"{name}:{where}"
    try:
        port = int(sa.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    return f"{name}:{where}:{port if port < _EPHEMERAL else 'eph'}"


def token_args(span: dict) -> dict | None:
    """The part of a security-socket span ``arg_token`` reads, for passing a call on."""
    out = {}
    if span.get("path"):
        out["path"] = str(span["path"])[:256]
    sa = span.get("sockaddr")
    if isinstance(sa, dict):
        out["sockaddr"] = {k: sa[k] for k in ("family", "addr", "port") if k in sa}
    return out or None


def call_name(token: str) -> str:
    """The syscall a token is about: what may leave the machine."""
    return token.split(":", 1)[0]


# ---- contexts -------------------------------------------------------------------

_DIGITS = re.compile(r"\d+")
_INSTANCE = re.compile(r"-(?:[0-9a-f]{32,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?=\.[a-z]+$)")
_UNIT_SUFFIXES = (".service", ".scope", ".socket", ".mount", ".swap", ".slice")


def comm_context(comm: str | None) -> str | None:
    """Context key for a process: its comm with numbers dropped.

    ``kworker/0:1`` and ``kworker/1:2`` are one kind of process; keying them
    apart would split their history into rows too thin to learn from. systemd
    names a unit's child ``(python)`` until it execs, so the same program shows
    up under both spellings: on PROD a day trained with ``(python)`` doing
    ``connect→setregid`` flagged ``python3`` doing it 390 times the next day.
    """
    if not comm:
        return None
    return _DIGITS.sub("", str(comm)).strip("()") or None


def unit_context(cgroup_path: str | None) -> str | None:
    """Context key from a cgroup path: the innermost systemd unit.

    Unlike comm, a process cannot leave its unit without privileges, so a shell
    spawned by nginx is still ``nginx.service``. Instances fold into their
    template (``ssh@12-1.2.3.4:22-….service`` → ``ssh@.service``), a run's id
    goes (``snap.certbot.certbot-<uuid>.scope`` → ``snap.certbot.certbot.scope``,
    ``docker-<id>.scope`` → ``docker.scope``: each run would be a unit never seen)
    and numbers are dropped (``session-41.scope`` → ``session-.scope``).
    """
    if cgroup_path is None:
        return None
    parts = [p for p in str(cgroup_path).split("/") if p]
    for name in reversed(parts):
        if name.endswith(_UNIT_SUFFIXES):
            if "@" in name:
                name = name.split("@", 1)[0] + "@" + name[name.rindex(".") :]
            return "unit:" + _DIGITS.sub("", _INSTANCE.sub("", name))
    return "unit:-.slice" if not parts else "unit:" + _DIGITS.sub("", parts[-1])


def call_context(cgroup_path: str | None, comm: str | None) -> str | None:
    """The unit when the cgroup is known, the comm otherwise, as training keyed it."""
    return unit_context(cgroup_path) if cgroup_path is not None else comm_context(comm)


# Session templates live under user.slice, which the page names as one: a login's
# scope and the user's manager are an admin session there.
_SESSION_UNITS = ("session-.scope", "user@.service")


def public_context(context: str | None) -> str | None:
    """The unit a unit context may be named as in public, None for a comm context."""
    if not context or not context.startswith("unit:"):
        return None
    unit = context[len("unit:"):]
    return "user.slice" if unit in _SESSION_UNITS else unit


# ---- the artifact ---------------------------------------------------------------


class _Plain(pickle.Unpickler):
    """Dicts, lists, strings and numbers only; a pickle that names a class is refused."""

    def find_class(self, module, name):
        raise pickle.UnpicklingError(f"{module}.{name} has no place in a Markov artifact")


def load_state(path: str) -> dict | None:
    """The Markov state from train_markov's joblib artifact, or None without a usable one.

    The artifact holds no arrays, so its pickle stream needs nothing joblib adds.
    """
    try:
        with open(path, "rb") as handle:
            state = _Plain(handle).load()
    except (OSError, EOFError, pickle.UnpicklingError, TypeError, ValueError):
        return None
    if isinstance(state, dict) and isinstance(state.get("markov"), dict):
        state = state["markov"]
    if not isinstance(state, dict) or not isinstance(state.get("counts"), dict) or not state["counts"]:
        return None
    return state


def calibrated_threshold(meta) -> float | None:
    """The threshold replay chose for this very artifact (``meta["threshold"]``), if any.

    It travels with the artifact so that the worker and the broker, which cannot read
    the worker's root-only environment, judge by the same number.
    """
    value = (meta or {}).get("threshold") if isinstance(meta, dict) else None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value < 30:
        return None
    return float(value)


class Transitions:
    """The probability of one step, as ``MarkovScorer.score_window`` takes it."""

    def __init__(self, state: dict) -> None:
        self.meta = dict(state.get("meta") or {})
        self.tokens = str(self.meta.get("tokens") or "name")
        self.ctx_prior = float(state.get("ctx_prior") or 20.0)
        self.counts = {k: dict(v) for k, v in (state.get("counts") or {}).items()}
        self.row_totals = {k: int(v) for k, v in (state.get("row_totals") or {}).items()}
        token_totals = state.get("token_totals")
        if token_totals is None:
            token_totals = {}
            for row in self.counts.values():
                for nxt, cnt in row.items():
                    token_totals[nxt] = token_totals.get(nxt, 0) + int(cnt)
        self.token_totals = {k: int(v) for k, v in token_totals.items()}
        self.total = int(state.get("total") or sum(self.row_totals.values()))
        self.ctx_counts = state.get("ctx_counts") or {}
        self.ctx_row_totals = state.get("ctx_row_totals") or {}
        self.vocab = max(1, len(self.counts))

    def logprob(self, prev: str, nxt: str, context: str | None = None) -> float:
        row_total = self.row_totals.get(prev, 0)
        if row_total:
            prob = ((self.counts.get(prev) or {}).get(nxt, 0) + 1.0) / (row_total + self.vocab)
        else:
            prob = (self.token_totals.get(nxt, 0) + 1.0) / (self.total + self.vocab)
        if context:
            ctx_total = (self.ctx_row_totals.get(context) or {}).get(prev, 0)
            if ctx_total:
                cnt = ((self.ctx_counts.get(context) or {}).get(prev) or {}).get(nxt, 0)
                prob = (cnt + self.ctx_prior * prob) / (ctx_total + self.ctx_prior)
        return math.log(max(prob, 1e-12))

    def kin(self, prev: str, nxt: str, own: str | None = None) -> tuple[int, str | None]:
        """How many times training saw the step at all, and the unit context whose habit
        it is: the one that takes it most often after ``prev``, at least KIN_SHARE of the
        time over at least KIN_ROWS of its rows. ``own`` is left out."""
        seen = int((self.counts.get(prev) or {}).get(nxt, 0))
        best, share = None, KIN_SHARE
        if not seen:
            return 0, None
        for context, rows in self.ctx_counts.items():
            if context == own or not str(context).startswith("unit:"):
                continue
            total = (self.ctx_row_totals.get(context) or {}).get(prev, 0)
            if total < KIN_ROWS:
                continue
            p = ((rows.get(prev) or {}).get(nxt, 0)) / total
            if p >= share:
                best, share = context, p
        return seen, best


# On PROD's week the three caught attacks took steps no unit had ever taken, while
# certbot's scope, near the threshold twice, took clone→execve:opt, which its renew
# service takes 24 times in 84.
KIN_SHARE = 0.05
KIN_ROWS = 20


# ---- the judge ------------------------------------------------------------------

_LN2 = math.log(2.0)
# A window that rose over the threshold is judged again only once it has fallen this
# far under it: an attack's window hovers about the line for a while, and on PROD's
# 28 Nov replay fileless_exec crossed 7.0 nine times in 62 calls.
REARM_NATS = 2.0


class Verdict:
    __slots__ = ("score", "worst", "worst_nats")

    def __init__(self, score: float, worst: tuple[str, str], worst_nats: float) -> None:
        self.score = score            # the window's mean -ln p, Stage 8's score
        self.worst = worst            # the window's least likely step
        self.worst_nats = worst_nats


class _Lane:
    """Rings over a process's last calls and the ln p of the steps between them:
    4096 lanes of tuples came to 23 MB, past what the broker has under MemoryMax."""

    __slots__ = ("calls", "lps", "count", "above")

    def __init__(self, window: int) -> None:
        self.calls = [None] * window
        self.lps = array("d", bytes(8 * (window - 1)))
        self.count = 0
        self.above = False


class Judge:
    """Stage 8 per process: the window of its last ``window`` calls, scored as the
    worker scores ``tokens[-window:]``, once at least ``min_tokens`` are in. A verdict
    is the call at which the window rises over ``threshold``; the process is judged
    again only after its window has fallen ``rearm`` under it."""

    def __init__(self, transitions: Transitions, *, threshold: float, window: int = 64,
                 min_tokens: int = 16, max_lanes: int = 4096, rearm: float = REARM_NATS) -> None:
        self.t = transitions
        self.threshold = float(threshold)
        self.rearm = float(rearm)
        self.window = max(2, int(window))
        self.min_tokens = max(2, int(min_tokens))
        self.max_lanes = max(1, int(max_lanes))
        self.lanes: OrderedDict = OrderedDict()

    @property
    def tokens(self) -> str:
        return self.t.tokens

    def observe(self, key, token: str, context: str | None):
        """``(bits, score, verdict)`` for one call: its step's surprise in bits (None
        for a process's first call), the window's score once it is full enough (else
        None), and a Verdict if this call takes the window over the threshold."""
        lane = self.lanes.get(key)
        if lane is None:
            lane = self.lanes[key] = _Lane(self.window)
            if len(self.lanes) > self.max_lanes:
                self.lanes.popitem(last=False)
        else:
            self.lanes.move_to_end(key)
        w = self.window
        bits = None
        if lane.count:
            lp = self.t.logprob(lane.calls[(lane.count - 1) % w], token, context)
            lane.lps[(lane.count - 1) % (w - 1)] = lp
            bits = -lp / _LN2
        lane.calls[lane.count % w] = token
        lane.count += 1
        n = min(lane.count, w)
        if n < self.min_tokens or n < 2:
            return bits, None, None
        steps = lane.lps if n == w else lane.lps[: n - 1]
        score = -math.fsum(steps) / (n - 1)
        verdict = None
        if score >= self.threshold:
            if not lane.above:
                lane.above = True
                worst, nats = self.worst(key)
                verdict = Verdict(score, worst, nats)
        elif score < self.threshold - self.rearm:
            lane.above = False
        return bits, score, verdict

    def worst(self, key) -> tuple[tuple[str, str], float]:
        """The least likely step in a process's window, and its -ln p."""
        lane = self.lanes[key]
        w = self.window
        steps = min(lane.count, w) - 1
        last = lane.count - 2
        s = min(range(last - steps + 1, last + 1), key=lambda i: lane.lps[i % (w - 1)])
        return (lane.calls[s % w], lane.calls[(s + 1) % w]), -lane.lps[s % (w - 1)]

    def forget(self, key) -> None:
        self.lanes.pop(key, None)
