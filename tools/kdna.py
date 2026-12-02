#!/usr/bin/env python3
"""kdna: read a process's syscalls as DNA, the way strace reads them as lines.

Every security syscall is one base of the Kernel DNA alphabet: A access,
C connect, G generation, T trust, the map the page draws. A base is a capital
when it completes a trigram the Stage 4 profile never saw, so a mutation is
``[ACGT]`` to grep. Lines follow GenBank: sixty bases in blocks of ten,
numbered from the process's first base; with the Markov artifact each line
ends with its least likely transition in bits.

Live, from the sensor's security socket (root:www-data, hence sudo). The
sensor queues for every subscriber separately, so a slow kdna loses only its
own events:

    sudo venv/bin/python tools/kdna.py -u nginx
    sudo venv/bin/python tools/kdna.py -p 6197 -C

Offline, from traces in the attack format or hours of the normal dataset:

    venv/bin/python tools/kdna.py --replay ~/kernel-ai-eval/alert-windows/*.jsonl -c
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import os
import re
import socket
import sys
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, rel: str):
    # By path: importing kernel_ai.ml.* runs kernel_ai/__init__.py, which builds the Flask app.
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


_markov = _load("kdna_markov", "kernel_ai/ml/sequence_deep/markov.py")
_dataset = _load("kdna_normal_dataset", "kernel_ai/ml/normal_dataset.py")

# Same map as _buildSeqFamilyMap in static/js/kernel-dna.js; tests/test_kdna.py keeps them equal.
FAMILIES = {
    "A": """read write pread64 pwrite64 readv writev open openat openat2 creat close close_range
        rename renameat renameat2 unlink unlinkat mkdir mkdirat rmdir link linkat symlink symlinkat
        chmod fchmod fchmodat chown fchown fchownat lchown truncate ftruncate fsync fdatasync
        getdents64 stat fstat lstat newfstatat statx lseek sendfile splice dup dup2 dup3 fcntl ioctl""",
    "C": """socket socketpair connect accept accept4 bind listen sendto recvfrom sendmsg recvmsg
        sendmmsg recvmmsg shutdown getsockopt setsockopt getsockname getpeername
        poll ppoll select pselect6 epoll_wait epoll_pwait epoll_pwait2""",
    "G": """clone clone3 fork vfork execve execveat exit exit_group wait4 waitid kill tgkill
        futex mmap munmap mremap mprotect madvise brk memfd_create userfaultfd nanosleep clock_nanosleep
        sched_yield rt_sigsuspend rt_sigtimedwait pause""",
    "T": """setuid setgid setreuid setregid setresuid setresgid setfsuid setfsgid setgroups capset
        ptrace process_vm_readv process_vm_writev prctl seccomp bpf keyctl add_key unshare setns
        mount umount2 chroot pivot_root init_module finit_module delete_module""",
}
FAMILY_OF = {name: letter for letter, names in FAMILIES.items() for name in names.split()}
# 256-colour terminal approximations of the page's family colours.
_COLOR = {"A": 252, "C": 80, "G": 179, "T": 147}
SOCKETS = ("/run/kernel-ai-sensor/sensor-security.sock", "/run/kernel-ai/sensor-security.sock")
WIDTH = 60
_LABEL = 44
_UNIT = 20


_DIGITS = re.compile(r"\d+")
_INSTANCE = re.compile(r"-(?:[0-9a-f]{32,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?=\.[a-z]+$)")
_UNIT_SUFFIXES = (".service", ".scope", ".socket", ".mount", ".swap", ".slice")


def unit_name(cgroup_path: str | None) -> str | None:
    """Innermost systemd unit of a cgroup path, folded as ``unit_context`` in markov.py.

    Kept here so kdna also runs on a tree whose markov.py has no ``unit_context``
    yet; tests/test_kdna.py keeps the two equal.
    """
    if cgroup_path is None:
        return None
    parts = [p for p in str(cgroup_path).split("/") if p]
    for name in reversed(parts):
        if name.endswith(_UNIT_SUFFIXES):
            if "@" in name:
                name = name.split("@", 1)[0] + "@" + name[name.rindex("."):]
            return _DIGITS.sub("", _INSTANCE.sub("", name))
    return _DIGITS.sub("", parts[-1]) if parts else "-.slice"


@dataclass
class Strand:
    label: str
    context: str | None
    names: deque
    bases: list[str] = field(default_factory=list)
    start: int = 1
    worst: tuple[float, str] | None = None


class Reader:
    """KernelEvent v1 dicts in, numbered lines of bases out, one strand per pid."""

    def __init__(
        self,
        *,
        stide: set[str] | None = None,
        n: int = 3,
        markov=None,
        color: bool = False,
        width: int = WIDTH,
        unit_of: Callable[[dict], str | None] | None = None,
        pids: set[int] | None = None,
        unit: str | None = None,
        comm: str | None = None,
    ) -> None:
        self.stide = stide
        self.n = n
        self.markov = markov
        self.color = color
        self.width = width
        self.unit_of = unit_of or (lambda event: None)
        self.pids = pids
        self.unit = unit
        self.comm = comm
        self.strands: dict[int, Strand] = {}
        self._skipped: set[int] = set()
        self.codons: Counter = Counter()
        self.novel: Counter = Counter()
        self.codon_names: dict[str, Counter] = {}
        self.events = 0
        self.processes = 0

    def _strand(self, pid: int, event: dict) -> Strand | None:
        strand = self.strands.get(pid)
        if strand is not None or pid in self._skipped:
            return strand
        comm = str(event.get("comm") or "?")
        unit = self.unit_of(event)
        if (self.comm and self.comm not in comm) or (self.unit and (unit is None or self.unit not in unit)):
            self._skipped.add(pid)
            return None
        mode = (getattr(self.markov, "meta", None) or {}).get("context")
        context = (f"unit:{unit}" if unit else None) if mode == "unit" else (
            _markov.comm_context(comm) if mode == "comm" else None)
        self.processes += 1
        short = (unit or "").removesuffix(".service")
        if len(short) > _UNIT:
            short = short[: _UNIT - 1] + "…"
        strand = self.strands[pid] = Strand(
            label=f"{comm + f'[{pid}]':<{_LABEL - _UNIT - 1}} {short}",
            context=context,
            names=deque(maxlen=self.n),
        )
        return strand

    def feed(self, event: dict) -> list[str]:
        span = event.get("syscall")
        if event.get("kind") != "syscall_span" or not isinstance(span, dict):
            return []
        name = str(span.get("name") or "")
        letter = FAMILY_OF.get(name)
        try:
            pid = int(event.get("pid") or 0)
        except (TypeError, ValueError):
            return []
        if letter is None or (self.pids and pid not in self.pids):
            return []
        strand = self._strand(pid, event)
        if strand is None:
            return []
        self.events += 1
        prev = strand.names[-1] if strand.names else None
        strand.names.append(name)
        novel = False
        if len(strand.names) == self.n:
            novel = self.stide is not None and "|".join(strand.names) not in self.stide
            codon = "".join(FAMILY_OF[x] for x in strand.names)
            self.codons[codon] += 1
            self.novel[codon] += novel
            self.codon_names.setdefault(codon, Counter())[" ".join(strand.names)] += 1
        if self.markov is not None and prev is not None:
            # A markov.py without contexts has no context argument in score_window.
            pair = [prev, name]
            scored = (self.markov.score_window(pair, context=strand.context) if strand.context
                      else self.markov.score_window(pair))
            # One transition, so its average cost is its own.
            bits = scored["neg_avg_logprob"] / math.log(2) if scored else 0.0
            if strand.worst is None or bits > strand.worst[0]:
                strand.worst = (bits, f"{prev}→{name}")
        strand.bases.append(self._paint(letter, novel))
        return [self._line(strand)] if len(strand.bases) >= self.width else []

    def _paint(self, letter: str, novel: bool) -> str:
        base = letter if novel else letter.lower()
        if not self.color:
            return base
        style = f"1;4;38;5;{_COLOR[letter]}" if novel else f"38;5;{_COLOR[letter]}"
        return f"\x1b[{style}m{base}\x1b[0m"

    def _line(self, strand: Strand) -> str:
        count = len(strand.bases)
        blocks = " ".join("".join(strand.bases[i:i + 10]) for i in range(0, count, 10))
        line = f"{strand.label:<{_LABEL}.{_LABEL}} {strand.start:>7} {blocks}"
        if strand.worst is not None:
            # Pad by base count, not string length: colour codes have no width.
            full = self.width + (self.width - 1) // 10
            line += " " * (full - count - (count - 1) // 10) + f"  {strand.worst[0]:5.1f} bit {strand.worst[1]}"
        strand.start += count
        strand.bases = []
        strand.worst = None
        return line

    def flush(self) -> list[str]:
        return [self._line(s) for s in self.strands.values() if s.bases]

    def end_trace(self) -> list[str]:
        """Close every strand: pids of the next trace are other processes."""
        lines = self.flush()
        self.strands = {}
        self._skipped = set()
        return lines

    def summary(self) -> list[str]:
        total = sum(self.codons.values())
        rule = "------ -------- ----- ------ " + "-" * 40
        out = [f"{'% trip':>6} {'count':>8} {'codon':<5} {'novel':>6} most frequent trigram", rule]
        for codon, count in self.codons.most_common():
            top = self.codon_names[codon].most_common(1)[0][0]
            out.append(f"{100 * count / total:6.2f} {count:8d} {codon:<5} {self.novel[codon]:6d} {top}")
        out.append(rule)
        out.append(f"{100.0 if total else 0.0:6.2f} {total:8d} {'total':<5} {sum(self.novel.values()):6d} "
                   f"{self.events} syscalls in {self.processes} processes")
        return out


def load_models(stide_path: str | None, markov_path: str | None):
    """(stide trigram set or None, n, MarkovScorer or None)."""
    if not stide_path and not markov_path:
        return None, 3, None
    try:
        import joblib
    except ImportError:
        print("kdna: no joblib in this python, reading without mutations or bits", file=sys.stderr)
        return None, 3, None
    stide, n, markov = None, 3, None
    if stide_path and Path(stide_path).exists():
        obj = joblib.load(stide_path)
        stide, n = set(obj["ngrams"]), int(obj["n"])
    if markov_path and Path(markov_path).exists():
        markov = _markov.MarkovScorer.from_state(joblib.load(markov_path)["markov"])
    return stide, n, markov


def _cgroup_id(event: dict) -> int:
    try:
        return int(event.get("cgroup_id") or 0)
    except (TypeError, ValueError):
        return 0


def _trace_cgroups(path: Path) -> dict[int, str]:
    if path.name.endswith(".jsonl.gz"):
        return _dataset.load_cgroups(path.parent)
    sidecar = Path(str(path).removesuffix(".jsonl") + ".cgroups.json")
    try:
        return {int(k): str(v) for k, v in json.loads(sidecar.read_text()).items()}
    except (OSError, ValueError):
        return {}


def _trace_lines(path: Path) -> Iterable[bytes]:
    if path.suffix == ".gz":
        yield from _dataset.iter_lines(path)
        return
    with open(path, "rb") as fh:
        for line in fh:
            yield line.rstrip(b"\n")


def _events(lines: Iterable[bytes]) -> Iterable[dict]:
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            yield event


def replay(paths: list[str], reader: Reader, emit: Callable[[list[str]], None]) -> None:
    for raw in paths:
        path = Path(raw).expanduser()
        cgroups = _trace_cgroups(path)
        reader.unit_of = lambda event, cg=cgroups: unit_name(cg.get(_cgroup_id(event)))
        emit([f"> {path.name}"])
        for event in _events(_trace_lines(path)):
            emit(reader.feed(event))
        emit(reader.end_trace())


def live(path: str, reader: Reader, emit: Callable[[list[str]], None], flush_sec: float) -> None:
    cgroups = _dataset.CgroupMap()

    def unit_of(event: dict) -> str | None:
        cid = _cgroup_id(event)
        cgroups.observe(cid, int(event.get("pid") or 0))
        return unit_name(cgroups.seen.get(cid))

    reader.unit_of = unit_of
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        sock.connect(path)
    except PermissionError:
        raise SystemExit(f"kdna: {path}: permission denied; the socket is root:www-data, run with sudo")
    except (FileNotFoundError, ConnectionRefusedError):
        raise SystemExit(f"kdna: {path}: no sensor listening (kernel-ai-sensor.service)")
    sock.settimeout(0.5)
    last = time.monotonic()
    try:
        while True:
            try:
                packet = sock.recv(65535)
            except socket.timeout:
                packet = None
            if packet == b"":
                raise SystemExit("kdna: the sensor closed the socket")
            if packet:
                for event in _events([packet]):
                    emit(reader.feed(event))
            now = time.monotonic()
            if now - last >= flush_sec:
                emit(reader.flush())
                last = now
    finally:
        sock.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-p", "--pid", help="only these pids, comma separated")
    ap.add_argument("-u", "--unit", help="only processes whose systemd unit contains this")
    ap.add_argument("--comm", help="only processes whose comm contains this")
    ap.add_argument("-c", action="store_true", help="codon table only, like strace -c")
    ap.add_argument("-C", action="store_true", help="lines on stdout and the codon table on stderr")
    ap.add_argument("--replay", nargs="+", metavar="TRACE", help="read .jsonl traces or .jsonl.gz hours")
    ap.add_argument("--socket", help="sensor security socket (default: the first that exists)")
    ap.add_argument("--stide", default=str(ROOT / "mldata" / "stide_latest.joblib"))
    ap.add_argument("--markov", default=str(ROOT / "mldata" / "markov_latest.joblib"))
    ap.add_argument("--no-model", action="store_true", help="no mutations, no bits")
    ap.add_argument("--width", type=int, default=WIDTH, help="bases per line")
    ap.add_argument("--flush", type=float, default=5.0, help="live: print unfinished lines every N s")
    ap.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    args = ap.parse_args(argv)

    stide, n, markov = load_models(None if args.no_model else args.stide,
                                   None if args.no_model else args.markov)
    reader = Reader(
        stide=stide,
        n=n,
        markov=markov,
        color=args.color == "always" or (args.color == "auto" and sys.stdout.isatty()),
        width=max(10, args.width),
        pids={int(p) for p in args.pid.split(",") if p.strip()} if args.pid else None,
        unit=args.unit,
        comm=args.comm,
    )
    quiet = args.c and not args.C

    def emit(lines: list[str]) -> None:
        if not quiet and lines:
            print("\n".join(lines), flush=True)

    try:
        if args.replay:
            replay(args.replay, reader, emit)
        else:
            path = args.socket or os.environ.get("KERNEL_SENSOR_SOCKET") or next(
                (p for p in SOCKETS if os.path.exists(p)), SOCKETS[0])
            live(path, reader, emit, args.flush)
    except KeyboardInterrupt:
        emit(reader.flush())
    except BrokenPipeError:
        return 0
    if args.c or args.C:
        print("\n".join(reader.summary()), file=sys.stderr if not quiet else sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
