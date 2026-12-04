"""Measure what Stage 8 scores an attack, against what it scores normal traffic.

The threshold question is unanswerable without this. On PROD the live score
distribution runs p50=2.34 to max=4.62 with warn=4.0 sitting inside it, which
tells us the alert rate but not whether a real attack would land any higher.

Method: tap the sensor's security socket directly — the same feed the collector
bridges to the worker — capture a baseline stretch of the host's own traffic,
run the polygon sequence scenarios, then score every per-pid window with the
same Markov artifact the worker loads. Scoring offline rather than reading the
worker's journal avoids the cooldown and the one-report-per-tick limit hiding
the very numbers we are trying to measure.

Dev only. Run as root (the socket is root-owned):
    sudo venv/bin/python tools/stage8_recall.py
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
from collections import defaultdict, deque

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SOCK = os.getenv(
    "KERNEL_AI_ML_SENSOR_SOCKET", "/run/kernel-ai-sensor/sensor-security.sock"
)
BASELINE_SEC = float(os.getenv("BASELINE_SEC", "45"))
WINDOW = 64
MIN_TOKENS = max(8, WINDOW // 4)

events: list[dict] = []
stop = threading.Event()


def reader() -> None:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.connect(SOCK)
    s.settimeout(1.0)
    while not stop.is_set():
        try:
            buf = s.recv(65536)
        except socket.timeout:
            continue
        if not buf:
            break
        for line in buf.decode(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except ValueError:
                pass
    s.close()


def windows_by_pid(evs: list[dict]):
    """Per-pid token windows, the way NgramTracker.recent_tokens_by_pid does.

    Unpacked exactly as the collector does it: the sensor nests the syscall as
    an object, and only ``syscall_span`` events carry one.
    """
    hist: dict[int, deque] = defaultdict(lambda: deque(maxlen=WINDOW))
    comm: dict[int, str] = {}
    for e in evs:
        if e.get("kind") != "syscall_span":
            continue
        pid = e.get("pid")
        span = e.get("syscall")
        name = (span or {}).get("name") if isinstance(span, dict) else span
        if pid is None or not name:
            continue
        hist[pid].append(name)
        comm[pid] = e.get("comm") or comm.get(pid, "?")
    return {p: list(t) for p, t in hist.items() if len(t) >= MIN_TOKENS}, comm


def main() -> int:
    from kernel_ai.ml.config import MLConfig
    from kernel_ai.ml.sequence_deep.markov import MarkovScorer
    import joblib

    cfg = MLConfig()
    art = joblib.load(cfg.stage8_markov_path)
    markov = MarkovScorer.from_state(art["markov"] if "markov" in art else art)
    if not markov.ready:
        print("Markov artifact not trained — nothing to measure")
        return 2

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    print(f"baseline: listening {BASELINE_SEC:.0f}s on {SOCK}")
    time.sleep(BASELINE_SEC)
    base_evs = list(events)
    base_wins, base_comm = windows_by_pid(base_evs)
    print(f"  {len(base_evs)} events, {len(base_wins)} pids with >= {MIN_TOKENS} tokens")

    from kernel_ai.ml.polygon import SCENARIOS, run_sequence

    names = [n for n, m in SCENARIOS.items() if m.get("sequence")]
    mark = len(events)
    print(f"\nattack: running {len(names)} scenarios")
    runs = run_sequence(names)
    time.sleep(3.0)
    stop.set()
    t.join(timeout=3)

    atk_evs = events[mark:]
    atk_wins, atk_comm = windows_by_pid(atk_evs)
    atk_pids = {r["pid"]: r for r in runs}

    def score(tokens: list[str]) -> float | None:
        r = markov.score_window(tokens[-WINDOW:])
        return float(r["neg_avg_logprob"]) if r else None

    base_scores = sorted(
        x for x in (score(w) for w in base_wins.values()) if x is not None
    )
    print(f"\nNORMAL (this host, {BASELINE_SEC:.0f}s, {len(base_scores)} pid windows)")
    if base_scores:
        def q(p):
            i = min(len(base_scores) - 1, max(0, int(round(p * (len(base_scores) - 1)))))
            return base_scores[i]
        for p in (0.5, 0.9, 0.99, 1.0):
            print(f"  p{p * 100:<6.3g} = {q(p):.3f}")
        ceiling = q(1.0)
    else:
        ceiling = 0.0

    print(f"\nATTACK ({len(atk_wins)} pid windows captured)")
    rows = []
    for pid, tokens in sorted(atk_wins.items()):
        s = score(tokens)
        if s is None:
            continue
        meta = atk_pids.get(pid)
        label = meta["scenario"] if meta else f"child/other ({atk_comm.get(pid, '?')})"
        rows.append((s, pid, label, len(tokens)))
    for s, pid, label, n in sorted(rows, reverse=True):
        flag = "OVER" if s > ceiling else "under"
        print(f"  {label:34} pid={pid:<8} n={n:<4} score={s:.3f}  {flag} normal ceiling")

    print(f"\nnormal ceiling = {ceiling:.3f}; config warn = {cfg.stage8_score_warn}")
    named = [r for r in rows if r[2] in atk_pids.values() or not r[2].startswith("child")]
    over = [r for r in named if r[0] > ceiling]
    print(f"separable from normal: {len(over)}/{len(named)} attack windows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
