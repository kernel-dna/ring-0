"""Stage 8 deep-sequence tests (Markov train + scorer)."""

from types import SimpleNamespace

import joblib

from kernel_ai.ml.config import MLConfig
from kernel_ai.ml.sequence_deep.encode import SequenceEncoder
from kernel_ai.ml.sequence_deep.markov import MarkovScorer
from kernel_ai.ml.sequence_deep.scorer import DeepSequenceScorer
from kernel_ai.ml.sequence_deep.train_markov import train_markov


def test_stage8_default_off():
    assert MLConfig().enable_stage8 is False


def test_encoder_fit_encode_roundtrip():
    enc = SequenceEncoder()
    assert not enc.ready
    enc.fit(["read", "write", "close"])
    assert enc.ready
    ids = enc.encode(["read", "write", "unknown"], length=4)
    assert ids[0] == enc.token_to_id["<pad>"]
    assert enc.decode(ids)[-2] == "write"


def test_markov_scores_after_observe():
    m = MarkovScorer()
    assert m.score_window(["a", "b"]) is None
    m.observe(["read", "write", "close", "read", "write", "close"])
    assert m.ready
    normal = m.score_window(["read", "write", "close"])
    weird = m.score_window(["read", "execve", "connect"])
    assert normal is not None and weird is not None
    assert weird["neg_avg_logprob"] >= normal["neg_avg_logprob"]


def test_train_markov_synthetic_and_reload(tmp_path):
    out = tmp_path / "markov_latest.joblib"
    cfg = MLConfig()
    # dataclass is frozen — build a tiny namespace with required fields
    ns = SimpleNamespace(
        dsn=cfg.dsn,
        seq_n=cfg.seq_n,
        seq_min_ngram_count=cfg.seq_min_ngram_count,
        stage8_markov_path=str(out),
    )
    metrics = train_markov(ns, use_synthetic=True, use_ngrams=False, min_transitions=50)
    assert out.is_file()
    assert metrics["n_transitions"] >= 50
    assert metrics["weird_neg_avg_logprob"] >= metrics["normal_neg_avg_logprob"]

    scorer_cfg = SimpleNamespace(
        stage8_markov_path=str(out),
        stage8_lstm_path=str(tmp_path / "no.pt"),
        stage8_backend="markov",
        stage8_window=16,
        stage8_score_warn=3.0,
        stage8_score_crit=5.0,
    )
    scorer = DeepSequenceScorer(scorer_cfg)
    assert scorer.ready
    score = scorer.score_tokens(["openat", "execve", "connect"])
    assert score is not None
    assert score["model"] == "markov"


def test_deep_scorer_noop_without_artifact():
    cfg = SimpleNamespace(
        stage8_markov_path="/tmp/kai-no-such-markov.joblib",
        stage8_lstm_path="/tmp/kai-no-such-lstm.pt",
        stage8_backend="markov",
        stage8_window=16,
        stage8_score_warn=3.0,
        stage8_score_crit=5.0,
    )
    scorer = DeepSequenceScorer(cfg)
    assert not scorer.ready
    assert scorer.score_tokens(["read", "write"]) is None


def test_build_anomaly_contract():
    cfg = SimpleNamespace(
        stage8_markov_path="/tmp/kai-no-such-markov.joblib",
        stage8_lstm_path="/tmp/no.pt",
        stage8_backend="markov",
        stage8_window=16,
        stage8_score_warn=3.0,
        stage8_score_crit=5.0,
    )
    scorer = DeepSequenceScorer(cfg)
    anom = scorer.build_anomaly(
        {
            "model": "markov",
            "neg_avg_logprob": 4.2,
            "worst_tokens": ["read", "execve"],
            "window_len": 10,
        },
        cfg,
    )
    assert anom["source"] == "stage8_sequence"
    assert anom["type"] == "syscall_sequence_deep"
    assert anom["meta"]["stage"] == 8
    assert anom["severity"] == "medium"
    assert anom["message"].endswith("near read → execve")

    judged = {"model": "markov", "neg_avg_logprob": 6.2, "worst_tokens": ["clone", "execve"]}
    kin = scorer.build_anomaly({**judged, "worst_seen": 78, "worst_kin": "snap.certbot.renew.service"}, cfg)
    assert kin["message"].endswith("near clone → execve, a habit of snap.certbot.renew.service")
    assert kin["meta"]["worst_seen"] == 78 and kin["meta"]["worst_kin"] == "snap.certbot.renew.service"
    never = scorer.build_anomaly({**judged, "worst_seen": 0, "worst_kin": None}, cfg)
    assert never["message"].endswith("near clone → execve, a step never seen in training")


def test_observe_weight_shapes_the_distribution():
    """A chain seen 1000x must not look as likely as one seen 3x."""
    hot = MarkovScorer()
    hot.observe(["accept4", "accept4", "accept4"], weight=1000)
    hot.observe(["accept4", "execve", "connect"], weight=3)

    common = hot.score_window(["accept4", "accept4", "accept4"])
    rare = hot.score_window(["accept4", "execve", "connect"])
    assert rare["neg_avg_logprob"] > common["neg_avg_logprob"] * 2

    # Same two chains without weights: the model believes both are ordinary.
    flat = MarkovScorer()
    flat.observe(["accept4", "accept4", "accept4"])
    flat.observe(["accept4", "execve", "connect"])
    flat_common = flat.score_window(["accept4", "accept4", "accept4"])
    flat_rare = flat.score_window(["accept4", "execve", "connect"])
    assert abs(flat_rare["neg_avg_logprob"] - flat_common["neg_avg_logprob"]) < 0.2


def test_ngram_corpus_carries_counts_as_weights(monkeypatch):
    from kernel_ai.ml.sequence_deep import train_markov as tm

    monkeypatch.setattr(
        "kernel_ai.ml.store.fetch_ngram_counts",
        lambda dsn, n: {"accept4|accept4|accept4": 2500, "clone|execve|connect": 4},
    )
    corpus = tm.load_corpus_ngrams("dsn", n=3, min_count=3)
    assert sorted(w for _, w in corpus) == [4, 2500]
    assert tm._count_transitions(corpus) == 2 * 2500 + 2 * 4


def test_per_pid_token_windows_isolate_a_short_chain():
    """A hostile burst on one pid must be scored on its own, not averaged into noise."""
    from kernel_ai.ml.collectors.base import SyscallEvent
    from kernel_ai.ml.sequence import NgramTracker

    tracker = NgramTracker(n=3, window=200)
    tracker.update_stream(
        [SyscallEvent(ts=i * 0.01, pid=1, uid=0, comm="nginx", syscall="accept4") for i in range(300)]
        + [
            SyscallEvent(ts=100 + i * 0.01, pid=2, uid=0, comm="evil", syscall=name)
            for i, name in enumerate(["memfd_create", "execve", "connect", "ptrace"] * 5)
        ]
    )
    by_pid = dict(tracker.recent_tokens_by_pid(min_len=8))
    assert set(by_pid) == {1, 2}
    assert set(by_pid[1]) == {"accept4"}
    assert "ptrace" in by_pid[2]

    m = MarkovScorer()
    m.observe(["accept4"] * 50, weight=1000)
    hostile = m.score_window(by_pid[2])["neg_avg_logprob"]
    mixed = m.score_window(tracker.recent_tokens())["neg_avg_logprob"]
    assert hostile > mixed


def test_nightly_retrain_refreshes_markov_only_when_stage8_is_on(monkeypatch):
    from kernel_ai.ml import retrain

    calls = []
    monkeypatch.setattr(
        "kernel_ai.ml.sequence_deep.train_markov.train_markov",
        lambda cfg, **kw: calls.append(kw) or {"n_transitions": 1234, "vocab": 21},
    )

    off = SimpleNamespace(enable_stage8=False, stage8_backend="markov")
    retrain._refresh_markov(off, {})
    assert calls == []

    metrics: dict = {}
    on = SimpleNamespace(enable_stage8=True, stage8_backend="markov")
    retrain._refresh_markov(on, metrics)
    assert calls == [{"use_ngrams": True}]
    assert metrics["stage8_transitions"] == 1234


def test_corpus_file_train(tmp_path):
    corpus = tmp_path / "norm.txt"
    corpus.write_text(
        "\n".join(["read write close"] * 30 + ["futex futex poll"] * 20) + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "m.joblib"
    ns = SimpleNamespace(dsn="", seq_n=3, seq_min_ngram_count=1, stage8_markov_path=str(out))
    metrics = train_markov(ns, corpus_path=str(corpus), use_ngrams=False, min_transitions=40)
    assert metrics["source"].startswith("file:")
    blob = joblib.load(out)
    assert "markov" in blob and "encoder" in blob


def _stage8_worker(tracker, score_by_pid, *, warn=3.0, tokens="name"):
    """A worker stripped to the fields _tick_stage8 touches (no DB, no model)."""
    from kernel_ai.ml.worker import MLWorker

    worker = MLWorker.__new__(MLWorker)
    worker.cfg = SimpleNamespace(
        stage8_window=64,
        stage8_score_warn=warn,
        stage8_score_crit=warn + 2.0,
        stage8_cooldown_sec=30.0,
        stage8_log_every_sec=0.0,
    )
    worker.seq_tracker = tracker
    worker.deep_scorer = SimpleNamespace(
        maybe_reload=lambda: None,
        ready=True,
        warn_crit=lambda cfg: (cfg.stage8_score_warn, cfg.stage8_score_crit),
        score_tokens=lambda tokens: {
            "model": "markov",
            "neg_avg_logprob": score_by_pid(tokens),
            "worst_tokens": tokens[:2],
        },
        build_anomaly=lambda score, cfg: {"stage": 8, "pid": score.get("pid")},
        markov=SimpleNamespace(meta={} if tokens == "name" else {"tokens": tokens}),
    )
    worker._stage8_scored_at = -1
    worker._stage8_refused = None
    worker._stage8_pid_marks = {}
    worker._last_stage8_log = 0.0
    worker._last_stage8_emit = 0.0
    worker.seq_socket_source = None
    return worker


def _judged_worker(tracker, markov, *, warn=4.0):
    """The same worker on the socket stream, where Stage 8 is the per-call judge."""
    worker = _stage8_worker(tracker, lambda tokens: 0.0, warn=warn)
    worker.cfg.stage8_judge_lanes = 64
    worker.seq_socket_source = object()
    worker.deep_scorer.markov = markov
    worker.deep_scorer.build_anomaly = lambda score, cfg: {"stage": 8, **score}
    worker._judge = worker._judge_markov = None
    worker._stage8_verdicts = []
    worker._stage8_peak = None
    worker._stage8_emitted = {}
    return worker


def _exerciser_markov():
    m = MarkovScorer(meta={"stage": 8, "tokens": "port", "context": "unit"})
    usual = ["bind:alg", "accept4"] * 200
    for a, b in zip(usual, usual[1:]):
        m.observe_pair(a, b, context="unit:kernel-ai-crypto-exerciser.service")
    return m


def _socket_calls(pid=7):
    from kernel_ai.ml.collectors.base import SyscallEvent

    calls = [("bind", {"sockaddr": {"family": "38"}}), ("accept4", None)] * 20
    calls += [("connect", {"sockaddr": {"family": "inet", "addr": "127.0.0.1", "port": 40000 + i}})
              for i in range(70)]
    return [SyscallEvent(ts=i * 0.01, pid=pid, uid=0, comm="python3", syscall=name,
                         context="unit:kernel-ai-crypto-exerciser.service", args=args)
            for i, (name, args) in enumerate(calls)]


def test_stage8_on_the_socket_judges_every_call_and_publishes_only_names():
    from kernel_ai.ml.sequence import NgramTracker

    tracker = NgramTracker(n=3, window=200)
    worker = _judged_worker(tracker, _exerciser_markov())
    events = _socket_calls()
    tracker.update_stream(events)
    worker._judge_stream(events)
    [anomaly] = worker._tick_stage8()
    assert anomaly["pid"] == 7 and anomaly["neg_avg_logprob"] >= 4.0
    assert anomaly["worst_tokens"] and all(":" not in t for t in anomaly["worst_tokens"])
    assert anomaly["worst_seen"] == 0 and anomaly["worst_kin"] is None
    assert tracker.is_quarantined(7)
    # one rise, one verdict: the next tick has nothing new to say
    assert worker._tick_stage8() == []


def test_stage8_on_the_socket_keeps_a_cooldown_per_unit():
    from dataclasses import replace

    from kernel_ai.ml.sequence import NgramTracker

    tracker = NgramTracker(n=3, window=200)
    worker = _judged_worker(tracker, _exerciser_markov())
    worker.cfg.stage8_cooldown_sec = 120.0
    first = _socket_calls(pid=7)
    tracker.update_stream(first)
    worker._judge_stream(first)
    assert [a["pid"] for a in worker._tick_stage8()] == [7]
    # the same unit again inside the cooldown: a verdict in the journal, no report
    again = _socket_calls(pid=8)
    worker._judge_stream(again)
    assert worker._tick_stage8() == [] and tracker.is_quarantined(8)
    # another unit's verdict is its own report
    other = [replace(ev, context="unit:nginx.service") for ev in _socket_calls(pid=9)]
    worker._judge_stream(other)
    assert [a["pid"] for a in worker._tick_stage8()] == [9]

def test_stage8_on_the_socket_stays_idle_on_a_collector_without_contexts():
    from dataclasses import replace

    from kernel_ai.ml.sequence import NgramTracker

    tracker = NgramTracker(n=3, window=200)
    worker = _judged_worker(tracker, _exerciser_markov())
    old = [replace(ev, context=None, args=None) for ev in _socket_calls()]
    tracker.update_stream(old)
    worker._judge_stream(old)
    assert worker._tick_stage8() == []
    assert worker._stage8_refused == "port" and tracker.quarantined_pids() == 0


def test_stage8_quarantines_the_pid_it_flagged():
    """Stage 4 is not the only stage whose verdict must gate learning."""
    from kernel_ai.ml.collectors.base import SyscallEvent
    from kernel_ai.ml.sequence import NgramTracker

    tracker = NgramTracker(n=3, window=200)
    hostile = ["ptrace", "memfd_create", "execve", "connect"] * 5
    tracker.update_stream(
        [SyscallEvent(ts=i * 0.01, pid=41, uid=0, comm="evil", syscall=s)
         for i, s in enumerate(hostile)]
    )
    # The window reached the profile's waiting room, as any window does.
    assert sum(sum(b.values()) for b in tracker._pending.values()) > 0

    worker = _stage8_worker(tracker, lambda tokens: 9.0)
    [anomaly] = worker._tick_stage8()

    assert anomaly == {"stage": 8, "pid": 41}
    # Nothing that pid contributed may reach the profile.
    assert tracker.drain_pending() == {}
    assert tracker.quarantined_pids() == 1


def test_stage8_stays_idle_on_an_artifact_over_argument_tokens():
    from kernel_ai.ml.collectors.base import SyscallEvent
    from kernel_ai.ml.sequence import NgramTracker

    tracker = NgramTracker(n=3, window=200)
    tracker.update_stream(
        [SyscallEvent(ts=i * 0.01, pid=41, uid=0, comm="evil", syscall=s)
         for i, s in enumerate(["ptrace", "memfd_create", "execve", "connect"] * 5)]
    )
    worker = _stage8_worker(tracker, lambda tokens: 9.0, tokens="port")
    assert worker._tick_stage8() == []
    assert tracker.quarantined_pids() == 0


def test_stage8_quarantines_even_when_the_cooldown_eats_the_report():
    """A swallowed report is still a verdict; the profile must not learn anyway."""
    from kernel_ai.ml.collectors.base import SyscallEvent
    from kernel_ai.ml.sequence import NgramTracker

    tracker = NgramTracker(n=3, window=200)
    worker = _stage8_worker(tracker, lambda tokens: 9.0)
    import time as _time

    worker._last_stage8_emit = _time.time()  # cooldown wide open

    tracker.update_stream(
        [SyscallEvent(ts=i * 0.01, pid=41, uid=0, comm="evil", syscall=s)
         for i, s in enumerate(["ptrace", "memfd_create", "execve", "connect"] * 5)]
    )
    assert worker._tick_stage8() == []
    assert tracker.quarantined_pids() == 1
    assert tracker.drain_pending() == {}


def test_stage8_leaves_a_quiet_pid_learning():
    """The quarantine must not fire on windows that scored below warn."""
    from kernel_ai.ml.collectors.base import SyscallEvent
    from kernel_ai.ml.sequence import NgramTracker

    tracker = NgramTracker(n=3, window=200)
    tracker.update_stream(
        [SyscallEvent(ts=i * 0.01, pid=7, uid=0, comm="nginx", syscall="accept4")
         for i in range(40)]
    )
    worker = _stage8_worker(tracker, lambda tokens: 0.2)

    assert worker._tick_stage8() == []
    assert tracker.quarantined_pids() == 0
    assert tracker.drain_pending() == {"accept4|accept4|accept4": 38}


def test_stage8_announces_a_quarantine_once_not_once_per_tick():
    """A long-lived hostile pid clears warn on every tick; the log must not."""
    from kernel_ai.ml.collectors.base import SyscallEvent
    from kernel_ai.ml.sequence import NgramTracker

    tracker = NgramTracker(n=3, window=200)
    worker = _stage8_worker(tracker, lambda tokens: 9.0)
    hostile = ["ptrace", "memfd_create", "execve", "connect"] * 5

    for round_no in range(3):
        tracker.update_stream(
            [SyscallEvent(ts=round_no * 10 + i * 0.01, pid=41, uid=0, comm="evil", syscall=s)
             for i, s in enumerate(hostile)]
        )
        worker._last_stage8_emit = 0.0
        worker._tick_stage8()

    assert tracker.quarantined_pids() == 1
    assert tracker.is_quarantined(41) is True
    # Still not learning from it after the first verdict.
    assert tracker.drain_pending() == {}


def _context_model():
    m = MarkovScorer()
    m.observe_pair("accept4", "bind", "nginx", weight=10_000)
    m.observe_pair("bind", "accept4", "nginx", weight=10_000)
    m.observe_pair("accept4", "clone", "systemd", weight=50)
    m.observe_pair("clone", "accept4", "systemd", weight=50)
    return m


def test_context_learns_what_the_global_row_drowns():
    from kernel_ai.ml.sequence_deep.markov import comm_context

    m = _context_model()
    window = ["accept4", "clone"] * 8
    flat = m.score_window(window)["neg_avg_logprob"]
    ctx = m.score_window(window, context=comm_context("systemd"))["neg_avg_logprob"]
    assert flat > 2.0 and ctx < 0.5
    # A context never seen scores exactly like the global model.
    assert m.score_window(window, context="python")["neg_avg_logprob"] == flat
    # Another process doing systemd's thing is still unusual for *it*.
    assert m.score_window(window, context="nginx")["neg_avg_logprob"] > 3.0


def test_context_survives_save_and_reload():
    m = _context_model()
    again = MarkovScorer.from_state(m.state_dict())
    window = ["accept4", "clone", "accept4"]
    assert again.score_window(window, context="systemd") == m.score_window(window, context="systemd")
    assert again.contextual


def test_comm_context_folds_numbered_workers():
    from kernel_ai.ml.sequence_deep.markov import comm_context

    assert comm_context("kworker/0:1") == comm_context("kworker/3:2") == "kworker/:"
    assert comm_context("(python)") == comm_context("python3") == "python"
    assert comm_context("") is None and comm_context("123") is None


def test_unit_context_takes_the_innermost_unit():
    from kernel_ai.ml.sequence_deep.markov import unit_context

    assert unit_context("system.slice/nginx.service") == "unit:nginx.service"
    assert unit_context("user.slice/user-1000.slice/session-41.scope") == "unit:session-.scope"
    assert unit_context("system.slice/system-sshd.slice/ssh@12-172.31.0.1:22-1.2.3.4:5555.service") \
        == "unit:ssh@.service"
    assert unit_context("system.slice/snap.certbot.certbot-3f2a9c1e-4b5d-4e6f-8a7b-9c0d1e2f3a4b.scope") == "unit:snap.certbot.certbot.scope"
    assert unit_context("system.slice/docker-4a4cf6836e9d86948aadf8aeb5b2d23c25a22005326bd197447f41b49acf6d89.scope") == "unit:docker.scope"
    assert unit_context("system.slice/snap-core22-2438.mount") == "unit:snap-core-.mount"
    assert unit_context("") == "unit:-.slice"
    assert unit_context(None) is None
