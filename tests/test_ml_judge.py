import importlib.util
import math
import pickle
import random
import subprocess
import sys
from pathlib import Path

from kernel_ai.ml.sequence_deep.judge import Judge, Transitions, call_context, load_state, public_context
from kernel_ai.ml.sequence_deep.markov import MarkovScorer

JUDGE = Path(__file__).resolve().parents[1] / "kernel_ai" / "ml" / "sequence_deep" / "judge.py"


def _scorer() -> MarkovScorer:
    rng = random.Random(7)
    m = MarkovScorer(meta={"stage": 8, "tokens": "port", "context": "unit"})
    calls = ["accept4", "bind:alg", "clone", "connect:lo:8000", "execve:sys"]
    for _ in range(4000):
        a, b = rng.choice(calls), rng.choice(calls[:3])
        m.observe_pair(a, b, context=rng.choice(["unit:nginx.service", "unit:cron.service", None]))
    m.observe_pair("bind:alg", "accept4", context="unit:kernel-ai-crypto-exerciser.service", weight=5000)
    m.observe_pair("accept4", "bind:alg", context="unit:kernel-ai-crypto-exerciser.service", weight=5000)
    return m


def test_judge_scores_a_window_exactly_as_the_worker_does():
    m = _scorer()
    judge = Judge(Transitions(m.state_dict()), threshold=99.0, window=64, min_tokens=16)
    rng = random.Random(3)
    alphabet = ["accept4", "bind:alg", "clone", "connect:lo:8000", "execve:tmp", "memfd_create"]
    tokens: list[str] = []
    for i in range(300):
        tok = rng.choice(alphabet)
        tokens.append(tok)
        _, score, _ = judge.observe(42, tok, "unit:nginx.service")
        if len(tokens) < 16:
            assert score is None
            continue
        want = m.score_window(tokens[-64:], context="unit:nginx.service")["neg_avg_logprob"]
        assert math.isclose(score, want, abs_tol=1e-4)


def test_a_verdict_is_the_rising_edge_and_rearms_below_the_threshold():
    m = _scorer()
    unit = "unit:kernel-ai-crypto-exerciser.service"
    judge = Judge(Transitions(m.state_dict()), threshold=3.0, window=16, min_tokens=8)
    usual = ["bind:alg", "accept4"] * 20
    verdicts = [judge.observe(1, t, unit)[2] for t in usual]
    assert not any(verdicts)

    odd = ["execve:tmp", "memfd_create", "connect:out:4444"] * 4
    verdicts = [judge.observe(1, t, unit)[2] for t in odd]
    fired = [v for v in verdicts if v]
    assert len(fired) == 1
    assert fired[0].score >= 3.0 and fired[0].worst[0] in odd + ["accept4"]

    for t in usual:
        judge.observe(1, t, unit)
    again = [judge.observe(1, t, unit)[2] for t in odd]
    assert sum(1 for v in again if v) == 1


def test_bits_are_the_step_surprise_and_lanes_are_bounded():
    m = _scorer()
    t = Transitions(m.state_dict())
    judge = Judge(t, threshold=99.0, window=8, min_tokens=4, max_lanes=3)
    assert judge.observe("a", "accept4", None)[0] is None
    bits = judge.observe("a", "bind:alg", None)[0]
    assert math.isclose(bits, -t.logprob("accept4", "bind:alg") / math.log(2))
    for pid in ("b", "c", "d"):
        judge.observe(pid, "clone", None)
    assert list(judge.lanes) == ["b", "c", "d"]


def test_artifact_loads_without_joblib_and_refuses_classes(tmp_path):
    m = _scorer()
    art = tmp_path / "markov.joblib"
    art.write_bytes(pickle.dumps({"encoder": {"token_to_id": {}}, "markov": m.state_dict()}))
    state = load_state(str(art))
    assert Transitions(state).tokens == "port"

    evil = tmp_path / "evil.joblib"
    evil.write_bytes(pickle.dumps({"markov": Path("/")}))
    assert load_state(str(evil)) is None
    assert load_state(str(tmp_path / "missing.joblib")) is None


def test_judge_loads_by_path_without_the_project():
    # The broker runs on the system python, where importing kernel_ai builds Flask.
    code = (
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('judge', {str(JUDGE)!r})\n"
        "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
        "assert not [m for m in sys.modules if m.startswith(('kernel_ai', 'flask'))]\n"
        "print(mod.unit_context('/system.slice/ssh@3-1.2.3.4:22.service'))\n"
    )
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "unit:ssh@.service"
    assert importlib.util.find_spec("kernel_ai.ml.sequence_deep.judge") is not None


def test_call_context_falls_back_to_comm_like_training():
    assert call_context("/system.slice/nginx.service", "nginx") == "unit:nginx.service"
    assert call_context(None, "(python3)") == "python"


def test_kin_is_the_unit_whose_habit_the_step_is():
    m = MarkovScorer(meta={"stage": 8, "tokens": "port", "context": "unit"})
    renew, scope = "unit:snap.certbot.renew.service", "unit:snap.certbot.certbot.scope"
    m.observe_pair("clone", "execve:opt", context=renew, weight=24)
    m.observe_pair("clone", "wait4", context=renew, weight=60)
    m.observe_pair("clone", "execve:opt", context=scope, weight=3)
    m.observe_pair("clone", "execve:opt", context="sh", weight=50)
    m.observe_pair("clone", "execve:opt", context="unit:cron.service", weight=1)
    m.observe_pair("clone", "wait4", context="unit:cron.service", weight=9)
    t = Transitions(m.state_dict())

    assert t.kin("clone", "execve:opt", own=scope) == (78, renew)
    # a unit's own steps are no kin of its own, a comm is no unit, ten rows too few to say
    assert t.kin("clone", "execve:opt", own=renew) == (78, None)
    assert t.kin("clone", "memfd_create", own=scope) == (0, None)
    assert t.kin("connect:lo:eph", "connect:lo:eph") == (0, None)


def test_public_context_names_a_unit_as_the_page_does():
    assert public_context("unit:snap.certbot.renew.service") == "snap.certbot.renew.service"
    assert public_context("unit:session-.scope") == public_context("unit:user@.service") == "user.slice"
    assert public_context("python") is None and public_context(None) is None


class _Fixed:
    """Every step costs the number its token spells, so a test sets the score directly."""

    tokens = "name"

    def logprob(self, prev, nxt, context=None):
        return -float(nxt)


def test_a_window_hovering_about_the_threshold_is_one_verdict():
    judge = Judge(_Fixed(), threshold=5.0, window=2, min_tokens=2, rearm=2.0)
    judge.observe(1, "0", None)
    fired = [judge.observe(1, s, None)[2] is not None for s in ("5", "4.5", "5.5", "3.5", "5")]
    assert fired == [True, False, False, False, False]
    fired = [judge.observe(1, s, None)[2] is not None for s in ("2.9", "5")]
    assert fired == [False, True]


def test_worst_step_follows_the_ring_past_the_window():
    judge = Judge(_Fixed(), threshold=99.0, window=4, min_tokens=2)
    for s in ("0", "9", "1", "1", "2", "1", "3"):
        judge.observe(7, s, None)
    # the window is 1 2 1 3, its steps cost 2, 1 and 3
    assert judge.worst(7) == (("1", "3"), 3.0)
    _, score, _ = judge.observe(7, "0", None)
    assert math.isclose(score, (1 + 3 + 0) / 3)
    assert judge.worst(7) == (("1", "3"), 3.0)
