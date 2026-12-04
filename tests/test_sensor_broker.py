"""Tests for the KernelEvent v1 unprivileged broker."""

from collections import Counter, deque
from datetime import datetime, timezone
import importlib.util
import json
import os
import pickle
import sys
import time
from pathlib import Path

import pytest


PATH = Path(__file__).parents[1] / "deploy" / "ebpf" / "sensor_broker.py"
SPEC = importlib.util.spec_from_file_location("sensor_broker", PATH)
broker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(broker)


def test_adapt_event_preserves_inspector_fields():
    payload = {
        "schema": "kernel.event/v1",
        "seq": 9,
        "kind": "syscall_span",
        "timestamp": "2026-09-01T10:00:00Z",
        "pid": 42,
        "tid": 43,
        "uid": 1000,
        "cpu": 2,
        "cgroup_id": 88,
        "comm": "worker",
        "subsystem": "fs",
        "syscall": {
            "nr": 63,
            "name": "read",
            "args": [5, 4096, 16, 0, 0, 0],
            "return": 8,
            "duration_us": 250_000,
            "fd": 5,
            "fd_target": "pipe:[8123]",
        },
        "wakeup": {
            "waker_pid": 10,
            "waker_tid": 11,
            "waker_comm": "producer",
            "wakee_tid": 43,
            "target_cpu": 2,
        },
    }

    event = broker.adapt_event(payload)

    assert event["schema"] == "kernel.event/v1"
    assert event["syscall"] == "read"
    assert event["duration_us"] == 250_000
    assert event["fd_target"] == "pipe:[8123]"
    assert event["wakeup"]["waker_comm"] == "producer"
    assert event["exit_ts"] - event["enter_ts"] == 0.25


def test_adapt_event_rejects_unknown_contract_or_kind():
    assert broker.adapt_event({"schema": "kernel.event/v0"}) is None
    assert broker.adapt_event(
        {"schema": "kernel.event/v1", "kind": "network_packet"}
    ) is None


def test_names_view_keeps_only_the_syscall_name():
    payload = {
        "schema": "kernel.event/v1",
        "seq": 9,
        "kind": "syscall_span",
        "timestamp": "2026-09-01T10:00:00Z",
        "pid": 42,
        "tid": 43,
        "ppid": 1,
        "uid": 0,
        "cpu": 2,
        "cgroup_id": 88,
        "comm": "sshd",
        "syscall": {
            "nr": 59,
            "name": "execve",
            "args": [1, 2, 3, 0, 0, 0],
            "return": 0,
            "duration_us": 900,
            "path": "/usr/bin/id",
            "sockaddr": {"family": "AF_INET", "addr": "10.0.0.5", "port": 22},
        },
    }

    assert broker.names_view(payload) == {"syscall": "execve"}
    paths = {88: "system.slice/ssh.service"}
    asked = []

    def path_of(cgroup_id, pid):
        asked.append((cgroup_id, pid))
        return paths.get(cgroup_id)

    assert broker.names_view(payload, path_of) == {"syscall": "execve", "unit": "ssh.service"}
    assert broker.names_view({**payload, "cgroup_id": 89}, path_of) == {"syscall": "execve"}
    assert asked == [(88, 42), (89, 42)]


def test_names_view_names_a_refusal_but_never_the_return_value():
    def call(ret, name="setresuid"):
        return {"schema": "kernel.event/v1", "kind": "syscall_span", "pid": 7,
                "syscall": {"name": name, "return": ret}}

    assert broker.names_view(call(-1)) == {"syscall": "setresuid", "denied": "EPERM"}
    assert broker.names_view(call(-13, "openat")) == {"syscall": "openat", "denied": "EACCES"}
    assert broker.names_view(call(-38, "clone3")) == {"syscall": "clone3", "denied": "ENOSYS"}
    # other failures, a success, a byte count and a malformed value say nothing
    for ret in (-2, -11, -111, 0, 1, 38, 4096, "-1", None, -1.0, True):
        assert broker.names_view(call(ret)) == {"syscall": "setresuid"}


def test_public_unit_folds_like_the_ml_context_and_hides_sessions():
    spec = importlib.util.spec_from_file_location(
        "markov_for_broker_test", Path(__file__).parents[1] / "kernel_ai" / "ml" / "sequence_deep" / "markov.py"
    )
    markov = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = markov
    spec.loader.exec_module(markov)
    for path in ("system.slice/nginx.service", "system.slice/system-ssh.slice/ssh@12-10.0.0.5:22-1.2.3.4:5.service",
                 "init.scope", "system.slice/kernel-ai-crypto-exerciser.service", "", "system.slice/cron.service",
                 "system.slice/snap.certbot.certbot-3f2a9c1e-4b5d-4e6f-8a7b-9c0d1e2f3a4b.scope",
                 "system.slice/docker-4a4cf6836e9d86948aadf8aeb5b2d23c25a22005326bd197447f41b49acf6d89.scope"):
        assert broker.public_unit(path) == markov.unit_context(path).removeprefix("unit:")
    assert broker.public_unit("user.slice/user-1000.slice/session-41.scope") == "user.slice"
    assert broker.public_unit("user.slice/user-1000.slice/user@1000.service/app.slice/app-cursor-2505.scope") == "user.slice"
    assert broker.public_unit(None) is None


def test_names_view_rejects_anything_but_a_syscall_identifier():
    base = {"schema": "kernel.event/v1", "kind": "syscall_span"}
    for name in ("", "exec ve", "/usr/bin/id", "x" * 33, None, 59):
        assert broker.names_view({**base, "syscall": {"name": name}}) is None
    assert broker.names_view({"schema": "kernel.event/v1", "kind": "network_packet"}) is None


EXERCISER = "system.slice/kernel-ai-crypto-exerciser.service"


def _artifact(tmp_path, *, threshold=4.0, name="markov_latest.joblib"):
    """A port-token artifact with unit context, as train_markov writes it, plus the threshold."""
    from kernel_ai.ml.sequence_deep.markov import MarkovScorer

    meta = {"stage": 8, "tokens": "port", "context": "unit"}
    if threshold is not None:
        meta["threshold"] = threshold
    m = MarkovScorer(meta=meta)
    usual = ["bind:alg", "accept4"] * 200
    for a, b in zip(usual, usual[1:]):
        m.observe_pair(a, b, context="unit:kernel-ai-crypto-exerciser.service")
    path = tmp_path / name
    path.write_bytes(pickle.dumps({"encoder": {"token_to_id": {}}, "markov": m.state_dict()}, protocol=4))
    return path


def _calls(pid=42):
    base = {"schema": "kernel.event/v1", "kind": "syscall_span", "pid": pid, "cgroup_id": 88, "comm": "python3"}
    spans = [{"name": "bind", "sockaddr": {"family": "38"}}, {"name": "accept4"}] * 20
    spans += [{"name": "connect", "local_port": 50000 + i,
               "sockaddr": {"family": "inet", "addr": "127.0.0.1", "port": 40000 + i}} for i in range(70)]
    return [{**base, "syscall": span} for span in spans]


def test_stage8_marks_the_one_call_whose_window_rises_over_the_threshold(tmp_path):
    stage8 = broker.Stage8(str(_artifact(tmp_path)))
    out = [broker.names_view(call, lambda cid, pid: EXERCISER, stage8) for call in _calls()]

    marked = [e for e in out if e.get("novel")]
    assert len(marked) == 1
    assert marked[0]["ngram"] and all(broker._SYSCALL_NAME.fullmatch(n) for n in marked[0]["ngram"])
    # loopback connects were never in training, so no unit has them as a habit
    assert marked[0]["seen"] == 0 and "kin" not in marked[0]
    assert out[0]["bits"] is None and all(isinstance(e["bits"], float) for e in out[1:])
    # the port that made the calls unlikely never reaches the snapshot
    assert not any(set(e) - {"syscall", "unit", "bits", "novel", "ngram", "seen", "hop"} for e in out)
    assert stage8.description == "stage8 markov, port tokens, by unit, threshold 4"


def test_a_verdict_carries_what_else_was_going_on(tmp_path):
    stage8 = broker.Stage8(str(_artifact(tmp_path)))
    causes = broker.Causes(time.time() - 600, timer_dirs=(), dpkg_log=str(tmp_path / "none.log"),
                           proc_root=str(tmp_path / "proc"))
    out = [broker.names_view(call, lambda cid, pid: EXERCISER, stage8, causes=causes) for call in _calls()]

    marked = [e for e in out if e.get("novel")]
    assert marked[0]["cause"] == {"kind": "start", "unit": "kernel-ai-crypto-exerciser.service", "ago": 0}
    assert not any("cause" in e for e in out if not e.get("novel"))
    assert {"seen", "kin", "cause"} <= set(broker.TAPE_FIELDS)


def _timer(directory, name, unit=None):
    directory.mkdir(parents=True, exist_ok=True)
    body = "[Unit]\nDescription=x\n\n[Timer]\nOnCalendar=daily\n" + (f"Unit={unit}\n" if unit else "")
    (directory / name).write_text(body)


def _proc(root, pid, ppid, parent_cgroup):
    (root / str(pid)).mkdir(parents=True, exist_ok=True)
    (root / str(pid) / "stat").write_text(f"{pid} (snap (run)) S {ppid} {pid} {pid} 0 -1")
    (root / str(ppid)).mkdir(parents=True, exist_ok=True)
    (root / str(ppid) / "cgroup").write_text(f"0::/{parent_cgroup}\n")


def test_timers_name_the_unit_they_start(tmp_path):
    _timer(tmp_path / "lib", "snap.certbot.renew.timer")
    _timer(tmp_path / "lib", "e2scrub_all.timer", unit="e2scrub_all.service")
    _timer(tmp_path / "etc", "logrotate.timer", unit="logrotate-now.service")
    _timer(tmp_path / "lib", "logrotate.timer")

    timers = broker.load_timers((str(tmp_path / "etc"), str(tmp_path / "lib"), str(tmp_path / "missing")))
    assert timers == {"snap.certbot.renew.service": "snap.certbot.renew.timer",
                      "escrub_all.service": "e2scrub_all.timer",
                      "logrotate-now.service": "logrotate.timer"}


def test_causes_tell_a_timer_from_an_admin_and_from_systemd(tmp_path):
    _timer(tmp_path / "timers", "snap.certbot.renew.timer")
    proc = tmp_path / "proc"
    _proc(proc, 70, 60, "system.slice/snap.certbot.renew.service")
    _proc(proc, 81, 1, "init.scope")
    _proc(proc, 91, 1, "init.scope")
    t0 = 10_000.0
    causes = broker.Causes(t0, timer_dirs=(str(tmp_path / "timers"),), dpkg_log=str(tmp_path / "dpkg.log"),
                           proc_root=str(proc))
    causes.observe(4, 50, "nginx.service", t0 + 5)                     # running before the broker
    causes.observe(5, 70, "snap.certbot.certbot.scope", t0 + 100)      # snap run, from the renew service
    assert causes.explain(5, "snap.certbot.certbot.scope", t0 + 120) == {
        "kind": "timer", "unit": "snap.certbot.renew.timer", "ago": 20}

    causes.observe(9, 80, "user.slice", t0 + 200)                      # sudo systemctl restart kernel-ai
    causes.observe(6, 81, "kernel-ai.service", t0 + 210)
    assert causes.explain(6, "kernel-ai.service", t0 + 212) == {"kind": "deploy", "unit": "kernel-ai.service", "ago": 2}
    assert causes.explain(1, "init.scope", t0 + 215) == {"kind": "deploy", "unit": "kernel-ai.service", "ago": 5}

    causes.observe(7, 91, "cron.service", t0 + 500)                    # nobody at work
    assert causes.explain(7, "cron.service", t0 + 530) == {"kind": "start", "unit": "cron.service", "ago": 30}
    # systemd with nothing started lately, but an admin at work
    causes.observe(9, 80, "user.slice", t0 + 800)
    assert causes.explain(1, "init.scope", t0 + 810) == {"kind": "deploy", "ago": 10}
    # a shell forked in a running unit keeps its cgroup: nothing started it
    causes.observe(7, 92, "cron.service", t0 + 900)
    assert causes.explain(7, "cron.service", t0 + 900) == {"kind": "none"}
    assert causes.explain(4, "nginx.service", t0 + 10) == {"kind": "none"}
    assert causes.explain(9, "user.slice", t0 + 900) == {"kind": "session"}


def test_causes_see_dpkg_at_work_but_not_a_rotated_log(tmp_path):
    log = tmp_path / "dpkg.log"
    causes = broker.Causes(0.0, timer_dirs=(), dpkg_log=str(log), proc_root=str(tmp_path))
    log.write_text("2026-11-28 06:32:10 status installed libc-bin:amd64 2.35\n")
    os.utime(log, (5000, 5000))
    assert causes.explain(3, "nginx.service", 5060) == {"kind": "package", "ago": 60}
    assert causes.explain(3, "nginx.service", 5000 + broker.CAUSE_PACKAGE_S + 1) == {"kind": "none"}
    log.write_text("")
    os.utime(log, (5000, 5000))
    assert causes.explain(3, "nginx.service", 5060) == {"kind": "none"}


NGINX = "system.slice/nginx.service"
SESSION = "user.slice/user-1000.slice/session-3.scope"
APP = "user.slice/user-1000.slice/user@1000.service/app.slice/app-cursor-2505.scope"


def _spans(kind, n):
    """n calls of a web server (accept, then connect to the app) or of a shell (clone, execve)."""
    if kind == "web":
        pair = [{"name": "accept4"}, {"name": "connect", "sockaddr": {"family": "inet", "addr": "127.0.0.1", "port": 8000}}]
    else:
        pair = [{"name": "clone"}, {"name": "execve", "path": "/usr/bin/id"}]
    return (pair * n)[:n]


def _units_artifact(tmp_path):
    """The exerciser of _artifact, plus nginx serving and a login running commands."""
    from kernel_ai.ml.sequence_deep.judge import arg_token
    from kernel_ai.ml.sequence_deep.markov import MarkovScorer

    m = MarkovScorer(meta={"stage": 8, "tokens": "port", "context": "unit", "threshold": 6.0})
    for context, spans in (("unit:kernel-ai-crypto-exerciser.service",
                            [{"name": "bind", "sockaddr": {"family": "38"}}, {"name": "accept4"}] * 200),
                           ("unit:nginx.service", _spans("web", 400)),
                           ("unit:session-.scope", _spans("shell", 400))):
        tokens = [arg_token(s, s["name"], "port") for s in spans]
        for a, b in zip(tokens, tokens[1:]):
            m.observe_pair(a, b, context=context)
    path = tmp_path / "markov_latest.joblib"
    path.write_bytes(pickle.dumps({"encoder": {"token_to_id": {}}, "markov": m.state_dict()}, protocol=4))
    return path


def _run(stage8, pid, path, spans):
    paths = {1: path}
    for span in spans:
        call = {"schema": "kernel.event/v1", "kind": "syscall_span", "pid": pid, "cgroup_id": 1, "syscall": span}
        broker.names_view(call, lambda cid, p: paths.get(cid), stage8)


def test_similarity_is_one_for_the_same_shares_and_zero_for_nothing_shared():
    p = {("a", "b"): 0.75, ("b", "a"): 0.25}
    assert broker.similarity(p, p) == pytest.approx(1.0)
    assert broker.similarity(p, {("c", "c"): 1.0}) == pytest.approx(0.0)
    q = {("a", "b"): 0.5, ("c", "c"): 0.5}
    assert 0.0 < broker.similarity(p, q) < 1.0
    assert broker.similarity(p, q) == pytest.approx(broker.similarity(q, p))


def test_a_process_reads_like_its_unit_and_a_shell_in_it_does_not(tmp_path, monkeypatch):
    monkeypatch.setattr(broker, "FP_MIN_LIVE", 20)
    stage8 = broker.Stage8(str(_units_artifact(tmp_path)))
    _run(stage8, 42, NGINX, _spans("web", 64))
    _run(stage8, 43, NGINX, _spans("shell", 64))
    _run(stage8, 44, SESSION, _spans("shell", 64))
    _run(stage8, 45, APP, _spans("web", 64))

    out = stage8.fingerprints(time.time())
    procs = out["processes"]

    web, shell = procs["42"], procs["43"]
    assert web["unit"] == "nginx.service" and web["calls"] == 64
    assert web["nearest"][0][0] == "nginx.service" and web["similarity"] > 0.9
    assert web["unseen"] == 0.0
    assert web["score"] < out["threshold"]
    assert ["accept4", "connect"] in [s[:2] for s in web["steps"]]
    # a shell in nginx reads like a login, not like nginx
    assert shell["unit"] == "nginx.service" and shell["nearest"][0][0] == "user.slice"
    assert shell["similarity"] < 0.2
    # and takes no step nginx took in training
    assert shell["unseen"] == 1.0
    # a login's processes, and an app inside one, get no fingerprint: only their unit as the page names it
    assert procs["44"] == {"unit": "user.slice"} and procs["45"] == {"unit": "user.slice"}
    # Stage 8 backs off to the whole machine for a row nginx never had, and takes the shell for normal
    assert shell["score"] < out["threshold"]
    # tokens never leave: no port, no exec class
    strings = [v for e in procs.values() for row in e.get("steps", []) + e.get("nearest", []) for v in row
               if isinstance(v, str)]
    assert strings and not any(":" in s for s in strings)
    assert set(out["units"]) == {"nginx.service"} and 0.0 < out["units"]["nginx.service"]["drift"] < 1.0
    assert out["window"] == 64 and out["model"] == stage8.description


def test_fingerprints_work_out_a_bounded_number_of_processes_a_pass(tmp_path):
    stage8 = broker.Stage8(str(_units_artifact(tmp_path)))
    for pid in range(100, 100 + broker.FP_WORK + 5):
        _run(stage8, pid, NGINX, _spans("web", 20))

    assert len(stage8.fingerprints(time.time())["processes"]) == broker.FP_WORK
    assert len(stage8.fingerprints(time.time())["processes"]) == broker.FP_WORK + 5
    # a process too new for Stage 8's window has none yet
    _run(stage8, 7, NGINX, _spans("web", 5))
    assert "7" not in stage8.fingerprints(time.time())["processes"]


def test_stage8_marks_nothing_without_a_calibrated_artifact(tmp_path):
    for stage8 in (broker.Stage8(str(_artifact(tmp_path, threshold=None))),
                   broker.Stage8(str(tmp_path / "missing.joblib"))):
        out = [broker.names_view(call, lambda cid, pid: EXERCISER, stage8) for call in _calls()]
        assert stage8.judge is None
        assert all(set(e) <= {"syscall", "unit", "hop"} for e in out)


def test_stage8_refuses_an_artifact_that_names_a_class(tmp_path):
    path = tmp_path / "markov_latest.joblib"
    path.write_bytes(pickle.dumps({"markov": Counter({"a": 1})}))
    assert broker.Stage8(str(path)).judge is None


def test_stage8_follows_a_replaced_artifact(tmp_path):
    path = _artifact(tmp_path, threshold=None)
    stage8 = broker.Stage8(str(path))
    assert stage8.judge is None
    _artifact(tmp_path, threshold=5.0)
    os.utime(path, (1, 1))
    stage8.refresh()
    assert stage8.judge is not None and stage8.judge.threshold == 5.0
    assert broker.names_view({**_calls()[0], "pid": 0}, stage8=stage8) == {"syscall": "bind"}


def test_lanes_keep_a_process_on_one_number_within_its_unit():
    lanes = broker.Lanes(max_pids=3)

    assert [lanes.lane(pid, unit) for pid, unit in
            [(10, "nginx.service"), (11, "nginx.service"), (10, "nginx.service"), (12, "ssh.service")]] == [0, 1, 0, 0]
    assert lanes.lane(10, "cron.service") == 0
    lanes.lane(13, "nginx.service")
    assert 11 not in lanes.of_pid
    assert lanes.lane(11, "nginx.service") == 3


def test_lanes_wrap_per_unit(monkeypatch):
    monkeypatch.setattr(broker, "LANES_PER_UNIT", 2)
    lanes = broker.Lanes()

    assert [lanes.lane(pid, "user.slice") for pid in (1, 2, 3)] == [0, 1, 0]


def test_names_view_gives_a_lane_and_no_pid(tmp_path):
    lanes = broker.Lanes()
    base = {"schema": "kernel.event/v1", "kind": "syscall_span", "cgroup_id": 88, "syscall": {"name": "accept4"}}

    def path_of(cgroup_id, pid):
        return "system.slice/nginx.service"

    out = [broker.names_view({**base, "pid": pid}, path_of, lanes=lanes) for pid in (900, 901, 900)]
    assert out == [{"syscall": "accept4", "unit": "nginx.service", "lane": lane} for lane in (0, 1, 0)]
    assert broker.names_view({**base, "pid": 0}, path_of, lanes=lanes) == {"syscall": "accept4", "unit": "nginx.service"}


def test_names_view_pairs_a_loopback_hop_by_its_port():
    base = {"schema": "kernel.event/v1", "kind": "syscall_span"}
    sent = {"name": "connect", "local_port": 51234, "sockaddr": {"family": "inet", "addr": "127.0.0.1", "port": 8000}}
    took = {"name": "accept4", "sockaddr": {"family": "inet", "addr": "127.0.0.1", "port": 51234}}
    assert broker.names_view({**base, "syscall": sent}) == {"syscall": "connect", "hop": 51234}
    assert broker.names_view({**base, "syscall": took}) == {"syscall": "accept4", "hop": 51234}
    mapped = {**took, "sockaddr": {"family": "inet6", "addr": "::ffff:127.0.0.1", "port": 51234}}
    assert broker.names_view({**base, "syscall": mapped})["hop"] == 51234
    outside = [
        {**sent, "sockaddr": {"family": "inet", "addr": "10.0.0.5", "port": 5432}},
        {**took, "sockaddr": {"family": "inet"}},
        {**sent, "local_port": 0},
        {**sent, "local_port": "51234"},
        {**took, "sockaddr": {"family": "inet", "addr": "127.0.0.1", "port": 70000}},
        {**took, "name": "bind"},
        {"name": "connect", "local_port": 51234, "sockaddr": {"family": "unix", "path": "/run/x.sock"}},
    ]
    for span in outside:
        assert "hop" not in broker.names_view({**base, "syscall": span}), span


def test_names_view_keeps_the_port_an_outside_peer_connected_from():
    base = {"schema": "kernel.event/v1", "kind": "syscall_span"}
    took = {"name": "accept4", "sockaddr": {"family": "inet", "port": 40000}}
    assert broker.names_view({**base, "syscall": took}) == {"syscall": "accept4", "client": 40000}
    six = {**took, "sockaddr": {"family": "inet6", "port": 40000}}
    assert broker.names_view({**base, "syscall": six})["client"] == 40000
    for span in (
        {**took, "sockaddr": {"family": "inet", "addr": "127.0.0.1", "port": 40000}},
        {**took, "sockaddr": {"family": "inet"}},
        {**took, "sockaddr": {"family": "unix", "port": 40000}},
        {**took, "sockaddr": {"family": "inet", "port": "40000"}},
        {**took, "sockaddr": {"family": "inet", "port": 0}},
        {**took, "name": "connect", "local_port": 40000},
        {**took, "name": "bind"},
    ):
        assert "client" not in broker.names_view({**base, "syscall": span}), span


def test_names_only_snapshot_lists_lanes_and_mutations(tmp_path, monkeypatch):
    output = tmp_path / "security-names.json"
    monkeypatch.setattr(broker, "OUT_PATH", str(output))
    monkeypatch.setattr(broker, "NAMES_ONLY", True)
    stage8 = broker.Stage8(str(_artifact(tmp_path)))

    broker.write_snapshot(deque(), seq=0, dropped=0, started_at=1.0, stage8=stage8, lanes=broker.Lanes())
    assert json.loads(output.read_text())["sources"]["fields"] == "names, units, denials, hops, clients, lanes, bits, mutations, kin"

    causes = broker.Causes(1.0, timer_dirs=(), dpkg_log=str(tmp_path / "none.log"))
    broker.write_snapshot(deque(), seq=0, dropped=0, started_at=1.0, stage8=stage8, lanes=broker.Lanes(), causes=causes)
    assert json.loads(output.read_text())["sources"]["fields"].endswith("mutations, kin, causes")


def test_names_only_snapshot_names_the_judge_it_marks_with(tmp_path, monkeypatch):
    output = tmp_path / "security-names.json"
    monkeypatch.setattr(broker, "OUT_PATH", str(output))
    monkeypatch.setattr(broker, "NAMES_ONLY", True)

    broker.write_snapshot(deque(), seq=0, dropped=0, started_at=1.0, stage8=broker.Stage8(str(_artifact(tmp_path))))
    sources = json.loads(output.read_text())["sources"]
    assert sources["fields"] == "names, units, denials, hops, clients, bits, mutations, kin"
    assert sources["mutations"] == "stage8 markov, port tokens, by unit, threshold 4"

    uncalibrated = broker.Stage8(str(_artifact(tmp_path, threshold=None, name="old.joblib")))
    broker.write_snapshot(deque(), seq=0, dropped=0, started_at=1.0, stage8=uncalibrated)
    assert json.loads(output.read_text())["sources"]["fields"] == "names, units, denials, hops, clients"


def test_names_only_snapshot_does_not_claim_wakeup_correlation(tmp_path, monkeypatch):
    output = tmp_path / "security-names.json"
    monkeypatch.setattr(broker, "OUT_PATH", str(output))
    monkeypatch.setattr(broker, "NAMES_ONLY", True)

    broker.write_snapshot(
        deque([{"syscall": "bind", "seq": 1}]), seq=1, dropped=0, started_at=1.0
    )

    payload = json.loads(output.read_text())
    assert payload["sources"]["fields"] == "names, units, denials, hops, clients"
    assert "wakeup" not in payload["sources"]
    assert payload["events"] == [{"syscall": "bind", "seq": 1}]


def test_write_snapshot_skips_fsync_by_default(tmp_path, monkeypatch):
    output = tmp_path / "kernel-events.json"
    monkeypatch.setattr(broker, "OUT_PATH", str(output))
    monkeypatch.setattr(broker, "FSYNC_SNAPSHOT", False)

    def unexpected_fsync(_fd):
        raise AssertionError("volatile snapshots must not fsync by default")

    monkeypatch.setattr(broker.os, "fsync", unexpected_fsync)

    broker.write_snapshot(deque(), seq=4, dropped=2, started_at=1.0)

    payload = json.loads(output.read_text())
    assert payload["seq"] == 4
    assert payload["dropped"] == 2
    assert payload["events"] == []


WEB = "Web: sensitive file / dotfile probing"


def _iso(at):
    return datetime.fromtimestamp(at, timezone.utc).isoformat().replace("+00:00", "Z")


def _alert(key, at, rule=WEB):
    return {"id": key, "rule": rule, "time": _iso(at + 40), "event_time": _iso(at),
            "source_ip": "203.0.113.9", "url_path": "/.env", "severity": "medium"}


def _feed(immune, calls):
    for at, seq, unit, name, *rest in calls:
        event = {"seq": seq, "syscall": name, "unit": unit}
        if rest:
            event["lane"] = rest[0]
        if len(rest) > 1:
            event.update(novel=True, ngram=rest[1])
        immune.keep(event, at)


def test_immune_captures_the_attacked_units_calls_around_the_attack(tmp_path):
    immune = broker.Immune(str(tmp_path / "security-immune.json"), started=1000.0)
    _feed(immune, [
        (1930.0, 1, "kernel-ai.service", "accept4", 0),
        (1950.0, 2, "nginx.service", "accept4", 0),
        (1999.0, 3, "nginx.service", "connect", 0),
        (2000.0, 4, "cron.service", "execve", 0),
        (2000.2, 5, "ssh.service", "accept4", 0),
        (2000.5, 6, "nginx.service", "accept4", 1),
        (2001.0, 7, "kernel-ai.service", "accept4", 0, ["accept4", "accept4", "execve"]),
        (2070.0, 8, "nginx.service", "accept4", 1),
    ])

    assert immune.capture([_alert("a1", 2000.0)], now=2061.0) == 1

    assert immune.alerts == {"a1": {
        "rule": WEB, "t": 2000.0, "units": ["nginx.service", "kernel-ai.service"],
        "calls": [[2, "accept4", 0, 0], [3, "connect", 0, 0], [6, "accept4", 0, 1],
                  [7, "accept4", 1, 0, ["accept4", "accept4", "execve"]]],
        "at": 6,
    }}


def test_immune_keeps_the_nearest_calls_on_each_side(tmp_path, monkeypatch):
    monkeypatch.setattr(broker, "FRAGMENT_SIDE", 2)
    immune = broker.Immune(str(tmp_path / "security-immune.json"), started=1000.0)
    _feed(immune, [(1990.0 + i * 4, i, "ssh.service", "clone", 7) for i in range(6)])

    immune.capture([_alert("s1", 2000.0, rule="SSH: multiple failed logins (possible brute force)")], now=2100.0)

    assert [call[0] for call in immune.alerts["s1"]["calls"]] == [1, 2, 3, 4]
    assert immune.alerts["s1"]["at"] == 3


def test_immune_waits_for_the_reach_and_skips_what_it_cannot_cut(tmp_path):
    immune = broker.Immune(str(tmp_path / "security-immune.json"), started=1000.0)
    _feed(immune, [(2000.0, 1, "nginx.service", "accept4", 0)])
    alerts = [
        _alert("early", 2000.0),
        _alert("before-start", 1030.0),
        _alert("host", 2000.0, rule="Host telemetry: ML syscall feed stopped"),
        {**_alert("no-attack-time", 2000.0), "event_time": None},
        "not an alert",
    ]

    assert immune.capture(alerts, now=2030.0) == 0
    assert immune.capture(alerts, now=2060.0) == 1
    assert set(immune.alerts) == {"early"}
    _feed(immune, [(2061.0, 2, "nginx.service", "connect", 0)])
    assert immune.capture([_alert("early", 2000.0)], now=2100.0) == 0
    assert [call[0] for call in immune.alerts["early"]["calls"]] == [1]


def test_immune_skips_an_attack_older_than_a_history_that_overflowed(tmp_path, monkeypatch):
    monkeypatch.setattr(broker, "HISTORY_MAX", 3)
    immune = broker.Immune(str(tmp_path / "security-immune.json"), started=1000.0)
    _feed(immune, [(1990.0 + i, i, "nginx.service", "accept4", 0) for i in range(5)])

    assert immune.capture([_alert("a1", 2000.0)], now=2070.0) == 0
    assert immune.capture([_alert("a2", 2060.0)], now=2130.0) == 1
    assert immune.alerts["a2"]["calls"] == [] and immune.alerts["a2"]["at"] is None


def test_immune_history_forgets_a_call_after_a_quarter_hour(tmp_path):
    immune = broker.Immune(str(tmp_path / "security-immune.json"), started=0.0)
    _feed(immune, [(1000.0, 1, "nginx.service", "accept4", 0), (1901.0, 2, "nginx.service", "accept4", 0)])

    assert [entry[1] for entry in immune.history["nginx.service"]] == [2]


def test_immune_alerts_of_one_attack_share_one_cut(tmp_path):
    immune = broker.Immune(str(tmp_path / "security-immune.json"), started=1000.0)
    _feed(immune, [(2000.0, 1, "nginx.service", "accept4", 0)])

    assert immune.capture([_alert("a1", 2000.0), _alert("a2", 2000.0)], now=2100.0) == 2
    assert immune.alerts["a1"]["calls"] == immune.alerts["a2"]["calls"] == [[1, "accept4", 0, 0]]


def test_immune_store_survives_a_restart_and_keeps_a_day(tmp_path, monkeypatch):
    monkeypatch.setattr(broker, "IMMUNE_MAX", 2)
    path = tmp_path / "security-immune.json"
    path.write_text(json.dumps({"alerts": {
        "old": {"rule": WEB, "t": 100.0, "units": [], "calls": [], "at": None},
        "kept": {"rule": WEB, "t": 90000.0, "units": [], "calls": [], "at": None},
        "broken": {"rule": WEB, "t": "yesterday"},
    }}))
    immune = broker.Immune(str(path), started=90000.0)
    _feed(immune, [(90100.0, 1, "nginx.service", "accept4", 0), (90110.0, 2, "nginx.service", "accept4", 0)])

    assert immune.capture([_alert("new", 90100.0)], now=90200.0) == 1
    assert set(immune.alerts) == {"kept", "new"}
    assert immune.capture([_alert("newer", 90110.0)], now=90200.0) == 1
    immune.write()

    assert set(broker.Immune(str(path), started=0.0).alerts) == {"new", "newer"}
    assert oct(os.stat(path).st_mode & 0o777) == "0o644"


def test_poll_alerts_hands_over_the_list_the_app_serves(tmp_path, monkeypatch):
    import http.server
    import threading

    body = json.dumps({"available": True, "alerts": [_alert("a1", 2000.0)]}).encode()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/api/siem-alerts?hours=1" else 404)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(broker, "ALERTS_POLL_S", 0.05)
    immune = broker.Immune(str(tmp_path / "security-immune.json"), started=0.0)
    stop = threading.Event()
    try:
        poller = threading.Thread(target=broker.poll_alerts, daemon=True, args=(
            immune, f"http://127.0.0.1:{server.server_port}/api/siem-alerts?hours=1", stop))
        poller.start()
        for _ in range(100):
            if immune.inbox is not None:
                break
            time.sleep(0.02)
    finally:
        stop.set()
        poller.join(timeout=2)
        server.shutdown()
        server.server_close()
    assert not poller.is_alive()
    assert immune.take() == [_alert("a1", 2000.0)]
    assert immune.inbox is None


def test_poll_alerts_delivers_nothing_when_the_app_is_down(tmp_path, monkeypatch):
    import socket as socket_module
    import threading

    probe = socket_module.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    immune = broker.Immune(str(tmp_path / "security-immune.json"), started=0.0)
    stop = threading.Event()
    monkeypatch.setattr(stop, "wait", lambda timeout: stop.set())

    broker.poll_alerts(immune, f"http://127.0.0.1:{port}/api/siem-alerts", stop)

    assert immune.inbox is None


def test_tape_keeps_a_minute_whole_and_only_the_public_fields(tmp_path):
    import gzip

    tape = broker.Tape(str(tmp_path))
    t0 = 1795082400.0  # 2026-11-19 10:00:00 UTC
    event = {"seq": 1, "syscall": "connect", "unit": "nginx.service", "lane": 2, "hop": 41000, "client": 52000,
             "denied": "EACCES"}
    tape.write(event, t0 + 5)
    tape.write({"seq": 2, "syscall": "execve", "unit": "nginx.service", "bits": 11.2, "novel": True,
                "ngram": ["clone", "execve"]}, t0 + 59)
    day = tmp_path / "2026-11-19"
    # the minute in progress is not there yet
    assert [p.name for p in day.iterdir() if not p.name.startswith(".")] == []
    tape.tick(t0 + 61)
    with gzip.open(day / "1000.jsonl.gz", "rt") as fh:
        rows = [json.loads(line) for line in fh]
    assert rows == [
        {"t": t0 + 5, "seq": 1, "syscall": "connect", "unit": "nginx.service", "lane": 2, "denied": "EACCES"},
        {"t": t0 + 59, "seq": 2, "syscall": "execve", "unit": "nginx.service", "bits": 11.2, "novel": True,
         "ngram": ["clone", "execve"]},
    ]
    assert oct((day / "1000.jsonl.gz").stat().st_mode & 0o777) == "0o644"


def test_tape_forgets_minutes_past_the_keep(tmp_path):
    tape = broker.Tape(str(tmp_path), keep_s=3600)
    now = time.time()
    tape.write({"seq": 1, "syscall": "bind"}, now - 7200)
    tape.tick(now - 7140)
    old = next((tmp_path).rglob("*.jsonl.gz"))
    os.utime(old, (now - 7140, now - 7140))
    tape.prune(now)
    assert list(tmp_path.rglob("*.jsonl.gz")) == []
