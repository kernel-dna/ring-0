"""Tests for ``kernel_ai.services.kernel_events``."""

import json
import os
import time

import pytest

from kernel_ai.services import kernel_events as svc


def _snapshot(tmp_path, monkeypatch, payload):
    path = tmp_path / "kernel-events.json"
    path.write_text(json.dumps(payload))
    monkeypatch.setattr(svc, "SNAPSHOT", str(path))
    return path


def _payload():
    return {
        "seq": 4,
        "dropped": 2,
        "min_duration_us": 100000,
        "traced_syscalls": ["read", "futex"],
        "sources": {"syscalls": "bpftrace", "wakeup": "sched_wakeup correlation"},
        "events": [
            {"seq": 1, "pid": 10, "tid": 10, "syscall": "read"},
            {"seq": 2, "pid": 20, "tid": 21, "syscall": "futex"},
            {"seq": 3, "pid": 10, "tid": 11, "syscall": "read"},
            {"seq": 4, "pid": 30, "tid": 30, "syscall": "read"},
        ],
    }


def test_filters_by_process_and_cursor(tmp_path, monkeypatch):
    _snapshot(tmp_path, monkeypatch, _payload())

    out = svc.get_kernel_events(pids=[10], since_seq=1)

    assert out["available"] is True
    assert [event["seq"] for event in out["events"]] == [3]
    assert out["seq"] == 4
    assert out["source"]["kind"] == "ebpf"
    assert out["source"]["dropped"] == 2


def test_limit_keeps_newest_events(tmp_path, monkeypatch):
    _snapshot(tmp_path, monkeypatch, _payload())

    out = svc.get_kernel_events(limit=2)

    assert [event["seq"] for event in out["events"]] == [3, 4]


def test_missing_or_stale_snapshot_is_honest(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "SNAPSHOT", str(tmp_path / "missing.json"))
    assert svc.get_kernel_events()["source"]["reason"] == "no-collector"

    path = _snapshot(tmp_path, monkeypatch, _payload())
    old = time.time() - 120
    os.utime(path, (old, old))
    assert svc.get_kernel_events()["source"]["reason"] == "stale"


def test_reports_when_client_cursor_fell_out_of_ring(tmp_path, monkeypatch):
    payload = _payload()
    payload["events"] = payload["events"][2:]
    _snapshot(tmp_path, monkeypatch, payload)

    assert svc.get_kernel_events(since_seq=1)["cursor_lost"] is True


def _security_snapshot(tmp_path, monkeypatch, events):
    path = tmp_path / "security-names.json"
    path.write_text(json.dumps({"seq": len(events), "dropped": 0, "events": events}))
    monkeypatch.setattr(svc, "SECURITY_SNAPSHOT", str(path))
    return path


def test_security_stream_publishes_names_only(tmp_path, monkeypatch):
    _security_snapshot(
        tmp_path,
        monkeypatch,
        [
            {
                "seq": 1,
                "syscall": "connect",
                "pid": 10,
                "comm": "curl",
                "args": [3, 0, 16],
                "sockaddr": "10.0.0.5:443",
            },
            {"seq": 2, "syscall": "execve", "ppid": 1, "path": "/usr/bin/id", "uid": 0,
             "unit": "nginx.service"},
            {"seq": 3, "syscall": "/usr/bin/id"},
            {"seq": 4, "syscall": "bind", "unit": "x/../../etc/passwd"},
        ],
    )

    out = svc.get_kernel_events(stream="security")

    assert out["events"] == [
        {"seq": 1, "syscall": "connect"},
        {"seq": 2, "syscall": "execve", "unit": "nginx.service"},
        {"seq": 4, "syscall": "bind"},
    ]
    assert out["source"]["stream"] == "security"
    assert out["source"]["fields"] == "names, units"
    assert "traced_syscalls" not in out["source"]


def test_security_stream_names_the_units_that_watch_the_machine(tmp_path, monkeypatch):
    _security_snapshot(tmp_path, monkeypatch, [
        {"seq": 1, "syscall": "bind", "unit": "kernel-ai-crypto-exerciser.service"},
        {"seq": 2, "syscall": "accept4", "unit": "nginx.service"},
        {"seq": 3, "syscall": "clone", "unit": "kernel-ai-systemd-metrics.service"},
        {"seq": 4, "syscall": "connect"},
    ])
    out = svc.get_kernel_events(stream="security")
    assert out["roles"] == {"kernel-ai-crypto-exerciser.service": "stimulus",
                            "kernel-ai-systemd-metrics.service": "nervous"}
    assert "roles" not in svc.get_kernel_events(stream="latency")


def test_security_stream_passes_a_mutation_only_with_a_clean_ngram(tmp_path, monkeypatch):
    path = _security_snapshot(
        tmp_path,
        monkeypatch,
        [
            {"seq": 1, "syscall": "execve", "pid": 7, "novel": True, "ngram": ["connect", "clone", "execve"]},
            {"seq": 2, "syscall": "execve", "novel": True, "ngram": ["connect", "/bin/sh", "execve"]},
            {"seq": 3, "syscall": "execve", "novel": "yes", "ngram": ["bind", "clone", "execve"]},
            {"seq": 4, "syscall": "execve", "novel": True},
            {"seq": 5, "syscall": "execve", "novel": True, "ngram": ["bind"] * 9},
        ],
    )

    out = svc.get_kernel_events(stream="security")

    assert out["events"] == [
        {"seq": 1, "syscall": "execve", "novel": True, "ngram": ["connect", "clone", "execve"]},
        {"seq": 2, "syscall": "execve"},
        {"seq": 3, "syscall": "execve"},
        {"seq": 4, "syscall": "execve"},
        {"seq": 5, "syscall": "execve"},
    ]
    assert out["source"]["fields"] == "names, units"

    payload = json.loads(path.read_text())
    payload["sources"] = {"fields": "names, units, mutations"}
    path.write_text(json.dumps(payload))
    assert svc.get_kernel_events(stream="security")["source"]["fields"] == "names, units, mutations"


def test_security_stream_passes_a_mutations_kin_and_cause_only_when_clean(tmp_path, monkeypatch):
    mutation = {"syscall": "connect", "novel": True, "ngram": ["clone", "connect"]}
    _security_snapshot(
        tmp_path,
        monkeypatch,
        [
            {**mutation, "seq": 1, "seen": 0, "cause": {"kind": "none"}},
            {**mutation, "seq": 2, "seen": 78, "kin": "snap.certbot.renew.service",
             "cause": {"kind": "timer", "unit": "snap.certbot.renew.timer", "ago": 20, "pid": 4242}},
            {**mutation, "seq": 3, "seen": -1, "kin": "<b>x</b>", "cause": {"kind": "boot", "ago": 3}},
            {**mutation, "seq": 4, "seen": True, "cause": {"kind": "deploy", "unit": "a b", "ago": 10**6}},
            {"seq": 5, "syscall": "connect", "seen": 3, "kin": "nginx.service", "cause": {"kind": "none"}},
        ],
    )

    out = svc.get_kernel_events(stream="security")

    assert [{k: e[k] for k in ("seen", "kin", "cause") if k in e} for e in out["events"]] == [
        {"seen": 0, "cause": {"kind": "none"}},
        {"seen": 78, "kin": "snap.certbot.renew.service",
         "cause": {"kind": "timer", "unit": "snap.certbot.renew.timer", "ago": 20}},
        {},
        {"cause": {"kind": "deploy"}},
        {},
    ]


def test_security_stream_passes_only_a_known_refusal(tmp_path, monkeypatch):
    _security_snapshot(
        tmp_path,
        monkeypatch,
        [{"seq": i + 1, "syscall": "setresuid", "denied": denied}
         for i, denied in enumerate(("EPERM", "EACCES", "ENOSYS", "ENOENT", "<b>", -1, None))],
    )

    out = svc.get_kernel_events(stream="security")

    assert [e.get("denied") for e in out["events"]] == ["EPERM", "EACCES", "ENOSYS", None, None, None, None]


def test_security_stream_keeps_a_mutation_a_burst_pushed_past_the_limit(tmp_path, monkeypatch):
    events = [{"seq": i + 1, "syscall": "connect", "unit": "kernel-ai.service"} for i in range(300)]
    events[10] = {**events[10], "novel": True, "ngram": ["connect", "connect"]}
    _security_snapshot(tmp_path, monkeypatch, events)

    out = svc.get_kernel_events(stream="security", limit=200)["events"]

    assert len(out) == 200 and out[-1]["seq"] == 300
    assert out[0]["seq"] == 11 and out[0]["novel"] and out[1]["seq"] == 102
    assert [e["seq"] for e in out] == sorted(e["seq"] for e in out)
    assert svc.get_kernel_events(stream="security", limit=200, since_seq=50)["events"][0]["seq"] == 101


def test_security_stream_passes_only_a_small_integer_lane(tmp_path, monkeypatch):
    path = _security_snapshot(
        tmp_path,
        monkeypatch,
        [{"seq": i + 1, "syscall": "accept4", "lane": lane}
         for i, lane in enumerate([0, 999, 1000, -1, True, "3", 2.0])],
    )
    payload = json.loads(path.read_text())
    payload["sources"] = {"fields": "names, units, lanes, mutations, pids"}
    path.write_text(json.dumps(payload))

    out = svc.get_kernel_events(stream="security")

    assert [e.get("lane") for e in out["events"]] == [0, 999, None, None, None, None, None]
    assert out["source"]["fields"] == "names, units, lanes, mutations"


def test_security_stream_passes_stage8_bits_and_names_its_judge(tmp_path, monkeypatch):
    path = _security_snapshot(
        tmp_path,
        monkeypatch,
        [{"seq": i + 1, "syscall": "connect", "bits": bits}
         for i, bits in enumerate([0.0, 7.26, 40.0, 40.5, -1, True, "3", None])],
    )
    payload = json.loads(path.read_text())
    payload["sources"] = {"fields": "names, units, lanes, bits, mutations",
                          "mutations": "stage8 markov, port tokens, by unit, threshold 5"}
    path.write_text(json.dumps(payload))

    out = svc.get_kernel_events(stream="security")

    assert [e.get("bits", "-") for e in out["events"]] == [0.0, 7.3, 40.0, "-", "-", "-", "-", None]
    assert out["source"]["fields"] == "names, units, lanes, bits, mutations"
    assert out["source"]["mutations"] == "stage8 markov, port tokens, by unit, threshold 5"
    payload["sources"]["mutations"] = "<script>"
    path.write_text(json.dumps(payload))
    assert "mutations" not in svc.get_kernel_events(stream="security")["source"]


def test_security_stream_marks_the_requesters_hops_and_never_passes_a_port(tmp_path, monkeypatch):
    path = _security_snapshot(
        tmp_path,
        monkeypatch,
        [
            {"seq": 1, "syscall": "connect", "unit": "nginx.service", "hop": 51234},
            {"seq": 2, "syscall": "accept4", "unit": "kernel-ai.service", "hop": 51234},
            {"seq": 3, "syscall": "accept4", "unit": "kernel-ai.service", "hop": 51236},
            {"seq": 4, "syscall": "accept4", "hop": "51234"},
            {"seq": 5, "syscall": "accept4", "hop": True},
        ],
    )

    out = svc.get_kernel_events(stream="security", mine=[51234, 1])

    assert [e.get("mine") for e in out["events"]] == ["request", "request", None, None, None]
    assert all("hop" not in e for e in out["events"])
    assert "51234" not in json.dumps(out)
    assert all("mine" not in e for e in svc.get_kernel_events(stream="security")["events"])
    assert out["source"]["fields"] == "names, units"

    payload = json.loads(path.read_text())
    payload["sources"] = {"fields": "names, units, hops, lanes"}
    path.write_text(json.dumps(payload))
    assert svc.get_kernel_events(stream="security")["source"]["fields"] == "names, units, lanes, mine"


def test_security_stream_marks_nginxs_accept_of_the_requesters_connection(tmp_path, monkeypatch):
    _security_snapshot(
        tmp_path,
        monkeypatch,
        [
            {"seq": 1, "syscall": "accept4", "unit": "nginx.service", "client": 40000},
            {"seq": 2, "syscall": "accept4", "unit": "nginx.service", "hop": 40000},
            {"seq": 3, "syscall": "connect", "unit": "user.slice", "hop": 40000},
            {"seq": 4, "syscall": "accept4", "unit": "nginx.service", "client": 40002},
            {"seq": 5, "syscall": "connect", "unit": "nginx.service", "hop": 51234},
            {"seq": 6, "syscall": "accept4", "unit": "kernel-ai.service", "hop": 51234},
            {"seq": 7, "syscall": "accept4", "client": "40000"},
        ],
    )

    out = svc.get_kernel_events(stream="security", mine=[51234], conns=[40000])

    assert [e.get("mine") for e in out["events"]] == ["connection", "connection", None, None, "request", "request", None]
    assert all("client" not in e and "hop" not in e for e in out["events"])
    assert "40000" not in json.dumps(out)


def test_conn_seqs_name_the_requesters_accepts_and_a_first_poll_reaches_back(tmp_path, monkeypatch):
    events = [{"seq": 1, "syscall": "accept4", "unit": "nginx.service", "client": 40000}]
    events += [{"seq": n, "syscall": "connect", "unit": "nginx.service"} for n in range(2, 12)]
    events += [{"seq": 12, "syscall": "accept4", "unit": "nginx.service", "client": 40002}]
    _security_snapshot(tmp_path, monkeypatch, events)

    first = svc.get_kernel_events(stream="security", limit=3, conns=[40000])
    assert [e["seq"] for e in first["events"]] == list(range(1, 13))
    assert first["conn_seqs"] == [1]
    later = svc.get_kernel_events(stream="security", since_seq=5, limit=3, conns=[40000, 40002])
    assert [e["seq"] for e in later["events"]] == [10, 11, 12]
    assert later["conn_seqs"] == [1, 12]
    assert len(svc.get_kernel_events(stream="security", limit=3)["events"]) == 3
    assert "conn_seqs" not in svc.get_kernel_events(stream="security", conns=[40004])


def test_only_the_security_stream_takes_mine(tmp_path, monkeypatch):
    with pytest.raises(ValueError):
        svc.get_kernel_events(stream="latency", mine=[51234])
    with pytest.raises(ValueError):
        svc.get_kernel_events(stream="latency", conns=[40000])


def test_security_stream_refuses_pid_filters_and_unknown_streams(tmp_path, monkeypatch):
    _security_snapshot(tmp_path, monkeypatch, [{"seq": 1, "syscall": "bind"}])

    with pytest.raises(ValueError):
        svc.get_kernel_events(stream="security", pids=[10])
    with pytest.raises(ValueError):
        svc.get_kernel_events(stream="raw")


def _immune_store(tmp_path, monkeypatch, alerts):
    path = tmp_path / "security-immune.json"
    path.write_text(json.dumps({"ts": 1.0, "alerts": alerts}))
    monkeypatch.setattr(svc, "IMMUNE_SNAPSHOT", str(path))
    monkeypatch.setattr(svc, "_immune", {"mtime": None, "alerts": {}})
    return path


def test_alert_fragment_passes_the_names_only_filter(tmp_path, monkeypatch):
    _immune_store(tmp_path, monkeypatch, {"a-1": {
        "rule": "Web: sensitive file / dotfile probing", "t": 2000.0,
        "units": ["nginx.service", "kernel-ai.service", "bad unit!"],
        "calls": [
            [2, "accept4", 0, 0],
            [3, "connect", 0, 4096],
            [4, "Exec ve", 1, 0],
            [5, "accept4", 2, 0],
            [6, "accept4", 9, 0],
            [7, "execve", 1, 1, ["accept4", "/bin/sh", "execve"]],
            [8, "execve", 1, 1, ["accept4", "clone", "execve"]],
            [9, "accept4", 1, 0, ["a", "b"], "203.0.113.9"],
            ["10", "accept4", 1, 0],
        ],
        "at": 3,
    }})

    out = svc.get_alert_fragment("a-1")

    assert out["available"] is True
    assert out["at_seq"] == 3
    assert out["units"] == ["nginx.service", "kernel-ai.service"]
    assert out["events"] == [
        {"seq": 2, "syscall": "accept4", "unit": "nginx.service", "lane": 0},
        {"seq": 3, "syscall": "connect", "unit": "nginx.service"},
        {"seq": 5, "syscall": "accept4", "lane": 0},
        {"seq": 7, "syscall": "execve", "unit": "kernel-ai.service", "lane": 1},
        {"seq": 8, "syscall": "execve", "unit": "kernel-ai.service", "lane": 1,
         "novel": True, "ngram": ["accept4", "clone", "execve"]},
    ]
    assert "t" not in out and "rule" not in out


def test_alert_fragment_reports_an_alert_it_never_captured(tmp_path, monkeypatch):
    _immune_store(tmp_path, monkeypatch, {})

    assert svc.get_alert_fragment("b-2")["available"] is False
    assert svc.get_alert_fragment("b-2")["source"]["reason"] == "not-captured"
    with pytest.raises(ValueError):
        svc.get_alert_fragment("../security-names")


def test_fragment_sizes_follow_the_store_when_it_changes(tmp_path, monkeypatch):
    path = _immune_store(tmp_path, monkeypatch, {"a": {"units": [], "calls": [[1, "bind", 0, 0]] * 3}})

    assert svc.fragment_sizes() == {"a": 3}
    path.write_text(json.dumps({"alerts": {"a": {"calls": []}, "b": {"calls": [[1, "bind", 0, 0]] * 200}}}))
    os.utime(path, (time.time() + 5, time.time() + 5))
    assert svc.fragment_sizes() == {"a": 0, "b": 96}
    path.unlink()
    assert svc.fragment_sizes() == {}


def _tape(tmp_path, monkeypatch, minutes):
    import gzip

    monkeypatch.setattr(svc, "TAPE_DIR", str(tmp_path))
    monkeypatch.setattr(svc, "_tape", {"minutes": svc.OrderedDict()})
    for minute, rows in minutes.items():
        stamp = time.gmtime(minute * 60)
        day = tmp_path / time.strftime("%Y-%m-%d", stamp)
        day.mkdir(exist_ok=True)
        with gzip.open(day / (time.strftime("%H%M", stamp) + ".jsonl.gz"), "wt") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")


def test_tape_plays_back_a_window_in_order_across_minutes(tmp_path, monkeypatch):
    m = 29_916_000  # 2026-11-19 00:00 UTC
    _tape(tmp_path, monkeypatch, {
        m: [{"t": m * 60 + 50, "seq": 900, "syscall": "connect", "unit": "nginx.service", "lane": 1},
            {"t": m * 60 + 58, "seq": 901, "syscall": "execve", "unit": "nginx.service",
             "novel": True, "ngram": ["clone", "execve", "brk"]}],
        # the broker restarted: its own count began again
        m + 1: [{"t": m * 60 + 61, "seq": 3, "syscall": "accept4", "hop": 41000, "client": 52000}],
    })
    out = svc.get_tape(m * 60 + 55, 10)
    assert out["available"] and out["span"]["from"] == m * 60
    assert [(e["syscall"], e["t"]) for e in out["events"]] == [("execve", m * 60 + 58), ("accept4", m * 60 + 61)]
    assert out["events"][0]["novel"] and out["events"][0]["ngram"] == ["clone", "execve", "brk"]
    assert out["events"][0]["seq"] < out["events"][1]["seq"]
    # a hop or client port of whoever asked then is never played back
    assert set(out["events"][1]) == {"seq", "syscall", "t"}


def test_tape_thins_a_busy_window_and_keeps_every_mutation(tmp_path, monkeypatch):
    m = 29_916_000
    rows = [{"t": m * 60 + i * 0.01, "seq": i, "syscall": "accept4", "unit": "nginx.service"} for i in range(1000)]
    rows[777] = {**rows[777], "syscall": "execve", "novel": True, "ngram": ["clone", "execve", "brk"]}
    _tape(tmp_path, monkeypatch, {m: rows})
    out = svc.get_tape(m * 60, 30, limit=50)
    assert out["sampled"] and out["calls"] == 1000 and len(out["events"]) == 50
    assert [e["syscall"] for e in out["events"] if e.get("novel")] == ["execve"]
    times = [e["t"] for e in out["events"]]
    assert times == sorted(times) and times[-1] - times[0] > 9


def test_tape_is_honest_when_absent_and_bounds_the_window(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "TAPE_DIR", str(tmp_path / "none"))
    monkeypatch.setattr(svc, "_tape", {"minutes": svc.OrderedDict()})
    assert svc.get_tape(1795082400, 10)["source"]["reason"] == "no-tape"
    with pytest.raises(ValueError):
        svc.get_tape(1795082400, 600)
    with pytest.raises(ValueError):
        svc.get_tape("yesterday", 10)
