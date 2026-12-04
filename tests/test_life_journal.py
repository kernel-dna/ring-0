"""Process Life Trace: the broker's journal of process lives."""

import importlib.util
import json
import socket
import time
from pathlib import Path

import pytest


PATH = Path(__file__).parents[1] / "deploy" / "ebpf" / "life_journal.py"
SPEC = importlib.util.spec_from_file_location("life_journal", PATH)
journal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(journal)

BROKER_PATH = Path(__file__).parents[1] / "deploy" / "ebpf" / "sensor_broker.py"
BROKER_SPEC = importlib.util.spec_from_file_location("sensor_broker_lives", BROKER_PATH)
broker = importlib.util.module_from_spec(BROKER_SPEC)
BROKER_SPEC.loader.exec_module(broker)

BOOT = 1_764_500_000.0
NOW = 1_764_504_000
MONO = 4000
OFFSET = NOW - MONO


def _ns(seconds):
    return int((MONO + seconds) * 1e9)


def _lives(directory, proc, **kwargs):
    return journal.Lives(directory, boot=BOOT, proc=proc, offset=OFFSET, **kwargs)


def _proc(tmp_path, running=()):
    proc = tmp_path / "proc"
    proc.mkdir(exist_ok=True)
    (proc / "stat").write_text(f"cpu  1 2 3\nbtime {int(BOOT)}\n")
    for pid, start, comm in running:
        (proc / str(pid)).mkdir(exist_ok=True)
        rest = ["S", "1"] + ["0"] * 17 + [str(start), "0"]
        (proc / str(pid) / "stat").write_text(f"{pid} ({comm}) " + " ".join(rest) + "\n")
    return str(proc)


def _gone(proc, pid):
    (Path(proc) / str(pid) / "stat").unlink()


def _born(pid, start, at, *, ppid=1, parent_start=2, comm="nginx", uid=0, call=None):
    born = {"schema": "kernel.life/v1", "seq": 1, "kind": "fork", "monotonic_ns": _ns(at), "pid": pid,
            "ppid": ppid, "uid": uid, "cgroup_id": 7, "comm": comm, "start_ticks": start,
            "parent_start_ticks": parent_start}
    if call:
        born["call"] = call
    return born


def _died(pid, start, at, **status):
    return {"schema": "kernel.life/v1", "seq": 2, "kind": "exit", "monotonic_ns": _ns(at), "pid": pid,
            "ppid": 1, "uid": 33, "cgroup_id": 7, "comm": "nginx", "start_ticks": start,
            "exit": status or {"code": 0}}


def _call(pid, name, at, ret=0, *, path=None, sockaddr=None, args=None, uid=0, comm="nginx"):
    span = {"nr": 0, "name": name, "args": args or [0] * 6, "return": ret, "duration_us": 1}
    if path is not None:
        span["path"] = path
    if sockaddr is not None:
        span["sockaddr"] = sockaddr
    payload = {"schema": "kernel.event/v1", "kind": "syscall_span", "end_monotonic_ns": _ns(at), "pid": pid,
               "uid": uid, "comm": comm, "cgroup_id": 7, "syscall": span}
    return payload, {"syscall": name, "unit": "nginx.service", "lane": 4}


def _see(lives, pid, name, at, ret=0, extra=None, **span):
    payload, event = _call(pid, name, at, ret, **span)
    event.update(extra or {})
    lives.observe(payload, event, now=NOW + at + 0.5)


def _lines(directory):
    return [json.loads(line) for file in sorted(Path(directory).rglob("*.jsonl"))
            for line in file.read_text().splitlines()]


def _signalled(pid, start, at, number, *, code=0, sender=(1, 0, "systemd"), kernel=False, comm="sleep", call=None):
    told = {"number": number, "code": code}
    if kernel:
        told["kernel"] = True
    elif sender:
        told["from"] = {"pid": sender[0], "start_ticks": sender[1], "comm": sender[2]}
        if call:
            told["call"] = call
    return {"schema": "kernel.life/v1", "seq": 3, "kind": "signal", "monotonic_ns": _ns(at), "pid": pid,
            "ppid": 1, "uid": 0, "cgroup_id": 7, "comm": comm, "start_ticks": start, "signal": told}


def _credited(pid, start, at, before, after, call=None, comm="(sleep)"):
    def ids(uid, gid, caps):
        return {"uid": uid, "euid": uid, "gid": gid, "egid": gid, "caps": caps}
    told = {"before": ids(*before), "after": ids(*after)}
    if call:
        told["call"] = call
    return {"schema": "kernel.life/v1", "seq": 4, "kind": "creds", "monotonic_ns": _ns(at), "pid": pid,
            "ppid": 1, "uid": before[0], "cgroup_id": 7, "comm": comm, "start_ticks": start, "creds": told}


def test_a_signal_names_its_sender_and_the_death_it_brought(tmp_path):
    proc = _proc(tmp_path, running=[(1, 0, "systemd"), (901, 51, "nginx"), (905, 55, "cron")])
    directory = str(tmp_path / "lives")
    lives = _lives(directory, proc)
    now = NOW
    _see(lives, 1, "accept4", 0, sockaddr={"family": "unix"}, comm="systemd")
    for pid in (900, 901, 902, 903, 904):
        lives.life(_born(pid, pid - 850, 0, comm="sleep"), "trace.service", now=now)
    # stopped: killed by the signal it was sent, twice told once
    for at in (1, 1.5):
        assert lives.life(_signalled(900, 50, at, 15), "trace.service", now=now + at)
    lives.life(_died(900, 50, 2, signal=15), "trace.service", now=now + 2)
    assert lives.open["900:50"].end == {"t": now + 2, "signal": 15, "by": "systemd", "of": "1:0"}
    assert lives.open["900:50"].counts["signal:15:systemd"] == 2
    assert [m for m in lives.open["900:50"].record()["marks"] if m["k"] == "signal"] == [
        {"t": now + 1, "k": "signal", "sig": 15, "by": "systemd", "of": "1:0"}]
    assert lives.open["1:0"].record()["marks"][-1] == {"t": now + 1, "k": "sent", "sig": 15, "name": "sleep",
                                                       "to": "900:50"}
    # asked to stop, it wound itself down, across a broker restart
    lives.life(_signalled(901, 51, 3, 15), "trace.service", now=now + 3)
    lives.save()
    lives = _lives(directory, proc)
    assert lives.load() >= 1
    lives.life(_died(901, 51, 5, code=0), "trace.service", now=now + 5)
    assert lives.open["901:51"].end == {"t": now + 5, "code": 0, "on": 15, "by": "systemd", "of": "1:0"}
    # an exit long after the signal is its own
    lives.life(_born(902, 52, 0, comm="sleep"), "trace.service", now=now)
    lives.life(_signalled(902, 52, 1, 15), "trace.service", now=now + 1)
    late = 1 + journal.STOP_WINDOW_S + 1
    lives.life(_died(902, 52, late, code=0), "trace.service", now=now + late)
    assert lives.open["902:52"].end == {"t": now + late, "code": 0}
    # a fault is the kernel's, an abort its own
    lives.life(_born(903, 53, 0, comm="sleep"), "trace.service", now=now)
    lives.life(_signalled(903, 53, 1, 11, code=1, kernel=True), "trace.service", now=now + 1)
    lives.life(_died(903, 53, 1, signal=11, core=True), "trace.service", now=now + 1)
    assert lives.open["903:53"].end == {"t": now + 1, "signal": 11, "core": True, "by": "kernel"}
    lives.life(_born(904, 54, 0, comm="sleep"), "trace.service", now=now)
    lives.life(_signalled(904, 54, 1, 6, code=-6, sender=(904, 54, "sleep")), "trace.service", now=now + 1)
    lives.life(_died(904, 54, 1, signal=6), "trace.service", now=now + 1)
    assert lives.open["904:54"].end == {"t": now + 1, "signal": 6, "by": "self"}
    # one running before the journal opens on its signal; one gone does not
    assert lives.life(_signalled(905, 55, 6, 1, comm="cron"), "cron.service", now=now + 6)
    assert lives.open["905:55"].born == BOOT + 0.55 and lives.open["905:55"].unit == "cron.service"
    assert not lives.life(_signalled(906, 56, 6, 15), "cron.service", now=now + 6)
    assert "906:56" not in lives.open


def test_a_birth_a_signal_and_an_exec_keep_the_call_they_came_by(tmp_path):
    proc = _proc(tmp_path, running=[(1, 0, "systemd"), (910, 60, "sleep")])
    directory = str(tmp_path / "lives")
    lives = _lives(directory, proc)
    now = NOW
    _see(lives, 1, "accept4", 0, sockaddr={"family": "unix"}, comm="systemd")
    lives.life(_born(910, 60, 1, ppid=1, parent_start=0, comm="sleep", call="clone3"), "trace.service", now=now + 1)
    assert lives.open["910:60"].via == "clone3"
    assert [m for m in lives.open["1:0"].record()["marks"] if m["k"] == "fork"] == [
        {"t": now + 1, "k": "fork", "child": "910:60", "via": "clone3"}]
    _see(lives, 910, "execveat", 2, path="/usr/bin/sleep", comm="sleep")
    assert lives.open["910:60"].record()["marks"][-1] == {"t": now + 2, "k": "exec", "name": "sleep", "via": "execveat"}
    # the sender's call names both ends; one that pidfd_send_signal sent is not a kill
    lives.life(_signalled(910, 60, 3, 15, call="pidfd_send_signal"), "trace.service", now=now + 3)
    assert lives.open["910:60"].record()["marks"][-1]["via"] == "pidfd_send_signal"
    assert lives.open["1:0"].record()["marks"][-1] == {"t": now + 3, "k": "sent", "sig": 15, "name": "sleep",
                                                       "to": "910:60", "via": "pidfd_send_signal"}
    # across a broker restart
    lives.save()
    lives = _lives(directory, proc)
    assert lives.load() >= 1
    assert lives.open["910:60"].via == "clone3"
    lives.life(_died(910, 60, 4, signal=15), "trace.service", now=now + 4)
    lives.tick(now + 4 + journal.EXIT_GRACE_S + 1)
    assert [life["via"] for life in _lines(directory) if life["key"] == "910:60"] == ["clone3"]


def test_a_change_of_credentials_marks_whom_it_became_and_what_capabilities_it_gained_or_lost(tmp_path):
    full = (1 << 41) - 1
    lives = _lives(None, _proc(tmp_path))
    now = NOW
    lives.life(_born(950, 60, 0, comm="(ping)"), "trace.service", now=now)
    lives.life(_credited(950, 60, 1, (0, 0, full), (0, 65534, full), "setresgid"), "trace.service", now=now + 1)
    # systemd's back and forth before User=, as both streams tell it, is one change
    for at, (was, to) in ((1.0002, (0, 65534)), (1.0004, (65534, 0)), (1.0006, (0, 65534))):
        _see(lives, 950, "setresuid", at, args=[0xFFFFFFFF, to, 0xFFFFFFFF, 0, 0, 0])
        lives.life(_credited(950, 60, at, (was, 65534, full), (to, 65534, full), "setresuid"),
                   "trace.service", now=now + at)
    lives.life(_credited(950, 60, 1.0008, (65534, 65534, full), (65534, 65534, 0), "setresuid"),
               "trace.service", now=now + 1.0008)
    # ping's file capability at exec, a moment later yet a change of its own
    lives.life(_credited(950, 60, 1.002, (65534, 65534, 0), (65534, 65534, 1 << 13), "execve", comm="ping"),
               "trace.service", now=now + 1.002)
    # an execve of a set-uid binary, which no set*id call shows
    lives.life(_credited(950, 60, 6, (65534, 65534, 1 << 13), (0, 65534, full), "execve", comm="sudo"),
               "trace.service", now=now + 6)
    life = lives.open["950:60"]
    marks = life.record()["marks"]
    assert [(m["k"], m.get("to"), m.get("via"), m.get("n")) for m in marks] == [
        ("gid", 65534, "setresgid", None), ("uid", 65534, "setresuid", 3), ("caps", None, "setresuid", None),
        ("caps", None, "execve", None), ("uid", 0, "execve", None), ("caps", None, "execve", None),
    ]
    assert marks[1]["t"] == now + 1.0  # where it began
    assert marks[2] == {"t": now + 1.001, "k": "caps", "lost": ["chown", "dac_override", "dac_read_search", "fowner",
                                                               "fsetid", "kill"], "n_lost": 41, "held": 0,
                        "via": "setresuid"}
    assert marks[3] == {"t": now + 1.002, "k": "caps", "gained": ["net_raw"], "n_gained": 1, "held": 1,
                        "via": "execve"}
    assert marks[5]["n_gained"] == 40 and marks[5]["held"] == 41 and "lost" not in marks[5]
    assert life.uid_now == 0 and life.gid_now == 65534 and life.uid == 0

    # a change undone within the moment says so: where it ended, and in how many steps
    lives.life(_credited(950, 60, 7, (0, 65534, full), (1000, 65534, full), "setresuid"), "trace.service", now=now + 7)
    lives.life(_credited(950, 60, 7.05, (1000, 65534, full), (0, 65534, full), "setresuid"), "trace.service",
               now=now + 7.05)
    assert life.record()["marks"][-1] == {"t": now + 7, "k": "uid", "to": 0, "via": "setresuid", "n": 2}


def test_a_life_from_birth_to_death_keeps_what_it_became_and_whom_it_reached(tmp_path):
    proc = _proc(tmp_path)
    lives = _lives(str(tmp_path / "lives"), proc)
    now = NOW
    assert lives.life(_born(4242, 900, 0), "nginx.service", now=now)
    _see(lives, 4242, "execve", 1, path="/usr/sbin/nginx")
    _see(lives, 4242, "bind", 2, sockaddr={"family": "inet", "addr": "0.0.0.0", "port": 80})
    _see(lives, 4242, "listen", 2)
    _see(lives, 4242, "setresuid", 3, args=[0xFFFFFFFF, 33, 0xFFFFFFFF, 0, 0, 0])
    _see(lives, 4242, "setresuid", 3, args=[0xFFFFFFFF, 33, 0xFFFFFFFF, 0, 0, 0])
    for at in (4, 5, 6):
        _see(lives, 4242, "accept4", at, sockaddr={"family": "inet", "port": 40000 + at})
    _see(lives, 4242, "connect", 7, -115, sockaddr={"family": "inet", "addr": "127.0.0.1", "port": 8000})
    _see(lives, 4242, "connect", 8, sockaddr={"family": "inet", "addr": "169.254.169.254", "port": 80})
    _see(lives, 4242, "ptrace", 9)
    _see(lives, 4242, "ptrace", 9)
    _see(lives, 4242, "setuid", 10, -1, extra={"denied": "EPERM"}, args=[0, 0, 0, 0, 0, 0])
    _see(lives, 4242, "connect", 11, extra={"novel": True, "bits": 9.4, "ngram": ["accept4", "connect"],
                                             "cause": {"kind": "none"}},
         sockaddr={"family": "inet", "addr": "93.184.216.34", "port": 443})
    assert lives.life(_died(4242, 900, 12, code=1), "nginx.service", now=now + 12)

    lives.tick(now + 12 + journal.EXIT_GRACE_S + 0.1)
    [life] = _lines(tmp_path / "lives")
    assert life["key"] == "4242:900" and life["parent"] == "1:2" and life["born_seen"] is True
    assert life["exe"] == "nginx" and life["unit"] == "nginx.service" and life["lane"] == 4
    assert [(m["k"], m.get("to", m.get("name"))) for m in life["marks"]] == [
        ("exec", "nginx"), ("listen", "outside"), ("uid", 33), ("accept", "outside"),
        ("reach", "loopback"), ("reach", "near"), ("call", "ptrace"), ("denied", "setuid"),
        ("reach", "outside"), ("mutation", "connect"),
    ]
    assert life["marks"][-1] == {"t": now + 11, "k": "mutation", "name": "connect", "bits": 9.4,
                                 "ngram": ["accept4", "connect"], "cause": "none"}
    assert life["counts"]["accept:outside"] == 3 and life["counts"]["call:ptrace"] == 2
    assert life["end"] == {"t": now + 12, "code": 1}
    text = json.dumps(life)
    assert "/usr/sbin" not in text and "169.254" not in text and "40004" not in text and "93.184" not in text and "443" not in text


def test_calls_of_a_process_that_died_before_its_birth_was_read_wait_for_it(tmp_path):
    proc = _proc(tmp_path)
    lives = _lives(str(tmp_path / "lives"), proc)
    now = NOW
    _see(lives, 77, "execve", 1, path="/usr/bin/true")
    assert 77 in lives.orphans and not lives.open
    lives.life(_born(77, 500, 0, comm="sh"), "cron.service", now=now + 1)
    lives.life(_died(77, 500, 1), "cron.service", now=now + 1)
    _see(lives, 77, "unlinkat", 1)
    lives.tick(now + 1 + journal.EXIT_GRACE_S + 0.1)
    [life] = _lines(tmp_path / "lives")
    assert life["exe"] == "true" and [m["k"] for m in life["marks"]] == ["exec", "unlink"]

    _see(lives, 78, "execve", 2, path="/usr/bin/false")
    lives.tick(now + 2 + journal.EXIT_GRACE_S + 1)
    assert not lives.orphans


def test_the_apparatus_and_admin_sessions_fold_into_one_life_a_unit(tmp_path):
    lives = _lives(str(tmp_path / "lives"), _proc(tmp_path))
    now = NOW
    for pid, unit in ((10, "kernel-ai-systemd-metrics.service"), (11, "kernel-ai-systemd-metrics.service"),
                      (12, "user.slice"), (13, "kernel-ai-crypto-exerciser.service"), (14, "cron.service")):
        lives.life(_born(pid, 100 + pid, 0), unit, now=now)
    lives.life(_died(10, 110, 1, code=0), "kernel-ai-systemd-metrics.service", now=now)
    lives.life(_died(11, 111, 1, signal=9, oom=True), "kernel-ai-systemd-metrics.service", now=now)
    lives.life(_died(12, 112, 1), "user.slice", now=now)
    snap = lives.snapshot(now)
    assert sorted(life["key"] for life in snap["lives"]) == ["13:113", "14:114"]
    lives.tick(now + journal.EXIT_GRACE_S + 0.1)
    assert _lines(tmp_path / "lives") == []
    assert lives.snapshot(now)["folded"] == {
        "kernel-ai-systemd-metrics.service": {"code 0": 1, "signal 9": 1},
        "user.slice": {"code 0": 1},
    }


def test_a_process_running_before_the_journal_is_named_from_proc(tmp_path):
    proc = _proc(tmp_path, running=[(1, 0, "systemd"), (500, 12_345, "my (odd) comm")])
    lives = _lives(str(tmp_path / "lives"), proc)
    now = NOW
    _see(lives, 500, "accept4", 1, sockaddr={"family": "unix"})
    [life] = [life for life in lives.snapshot(now)["lives"] if life["pid"] == 500]
    assert life["key"] == "500:12345" and life["born"] == BOOT + 123.45 and life["born_seen"] is False
    assert life["parent"] == "1:0" and life["ppid"] == 1
    assert life["seen_from"] == now + 1 and life["marks"][0]["to"] == "unix"
    # its death names it the same way; a second thread's report of the same death is dropped
    assert lives.life(_died(500, 12_345, 5, signal=15), "nginx.service", now=now + 5)
    assert not lives.life(_died(500, 12_345, 5, signal=15), "nginx.service", now=now + 5)
    assert lives.open["500:12345"].end == {"t": now + 5, "signal": 15}


def test_a_life_longer_than_its_marks_keeps_the_first_and_the_latest_and_says_how_many_went(tmp_path):
    lives = _lives(str(tmp_path / "lives"), _proc(tmp_path))
    now = NOW
    lives.life(_born(900, 50, 0), "nginx.service", now=now)
    over = journal.MARKS_HEAD + journal.MARKS_TAIL + 5
    for i in range(over):
        _see(lives, 900, "execve", 1 + i, path=f"/bin/step{i}")
    marks = lives.open["900:50"].record()["marks"]
    gap = marks[journal.MARKS_HEAD]
    assert gap == {"t": marks[journal.MARKS_HEAD + 1]["t"], "k": "gap", "n": 5}
    assert [m["name"] for m in marks if m["k"] == "exec"][-1] == f"step{over - 1}"
    lives.save()
    again = _lives(str(tmp_path / "lives"), _proc(tmp_path, running=[(900, 50, "nginx")]))
    assert again.load() == 1 and again.open["900:50"].record()["marks"] == marks


def test_a_death_the_stream_missed_is_found_by_asking_proc(tmp_path):
    proc = _proc(tmp_path, running=[(600, 42, "sshd")])
    lives = _lives(str(tmp_path / "lives"), proc)
    now = NOW
    _see(lives, 600, "accept4", 1, sockaddr={"family": "inet", "port": 5})
    lives.tick(now)
    assert "600:42" in lives.open
    _gone(proc, 600)
    lives.tick(now + journal.CHECK_S + 1)
    lives.tick(now + journal.CHECK_S + 2)
    [life] = _lines(tmp_path / "lives")
    assert life["end"] == {"t": now + journal.CHECK_S + 1, "unseen": True}


def test_open_lives_outlast_a_broker_restart_only_as_the_same_life(tmp_path):
    proc = _proc(tmp_path, running=[(700, 1000, "nginx"), (701, 1001, "nginx")])
    directory = str(tmp_path / "lives")
    lives = _lives(directory, proc)
    _see(lives, 700, "execve", 1, path="/usr/sbin/nginx")
    _see(lives, 701, "listen", 1)
    lives.save()
    # 701 died while no broker ran and its pid came back as another process
    _proc(tmp_path, running=[(701, 2000, "bash")])
    again = _lives(directory, proc)
    assert again.load() == 1 and list(again.open) == ["700:1000"]
    assert again.open["700:1000"].exe == "nginx" and ("exec", None) not in again.open["700:1000"].firsts
    # with no boot id, a boot begun after the file was written is another one
    assert journal.Lives(directory, boot=time.time() + 60, proc=proc).load() == 0


def test_a_birth_links_the_child_to_its_parent(tmp_path):
    # pid 1 started at 0 ticks, and its children still name it
    proc = _proc(tmp_path, running=[(1, 0, "systemd")])
    lives = _lives(None, proc)
    now = NOW
    _see(lives, 1, "accept4", 0, sockaddr={"family": "unix"})
    for pid in (30, 31):
        lives.life(_born(pid, 50 + pid, 1, ppid=1, parent_start=0), "init.scope", now=now)
    assert lives.open["30:80"].parent == "1:0"
    parent = lives.open["1:0"]
    assert parent.children == ["30:80", "31:81"] and parent.counts["fork"] == 2
    assert [m["k"] for m in parent.record()["marks"]] == ["accept", "fork"]


@pytest.mark.parametrize("address, bound, want", [
    ({"family": "inet", "addr": "127.0.0.1"}, False, "loopback"),
    ({"family": "inet6", "addr": "::ffff:127.0.0.1"}, False, "loopback"),
    ({"family": "inet", "addr": "10.0.0.5"}, False, "near"),
    ({"family": "inet", "addr": "169.254.169.254"}, False, "near"),
    ({"family": "inet", "addr": "8.8.8.8"}, False, "outside"),
    ({"family": "inet", "port": 40000}, False, "outside"),
    ({"family": "inet", "addr": "0.0.0.0"}, True, "outside"),
    ({"family": "inet", "addr": "127.0.0.1"}, True, "loopback"),
    ({"family": "unix", "path": "/run/x.sock"}, False, "unix"),
    ({"family": "netlink"}, False, "netlink"),
    ({"family": "unspec"}, False, None),
    (None, False, None),
])
def test_a_peer_is_a_class_never_an_address(address, bound, want):
    assert journal.peer_class(address, bound=bound) == want


def test_the_id_a_set_id_call_asks_for_is_the_effective_one():
    unset = 0xFFFFFFFF
    assert journal._target_id("setresuid", [unset, 33, unset, 0, 0, 0]) == 33
    assert journal._target_id("setreuid", [1000, unset, 0, 0, 0, 0]) == 1000
    assert journal._target_id("setuid", [0, 5, 5, 0, 0, 0]) == 0
    assert journal._target_id("setresgid", [unset, unset, unset, 0, 0, 0]) is None
    assert journal._target_id("setuid", [2**64 - 1, 0, 0]) is None


def test_names_view_tells_the_journal_the_call_with_its_unit_and_lane(tmp_path):
    proc = _proc(tmp_path, running=[(900, 77, "nginx")])
    lives = _lives(None, proc)
    payload, _ = _call(900, "execve", 1, path="/usr/sbin/nginx")
    payload["syscall"]["nr"] = 59
    event = broker.names_view(payload, path_of=lambda cgroup, pid: "/system.slice/nginx.service",
                              lanes=broker.Lanes(), lives=lives)
    assert event["unit"] == "nginx.service" and "path" not in event
    life = lives.open["900:77"]
    assert life.unit == "nginx.service" and life.lane == event["lane"] and life.exe == "nginx"


def test_the_feed_drains_the_life_socket_and_finds_it_again(tmp_path):
    path = str(tmp_path / "life.sock")
    feed = journal.Feed(path, retry_s=0.0)
    got = []
    assert feed.drain(got.append, 0.0) == 0
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.bind(path)
    server.listen(1)
    try:
        assert feed.drain(got.append, 1.0) == 0
        peer, _ = server.accept()
        peer.send(json.dumps(_born(5, 6, 0)).encode())
        peer.send(b"not json")
        time.sleep(0.05)
        assert feed.drain(got.append, 2.0) == 2 and got[0]["pid"] == 5
        peer.close()
        assert feed.drain(got.append, 3.0) == 0 and feed.sock is None
    finally:
        server.close()


def test_a_pause_the_boot_clock_did_not_count_moves_btime_only_for_what_starts_after_it(tmp_path, monkeypatch):
    proc = _proc(tmp_path, running=[(500, 1_000, "old"), (501, 9_000, "new")])
    random = Path(proc) / "sys" / "kernel" / "random"
    random.mkdir(parents=True)
    (random / "boot_id").write_text("b0\n")
    directory = str(tmp_path / "lives")
    lives = _lives(directory, proc)
    # the machine stood still an hour at boot tick 5000 while the wall clock went on
    (Path(proc) / "stat").write_text(f"cpu  1 2 3\nbtime {int(BOOT) + 3600}\n")
    monkeypatch.setattr(journal, "boottime_ticks", lambda: 5_000)
    lives.tick(NOW)
    _see(lives, 500, "accept4", 1, sockaddr={"family": "unix"})
    _see(lives, 501, "accept4", 1, sockaddr={"family": "unix"})
    assert lives.open["500:1000"].born == BOOT + 10
    assert lives.open["501:9000"].born == BOOT + 3600 + 90
    assert lives.snapshot(NOW)["boots"] == [[0, BOOT], [5_000, BOOT + 3600]]
    # a broker started after the pause takes the history on, as the same boot by its id
    lives.save()
    again = journal.Lives(directory, boot=BOOT + 3600, proc=proc, offset=OFFSET)
    assert again.load() == 2 and again.boots == lives.boots
    (random / "boot_id").write_text("b1\n")
    assert journal.Lives(directory, boot=BOOT + 3600, proc=proc, offset=OFFSET).load() == 0
