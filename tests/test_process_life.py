"""Tests for ``kernel_ai.services.process_life``: lives as the page reads them."""

import json
import os
import socket
import threading
import time
from pathlib import Path

import pytest

from kernel_ai.services import process_life as svc

BOOT = 1_764_500_000
NOW = 1_764_590_000.0


def _proc(root, running=()):
    proc = root / "proc"
    proc.mkdir(exist_ok=True)
    (proc / "stat").write_text(f"cpu 1 2 3\nbtime {BOOT}\n")
    for pid, start, comm in running:
        (proc / str(pid)).mkdir(exist_ok=True)
        rest = ["S", "1"] + ["0"] * 17 + [str(start), "0"]
        (proc / str(pid) / "stat").write_text(f"{pid} ({comm}) " + " ".join(rest) + "\n")
        (proc / str(pid) / "comm").write_text(comm + "\n")
    return proc


def _life(key, *, ended=None, unit="nginx.service", marks=(), parent=None, uid=0, exe="nginx"):
    pid = int(key.split(":")[0])
    return {"key": key, "pid": pid, "born": NOW - 600, "born_seen": True, "seen_from": NOW - 600,
            "parent": parent, "ppid": 1, "uid": uid, "comm": exe, "exe": exe, "unit": unit, "lane": 2,
            "marks": list(marks), "skipped": 0, "counts": {"mutation": 1} if marks else {},
            "children": [], "end": None if ended is None else {"t": ended, "code": 0}}


def _journal(directory, *lives):
    for record in lives:
        stamp = time.gmtime(record["end"]["t"])
        day = directory / time.strftime("%Y-%m-%d", stamp)
        day.mkdir(parents=True, exist_ok=True)
        path = day / (time.strftime("%H", stamp) + ".jsonl")
        with path.open("a") as handle:
            handle.write(json.dumps(record) + "\n")
        os.utime(path, (record["end"]["t"], record["end"]["t"]))


@pytest.fixture
def journal(tmp_path, monkeypatch):
    directory = tmp_path / "lives"
    directory.mkdir()
    snapshot = tmp_path / "process-lives.json"
    monkeypatch.setattr(svc, "LIVES_DIR", str(directory))
    monkeypatch.setattr(svc, "LIVES_SNAPSHOT", str(snapshot))
    monkeypatch.setattr(svc, "PROC", str(_proc(tmp_path)))
    svc._hours.clear()

    def write_snapshot(*lives, ts=NOW, folded=None):
        snapshot.write_text(json.dumps({"ts": ts, "started_at": NOW - 3600, "lives": list(lives),
                                        "folded": folded or {}}))

    return {"dir": directory, "root": tmp_path, "snapshot": write_snapshot}


def test_an_open_life_comes_from_the_snapshot_with_names_for_its_users_and_parent(journal):
    _proc(journal["root"], running=[(500, 1000, "nginx"), (1, 0, "systemd")])
    journal["snapshot"](_life("500:1000", parent="1:0", marks=[{"t": NOW - 500, "k": "uid", "to": 0}]))
    got = svc.life(pid=500, now=NOW)
    assert got["alive"] is True and got["journal"] == {"since": NOW - 3600, "keep_h": 48, "running": True}
    life = got["life"]
    assert life["key"] == "500:1000" and life["name"] == "nginx" and life["user"] == "root"
    assert life["marks"][0]["name"] == "root"
    assert life["parent"] == {"key": "1:0", "pid": 1, "name": "systemd", "ended": False}


def test_an_ended_life_is_found_by_its_key_and_its_pid_names_its_last(journal):
    older = _life("600:100", ended=NOW - 7200, exe="sh")
    newer = _life("600:900", ended=NOW - 60, exe="ls", unit="cron.service")
    _journal(journal["dir"], older, newer, _life("601:5", ended=NOW - 30, exe="true"))
    journal["snapshot"]()
    assert svc.life(pid=600, now=NOW)["life"]["key"] == "600:900"
    got = svc.life(key="600:100", now=NOW)
    assert got["alive"] is False and got["life"]["name"] == "sh"
    listed = svc.ended(now=NOW)
    assert [row["key"] for row in listed["lives"]] == ["601:5", "600:900", "600:100"]
    assert listed["total"] == 3 and listed["lives"][1]["end"] == {"t": NOW - 60, "code": 0}
    assert [row["key"] for row in svc.ended(unit="cron.service", now=NOW)["lives"]] == ["600:900"]
    # the picker's search reaches past the newest it lists: by name, pid or unit
    assert [row["key"] for row in svc.ended(q="SH", limit=1, now=NOW)["lives"]] == ["600:100"]
    assert [row["key"] for row in svc.ended(q="600", now=NOW)["lives"]] == ["600:900", "600:100"]
    assert [row["key"] for row in svc.ended(q="cron", now=NOW)["lives"]] == ["600:900"]


def test_ended_since_lists_the_lives_ended_after_a_moment_with_how_they_travelled(journal):
    spawned = _life("610:7", ended=NOW - 30, exe="ls")
    spawned.update(via="vfork", counts={"exec": 1})
    _journal(journal["dir"], _life("609:1", ended=NOW - 7200), _life("611:2", ended=NOW - 600), spawned)
    journal["snapshot"]()
    got = svc.ended_since(NOW - 3600, now=NOW)
    assert [row["key"] for row in got] == ["610:7", "611:2"]
    assert (got[0]["via"], got[0]["execs"], got[0]["ppid"]) == ("vfork", 1, 1)
    assert (got[1]["via"], got[1]["execs"]) == (None, 0)


def test_a_pid_that_now_runs_another_process_is_not_its_old_life(journal):
    _proc(journal["root"], running=[(600, 4000, "bash")])
    _journal(journal["dir"], _life("600:100", ended=NOW - 60))
    journal["snapshot"]()
    got = svc.life(pid=600, now=NOW)
    assert got["life"]["key"] == "600:4000" and got["life"]["quiet"] is True
    assert got["life"]["born"] == BOOT + 40 and got["life"]["comm"] == "bash" and got["alive"] is True


def test_the_index_follows_an_hour_file_as_it_grows_and_forgets_past_the_keep(journal):
    _journal(journal["dir"], _life("700:1", ended=NOW - 100))
    journal["snapshot"]()
    assert svc.ended(now=NOW)["total"] == 1
    _journal(journal["dir"], _life("701:1", ended=NOW - 90))
    assert svc.ended(now=NOW)["total"] == 2
    assert svc.ended(now=NOW + svc.KEEP_S + 3600)["total"] == 0


def test_a_stale_snapshot_says_no_broker_is_writing_it(journal):
    journal["snapshot"](ts=NOW - 120)
    assert svc.ended(now=NOW)["journal"]["running"] is False


def test_a_key_must_name_a_life_and_an_unknown_one_is_not_found(journal):
    journal["snapshot"]()
    for bad in ("nginx", "0:5", "5", "5:-1"):
        with pytest.raises(ValueError):
            svc.life(key=bad, now=NOW)
    with pytest.raises(ValueError):
        svc.life(now=NOW)
    with pytest.raises(ProcessLookupError):
        svc.life(key="999:1", now=NOW)
    with pytest.raises(ProcessLookupError):
        svc.life(pid=999, now=NOW)


def test_a_process_silent_since_the_journal_began_is_named_from_proc(journal):
    proc = _proc(journal["root"], running=[(1, 0, "systemd"), (700, 4000, "sleep"), (701, 4001, "python3")])
    (proc / "700" / "status").write_text("Name:\tsleep\nUid:\t33\t33\t33\t33\n")
    (proc / "700" / "cgroup").write_text("0::/system.slice/cron.service\n")
    (proc / "701" / "cgroup").write_text("0::/system.slice/kernel-ai-security-names.service\n")
    folding = {"prefix": "kernel-ai-", "units": ["user.slice"], "except": ["kernel-ai-crypto-exerciser.service"]}
    journal["snapshot"]()
    snapshot = json.loads((journal["root"] / "process-lives.json").read_text())
    (journal["root"] / "process-lives.json").write_text(json.dumps({**snapshot, "folding": folding}))
    life = svc.life(pid=700, now=NOW)["life"]
    assert life["quiet"] is True and life["key"] == "700:4000" and life["unit"] == "cron.service"
    assert life["uid"] == 33 and life["ppid"] == 1 and life["folded"] is False
    assert life["parent"] == {"key": "1:0", "pid": 1, "name": "systemd", "ended": False}
    # the broker's own apparatus keeps one life a unit: the page says so instead of a strand
    assert svc.life(pid=701, now=NOW)["life"]["folded"] is True


@pytest.fixture(autouse=True)
def _follow_dir(tmp_path, monkeypatch):
    """A follow is recorded: never into the machine's own FOLLOW_DIR."""
    from kernel_ai.services import life_follow

    monkeypatch.setattr(life_follow, "FOLLOW_DIR", str(tmp_path / "follow-recorded"))
    return tmp_path / "follow-recorded"


def _sensor(path, answer):
    """A follow socket that answers once and keeps what it was asked."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.bind(str(path))
    server.listen(1)
    asked = []

    def serve():
        conn, _ = server.accept()
        with conn:
            asked.append(json.loads(conn.recv(512)))
            conn.send(json.dumps(answer).encode())
        server.close()

    threading.Thread(target=serve, daemon=True).start()
    return asked


def test_a_running_life_is_followed_through_the_sensor_and_a_session_never(journal, monkeypatch):
    proc = _proc(journal["root"], running=[(700, 4000, "nginx"), (701, 4001, "bash"), (702, 4002, "python3")])
    (proc / "700" / "cgroup").write_text("0::/system.slice/nginx.service\n")
    (proc / "701" / "cgroup").write_text("0::/user.slice/user-1000.slice/session-3.scope\n")
    (proc / "702" / "cgroup").write_text("0::/system.slice/kernel-ai-security-names.service\n")
    journal["snapshot"]()
    snapshot = json.loads((journal["root"] / "process-lives.json").read_text())
    (journal["root"] / "process-lives.json").write_text(json.dumps({**snapshot, "folding": {"prefix": "kernel-ai-"}}))
    path = journal["root"] / "follow.sock"
    monkeypatch.setattr(svc, "FOLLOW_SOCKET", str(path))
    line = {"seq": 8, "t": NOW, "tid": 700, "call": "openat", "ret": -2, "err": "ENOENT", "us": 4}
    asked = _sensor(path, {"following": True, "lines": [line], "next": 8, "skipped": 2, "per_s": 1000})
    got = svc.follow("700:4000", after=5)
    assert asked == [{"pid": 700, "start_ticks": 4000, "after": 5}]
    assert got == {"following": True, "reason": None, "lines": [line], "next": 8, "skipped": 2, "per_s": 1000}
    # refused before the sensor is asked: a recycled pid, a session, the apparatus folded into one
    assert svc.follow("700:3999")["reason"] == "gone"
    assert svc.follow("701:4001")["reason"] == "private"
    assert svc.follow("702:4002")["reason"] == "folded"
    # no sensor to ask
    assert svc.follow("700:4000", after=8) == {"following": False, "lines": [], "next": 8, "reason": "sensor"}
    with pytest.raises(ValueError):
        svc.follow("nginx")


def test_a_readers_own_calls_are_marked_by_their_ports_and_no_port_goes_further(journal, monkeypatch, _follow_dir):
    import gzip

    proc = _proc(journal["root"], running=[(700, 4000, "nginx")])
    (proc / "700" / "cgroup").write_text("0::/system.slice/nginx.service\n")
    journal["snapshot"]()
    path = journal["root"] / "follow.sock"
    monkeypatch.setattr(svc, "FOLLOW_SOCKET", str(path))
    # the tape keeps its 48 h by the clock
    t = time.time()
    lines = [
        {"seq": 1, "t": t, "tid": 700, "call": "accept4", "ret": 12, "us": 9, "client": 40000},
        {"seq": 2, "t": t + 0.001, "tid": 700, "call": "connect", "ret": -115, "err": "EINPROGRESS", "us": 30, "hop": 51234},
        {"seq": 3, "t": t + 0.002, "tid": 700, "call": "connect", "ret": -115, "err": "EINPROGRESS", "us": 30, "hop": 51300},
        # a browser on this host: nginx accepts it from loopback, its peer a hop
        {"seq": 4, "t": t + 0.003, "tid": 700, "call": "accept4", "ret": 13, "us": 9, "hop": 40001},
        {"seq": 5, "t": t + 0.004, "tid": 700, "call": "accept4", "ret": 14, "us": 9, "client": 40002},
    ]
    _sensor(path, {"following": True, "lines": lines, "next": 5})
    got = svc.follow("700:4000", mine=[51234], conns=[40000, 40001])
    assert [(line.get("mine"), line.get("port")) for line in got["lines"]] == [
        ("connection", 40000), ("request", 51234), (None, None), ("connection", 40001), (None, None)]
    assert not any("hop" in line or "client" in line for line in got["lines"])
    tape = b"".join(gzip.open(p).read() for p in (_follow_dir / "tape").rglob("*.jsonl.gz"))
    assert tape.count(b'"seq"') == 5 and b"hop" not in tape and b"client" not in tape and b"mine" not in tape


def _sensor_each(path):
    """A follow socket that follows whatever it is asked, every connection, and keeps the asks."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.bind(str(path))
    server.listen(8)
    asked = []

    def serve():
        while True:
            conn, _ = server.accept()
            with conn:
                request = json.loads(conn.recv(512))
                asked.append(request)
                answer = ({"following": False, "reason": "released", "lines": []} if request.get("release")
                          else {"following": True, "lines": [], "next": 0})
                conn.send(json.dumps(answer).encode())

    threading.Thread(target=serve, daemon=True).start()
    return asked


def test_a_visitor_follows_one_process_and_one_left_is_let_go_at_once(journal, monkeypatch):
    from kernel_ai.services import life_follow

    proc = _proc(journal["root"], running=[(700, 4000, "nginx"), (703, 4003, "cron")])
    (proc / "700" / "cgroup").write_text("0::/system.slice/nginx.service\n")
    (proc / "703" / "cgroup").write_text("0::/system.slice/cron.service\n")
    journal["snapshot"]()
    follow_dir = journal["root"] / "follow"
    follow_dir.mkdir()
    monkeypatch.setattr(life_follow, "FOLLOW_DIR", str(follow_dir))
    path = journal["root"] / "follow.sock"
    monkeypatch.setattr(svc, "FOLLOW_SOCKET", str(path))
    asked = _sensor_each(path)
    a, b = life_follow.visitor("203.0.113.5"), life_follow.visitor("198.51.100.7")
    assert a != b and a == life_follow.visitor("203.0.113.5") and "203.0.113.5" not in a
    assert "203.0.113.5" not in (follow_dir / "salt").read_text()

    assert svc.follow("700:4000", visitor=a)["following"] is True
    # a second process would take a second slot: refused while the first is held
    got = svc.follow("703:4003", visitor=a)
    assert got["reason"] == "yours" and got["held"] == {"pid": 700, "in": 30} and len(asked) == 1
    assert "203.0.113.5" not in (follow_dir / "leases.json").read_text()
    # one another visitor follows already costs no slot
    assert svc.follow("703:4003", visitor=b)["following"] is True
    assert svc.follow("703:4003", visitor=a)["following"] is True
    # left by one of two, it stays followed; by the last, the sensor lets it go
    assert svc.follow("703:4003", visitor=b, release=True)["reason"] == "released"
    assert not any(r.get("release") for r in asked)
    svc.follow("703:4003", visitor=a, release=True)
    assert asked[-1] == {"pid": 703, "start_ticks": 4003, "release": True}
    assert svc.follow("700:4000", visitor=a)["following"] is True
    # this machine asking straight holds no lease
    assert svc.follow("703:4003")["following"] is True
    # a lease ends LEASE_S after its last ask
    later = time.time() + life_follow.LEASE_S + 1
    assert life_follow.lease(a, "703:4003", now=later) is None


def test_a_start_tick_is_read_in_the_btime_it_began_under(journal):
    _proc(journal["root"], running=[(800, 1_000, "old"), (801, 9_000, "new")])
    journal["snapshot"]()
    snapshot = json.loads((journal["root"] / "process-lives.json").read_text())
    boots = [[0, BOOT], [5_000, BOOT + 3600]]
    (journal["root"] / "process-lives.json").write_text(json.dumps({**snapshot, "boots": boots}))
    assert svc.life(pid=800, now=NOW)["life"]["born"] == BOOT + 10
    assert svc.life(pid=801, now=NOW)["life"]["born"] == BOOT + 3600 + 90
