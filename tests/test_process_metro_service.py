"""Tests for ``kernel_ai.services.process_metro``: the stations of a process's life."""

import json
import os

from kernel_ai.services import process_metro as svc


def _stat(pid, comm, state, ppid=1, flags=0, start=0):
    rest = [state, str(ppid), "0", "0", "0", "0", str(flags)] + ["0"] * 12 + [str(start), "0"]
    return f"{pid} ({comm}) " + " ".join(rest) + "\n"


def _task(proc, pid, tid, line):
    task = proc / str(pid) / "task" / str(tid)
    task.mkdir(parents=True, exist_ok=True)
    (task / "stat").write_text(line)
    if tid == pid:
        (proc / str(pid) / "stat").write_text(line)


def test_parse_stat_line_takes_comm_with_spaces_and_parens():
    line = _stat(42, "tmux: (server)", "S", ppid=7, flags=0x400040, start=1234)
    assert svc.parse_stat_line(line) == ("tmux: (server)", "S", 7, 0x400040, 1234)
    assert svc.parse_stat_line("garbage") is None


def test_proc_counters_reads_the_fork_counter_and_the_gauges():
    text = "cpu 1 2 3\nprocesses 18557141\nprocs_running 4\nprocs_blocked 0\nbtime 1\n"
    assert svc.proc_counters(text) == {"processes": 18557141, "procs_running": 4, "procs_blocked": 0}


def test_walk_tasks_counts_states_and_names_who_stands_at_each_station(tmp_path, monkeypatch):
    proc = tmp_path / "proc"
    _task(proc, 1, 1, _stat(1, "systemd", "S", ppid=0, start=10))
    _task(proc, 2, 2, _stat(2, "kthreadd", "S", ppid=0, flags=svc.PF_KTHREAD, start=10))
    _task(proc, 30, 30, _stat(30, "kworker/0:1", "I", ppid=2, flags=svc.PF_KTHREAD, start=20))
    _task(proc, 500, 500, _stat(500, "gunicorn", "S", ppid=1, start=1000))
    _task(proc, 500, 501, _stat(501, "gunicorn", "R", ppid=1, start=1000))
    _task(proc, 600, 600, _stat(600, "cron", "S", ppid=1, start=2000))
    _task(proc, 700, 700, _stat(700, "sh", "Z", ppid=600, start=9950))
    _task(proc, 800, 800, _stat(800, "dd", "D", ppid=600, start=9990))
    monkeypatch.setattr(svc, "PROC", str(proc))
    got = svc.walk_tasks(100.0, self_pid=500, self_tid=501)
    assert got["states"] == {"S": 4, "I": 1, "R": 1, "Z": 1, "D": 1}
    assert (got["processes"], got["threads"], got["kernel"], got["init_children"]) == (5, 1, 2, 2)
    assert got["running"] == [{"pid": 500, "tid": 501, "comm": "gunicorn", "self": True}]
    assert got["blocked"] == [{"pid": 800, "tid": 800, "comm": "dd"}]
    assert got["zombies"] == [{"pid": 700, "comm": "sh", "ppid": 600, "parent": "cron", "age_s": 0.5}]
    assert [row["comm"] for row in got["newborn"]] == ["dd", "sh"]


def test_wait_kinds_groups_sleeping_threads_by_the_call_they_sleep_in():
    tasks = {"1": {"name": "epoll_wait"}, "2": {"name": "futex"}, "3": {"name": "pselect6"},
             "4": {"name": "ppoll"}, "5": {"name": "wait4"}, "6": {"name": "io_getevents"}}
    got = svc.wait_kinds({"tasks": tasks})
    counts = {row["kind"]: row["count"] for row in got["kinds"]}
    assert counts["poll"] == 2 and counts["epoll"] == 1 and counts["futex"] == 1 and counts["child"] == 1
    assert got["other"] == 1 and got["total"] == 6
    assert svc.wait_kinds(None) == {"available": False}


def test_wakeup_rate_is_events_over_the_window():
    got = svc.wakeup_rate({"window_s": 0.25, "events": 172, "contexts": {"task": 37, "hardirq": 119}})
    assert got == {"available": True, "per_s": 688, "by": {"task": 37, "softirq": 0, "hardirq": 119}}
    assert svc.wakeup_rate(None) == {"available": False}
    assert svc.wakeup_rate({"window_s": 0, "events": 3}) == {"available": False}


def test_journal_counts_the_last_hour_and_keeps_the_last_journeys(monkeypatch):
    lives = [
        {"name": "ls", "pid": 9, "unit": "cron.service", "via": "vfork", "execs": 1,
         "born": 99.5, "ended": 100.0, "end": {"t": 100.0, "code": 0}},
        {"name": "worker", "pid": 8, "unit": "app.service", "via": "clone", "execs": 0,
         "born": 50.0, "ended": 90.0, "end": {"t": 90.0, "signal": 9, "by": "gunicorn", "of": "7:1"}},
        {"name": "sleep", "pid": 7, "unit": None, "via": "clone3", "execs": 1,
         "born": 10.0, "ended": 80.0, "end": {"t": 80.0, "code": 0, "on": 15, "by": "systemd", "of": "1:1"}},
        {"name": "false", "pid": 6, "unit": None, "via": None, "execs": 1,
         "born": 70.0, "ended": 70.5, "end": {"t": 70.5, "code": 1}},
    ]
    monkeypatch.setattr(svc.process_life, "ended_since", lambda since, now=None: lives)
    got = svc.journal(100.0)
    assert got["hour"] == {"ended": 4, "clone": 2, "vfork": 1, "exec": 3,
                           "code0": 2, "code": 1, "signal": 1, "asked": 1}
    first, second = got["journeys"][:2]
    assert first["lived_s"] == 0.5 and first["via"] == "vfork" and first["end"] == {"t": 100.0, "code": 0}
    assert second["end"] == {"t": 90.0, "signal": 9, "by": "gunicorn"}


def test_describe_survives_missing_snapshots(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "TASKS_SNAPSHOT", str(tmp_path / "none.json"))
    stale = tmp_path / "wakeups.json"
    stale.write_text(json.dumps({"window_s": 0.25, "events": 10}))
    os.utime(stale, (1, 1))
    monkeypatch.setattr(svc, "WAKEUPS_SNAPSHOT", str(stale))
    monkeypatch.setattr(svc.process_life, "ended_since", lambda since, now=None: [])
    got = svc.describe()
    assert got["waits"] == {"available": False} and got["wakeups"] == {"available": False}
    assert got["forks"] > 0 and got["processes"] > 0 and got["journal"]["hour"]["ended"] == 0


def test_process_metro_route_answers():
    from kernel_ai.webapp import create_app

    resp = create_app().test_client().get("/api/process-metro")
    assert resp.status_code == 200
    data = resp.get_json()
    assert {"forks", "states", "running", "zombies", "waits", "wakeups", "journal"} <= set(data)
