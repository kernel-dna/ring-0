"""Process rows of /api/scheduler-pelt: activity is read per thread."""

import pytest

from kernel_ai.services import scheduler_pelt
from kernel_ai.webapp import create_app


def _sd(exec_start, util=0, vol=0, invol=0):
    return {
        "se.exec_start": str(exec_start),
        "se.avg.util_avg": str(util),
        "nr_voluntary_switches": str(vol),
        "nr_involuntary_switches": str(invol),
        "prio": "120",
    }


NOW_MS = 1_000_000.0


@pytest.fixture
def fake_proc(monkeypatch):
    procs = {
        # A leader that only waits, weeks stale, and a worker that just ran.
        100: [(100, _sd(NOW_MS - 1_450_000_000, util=723, vol=5, invol=1)),
              (101, _sd(NOW_MS - 10, util=210, vol=40, invol=9))],
        200: [(200, _sd(NOW_MS - 30_000, util=500, vol=3, invol=0))],
        300: [(300, _sd(NOW_MS - 61_000, util=900))],
        400: [(400, _sd(NOW_MS, util=990))],
        500: [(500, {**_sd(NOW_MS - 5, util=512), "policy": "2"})],
    }
    monkeypatch.setattr(scheduler_pelt, "_scan_threads", lambda: list(procs.items()))
    monkeypatch.setattr(scheduler_pelt, "_read_cpu_ms", lambda pid: pid * 10.0)
    monkeypatch.setattr(scheduler_pelt, "_read_comm", lambda pid: f"proc{pid}")
    monkeypatch.setattr(scheduler_pelt, "_thread_state", lambda pid, tid: "R" if tid == 101 else "S")
    monkeypatch.setattr(scheduler_pelt, "_read_sched_debug_snapshot",
                        lambda: {"available": True, "tasks": {"101": {"eligible": True, "vlag_ms": 0.5}}})
    monkeypatch.setattr(scheduler_pelt, "_read_schedstat", lambda pid: (0, 0, 0))
    monkeypatch.setattr(scheduler_pelt, "_read_state", lambda pid: "S")
    monkeypatch.setattr(scheduler_pelt.os, "getpid", lambda: 400)
    return procs


def test_a_process_is_as_recent_as_its_freshest_thread(fake_proc):
    data = scheduler_pelt.collect_scheduler_pelt()
    rows = {p["pid"]: p for p in data["procs"]}

    assert rows[100]["last_ran_s"] == 0.01
    assert rows[100]["util_avg"] == 210
    assert rows[100]["nr_voluntary"] == 45 and rows[100]["nr_involuntary"] == 10
    assert rows[100]["threads"] == 2 and rows[100]["runnable"] is True
    assert rows[100]["cpu_ms"] == 1000


def test_processes_idle_for_the_whole_window_are_left_out(fake_proc):
    pids = [p["pid"] for p in scheduler_pelt.collect_scheduler_pelt()["procs"]]

    assert 300 not in pids
    assert pids[0] == 400
    assert scheduler_pelt.collect_scheduler_pelt()["recent_count"] == 4


def test_neither_the_reader_nor_a_real_time_task_is_picked_by_default(fake_proc):
    data = scheduler_pelt.collect_scheduler_pelt()
    rows = {p["pid"]: p for p in data["procs"]}

    assert rows[400].get("self") is True
    assert rows[500].get("rt") is True and "rt" not in rows[100]
    assert [t["pid"] for t in data["tasks"]] == [100]


def test_requested_tasks_come_from_the_freshest_thread(fake_proc):
    data = scheduler_pelt.collect_scheduler_pelt(pids=[200, 100, 100, 300])
    tasks = {t["pid"]: t for t in data["tasks"]}

    assert list(tasks) == [200, 100]
    assert tasks[100]["tid"] == 101 and tasks[100]["comm"] == "proc100"
    assert tasks[100]["eligible"] is True and tasks[100]["vlag_ms"] == 0.5
    assert tasks[200]["last_ran_s"] == 30.0


@pytest.fixture
def client():
    return create_app().test_client()


def test_route_passes_the_requested_pids(client, monkeypatch):
    asked = []
    monkeypatch.setattr(scheduler_pelt, "collect_scheduler_pelt",
                        lambda pids=None: asked.append(pids) or {"procs": [], "tasks": []})

    assert client.get("/api/scheduler-pelt?pids=7,9").status_code == 200
    assert client.get("/api/scheduler-pelt").status_code == 200
    assert asked == [[7, 9], []]


def test_route_rejects_bad_or_too_many_pids(client):
    assert client.get("/api/scheduler-pelt?pids=1,x").status_code == 400
    too_many = ",".join(str(i) for i in range(scheduler_pelt.TASKS_MAX + 1))
    assert client.get(f"/api/scheduler-pelt?pids={too_many}").status_code == 400
