"""Tests for ``kernel_ai.services.task_struct_map``: one task_struct and where it is linked."""

import os

import pytest

from kernel_ai.services import task_struct_map as svc


def _line(pid, comm, state="S", ppid=1, flags=0, start=0, utime=0, prio=20, nice=0, threads=1, cpu=0):
    rest = [state, str(ppid), "0", "0", "0", "0", str(flags), "0", "0", "0", "0", str(utime), "0",
            "0", "0", str(prio), str(nice), str(threads), "0", str(start)] + ["0"] * 16 + [str(cpu), "0", "0"]
    return f"{pid} ({comm}) " + " ".join(rest) + "\n"


def _proc(tmp_path, tasks):
    proc = tmp_path / "proc"
    for pid, tid, line in tasks:
        task = proc / str(pid) / "task" / str(tid)
        task.mkdir(parents=True, exist_ok=True)
        (task / "stat").write_text(line)
        if pid == tid:
            (proc / str(pid) / "stat").write_text(line)
    return proc


def test_parse_stat_reads_the_fields_the_view_uses():
    got = svc.parse_stat(_line(7, "my (proc)", "R", ppid=3, utime=250, prio=30, nice=10, threads=4, start=99, cpu=2))
    assert got["comm"] == "my (proc)" and got["state"] == "R" and got["ppid"] == 3
    assert (got["utime"], got["priority"], got["nice"], got["threads"], got["start"], got["cpu"]) == (250, 30, 10, 4, 99, 2)
    assert svc.parse_stat("nonsense") is None


def test_idr_path_takes_six_bits_per_level_and_marks_the_slots_in_use():
    path = svc.idr_path(2613015, [1, 2, 2613015, 2613048, 3420860])
    assert [level["shift"] for level in path] == [18, 12, 6, 0]
    assert [level["slot"] for level in path] == [9, 61, 60, 23]
    # root: pids 1 and 2 sit under slot 0, 2613015/2613048 under slot 9, 3420860 under 13
    assert path[0]["used"] == [0, 9, 13]
    # last level: the 64 ids around 2613015, of which 2613015 and 2613048 are allocated
    assert path[-1]["used"] == [23, 56]
    assert [level["shift"] for level in svc.idr_path(906, [1, 906, 70837])] == [12, 6, 0]


def test_ring_family_and_threads_follow_creation_order(tmp_path, monkeypatch):
    proc = _proc(tmp_path, [
        (1, 1, _line(1, "systemd", ppid=0, start=1)),
        (2, 2, _line(2, "kthreadd", ppid=0, flags=svc.PF_KTHREAD, start=1)),
        (500, 500, _line(500, "app", start=300)),
        (500, 520, _line(520, "app-worker", start=310)),
        (400, 400, _line(400, "cron", start=200)),
        (600, 600, _line(600, "sh", ppid=500, start=400)),
    ])
    monkeypatch.setattr(svc, "PROC", str(proc))
    procs = svc.walk()
    assert [t["tid"] for t in procs[500]["tasks"]] == [500, 520]
    ring = svc.ring(procs, 500)
    assert [m[0] for m in ring["members"]] == [0, 1, 2, 400, 500, 600] and ring["index"] == 4
    fam = svc.family(procs, 500)
    assert fam["ancestors"] == [{"pid": 1, "comm": "systemd"}, {"pid": 0, "comm": "swapper/0"}]
    assert fam["children"] == [{"pid": 600, "comm": "sh"}] and fam["siblings_total"] == 2
    assert fam["sibling_prev"] == {"pid": 400, "comm": "cron"} and fam["sibling_next"] is None
    assert svc.family(procs, 1)["sibling_next"] == {"pid": 2, "comm": "kthreadd"}


def test_run_queue_is_the_cgroups_runnable_tasks_by_deadline_and_curr_apart():
    snap = {"ts": 0, "tasks": {
        "10": {"comm": "a", "state": "S", "cgroup": "/x", "vruntime_v": 5.0, "deadline_v": 6.0, "eligible": True},
        "11": {"comm": "b", "state": "R", "cgroup": "/x", "vruntime_v": 4.0, "deadline_v": 9.0},
        "12": {"comm": "c", "state": "R", "cgroup": "/x", "vruntime_v": 7.0, "deadline_v": 8.0},
        "13": {"comm": "d", "state": "R", "cgroup": "/x", "vruntime_v": 1.0, "deadline_v": 2.0, "current": True},
        "14": {"comm": "e", "state": "R", "cgroup": "/y", "vruntime_v": 1.0, "deadline_v": 1.5},
    }}
    got = svc.run_queue(snap, 10, release=(6, 8))
    assert got["policy"] == "EEVDF" and got["key"] == "deadline" and got["state"] == "S"
    assert [row["tid"] for row in got["queued"]] == [12, 11] and got["curr"]["tid"] == 13
    # EEVDF before 6.8 still sorted its tree by vruntime
    assert [row["tid"] for row in svc.run_queue(snap, 10, release=(6, 6))["queued"]] == [11, 12]
    assert svc.run_queue(None, 10) == {"available": False}
    assert svc.run_queue(snap, 99) == {"available": True, "seen": False}


def test_wait_of_groups_threads_on_one_futex_word_and_hides_the_word():
    snap = {"tasks": {
        "20": {"name": "futex", "wchan": "futex_wait_queue", "word": "0xc000", "op": 128},
        "21": {"name": "futex", "word": "0xc000"},
        "22": {"name": "futex", "word": "0xd000"},
        "23": {"name": "epoll_wait", "fd": 4, "fd_target": "anon_inode:[eventpoll]", "watching": {"total": 3}},
    }}
    got = svc.wait_of(snap, 20, [20, 21, 22, 23])
    assert got["kind"] == "futex" and got["waiters"] == [20, 21] and "0xc000" not in str(got)
    epoll = svc.wait_of(snap, 23, [20, 21, 22, 23])
    assert (epoll["fd"], epoll["target"], epoll["watching"], epoll["waiters"]) == (4, "anon_inode:[eventpoll]", 3, [23])
    assert svc.wait_of(snap, 30, [30]) == {"available": True, "waiting": False}


def test_namespaces_say_whether_pid_1s_are_shared():
    snap = {"namespaces": [
        {"id": "mnt", "worlds": [{"pids": [1, 5], "count": 2}, {"pids": [7], "count": 1}]},
        {"id": "net", "worlds": [{"pids": [1, 5, 7], "count": 3}]},
    ]}
    assert svc.namespaces(snap, 7) == [{"type": "mnt", "count": 1, "host": False},
                                       {"type": "net", "count": 3, "host": True}]


def test_describe_shows_a_window_of_the_thread_list_around_the_open_thread(tmp_path, monkeypatch):
    rows = [(1, 1, _line(1, "systemd", ppid=0, start=1))]
    rows += [(500, tid, _line(tid, "app", start=300 + tid)) for tid in range(500, 512)]
    monkeypatch.setattr(svc, "PROC", str(_proc(tmp_path, rows)))
    monkeypatch.setattr(svc, "THREADS_MAX", 8)
    for name in ("TASKS_SNAPSHOT", "SCHED_SNAPSHOT", "FDS_SNAPSHOT", "ISOLATION_SNAPSHOT", "SLAB_SNAPSHOT"):
        monkeypatch.setattr(svc, name, str(tmp_path / "missing.json"))
    early = svc.describe(pid=500, tid=502)
    assert early["threads_from"] == 0 and [t["tid"] for t in early["threads"]] == list(range(500, 508))
    middle = svc.describe(pid=500, tid=506)
    assert middle["threads_from"] == 2 and [t["tid"] for t in middle["threads"]] == list(range(502, 510))
    late = svc.describe(pid=500, tid=509)
    assert late["threads_from"] == 4 and [t["tid"] for t in late["threads"]] == list(range(504, 512))
    assert late["threads_total"] == 12
    # a thread asked for by its own number alone opens in its process
    by_tid = svc.describe(tid=509)
    assert (by_tid["pid"], by_tid["tid"]) == (500, 509)
    with pytest.raises(ProcessLookupError):
        svc.describe(tid=999)


def test_task_struct_route_answers_and_says_when_a_process_is_gone():
    from kernel_ai.webapp import create_app

    client = create_app().test_client()
    resp = client.get("/api/task-struct?pid=1")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["pid"] == 1 and data["ring"]["members"][0][0] == 0 and data["pid_tree"]["path"]
    assert client.get("/api/task-struct?pid=999999999").status_code == 404



def test_access_masks_stat_and_wchan_when_ptrace_read_is_refused():
    refused = {"maps", "fd", "ns", "io", "stack"}
    asked = lambda path: path.split("/task/")[1].split("/", 1)[1].split("/")[0]
    probe = lambda path, kind: ("denied", "EACCES") if asked(path) in refused else ("open", None)
    got = svc.access(1, 1, probe_fn=probe, kcmp_fn=lambda a, b, kind: -1)
    assert [name for name, _, _ in got["probes"]] == [name for name, _ in svc.ACCESS]
    states = {name: (state, err) for name, state, err in got["probes"]}
    assert states["status"] == ("open", None)
    assert states["stat"][0] == "masked" and states["wchan"][0] == "masked"
    assert states["maps"] == ("denied", "EACCES") and states["kcmp"] == ("denied", "EPERM")


def test_access_of_an_own_thread_is_open_but_the_kernel_stack(tmp_path, monkeypatch):
    base = tmp_path / "proc" / "7" / "task" / "7"
    (base / "fd").mkdir(parents=True)
    (base / "ns").mkdir()
    (base / "ns" / "mnt").symlink_to("mnt:[1]")
    for name in ("status", "stat", "sched", "wchan", "maps", "io", "stack"):
        (base / name).write_text("x")
    (base / "cmdline").write_text("")
    (base / "stack").chmod(0)
    monkeypatch.setattr(svc, "PROC", str(tmp_path / "proc"))
    states = {name: state for name, state, _ in svc.access(7, 7, kcmp_fn=lambda a, b, kind: 0)["probes"]}
    assert states["stat"] == states["fd"] == states["ns"] == states["kcmp"] == "open"
    # a kernel thread's cmdline, or maps, opens with nothing in it
    assert states["cmdline"] == "empty"
    if os.geteuid() != 0:
        assert states["stack"] == "denied"
    assert svc.access(8, 8, kcmp_fn=lambda a, b, kind: -3)["probes"][0][1] == "gone"
