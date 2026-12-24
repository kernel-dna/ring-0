"""Tests for ``kernel_ai.services.clone_map``: what two tasks share, and the flags that would make it."""

import errno

import pytest

from kernel_ai.services import clone_map as svc


def _proc(tmp_path, tasks):
    """tasks: (tid, tgid, ppid, name, kernel)"""
    proc = tmp_path / "proc"
    for tid, tgid, ppid, name, kernel in tasks:
        d = proc / str(tid)
        d.mkdir(parents=True)
        (d / "status").write_text(f"Name:\t{name}\nTgid:\t{tgid}\nPPid:\t{ppid}\n")
        flags = svc.PF_KTHREAD if kernel else 0
        (d / "stat").write_text(f"{tid} ({name}) S {ppid} 0 0 0 0 {flags} 0 0 0 0\n")
        (d / "task").mkdir()
        for t, g, *_ in tasks:
            if g == tid:
                (d / "task" / str(t)).mkdir()
        kids = [str(t) for t, g, p, *_ in tasks if p == tid and t == g]
        if tid == tgid:
            (d / "task" / str(tid) / "children").write_text(" ".join(kids) + (" " if kids else ""))
    return proc


def _kcmp(same):
    """A kcmp that reports ``same`` as {(a, b): kinds}, and denies pairs with PID 1 in them."""
    def fn(a, b, kind):
        if 1 in (a, b):
            return -errno.EPERM
        return 0 if kind in same.get((a, b), ()) else 2
    return fn


def _ns(table):
    def fn(tid, name):
        if tid == 1:
            return svc.DENIED
        return f"{name}:[{table.get((tid, name), 1)}]"
    return fn


TASKS = [
    (1, 1, 0, "systemd", False),
    (2, 2, 0, "kthreadd", True),
    (3, 3, 2, "rcu_gp", True),
    (500, 500, 1, "gunicorn", False),
    (600, 600, 500, "gunicorn", False),
    (601, 600, 500, "gunicorn", False),
    (602, 600, 500, "gunicorn", False),
    (650, 650, 500, "gunicorn", False),
    (700, 700, 600, "sandbox", False),
]


def test_verdict_reads_kcmp_answers():
    assert svc.verdict(0) == "same"
    assert svc.verdict(1) == "own" and svc.verdict(2) == "own"
    assert svc.verdict(-errno.EPERM) == "denied"
    assert svc.verdict(-errno.ESRCH) == "gone"
    assert svc.verdict(None) == "unknown" and svc.verdict(-errno.ENOSYS) == "unknown"


def test_a_thread_shares_everything_and_reads_as_pthread_create(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "PROC", str(_proc(tmp_path, TASKS)))
    got = svc.compare(600, 601, _kcmp({(600, 601): ("mm", "files", "fs", "sighand")}), _ns({}))
    assert got["objects"] == {"mm": "same", "files": "same", "fs": "same", "sighand": "same",
                              "signal": "same", "ns": "same"}
    assert got["flags"] == ["VM", "FS", "FILES", "SIGHAND", "THREAD"]
    assert (got["a"]["pid"], got["b"]["tid"], got["b"]["pid"]) == (600, 601, 600)


def test_a_forked_child_owns_its_objects_and_new_namespaces_become_flags(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "PROC", str(_proc(tmp_path, TASKS)))
    got = svc.compare(600, 700, _kcmp({}), _ns({(700, "mnt"): 2, (700, "pid"): 3, (700, "uts"): 4}))
    assert {k: v for k, v in got["objects"].items() if k != "ns"} == {
        "mm": "own", "files": "own", "fs": "own", "sighand": "own", "signal": "own"}
    assert got["objects"]["ns"] == "own" and got["ns_own"] == ["mnt", "pid", "uts"]
    # uts has no toggle on the page; mnt and pid do
    assert got["flags"] == ["NEWNS", "NEWPID"]


def test_another_users_task_is_denied_and_infers_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "PROC", str(_proc(tmp_path, TASKS)))
    got = svc.compare(1, 500, _kcmp({}), _ns({}))
    assert got["objects"]["mm"] == "denied" and got["objects"]["ns"] == "denied"
    assert got["flags"] is None and got["ns_own"] is None


def test_kernel_threads_have_no_mm_to_compare(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "PROC", str(_proc(tmp_path, TASKS)))
    got = svc.compare(2, 3, _kcmp({(2, 3): ("files", "fs")}), _ns({}))
    assert got["objects"]["mm"] == "null"
    # kthreadd starts its children with CLONE_FS | CLONE_FILES
    assert got["flags"] == ["FS", "FILES"]
    assert svc.compare(2, 4242, _kcmp({}), _ns({})) is None


def test_pairs_are_this_service_then_the_task_asked_for(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "PROC", str(_proc(tmp_path, TASKS)))
    monkeypatch.setattr(svc.os, "getppid", lambda: 500)
    monkeypatch.setattr(svc, "kcmp", _kcmp({(600, 601): ("mm", "files", "fs", "sighand")}))
    monkeypatch.setattr(svc, "_ns", _ns({}))

    roles = lambda got: [(p["role"], p["a"] and p["a"]["tid"], p["b"]["tid"]) for p in got]
    # the master's first worker and its first thread, whichever worker answers
    monkeypatch.setattr(svc.os, "getpid", lambda: 650)
    assert roles(svc.pairs()) == [("parent", 500, 600), ("thread", 600, 601)]
    monkeypatch.setattr(svc.os, "getpid", lambda: 600)
    assert roles(svc.pairs()) == [("parent", 500, 600), ("thread", 600, 601)]
    # a process against its parent; this service's own worker is not repeated
    assert roles(svc.pairs(pid=700)) == [("parent", 500, 600), ("thread", 600, 601), ("open", 600, 700)]
    assert roles(svc.pairs(pid=600)) == [("parent", 500, 600), ("thread", 600, 601)]
    # a thread against its group leader
    assert roles(svc.pairs(pid=600, tid=601))[-1] == ("thread", 600, 601)
    # PID 1's parent is init_task, which no task id names
    last = svc.pairs(pid=1)[-1]
    assert (last["role"], last["a"], last["b"]["tid"]) == ("open", None, 1)
    with pytest.raises(ProcessLookupError):
        svc.pairs(pid=4242)


def test_sample_reads_the_handler_masks_and_thread_count(tmp_path, monkeypatch):
    proc = _proc(tmp_path, TASKS)
    (proc / "600" / "status").write_text(
        "Name:\tgunicorn\nTgid:\t600\nPPid:\t500\nThreads:\t5\n"
        "SigIgn:\t0000000001001000\nSigCgt:\t0000000180004a03\n")
    monkeypatch.setattr(svc, "PROC", str(proc))
    assert svc.sample(600) == {"comm": "gunicorn", "threads": 5,
                               "caught": "0000000180004a03", "ignored": "0000000001001000"}
    # an older status without the field still gives a sample
    assert svc.sample(700)["threads"] is None
    assert svc.sample(4242) is None
