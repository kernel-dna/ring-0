"""Tests for ``kernel_ai.services.syscall_genome``."""

import json
import time

import pytest

from kernel_ai.services import syscall_genome as svc

GROUPS = """\
# Not showing unlisted system calls, couldn't retrieve kernel system call list: Permission denied
@default
    # System calls that are always permitted
    brk
    exit_group
@network-io
    # Network or Unix socket IO, should not be needed if not network facing
    accept4
    connect
    recvfrom
@system-service
    # General system service operations
    @default
    @network-io
    ioctl
    open
@known
    # All known syscalls declared in the kernel
    accept4
    brk
"""
NAMES = {0: "brk", 1: "exit_group", 2: "accept4", 3: "connect", 4: "recvfrom", 5: "ioctl", 6: "ptrace"}


@pytest.fixture(autouse=True)
def fresh_cache(monkeypatch, tmp_path):
    monkeypatch.setattr(svc, "_cache", {"names": dict(NAMES), "chromosomes": None,
                                        "snapshot": (None, None), "filters": {}, "genes": (None, None)})
    monkeypatch.setattr(svc, "GENES_SNAPSHOT", str(tmp_path / "no-genes.json"))


def _snapshot(tmp_path, monkeypatch, cgroups):
    path = tmp_path / "syscall-sets.json"
    path.write_text(json.dumps({"schema": "kernel.syscall-sets/v1", "since": "2026-11-23T20:00:00Z",
                                "arch": "arm64", "cgroups": cgroups}))
    monkeypatch.setattr(svc, "SETS_SNAPSHOT", str(path))
    return path


def test_chromosomes_are_own_calls_on_this_arch_largest_first():
    chromosomes = svc.build_chromosomes(svc.parse_groups(GROUPS), set(NAMES.values()))
    assert [c["id"] for c in chromosomes] == ["@network-io", "@default", "@system-service", "other"]
    service = chromosomes[2]
    # open is not on this architecture; the subgroups stay named, not merged in
    assert service["calls"] == ["ioctl"] and service["groups"] == ["@default", "@network-io"]
    assert chromosomes[-1]["calls"] == ["ptrace"]
    assert all(c["id"] != "@known" for c in chromosomes)


def test_units_fold_like_the_security_stream(tmp_path, monkeypatch):
    now = int(time.time())
    _snapshot(tmp_path, monkeypatch, [
        {"id": 1, "path": "/system.slice/nginx.service", "calls": [[2, 50, now], [0, 3, now - 2000]]},
        {"id": 2, "path": "/user.slice/user-1000.slice/session-4.scope", "calls": [[6, 1, now]]},
        {"id": 3, "path": "/user.slice/user-1000.slice/user@1000.service/app.slice/x-12.scope", "calls": [[6, 2, now]]},
        {"id": 4, "path": "", "calls": [[2, 9, now]]},
    ])
    out = svc.get_units()
    assert out["available"] is True
    assert [(u["unit"], u["distinct"], u["calls"], u["recent"]) for u in out["units"]] == [
        ("nginx.service", 2, 53, 1),
        ("user.slice", 1, 3, 1),
    ]


def test_unit_calls_are_named_and_carry_no_path_or_pid(tmp_path, monkeypatch):
    now = int(time.time())
    _snapshot(tmp_path, monkeypatch, [
        {"id": 1, "path": "/system.slice/postgresql@14-main.service", "calls": [[3, 5, now - 60], [449, 1, now]]},
    ])
    asked = []
    monkeypatch.setattr(svc, "_unit_filter", lambda real: asked.append(real) or {"kind": "none", "size": 0})
    out = svc.get_unit("postgresql@.service")
    assert out["unit"] == "postgresql@.service"
    assert out["calls"][0][:2] == ["connect", 5] and 55 <= out["calls"][0][2] <= 65
    assert out["calls"][1][:2] == ["syscall_449", 1]
    # systemctl is asked about the real instance; the reply names only the public unit
    assert asked == ["postgresql@14-main.service"]
    assert "14" not in json.dumps(out)


def test_a_units_calls_by_subsystem_where_the_kernel_defines_them(tmp_path, monkeypatch):
    now = time.time()
    _snapshot(tmp_path, monkeypatch, [
        {"id": 1, "path": "/system.slice/nginx.service",
         "calls": [[2, 40, int(now)], [3, 8, int(now)], [4, 2, int(now) - 600], [5, 6, int(now)], [6, 1, int(now)],
                   [449, 3, int(now)]]},
    ])
    _genes(tmp_path, monkeypatch, [{"unit": "nginx.service", "call": "ptrace", "t": now - 60}])
    monkeypatch.setattr(svc, "_unit_filter", lambda real: None)
    rows = {row["id"]: row for row in svc.get_unit("nginx.service")["subsystems"]}
    assert list(rows) == ["net", "fs", "sched", "mm", "ipc", "sec", "drv"]
    # recvfrom last grew ten minutes ago: a kind of the unit's, not one it is making now
    assert rows["net"] == {"id": "net", "calls": 50, "distinct": 3, "live": 2,
                           "top": ["accept4", "connect", "recvfrom"], "new": 0}
    # ioctl is fs/ioctl.c, ptrace kernel/ptrace.c; a number with no name is in none
    assert (rows["fs"]["calls"], rows["sec"]["calls"], rows["sec"]["new"]) == (6, 1, 1)
    assert sum(row["calls"] for row in rows.values()) == 57


def test_slices_and_scopes_have_no_filter_to_read(tmp_path, monkeypatch):
    _snapshot(tmp_path, monkeypatch, [{"id": 2, "path": "/user.slice/user-1000.slice/session-4.scope",
                                       "calls": [[6, 1, int(time.time())]]}])
    monkeypatch.setattr(svc, "_unit_filter", lambda real: pytest.fail("a scope was asked about"))
    assert svc.get_unit("user.slice")["filter"] is None


def test_unknown_or_malformed_unit():
    with pytest.raises(ValueError):
        svc.get_unit("../etc/passwd")


def test_stale_snapshot_is_unavailable(tmp_path, monkeypatch):
    path = _snapshot(tmp_path, monkeypatch, [])
    old = time.time() - 120
    import os
    os.utime(path, (old, old))
    assert svc.get_units()["source"]["reason"] == "stale"


def _genes(tmp_path, monkeypatch, events, since=1_790_000_000.0):
    path = tmp_path / "syscall-genes.json"
    path.write_text(json.dumps({"schema": "kernel.syscall-genes/v1", "since": since, "events": events}))
    monkeypatch.setattr(svc, "GENES_SNAPSHOT", str(path))


def test_mutations_of_the_last_day_admin_sessions_unnamed(tmp_path, monkeypatch):
    now = time.time()
    _snapshot(tmp_path, monkeypatch, [
        {"id": 1, "path": "/system.slice/nginx.service", "calls": [[3, 2, int(now)], [6, 1, int(now)]]},
        {"id": 2, "path": "/user.slice/user-1000.slice/session-4.scope", "calls": [[6, 1, int(now)]]},
    ])
    _genes(tmp_path, monkeypatch, [
        {"unit": "nginx.service", "call": "ptrace", "t": now - 60},
        {"unit": "user.slice", "call": "fsync", "t": now - 30},
        {"unit": "nginx.service", "call": "connect", "t": now - 2 * 86400},
        {"unit": "../x", "call": "read", "t": now},
        {"unit": "nginx.service", "call": "<b>", "t": now},
    ])
    out = svc.get_units()
    assert [(u["unit"], u["mutations"]) for u in out["units"]] == [("nginx.service", 1), ("user.slice", 0)]
    events = out["mutations"]["events"]
    assert [(e["unit"], e.get("admin"), e["call"]) for e in events] == [(None, True, "fsync"), ("nginx.service", None, "ptrace")]
    assert 25 <= events[0]["age"] <= 35 and out["mutations"]["since"].startswith("2026-")
    monkeypatch.setattr(svc, "_unit_filter", lambda real: None)
    assert [m[0] for m in svc.get_unit("nginx.service")["mutations"]] == ["ptrace"]
    assert svc.get_unit("user.slice")["mutations"] == []


def test_mutations_at_a_past_moment_are_the_day_before_it(tmp_path, monkeypatch):
    now = time.time()
    _snapshot(tmp_path, monkeypatch, [{"id": 1, "path": "/system.slice/nginx.service",
                                       "calls": [[3, 2, int(now)]]}])
    _genes(tmp_path, monkeypatch, [
        {"unit": "nginx.service", "call": "ptrace", "t": now - 30 * 3600},
        {"unit": "nginx.service", "call": "bpf", "t": now - 60},
    ])
    then = svc.get_units(at=now - 26 * 3600)
    assert [e["call"] for e in then["mutations"]["events"]] == ["ptrace"]
    assert 4 * 3600 - 5 <= then["mutations"]["events"][0]["age"] <= 4 * 3600 + 5
    assert then["units"][0]["mutations"] == 1 and abs(then["at"] - (now - 26 * 3600)) < 1
    assert [e["call"] for e in svc.get_units()["mutations"]["events"]] == ["bpf"]


LOUD_GROUPS = """\
@default
    brk
    execve
@setuid
    setuid
@privileged
    @setuid
    bpf
@system-service
    @default
    @setuid
    readlinkat
    memfd_create
@debug
    ptrace
"""


def test_loud_calls_reach_past_an_ordinary_service():
    groups = svc.parse_groups(LOUD_GROUPS)
    native = {"brk", "execve", "setuid", "bpf", "readlinkat", "memfd_create", "ptrace", "seccomp"}
    # outside @system-service, privileged or uid/gid, a new program or fileless code
    assert svc.loud_calls(groups, native) == ["bpf", "execve", "memfd_create", "ptrace", "seccomp", "setuid"]
    # without systemd's groups only the named calls are loud
    assert svc.loud_calls({}, native) == ["execve", "memfd_create"]


def test_mutations_say_which_are_loud(tmp_path, monkeypatch):
    now = time.time()
    monkeypatch.setitem(svc._cache, "loud", frozenset({"ptrace", "execve"}))
    _snapshot(tmp_path, monkeypatch, [{"id": 1, "path": "/system.slice/nginx.service",
                                       "calls": [[0, 2, int(now)], [6, 1, int(now)]]}])
    _genes(tmp_path, monkeypatch, [
        {"unit": "nginx.service", "call": "ptrace", "t": now - 60},
        {"unit": "nginx.service", "call": "brk", "t": now - 30},
    ])
    out = svc.get_units()
    assert [(u["unit"], u["mutations"], u["loud"]) for u in out["units"]] == [("nginx.service", 2, 1)]
    view = out["mutations"]
    assert view["count"] == 2 and view["loud_count"] == 1
    assert [(e["call"], e["loud"]) for e in view["events"]] == [("brk", False), ("ptrace", True)]
    assert out["loud_calls"] == ["execve", "ptrace"]


def test_the_day_of_mutations_is_the_bodys_the_apparatus_only_counted(tmp_path, monkeypatch):
    now = time.time()
    monkeypatch.setitem(svc._cache, "loud", frozenset({"execve"}))
    _snapshot(tmp_path, monkeypatch, [{"id": 1, "path": "/system.slice/nginx.service", "calls": [[6, 1, int(now)]]}])
    _genes(tmp_path, monkeypatch, [
        {"unit": "nginx.service", "call": "brk", "t": now - 60},
        {"unit": "kernel-ai-sensor-broker.service", "call": "execve", "t": now - 30},
        {"unit": "kernel-ai-crypto-exerciser.service", "call": "bind", "t": now - 20},
    ])
    view = svc.get_units()["mutations"]
    assert (view["count"], view["loud_count"], [e["unit"] for e in view["events"]]) == (1, 0, ["nginx.service"])
    assert view["apparatus"] == {"count": 2, "loud_count": 1}


def test_mutations_unavailable_without_the_gene_watch(tmp_path, monkeypatch):
    _snapshot(tmp_path, monkeypatch, [{"id": 1, "path": "/system.slice/nginx.service", "calls": [[3, 2, int(time.time())]]}])
    assert svc.get_units()["mutations"] == {"available": False}
    monkeypatch.setattr(svc, "_unit_filter", lambda real: None)
    assert svc.get_unit("nginx.service")["mutations"] is None


def test_filter_kind_and_size_only():
    assert svc.parse_filter({"SystemCallFilter": "~", "NoNewPrivileges": "no"}) == \
        {"kind": "none", "size": 0, "no_new_privs": False}
    assert svc.parse_filter({"SystemCallFilter": "read write brk", "NoNewPrivileges": "yes"}) == \
        {"kind": "allow", "size": 3, "no_new_privs": True}
    assert svc.parse_filter({"SystemCallFilter": "~ptrace bpf"})["kind"] == "deny"


def test_kernel_view_from_proc_status():
    status = "Name:\tfilebeat\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"
    assert svc.kernel_seccomp(status) == {"mode": "filter", "no_new_privs": True, "filters": 1}
    assert svc.kernel_seccomp("Name:\tx\n") is None


def test_public_unit_folds_as_the_security_stream_does():
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location(
        "broker_for_genome_test", Path(__file__).parents[1] / "deploy" / "ebpf" / "sensor_broker.py")
    broker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(broker)
    for path in ("system.slice/nginx.service", "system.slice/system-ssh.slice/ssh@12-10.0.0.5:22-1.2.3.4:5.service",
                 "user.slice/user-1000.slice/session-41.scope", "init.scope", "", None,
                 "system.slice/snap.certbot.certbot-3f2a9c1e-4b5d-4e6f-8a7b-9c0d1e2f3a4b.scope",
                 "system.slice/docker-4a4cf6836e9d86948aadf8aeb5b2d23c25a22005326bd197447f41b49acf6d89.scope"):
        assert svc.public_unit(path) == broker.public_unit(path)
