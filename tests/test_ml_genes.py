"""Tests for ``kernel_ai.ml.genes``."""

import json
import os
import time

from kernel_ai.ml import genes as mod
from kernel_ai.services import syscall_genome

NAMES = {0: "read", 1: "write", 2: "accept4", 3: "ptrace", 4: "execve"}
T0 = 1_800_000_000.0
LIVE = T0 + mod.WARMUP_S + 10


def _units(**calls):
    """unit=[(nr, count, moved), ...] → what syscall_genome.fold_units returns."""
    return {unit.replace("_", "-") + ".service": {"real": None, "busiest": 0,
                                                  "calls": {nr: [count, moved] for nr, count, moved in rows}}
            for unit, rows in calls.items()}


def _watch(tmp_path):
    return mod.GeneWatch(tmp_path / "genes.json", sets_path=str(tmp_path / "sets.json"),
                         out_path=str(tmp_path / "out.json"))


def _live(tmp_path, **calls):
    """A watch past its first hour, having learnt ``calls``."""
    watch = _watch(tmp_path)
    watch.observe(_units(**calls), NAMES, T0, cgroups={"nginx.service": {1}})
    return watch


def test_the_first_hour_learns_silently(tmp_path):
    watch = _watch(tmp_path)
    assert watch.observe(_units(nginx=[(0, 9, T0), (2, 4, T0)]), NAMES, T0) == 0
    assert watch.observe(_units(nginx=[(0, 9, T0), (3, 1, T0 + 50)]), NAMES, T0 + 60) == 0
    assert sorted(watch.state["units"]["nginx.service"]["calls"]) == ["accept4", "ptrace", "read"]
    assert watch.public(T0 + 60)["learning_until"] == T0 + mod.WARMUP_S
    assert watch.observe(_units(nginx=[(0, 9, T0), (4, 1, LIVE - 2)]), NAMES, LIVE) == 1
    assert watch.state["events"] == [{"unit": "nginx.service", "call": "execve", "t": LIVE - 2}]
    assert watch.public(LIVE)["learning_until"] is None


def test_a_call_mutates_a_unit_once(tmp_path):
    watch = _live(tmp_path, nginx=[(0, 1, T0)])
    assert watch.observe(_units(nginx=[(0, 1, T0), (4, 3, LIVE - 5)]), NAMES, LIVE) == 1
    assert watch.observe(_units(nginx=[(0, 1, T0), (4, 7, LIVE + 5)]), NAMES, LIVE + 10) == 0
    # counted more than once between checks: the first call was some time before the check
    assert watch.state["events"][0]["t"] == LIVE


def test_a_new_unit_learns_for_its_warmup(tmp_path):
    watch = _live(tmp_path, nginx=[(0, 1, T0)])
    assert watch.observe(_units(apt_daily=[(0, 5, LIVE)]), NAMES, LIVE) == 0
    half = LIVE + mod.WARMUP_S / 2
    assert watch.observe(_units(apt_daily=[(0, 5, LIVE), (1, 2, half)]), NAMES, half) == 0
    after = LIVE + mod.WARMUP_S + 10
    assert watch.observe(_units(apt_daily=[(0, 5, LIVE), (1, 2, half), (4, 1, after)]), NAMES, after) == 1


def test_a_restart_learns_its_start(tmp_path):
    watch = _live(tmp_path, nginx=[(0, 50, T0)])
    # the same cgroup: a call it never made mutates
    assert watch.observe(_units(nginx=[(0, 50, T0), (1, 1, LIVE)]), NAMES, LIVE, cgroups={"nginx.service": {1}}) == 1
    # a new cgroup is a restart: what the start makes is learnt
    start = LIVE + 100
    assert watch.observe(_units(nginx=[(4, 1, start)]), NAMES, start, cgroups={"nginx.service": {2}}) == 0
    late = start + mod.START_S + 10
    assert watch.observe(_units(nginx=[(4, 1, start), (3, 1, late)]), NAMES, late, cgroups={"nginx.service": {2}}) == 1
    assert [e["call"] for e in watch.state["events"]] == ["write", "ptrace"]


def test_the_genome_outlives_the_worker_and_the_sensor(tmp_path):
    _live(tmp_path, nginx=[(0, 50, T0), (2, 9, T0)])
    again = _watch(tmp_path)
    # the sensor restarted: its counts start from zero and cover fewer calls
    assert again.observe(_units(nginx=[(2, 1, LIVE)]), NAMES, LIVE) == 0
    assert again.observe(_units(nginx=[(2, 1, LIVE), (3, 1, LIVE + 5)]), NAMES, LIVE + 10) == 1


def test_genomes_from_another_architecture_are_learnt_again(tmp_path):
    _watch(tmp_path).observe(_units(nginx=[(0, 5, T0)]), NAMES, T0, arch="arm64")
    watch = _watch(tmp_path)
    assert watch.observe(_units(nginx=[(0, 5, T0), (3, 2, LIVE)]), NAMES, LIVE, arch="amd64") == 0
    assert watch.state["arch"] == "amd64" and watch.state["since"] == LIVE


def test_tick_reads_a_fresh_snapshot_once_and_publishes(tmp_path, monkeypatch):
    monkeypatch.setattr(syscall_genome, "_cache", {**syscall_genome._cache, "names": dict(NAMES)})
    sets = tmp_path / "sets.json"
    now = time.time()

    def snapshot(calls, at):
        sets.write_text(json.dumps({"arch": "amd64", "cgroups": [
            {"id": 7, "path": "/system.slice/nginx.service", "calls": calls}]}))
        os.utime(sets, (at, at))

    snapshot([[0, 4, int(now)]], now)
    watch = _watch(tmp_path)
    assert watch.tick(now) == 0
    out = json.loads((tmp_path / "out.json").read_text())
    assert out["units"] == 1 and out["events"] == [] and out["schema"] == mod.SCHEMA
    assert watch.state["units"]["nginx.service"]["cgroups"] == [7]
    assert oct(os.stat(tmp_path / "out.json").st_mode & 0o777) == "0o644"
    snapshot([[0, 4, int(now)], [3, 1, int(now)]], now)
    # too soon after the last check, then the same snapshot: nothing is read
    assert watch.tick(now + 1) == 0
    watch._checked = 0.0
    assert watch.tick(now + 2) == 0
    live = now + mod.WARMUP_S + 20
    snapshot([[0, 4, int(now)], [3, 1, int(now)]], live)
    assert watch.tick(live) == 1


def test_no_names_no_learning(tmp_path, monkeypatch):
    monkeypatch.setattr(syscall_genome, "_cache", {**syscall_genome._cache, "names": {}})
    sets = tmp_path / "sets.json"
    sets.write_text(json.dumps({"arch": "amd64", "cgroups": [
        {"id": 1, "path": "/system.slice/nginx.service", "calls": [[0, 4, int(time.time())]]}]}))
    watch = _watch(tmp_path)
    assert watch.tick() == 0 and watch.state is None
