"""Tests for ``kernel_ai.services.turn_fold`` and the recording and catalog of
``kernel_ai.services.life_follow``."""

import json
import os

import pytest

from kernel_ai.services import life_follow, turn_fold

T0 = 1_796_000_000.0


def _lines(calls, tid=10, start=T0, seq=1, step=0.001, extra=None):
    extra = extra or {}
    out = []
    for i, call in enumerate(calls):
        err = None
        if "=" in call:
            call, err = call.split("=")
        line = {"seq": seq + i, "t": start + i * step, "tid": tid, "call": call, "ret": -2 if err else 0, "us": 5}
        if err:
            line["err"] = err
        out.append({**line, **extra.get(i, {})})
    return out


def test_a_turn_runs_from_a_wait_to_the_next_and_its_errnos_are_not_part_of_it():
    fold = turn_fold.Folder()
    # the calls before the first wait end a turn begun before them
    turns = fold.feed(_lines(["read", "epoll_wait", "read", "write", "read", "write", "openat=ENOENT", "epoll_wait", "read"]))
    assert [t["sig"] for t in turns] == ["epoll_wait|(read write)+ openat"]
    # the last wait's turn is open; a reply with no call of that thread closes it
    assert fold.feed([]) == [{"sig": "epoll_wait|read", "head": "epoll_wait", "calls": ["read"],
                              "at": pytest.approx(T0 + 0.007 + 5e-6), "tid": "10"}]
    # calls lost: every thread begins again at its next wait
    fold.feed(_lines(["epoll_wait", "read"], seq=20))
    assert fold.feed(_lines(["write", "epoll_wait", "close", "epoll_wait"], seq=22, extra={0: {"lost": 3}})) == [
        {"sig": "epoll_wait|close", "head": "epoll_wait", "calls": ["close"], "at": pytest.approx(T0 + 0.001 + 5e-6), "tid": "10"}]
    # a thread that never waits is taken from TURN_MAX calls on, a turn of TURN_MAX at most
    fold = turn_fold.Folder()
    turns = fold.feed(_lines(["getpid"] * (turn_fold.TURN_MAX * 3), tid=11))
    assert [t["sig"] for t in turns] == ["|(getpid)+", "|(getpid)+"] and len(turns[0]["calls"]) == turn_fold.TURN_MAX
    # the open turns carry from one reply to the next through state()
    again = turn_fold.Folder(json.loads(json.dumps(fold.state())))
    assert [t["sig"] for t in again.feed([])] == ["|getpid"]


def test_alike_calls_after_the_same_wait_are_one_kind():
    kinds = {"epoll_wait|recvfrom sendto close": {"head": "epoll_wait", "calls": ["close", "recvfrom", "sendto"]}}
    assert turn_fold.alike("epoll_wait", ["recvfrom", "sendto", "close", "write"], kinds) == "epoll_wait|recvfrom sendto close"
    assert turn_fold.alike("poll", ["recvfrom", "sendto", "close"], kinds) is None
    assert turn_fold.alike("epoll_wait", ["recvfrom", "openat", "fstat"], kinds) is None


@pytest.fixture
def follow_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(life_follow, "FOLLOW_DIR", str(tmp_path))
    life_follow._minutes.clear()
    return tmp_path


def _answer(lines):
    return {"following": True, "lines": lines, "next": lines[-1]["seq"] if lines else 0}


def test_a_follow_is_recorded_once_whoever_asks_and_read_back_by_time(follow_dir):
    first = _lines(["epoll_wait", "recvfrom", "sendto", "epoll_wait", "recvfrom", "sendto"])
    life_follow.record("700:4000", "nginx.service", "nginx", _answer(first[:4]), now=T0 + 1)
    # another reader's reply holds some of the same lines: those are not written again
    life_follow.record("700:4000", "nginx.service", "nginx", _answer(first[2:]), now=T0 + 2)
    got = life_follow.recorded("700:4000", T0, 1)
    assert [line["seq"] for line in got["lines"]] == [1, 2, 3, 4, 5, 6] and got["skipped"] == 0
    assert life_follow.recorded("700:4000", T0 + 0.0025, 0.002)["lines"][0]["seq"] == 4
    spans = life_follow.spans("700:4000", now=T0 + 3)
    assert spans["unit"] == "nginx.service" and spans["spans"] == [[T0, pytest.approx(T0 + 0.005), 6]]
    # a reply SPAN_GAP_S after the last line is another span; one from a sensor begun again too
    later = _lines(["epoll_wait", "close"], start=T0 + 100)
    life_follow.record("700:4000", "nginx.service", "nginx", _answer(later), now=T0 + 101)
    assert [span[2] for span in life_follow.spans("700:4000", now=T0 + 102)["spans"]] == [6, 2]
    assert life_follow.recorded_lives("nginx.service", now=T0 + 102)["lives"][0]["key"] == "700:4000"
    assert life_follow.recorded_lives("cron.service", now=T0 + 102)["lives"] == []
    tape = list((follow_dir / "tape").rglob("*.jsonl.gz"))
    assert len(tape) == 2 and all(path.name == "700_4000.jsonl.gz" for path in tape)


def test_a_units_kinds_are_kept_across_lives_and_one_first_made_late_is_news(follow_dir, monkeypatch):
    monkeypatch.setattr(life_follow, "NOVEL_AFTER_S", 10)
    loop = ["epoll_wait", "recvfrom", "sendto", "close"] * 3 + ["epoll_wait"]
    life_follow.record("700:4000", "nginx.service", "nginx", _answer(_lines(loop, step=1)), now=T0 + 20)
    found = life_follow.catalog("nginx.service")
    assert found["count"] == 1 and found["kinds"][0]["n"] == 3 and found["kinds"][0]["calls"] == ["close", "recvfrom", "sendto"]
    assert found["seen_s"] == 12 and found["novel"] == 0 and found["bytes"] > 0
    # another worker of the unit: its turns count with the same kinds, an alike one too
    other = ["epoll_wait", "recvfrom", "sendto", "close", "write", "epoll_wait", "openat", "fstat", "epoll_wait"]
    life_follow.record("701:4001", "nginx.service", "nginx", _answer(_lines(other, tid=20, start=T0 + 30)), now=T0 + 31)
    found = life_follow.catalog("nginx.service")
    assert [kind["n"] for kind in found["kinds"]] == [4, 1]
    assert found["kinds"][1]["novel"] is True and found["novel"] == 1
    assert found["alias"] == {"epoll_wait|recvfrom sendto close write": "epoll_wait|recvfrom sendto close"}
    news = [json.loads(line) for line in (follow_dir / "novel.jsonl").read_text().splitlines()]
    assert news == [{"t": round(T0 + 30.005 + 5e-6, 3), "unit": "nginx.service", "sig": "epoll_wait|openat fstat"}]
    # each life keeps its own kinds, the first made first, for one to be laid beside another
    first, second = life_follow.life_kinds("700:4000", now=T0 + 32), life_follow.life_kinds("701:4001", now=T0 + 32)
    assert [(kind["sig"], kind["n"]) for kind in first["kinds"]] == [("epoll_wait|recvfrom sendto close", 3)]
    assert [(kind["sig"], kind["n"]) for kind in second["kinds"]] == [
        ("epoll_wait|recvfrom sendto close write", 1), ("epoll_wait|openat fstat", 1)]
    assert second["unit"] == "nginx.service" and len(second["spans"]) == 1
    assert [life["kinds"] for life in life_follow.recorded_lives("nginx.service", now=T0 + 32)["lives"]] == [2, 1]


def test_the_tape_keeps_its_hours_and_its_size(follow_dir, monkeypatch):
    for minute in range(5):
        lines = _lines(["epoll_wait", "read"] * 50, start=T0 + minute * 60, seq=1 + minute * 100)
        life_follow.record("700:4000", "nginx.service", "nginx", _answer(lines), now=T0 + minute * 60)
    files = sorted((follow_dir / "tape").rglob("*.jsonl.gz"), key=lambda p: p.parent.name)
    minutes = [p.parent.name for p in files]
    assert len(minutes) == 5
    # over the size, the oldest minutes go, and the spans start where the tape now does
    monkeypatch.setattr(life_follow, "TAPE_MAX_BYTES", sum(p.stat().st_size for p in files[2:]))
    os.utime(follow_dir / "tape" / ".pruned", (0, 0))
    life_follow._prune(T0 + 300)
    assert sorted(p.parent.name for p in (follow_dir / "tape").rglob("*.jsonl.gz")) == minutes[2:]
    kept = life_follow.spans("700:4000", now=T0 + 300)["spans"]
    assert kept[0][0] >= T0 + 120 - T0 % 60
    # past the keep, all of it
    os.utime(follow_dir / "tape" / ".pruned", (0, 0))
    life_follow._prune(T0 + life_follow.KEEP_S + 600)
    assert not list((follow_dir / "tape").rglob("*.jsonl.gz"))
