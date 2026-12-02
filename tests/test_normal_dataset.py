"""Tests for the frozen normal dataset recorder and its replay reader."""

import gzip
import json

from kernel_ai.ml.normal_dataset import (
    HourlyRecorder,
    enforce_budget,
    iter_events,
    iter_lines,
)

# 2026-11-17T14:59:58Z
T0 = 1794927598.0


class Clock:
    def __init__(self, t: float) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _line(seq: int, name: str = "connect") -> bytes:
    return json.dumps(
        {"schema": "kernel.event/v1", "seq": seq, "kind": "syscall_span", "pid": 7,
         "syscall": {"nr": 42, "name": name, "args": [3, 0, 16, 0, 0, 0]}},
        separators=(",", ":"),
    ).encode()


def _rec(tmp_path, clock, **kw):
    return HourlyRecorder(
        tmp_path / "normal",
        sensor_socket="/nonexistent.sock",
        sensor_binary="/nonexistent-bin",
        min_free_bytes=0,
        clock=clock,
        **kw,
    )


def test_rotates_by_utc_hour_and_writes_meta(tmp_path):
    clock = Clock(T0)
    rec = _rec(tmp_path, clock)
    rec.connected()
    rec.write(_line(1))
    rec.write(_line(2, "execve"))
    clock.t = T0 + 5  # 15:00:03
    rec.write(_line(3))
    rec.close()

    day = tmp_path / "normal" / "2026-11-17"
    assert sorted(p.name for p in day.iterdir()) == [
        "14.jsonl.gz", "14.meta.json", "15.jsonl.gz", "15.meta.json", "manifest.json",
    ]
    meta14 = json.loads((day / "14.meta.json").read_text())
    assert meta14["events"] == 2
    assert meta14["by_syscall"] == {"connect": 1, "execve": 1}
    assert json.loads((day / "manifest.json").read_text())["format"].startswith("kernel-ai.")
    assert [e["seq"] for e in iter_events(tmp_path / "normal")] == [1, 2, 3]


def test_lines_are_stored_verbatim(tmp_path):
    rec = _rec(tmp_path, Clock(T0))
    raw = _line(9)
    rec.write(raw + b"\n")
    rec.close()
    path = tmp_path / "normal" / "2026-11-17" / "14.jsonl.gz"
    assert list(iter_lines(path)) == [raw]


def test_seq_reset_counts_sensor_restart_not_forward_gap(tmp_path):
    rec = _rec(tmp_path, Clock(T0))
    for seq in (10, 50, 51, 3, 4):
        rec.write(_line(seq))
    assert rec.stats.seq_resets == 1


def test_restart_within_hour_appends_and_merges_meta(tmp_path):
    clock = Clock(T0 - 60)
    first = _rec(tmp_path, clock)
    first.write(_line(1))
    first.close()
    second = _rec(tmp_path, clock)
    second.write(_line(2))
    second.write(_line(3))
    second.close()

    day = tmp_path / "normal" / "2026-11-17"
    assert json.loads((day / "14.meta.json").read_text())["events"] == 3
    assert [e["seq"] for e in iter_events(tmp_path / "normal")] == [1, 2, 3]


def test_truncated_tail_reads_up_to_last_flush(tmp_path):
    clock = Clock(T0 - 100)
    rec = _rec(tmp_path, clock, flush_sec=0.0)
    for seq in range(1, 6):
        rec.write(_line(seq))
    # Recorder never closed, as after kill -9: no gzip trailer on disk.
    path = tmp_path / "normal" / "2026-11-17" / "14.jsonl.gz"
    assert [json.loads(l)["seq"] for l in iter_lines(path)] == [1, 2, 3, 4, 5]


def test_disconnect_time_is_accounted(tmp_path):
    clock = Clock(T0 - 100)
    rec = _rec(tmp_path, clock)
    rec.connected()
    rec.write(_line(1))
    rec.disconnected()
    clock.t += 12
    rec.connected()
    assert rec.stats.reconnects == 1
    assert rec.stats.disconnected_sec == 12


def test_low_disk_skips_and_counts(tmp_path):
    rec = HourlyRecorder(
        tmp_path / "normal",
        sensor_socket="/x",
        sensor_binary="/x",
        min_free_bytes=1 << 62,
        clock=Clock(T0),
    )
    rec.write(_line(1))
    rec.write(_line(2))
    assert rec.stats.events == 0
    assert rec.stats.skipped_low_disk == 2


def test_budget_drops_oldest_whole_days_but_never_today(tmp_path):
    root = tmp_path / "normal"
    for day in ("2026-11-14", "2026-11-15", "2026-11-16"):
        (root / day).mkdir(parents=True)
        (root / day / "00.jsonl.gz").write_bytes(b"x" * 1000)
    removed = enforce_budget(root, 1500, keep=root / "2026-11-14")
    assert [p.name for p in removed] == ["2026-11-15", "2026-11-16"]
    assert [p.name for p in root.iterdir()] == ["2026-11-14"]


def test_iter_lines_on_garbage_file_is_empty(tmp_path):
    path = tmp_path / "bad.jsonl.gz"
    path.write_bytes(b"not gzip at all")
    assert list(iter_lines(path)) == []
    path2 = tmp_path / "ok.jsonl.gz"
    with gzip.open(path2, "wb") as fh:
        fh.write(b'{"a":1}\n{"b":')
    assert list(iter_lines(path2)) == [b'{"a":1}']
