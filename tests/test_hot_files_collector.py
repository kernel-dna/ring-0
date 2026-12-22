"""Page-cache residency the root hot-files collector publishes for the filesystem page.

The collector is a standalone script run by systemd, so it is loaded by path.
A file this test owns gives truthful mincore()/cachestat() answers without root.
"""

import errno
import importlib.util
import os
import types

_BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "hot_files_collector", os.path.join(_BASE, "deploy", "ebpf", "hot_files_collector.py")
)
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)
PAGE = collector._PAGE


def test_hex_map_keeps_a_single_page_visible():
    assert collector.hex_map([0, 1, 50, 100], [100, 100, 100, 100]) == "018f"


def test_page_cache_state_buckets_cachestat_ranges(tmp_path):
    path = tmp_path / "log"
    path.write_bytes(b"x" * (PAGE * 8))
    calls = []

    def fake_cachestat(_fd, offset, length):
        calls.append((offset // PAGE, length // PAGE))
        tail = offset // PAGE >= 6
        return length // PAGE, (1 if tail else 0), 0

    out = collector.page_cache_state(str(path), buckets=4, cachestat=fake_cachestat)
    assert calls == [(0, 2), (2, 2), (4, 2), (6, 2)]
    assert out["pages"] == 8 and out["cached"] == 8 and out["dirty"] == 1
    assert out["cache_map"] == "ffff"
    assert out["dirty_map"] == "0008"
    assert out["method"] == "cachestat"


def test_page_cache_state_falls_back_to_mincore_without_cachestat(tmp_path):
    path = tmp_path / "lib"
    path.write_bytes(b"y" * (PAGE * 3))

    def no_cachestat(*_args):
        raise OSError(errno.ENOSYS, "no cachestat")

    out = collector.page_cache_state(str(path), cachestat=no_cachestat, mincore=lambda _fd, _size: [1, 0, 0])
    assert out["method"] == "mincore"
    assert out["cache_map"] == "f00"
    assert out["dirty"] is None and out["dirty_map"] is None


def test_page_cache_state_reports_denied_instead_of_a_fake_full_mincore(tmp_path):
    path = tmp_path / "secret"
    path.write_bytes(b"s" * PAGE)

    def eperm(*_args):
        raise OSError(errno.EPERM, "not owner")

    def never(*_args):
        raise AssertionError("mincore would report every page resident here")

    out = collector.page_cache_state(str(path), cachestat=eperm, mincore=never)
    assert out["method"] == "denied" and out["cached"] is None and out["cache_map"] is None


def test_mincore_is_truthful_only_for_owners_writers_or_capable_callers():
    other = types.SimpleNamespace(st_uid=os.geteuid() + 1, st_gid=-1, st_mode=0o100640)
    assert collector.mincore_is_truthful(other, caps=0) is False
    assert collector.mincore_is_truthful(other, caps=1 << collector._CAP_FOWNER) is True
    assert collector.mincore_is_truthful(other, caps=1 << collector._CAP_DAC_OVERRIDE) is True
    mine = types.SimpleNamespace(st_uid=os.geteuid(), st_gid=-1, st_mode=0o100400)
    assert collector.mincore_is_truthful(mine, caps=0) is True


def test_page_cache_snapshot_reads_an_owned_file_for_real(tmp_path):
    path = tmp_path / "data"
    path.write_bytes(b"z" * (PAGE * 4))
    with open(path, "rb") as fh:
        fh.read()
    snap = collector.page_cache_snapshot([str(path), str(path), str(tmp_path / "missing")])
    assert len(snap) == 1
    assert snap[0]["pages"] == 4
    assert snap[0]["cached"] == 4


def test_recent_writer_files_outlive_the_cycle_they_were_written_in():
    memory = {}
    assert collector.recent_writer_files(["/a", "/gone (deleted)"], 100.0, memory) == ["/a"]
    assert collector.recent_writer_files(["/b"], 130.0, memory) == ["/b", "/a"]
    assert collector.recent_writer_files([], 100.0 + collector.PAGECACHE_WRITER_MEMORY_S + 1, memory) == ["/b"]
