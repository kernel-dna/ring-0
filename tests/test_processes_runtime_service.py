"""Tests for realtime process semantic operation builders."""

from kernel_ai.services import processes_runtime as svc


def test_build_semantic_ops_uses_procfs_evidence():
    node_pool = {
        100: {
            "pid": 100,
            "ppid": 1,
            "name": "nginx",
            "syscall_pressure": 55,
            "fd_count": 24,
            "num_threads": 4,
            "seccomp_mode": "filter",
            "connections": 2,
            "unique_peers": 1,
            "fd_semantics": {
                "socket": 2,
                "regular": 3,
                "eventpoll": 1,
                "pipe": 1,
                "eventfd": 1,
                "sampled": 12,
            },
        }
    }
    network_tracing = [
        {
            "pid": 100,
            "name": "nginx",
            "connections": 2,
            "unique_peers": 1,
            "peer_sample": ["10.0.0.5"],
            "top_state": "ESTABLISHED",
        }
    ]
    security_hooks = [{"name": "LSM stack", "status": "active", "detail": "apparmor"}]

    rows = svc._build_semantic_ops(
        node_pool,
        network_tracing,
        security_hooks,
        {"RetransSegs": 7},
    )

    assert rows[0]["pid"] == 100
    labels = {op["label"] for op in rows[0]["ops"]}
    assert "socket()" in labels
    assert "epoll_wait()" in labels
    assert "nf_conntrack" in labels
    assert "tcp retransmission" in labels
    assert "sendfile()/splice()" in labels
    assert rows[0]["source"] == "procfs+psutil-derived"


MEMINFO_KB = {
    "MemTotal": 2010880, "MemFree": 214580, "MemAvailable": 900000, "Buffers": 67184, "Cached": 629284,
    "SwapCached": 25272, "Active": 861712, "Inactive": 452540,
    "Active(anon)": 637628, "Inactive(anon)": 47348, "Active(file)": 224084, "Inactive(file)": 405192,
    "Unevictable": 43756, "SwapTotal": 2097148, "SwapFree": 1716476, "Dirty": 332, "Writeback": 0,
    "AnonPages": 659540, "Mapped": 136408, "Shmem": 43584, "Slab": 331460, "SReclaimable": 249180,
    "SUnreclaim": 82280, "KernelStack": 3496, "PageTables": 9792, "Percpu": 19520, "VmallocUsed": 34296,
}


class _Mem:
    percent = 57.0


def test_memory_rows_are_meminfo_sizes_without_made_up_blocks():
    nodes = [{"pid": 7, "name": "gunicorn", "rss_bytes": 160 << 20}, {"pid": 8, "name": "python", "rss_bytes": 40 << 20}]
    rows, summary = svc._build_memory_visual_rows(MEMINFO_KB, nodes, _Mem(), _Mem())
    by_id = {r["id"]: r for r in rows}
    assert by_id["cached"]["kb"] == 629284 and by_id["cached"]["blocks"] == []
    assert by_id["swap"]["kb"] == 2097148 - 1716476
    tasks = by_id["tasks"]["blocks"]
    assert [b["pid"] for b in tasks] == [7, 8] and abs(tasks[0]["w"] - 0.8) < 1e-6
    assert all("heat" not in b for r in rows for b in r["blocks"])
    assert summary["active_anon_mb"] == round(637628 / 1024, 2)
    assert summary["inactive_file_mb"] == round(405192 / 1024, 2)
    assert summary["free_mb"] == round(214580 / 1024, 2) and summary["swap_total_mb"] == round(2097148 / 1024, 2)
    parts = ("active_anon_mb", "inactive_anon_mb", "active_file_mb", "inactive_file_mb", "unevictable_mb",
             "free_mb", "kernel_stack_mb", "page_tables_mb", "percpu_mb", "sreclaimable_mb", "sunreclaim_mb")
    assert sum(summary[k] for k in parts) <= summary["total_mb"]


def test_memory_rows_leave_out_fields_the_kernel_lacks():
    mi = {k: v for k, v in MEMINFO_KB.items() if k not in ("Percpu", "Active(anon)")}
    _, summary = svc._build_memory_visual_rows(mi, [], _Mem(), _Mem())
    assert "percpu_mb" not in summary and "active_anon_mb" not in summary
    assert summary["inactive_anon_mb"] == round(47348 / 1024, 2)


def test_vmstat_selection_sums_allocstall_zones(monkeypatch):
    text = "\n".join([
        "pgfault 100", "pgmajfault 3", "pgpgin 40", "pgpgout 80", "pswpin 1", "pswpout 2",
        "workingset_refault_file 9", "pgsteal_file 5", "pgsteal_anon 6",
        "allocstall_dma32 4", "allocstall_normal 7", "allocstall_movable 0", "nr_free_pages 12345",
    ]) + "\n"

    def fake_open(path, *args, **kwargs):
        import io
        assert path == "/proc/vmstat"
        return io.StringIO(text)

    monkeypatch.setattr(svc, "open", fake_open, raising=False)
    out = svc._parse_vmstat_selected()
    assert out["allocstall"] == 11
    assert out["pgpgout"] == 80 and out["pswpout"] == 2 and out["workingset_refault_file"] == 9
    assert "nr_free_pages" not in out


def test_lru_gen_flag_reads_the_sysfs_mask(monkeypatch):
    import io

    def opener(text):
        def fake_open(path, *args, **kwargs):
            assert path == "/sys/kernel/mm/lru_gen/enabled"
            if text is None:
                raise FileNotFoundError(path)
            return io.StringIO(text)
        return fake_open

    for text, expected in (("0x0007\n", True), ("0x0000\n", False), (None, False)):
        monkeypatch.setattr(svc, "open", opener(text), raising=False)
        assert svc._lru_gen_enabled() is expected


_ZONEINFO = """Node 0, zone      DMA
  per-node stats
      nr_inactive_anon 11828
      nr_active_anon 161757
      nr_slab_reclaimable 62602
  pages free     3020
        boost    0
        min      69
        spanned  4095
        present  3997
        managed  3840
        cma      0
        protection: (0, 1927, 1927, 1927, 1927)
      nr_free_pages 3020
      nr_zone_inactive_anon 3
      nr_zone_active_anon 383
      nr_zone_inactive_file 212
      nr_zone_active_file 14
      nr_zone_unevictable 0
      nr_zone_write_pending 0
  pagesets
    cpu: 0
              count: 0
              high:  13
  node_unreclaimable:  0
  start_pfn:           1
Node 0, zone    DMA32
  pages free     40133
        spanned  520192
        present  520192
        managed  498880
      nr_free_pages 40133
      nr_zone_inactive_anon 11825
      nr_zone_active_anon 161374
      nr_zone_inactive_file 110598
      nr_zone_active_file 56351
      nr_zone_unevictable 10939
      nr_zone_write_pending 79
  pagesets
    cpu: 0
              count: 5331
  start_pfn:           4096
Node 0, zone   Normal
  pages free     0
        spanned  0
        present  0
        managed  0
  start_pfn:           0
"""

_BUDDYINFO = """Node 0, zone      DMA    136    110     66     32     14      4      2      3      3      1      0
Node 0, zone    DMA32   2703   2483    734     81     28      9      7      1      1      2     24
"""


def test_memory_zones_read_zoneinfo_and_buddyinfo(monkeypatch):
    import io
    files = {"/proc/zoneinfo": _ZONEINFO, "/proc/buddyinfo": _BUDDYINFO}
    monkeypatch.setattr(svc, "open", lambda path, *a, **k: io.StringIO(files[path]), raising=False)
    zones = svc._parse_memory_zones()
    assert [z["name"] for z in zones] == ["DMA", "DMA32"]
    dma, dma32 = zones
    assert dma["start_pfn"] == 1 and dma["present"] == 3997 and dma["managed"] == 3840
    assert dma["active_anon"] == 383 and dma["free"] == 3020
    assert dma32["start_pfn"] == 4096 and dma32["spanned"] == 520192
    assert dma32["inactive_file"] == 110598 and dma32["write_pending"] == 79
    assert dma32["buddy"][0] == 2703 and dma32["buddy"][10] == 24 and len(dma32["buddy"]) == 11
    # Node stats sit under the first zone; they are not that zone's counters.
    assert dma["active_anon"] != 161757 and "slab_reclaimable" not in dma


def test_get_mem_events_reads_snapshot_and_handles_missing(tmp_path):
    missing = svc.get_mem_events(path=str(tmp_path / "nope.json"))
    assert missing["available"] is False and missing["reason"] == "no-collector"

    snap = tmp_path / "mem_events.json"
    snap.write_text(
        '{"ts": 123.4, "probes": ["kmem:mm_page_alloc"], "rates": {"alloc_pages": 42.0}, '
        '"procs": [{"comm": "python3", "alloc_pages": 42.0, "free_pages": 10.0, "max_order": 2}], '
        '"samples": [{"pfn": 5000, "order": 1, "kind": "alloc", "comm": "python3"}]}',
        encoding="utf-8",
    )
    ok = svc.get_mem_events(path=str(snap), max_age_s=60.0)
    assert ok["available"] is True
    assert ok["rates"]["alloc_pages"] == 42.0
    assert ok["samples"][0]["pfn"] == 5000 and ok["procs"][0]["comm"] == "python3"


def test_get_fd_kinds_reads_snapshot_and_treats_absence_as_unknown(tmp_path):
    assert svc.get_fd_kinds(path=str(tmp_path / "nope.json")) == {}

    snap = tmp_path / "fds.json"
    snap.write_text(
        '{"ts": 1.0, "processes": {"1": {"unix": 21, "netlink": 3, "pipe": 4, "file": 9, "device": 2, "anon": 17}, '
        '"2": {"unix": 0}, "3": "garbage"}}',
        encoding="utf-8",
    )
    kinds = svc.get_fd_kinds(path=str(snap), max_age_s=60.0)
    assert kinds["1"] == {"inet": 0, "unix": 21, "netlink": 3, "socket": 0, "pipe": 4, "file": 9, "device": 2, "anon": 17}
    assert sum(kinds["2"].values()) == 0
    assert "3" not in kinds
    assert svc.get_fd_kinds(path=str(snap), max_age_s=-1.0) == {}


def test_processes_detailed_carries_fd_kinds_only_for_known_pids(tmp_path, monkeypatch):
    import os

    snap = tmp_path / "fds.json"
    snap.write_text(
        '{"ts": 1.0, "processes": {"%d": {"inet": 2, "pipe": 1, "file": 3}}}' % os.getpid(),
        encoding="utf-8",
    )
    monkeypatch.setattr(svc, "FD_KINDS_PATH", str(snap))
    rows = {row["pid"]: row for row in svc.get_processes_detailed_data()}
    mine = rows[os.getpid()]["fd_kinds"]
    assert (mine["inet"], mine["pipe"], mine["file"], mine["unix"]) == (2, 1, 3, 0)
    others = [row for pid, row in rows.items() if pid != os.getpid()]
    assert others and all(row["fd_kinds"] is None for row in others)


def test_kernel_threads_are_told_by_pf_kthread_not_by_their_name(tmp_path):
    def stat(pid, comm, flags):
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "stat").write_text(
            f"{pid} ({comm}) S 2 0 0 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 5 0 0\n", encoding="utf-8"
        )

    stat(7, "kworker/0:1-events", 0x04208060)
    stat(8, "evil) S 2 0 0 0 -1 2097152", 0x00400100)
    stat(9, "sshd", 0x00400140)
    assert svc.is_kernel_thread(7, proc=str(tmp_path)) is True
    assert svc.is_kernel_thread(8, proc=str(tmp_path)) is False
    assert svc.is_kernel_thread(9, proc=str(tmp_path)) is False
    assert svc.is_kernel_thread(10, proc=str(tmp_path)) is False
