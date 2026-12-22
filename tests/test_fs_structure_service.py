"""Tests for ``kernel_ai.services.fs_structure``."""

from kernel_ai.services import fs_structure as svc

MOUNTINFO = """\
25 1 202:1 / / rw,relatime shared:1 - ext4 /dev/root rw,discard,errors=remount-ro
26 25 0:5 / /dev rw,nosuid,relatime shared:2 - devtmpfs devtmpfs rw,size=1967436k
27 26 0:23 / /dev/shm rw,nosuid,nodev shared:3 - tmpfs tmpfs rw,inode64
28 25 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
29 28 0:31 / /proc/sys/fs/binfmt_misc rw,relatime shared:13 - autofs systemd-1 rw,fd=29
30 25 7:0 / /snap/core20/2434 ro,nodev,relatime shared:6 - squashfs /dev/loop0 ro
31 25 259:1 / /boot/efi rw,relatime shared:7 - vfat /dev/xvda15 rw,fmask=0077
32 25 202:1 /srv/data /mnt/my\\040disk rw,relatime shared:1 - ext4 /dev/root rw
33 25 0:40 / /mnt/share rw,relatime - nfs4 host:/export rw
garbage line
"""

MB_GROUPS = """\
#group: free  frags first [ 2^0   2^1   2^2   2^3   2^4   2^5   2^6   2^7   2^8   2^9   2^10  2^11  2^12  2^13  ]
#0    : 0     0     22948 [ 0     0     0     0     0     0     0     0     0     0     0     0     0     0     ]
#1    : 4654  207   264   [ 144   125   95    0     0     0     0     0     0     0     0     0     0     0     ]
#2    : I/O error
#3    : 32768 1     0     [ 0     0     0     0     0     0     0     0     0     0     0     0     0     4     ]
"""


def test_parse_mountinfo_reads_tree_fields_and_unescapes_paths():
    mounts = svc.parse_mountinfo(MOUNTINFO)
    assert len(mounts) == 9
    root = mounts[0]
    assert (root["id"], root["parent"], root["mountpoint"], root["fstype"], root["source"]) == (
        25, 1, "/", "ext4", "/dev/root")
    assert root["ro"] is False
    bind = mounts[7]
    assert bind["mountpoint"] == "/mnt/my disk"
    assert bind["root"] == "/srv/data"
    assert mounts[5]["ro"] is True


def test_mount_kind_covers_every_backing():
    kinds = {m["mountpoint"]: svc.mount_kind(m["fstype"], m["source"]) for m in svc.parse_mountinfo(MOUNTINFO)}
    assert kinds["/"] == "disk"
    assert kinds["/boot/efi"] == "disk"
    assert kinds["/dev"] == "memory"
    assert kinds["/dev/shm"] == "memory"
    assert kinds["/proc"] == "kernel"
    assert kinds["/proc/sys/fs/binfmt_misc"] == "kernel"
    assert kinds["/snap/core20/2434"] == "image"
    assert kinds["/mnt/share"] == "remote"
    assert svc.mount_kind("fuse.lxcfs", "lxcfs") == "remote"
    assert svc.mount_kind("fusectl", "fusectl") == "kernel"
    assert svc.mount_kind("overlay", "overlay") == "union"


def test_parse_mb_groups_keeps_group_order_and_largest_free_run():
    rows = svc.parse_mb_groups(MB_GROUPS)
    assert rows[0] == (0, 0, -1)
    assert rows[1] == (4654, 207, 2)
    assert rows[2] is None
    assert rows[3] == (32768, 1, 13)
    assert svc.parse_mb_groups("") == []


def test_sparse_super_groups_follow_powers_of_3_5_7():
    assert svc.sparse_super_groups(480) == [0, 1, 3, 5, 7, 9, 25, 27, 49, 81, 125, 243, 343]
    assert svc.sparse_super_groups(1) == [0]


def test_group_spans_split_extents_at_group_boundaries_in_file_order():
    bpg = 32768
    extents = [
        {"physical": 5 * bpg + 100, "length": 50},
        {"physical": bpg - 10, "length": 20},
        {"physical": 5 * bpg + 400, "length": 7},
    ]
    assert svc._group_spans(extents, bpg) == [[5, 57], [0, 10], [1, 10]]


def test_get_fs_group_returns_buddy_counts_and_rejects_bad_input(monkeypatch):
    monkeypatch.setattr(svc, "_ext4_devices", lambda: {"xvda1"})
    monkeypatch.setattr(svc._proc_fs, "safe_read_text", lambda _path: MB_GROUPS)
    out = svc.get_fs_group("xvda1", "1")
    assert out["available"] is True
    assert (out["free"], out["frags"], out["first_free"]) == (4654, 207, 264)
    assert out["counters"][:3] == [144, 125, 95] and len(out["counters"]) == 14
    assert svc.get_fs_group("xvda1", "2")["reason"] == "buddy bitmap failed to load"
    assert svc.get_fs_group("xvda1", "9")["reason"] == "no such group"
    assert svc.get_fs_group("../../etc", "1")["available"] is False
    assert svc.get_fs_group("..", "1")["reason"] == "unknown ext4 device"
    assert svc.get_fs_group(".", "1")["reason"] == "unknown ext4 device"
    assert svc.get_fs_group("sda1", "1")["available"] is False
    assert svc.get_fs_group("xvda1", "x")["reason"] == "group must be an integer"


def test_extent_map_keeps_logical_offsets_and_groups():
    extents = [{"logical": 0, "physical": 70000, "length": 2}, {"logical": 2, "physical": 10, "length": 5}]
    assert svc._extent_map(extents, 32768) == [[0, 2, 2], [2, 5, 0]]


def test_ext4_map_attaches_live_page_cache_to_files(monkeypatch):
    layout = [{"path": "/var/log/syslog", "label": "syslog", "groups": [[3, 1]]}]
    monkeypatch.setattr(svc, "_ext4_proc_name", lambda _dev: "xvda1")
    monkeypatch.setattr(svc._proc_fs, "safe_read_text", lambda _path: MB_GROUPS)
    monkeypatch.setattr(svc.os, "statvfs", lambda _mp: type("S", (), {"f_bsize": 4096})())
    monkeypatch.setattr(svc, "_file_layouts", lambda _mp, _bpg: layout)
    pc = {"/var/log/syslog": {"cached": 10, "pages": 12}}
    out = svc._ext4_map({"id": 25, "dev": "202:1", "mountpoint": "/"}, pc)
    assert out["files"][0]["pagecache"] == {"cached": 10, "pages": 12}
    assert "pagecache" not in layout[0]


def test_get_fs_structure_skips_statvfs_for_kernel_and_remote(monkeypatch):
    seen = []

    def fake_space(mountpoint):
        seen.append(mountpoint)
        return {"total_bytes": 100, "used_bytes": 40, "inodes_total": 10, "inodes_used": 4}

    monkeypatch.setattr(svc._proc_fs, "safe_read_text", lambda path: MOUNTINFO if path.endswith("mountinfo") else None)
    monkeypatch.setattr(svc, "_space", fake_space)
    monkeypatch.setattr(svc, "_ext4_map", lambda mnt, _pc: {"mount_id": mnt["id"]})
    monkeypatch.setattr(svc, "_page_cache_by_path", dict)
    out = svc.get_fs_structure()
    assert "/proc" not in seen and "/mnt/share" not in seen
    assert "/" in seen and "/dev/shm" in seen and "/snap/core20/2434" in seen
    assert [e["mount_id"] for e in out["ext4"]] == [25]
    assert out["pagecache_live"] is False
    root = next(m for m in out["mounts"] if m["mountpoint"] == "/")
    assert root["kind"] == "disk" and root["used_bytes"] == 40


DISKSTATS = """\
   7       0 loop0 165 0 3008 104 0 0 0 0 0 103 104 0 0 0 0 0 0
 202       1 xvda1 9000 10 400000 5000 7000 900 800000 9000 0 4000 14000
 202      15 xvda15 bad
"""


def test_parse_diskstats_keys_by_major_minor():
    stats = svc.parse_diskstats(DISKSTATS)
    assert stats == {"7:0": (3008, 0), "202:1": (400000, 800000)}


def test_io_rates_needs_two_samples_and_ignores_too_close_or_too_far():
    state = {}
    assert svc.io_rates({"202:1": (0, 0)}, 100.0, state) == {}
    rates = svc.io_rates({"202:1": (2000, 4000)}, 110.0, state)
    assert rates == {"202:1": {"read_bps": 2000 * 512 / 10, "write_bps": 4000 * 512 / 10}}
    # A concurrent request 0.1 s later must not divide by ~0 s.
    assert svc.io_rates({"202:1": (2001, 4999)}, 110.1, state) is rates
    # Counters reset (device re-attached) give 0, not a negative rate.
    assert svc.io_rates({"202:1": (0, 0)}, 115.0, state)["202:1"]["write_bps"] == 0
    assert svc.io_rates({"202:1": (10, 10)}, 200.0, state) == {}


def test_get_fs_structure_attaches_io_by_device(monkeypatch):
    texts = {"/proc/self/mountinfo": MOUNTINFO, "/proc/diskstats": DISKSTATS}
    monkeypatch.setattr(svc._proc_fs, "safe_read_text", lambda path: texts.get(path))
    monkeypatch.setattr(svc, "_space", lambda mp: None)
    monkeypatch.setattr(svc, "_ext4_map", lambda mnt, _pc: None)
    monkeypatch.setattr(svc, "_page_cache_by_path", dict)
    monkeypatch.setattr(svc, "io_rates", lambda stats, now: {
        dev: {"read_bps": 1.0, "write_bps": 2.0} for dev in stats})
    out = svc.get_fs_structure()
    by_mp = {m["mountpoint"]: m for m in out["mounts"]}
    assert by_mp["/"]["io"] == {"read_bps": 1.0, "write_bps": 2.0}
    assert by_mp["/snap/core20/2434"]["io"]["write_bps"] == 2.0
    assert "io" not in by_mp["/proc"] and "io" not in by_mp["/boot/efi"]


def test_fs_structure_route_returns_mounts():
    from kernel_ai.webapp import create_app

    app = create_app()
    resp = app.test_client().get("/api/fs-structure")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["mounts"]
    assert any(m["mountpoint"] == "/" for m in data["mounts"])
