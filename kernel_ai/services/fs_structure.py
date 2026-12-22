"""Mount tree and ext4 block-group map behind the filesystem page."""

from __future__ import annotations

import os
import re
import time

from kernel_ai.collectors import proc_fs as _proc_fs
from kernel_ai.services import system_view as _system_view

# What backs a mount decides how the page draws it and whether statvfs is safe.
_MEMORY_FSTYPES = {"tmpfs", "ramfs", "devtmpfs", "hugetlbfs"}
_IMAGE_FSTYPES = {"squashfs", "iso9660", "erofs", "cramfs"}
_UNION_FSTYPES = {"overlay", "aufs"}
# statvfs on these can block on a remote server or a stuck userspace daemon.
_REMOTE_FSTYPES = {"nfs", "nfs4", "cifs", "smb3", "9p", "ceph", "glusterfs", "sshfs"}
_KERNEL_FSTYPES = {
    "proc", "sysfs", "securityfs", "debugfs", "tracefs", "bpf", "cgroup", "cgroup2",
    "pstore", "configfs", "fusectl", "nsfs", "binfmt_misc", "efivarfs", "autofs",
    "rpc_pipefs", "devpts", "mqueue", "selinuxfs", "nfsd",
}
_STATVFS_KINDS = {"disk", "memory", "image", "union"}

_LANDMARKS = (
    ("/var/log/syslog", "syslog"),
    ("/var/log/nginx/json_access.log", "nginx access log"),
    ("/var/log/nginx/access.log", "nginx access log"),
    ("/usr/bin/python3", "python3 binary"),
    ("/opt/ring0/kernel-ai/index.html", "this page"),
)
_MAX_FILES = 6
_MAX_WRITER_FILES = 2
_MAX_GROUP_SPANS = 64
_FILES_TTL_S = 20.0
_files_cache = {}
# Each gunicorn worker keeps its own last diskstats sample. Calls closer than the min
# gap reuse the last rates (two concurrent requests would divide by ~0 s); after the
# max gap an average would no longer be "now", so no rate is reported.
_IO_MIN_GAP_S = 2.0
_IO_MAX_GAP_S = 30.0
_io_state = {}

_OCTAL_ESCAPE = re.compile(r"\\([0-7]{3})")
_MB_ROW = re.compile(r"^#(\d+)\s*:\s*(.*)$")


def _unescape(value):
    return _OCTAL_ESCAPE.sub(lambda m: chr(int(m.group(1), 8)), value)


def parse_mountinfo(text):
    """Parse /proc/<pid>/mountinfo into a flat list of mounts."""
    mounts = []
    for line in (text or "").splitlines():
        parts = line.split()
        try:
            sep = parts.index("-", 6)
            mount_id, parent_id = int(parts[0]), int(parts[1])
        except (ValueError, IndexError):
            continue
        if len(parts) < sep + 3:
            continue
        mounts.append({
            "id": mount_id,
            "parent": parent_id,
            "dev": parts[2],
            "root": _unescape(parts[3]),
            "mountpoint": _unescape(parts[4]),
            "ro": "ro" in parts[5].split(","),
            "fstype": parts[sep + 1],
            "source": _unescape(parts[sep + 2]),
        })
    return mounts


def mount_kind(fstype, source):
    """Classify a mount as disk, memory, image, union, remote or kernel."""
    if fstype in _MEMORY_FSTYPES:
        return "memory"
    if fstype in _IMAGE_FSTYPES:
        return "image"
    if fstype in _UNION_FSTYPES:
        return "union"
    if fstype in _REMOTE_FSTYPES or (fstype.startswith("fuse") and fstype != "fusectl"):
        return "remote"
    if fstype in _KERNEL_FSTYPES:
        return "kernel"
    if source.startswith("/dev/"):
        return "disk"
    return "kernel"


def _space(mountpoint):
    try:
        st = os.statvfs(mountpoint)
    except OSError:
        return None
    frsize = st.f_frsize or st.f_bsize
    total = st.f_blocks * frsize
    return {
        "total_bytes": total,
        "used_bytes": max(0, total - st.f_bfree * frsize),
        "inodes_total": st.f_files,
        "inodes_used": max(0, st.f_files - st.f_ffree),
    }


def parse_diskstats(text):
    """Sectors read and written per block device, keyed "major:minor" like mountinfo."""
    out = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 10:
            continue
        try:
            out[f"{int(parts[0])}:{int(parts[1])}"] = (int(parts[5]), int(parts[9]))
        except ValueError:
            continue
    return out


def io_rates(stats, now, state=_io_state):
    """Read/write bytes per second per device since this worker's previous sample."""
    last_t = state.get("t")
    if last_t is not None and 0 <= now - last_t < _IO_MIN_GAP_S:
        return state.get("rates", {})
    rates = {}
    if last_t is not None and 0 < now - last_t <= _IO_MAX_GAP_S:
        dt = now - last_t
        last = state.get("stats", {})
        for dev, (rd, wr) in stats.items():
            if dev in last:
                rates[dev] = {
                    "read_bps": max(0, rd - last[dev][0]) * 512 / dt,
                    "write_bps": max(0, wr - last[dev][1]) * 512 / dt,
                }
    state.update(t=now, stats=stats, rates=rates)
    return rates


def _mb_rows(text):
    """Yield (group, free, frags, first, counters) per mb_groups row.

    Each row is ``#group : free frags first [ c0 .. c13 ]`` where ``cN`` counts
    free buddy extents of 2^N blocks; a group whose buddy failed to load
    (``I/O error``) yields ``None`` in place of the numbers.
    """
    for line in (text or "").splitlines():
        m = _MB_ROW.match(line.strip())
        if not m:
            continue
        nums = [int(n) for n in re.findall(r"\d+", m.group(2))]
        if len(nums) < 3:
            yield int(m.group(1)), None
        else:
            yield int(m.group(1)), (nums[0], nums[1], nums[2], nums[3:])


def parse_mb_groups(text):
    """Return per-group (free, fragments, largest free order) from mb_groups."""
    groups = {}
    for group, row in _mb_rows(text):
        if row is None:
            groups[group] = None
            continue
        free, frags, _first, counters = row
        order = max((i for i, c in enumerate(counters) if c > 0), default=-1)
        groups[group] = (free, frags, order)
    if not groups:
        return []
    return [groups.get(i) for i in range(max(groups) + 1)]


def sparse_super_groups(count):
    """Groups holding a superblock copy under sparse_super: 0, 1 and powers of 3, 5, 7."""
    out = {0, 1} if count > 1 else {0}
    for base in (3, 5, 7):
        g = base
        while g < count:
            out.add(g)
            g *= base
    return sorted(out)


def _ext4_proc_name(dev):
    """Map a mountinfo major:minor to its /proc/fs/ext4/<name> directory name."""
    name = os.path.basename(os.path.realpath(f"/sys/dev/block/{dev}"))
    return name if os.path.isdir(f"/proc/fs/ext4/{name}") else None


def _extent_map(extents, blocks_per_group):
    """[logical, length, group] per extent, in file order."""
    return [
        [int(e["logical"]), int(e["length"]), int(e["physical"]) // blocks_per_group]
        for e in extents[:_MAX_GROUP_SPANS]
    ]


def _group_spans(extents, blocks_per_group):
    """Collapse extents into [group, blocks] pairs, in the order the file visits them."""
    per_group = {}
    for ext in extents:
        start, length = int(ext["physical"]), int(ext["length"])
        while length > 0:
            group = start // blocks_per_group
            take = min(length, (group + 1) * blocks_per_group - start)
            per_group[group] = per_group.get(group, 0) + take
            start += take
            length -= take
    return [[g, n] for g, n in per_group.items()][:_MAX_GROUP_SPANS]


def _candidate_files(mountpoint):
    """Landmark files plus a couple of files live writers hold open, all on this mount."""
    seen, out = set(), []
    try:
        mount_dev = os.stat(mountpoint).st_dev
    except OSError:
        return out

    def _add(path, label, writer=None):
        target = _system_view._sanitize_walk_path(path)
        if not target:
            return
        target = os.path.realpath(target)
        if target in seen or not os.path.isfile(target):
            return
        try:
            if os.stat(target).st_dev != mount_dev:
                return
        except OSError:
            return
        seen.add(target)
        out.append({"path": target, "label": label, "writer": writer})

    snap = _system_view._read_hotfiles_snapshot() or {}
    for writer in snap.get("writers") or []:
        for path in writer.get("files") or []:
            if len(out) < _MAX_WRITER_FILES and not path.endswith("(deleted)"):
                _add(path, os.path.basename(path), writer.get("name"))
    for path, label in _LANDMARKS:
        if len(out) >= _MAX_FILES:
            break
        _add(path, label)
    return out


def _file_layouts(mountpoint, blocks_per_group):
    now = time.monotonic()
    key = (mountpoint, blocks_per_group)
    cached = _files_cache.get(key)
    if cached and now - cached[0] < _FILES_TTL_S:
        return cached[1]
    files = []
    for cand in _candidate_files(mountpoint):
        _fstype, extents = _system_view._parse_filefrag(cand["path"])
        if not extents:
            continue
        try:
            size = os.stat(cand["path"]).st_size
        except OSError:
            size = 0
        files.append({
            **cand,
            "size_bytes": size,
            "extents": len(extents),
            "groups": _group_spans(extents, blocks_per_group),
            "extent_map": _extent_map(extents, blocks_per_group),
        })
    _files_cache[key] = (now, files)
    return files


def _page_cache_by_path():
    snap = _system_view._read_hotfiles_snapshot() or {}
    return {entry.get("path"): entry for entry in snap.get("pagecache") or [] if entry.get("path")}


def _ext4_map(mount, page_cache):
    name = _ext4_proc_name(mount["dev"])
    if not name:
        return None
    rows = parse_mb_groups(_proc_fs.safe_read_text(f"/proc/fs/ext4/{name}/mb_groups"))
    if not rows:
        return None
    try:
        block_size = os.statvfs(mount["mountpoint"]).f_bsize
    except OSError:
        return None
    blocks_per_group = 8 * block_size
    free, frags, order = [], [], []
    for row in rows:
        f, fr, o = row if row else (-1, 0, -1)
        free.append(min(f, blocks_per_group))
        frags.append(fr)
        order.append(o)
    return {
        "mount_id": mount["id"],
        "mountpoint": mount["mountpoint"],
        "device": name,
        "block_size": block_size,
        "blocks_per_group": blocks_per_group,
        "group_count": len(rows),
        "free": free,
        "frags": frags,
        "max_order": order,
        "superblock_groups": sparse_super_groups(len(rows)),
        "files": [
            {**f, "pagecache": page_cache.get(f["path"])}
            for f in _file_layouts(mount["mountpoint"], blocks_per_group)
        ],
    }


def _ext4_devices():
    try:
        return set(os.listdir("/proc/fs/ext4"))
    except OSError:
        return set()


def get_fs_group(device, group):
    """One block group's free-space composition: buddy counts of 2^0..2^13-block pieces."""
    if not device or device not in _ext4_devices():
        return {"available": False, "reason": "unknown ext4 device"}
    try:
        group = int(group)
    except (TypeError, ValueError):
        return {"available": False, "reason": "group must be an integer"}
    for g, row in _mb_rows(_proc_fs.safe_read_text(f"/proc/fs/ext4/{device}/mb_groups")):
        if g != group:
            continue
        if row is None:
            return {"available": False, "reason": "buddy bitmap failed to load", "device": device, "group": group}
        free, frags, first, counters = row
        return {
            "available": True,
            "device": device,
            "group": group,
            "free": free,
            "frags": frags,
            "first_free": first,
            "counters": counters,
            "timestamp": time.time(),
        }
    return {"available": False, "reason": "no such group", "device": device, "group": group}


def get_fs_structure():
    """Mount tree of this mount namespace plus a block-group map of each ext4 mount."""
    mounts = parse_mountinfo(_proc_fs.safe_read_text("/proc/self/mountinfo"))
    page_cache = _page_cache_by_path()
    rates = io_rates(parse_diskstats(_proc_fs.safe_read_text("/proc/diskstats")), time.monotonic())
    nodes, ext4, mapped = [], [], set()
    for mnt in mounts:
        kind = mount_kind(mnt["fstype"], mnt["source"])
        node = {**mnt, "kind": kind}
        if kind in _STATVFS_KINDS:
            space = _space(mnt["mountpoint"])
            if space:
                node.update(space)
        if mnt["dev"] in rates:
            node["io"] = rates[mnt["dev"]]
        nodes.append(node)
        if mnt["fstype"] == "ext4" and mnt["root"] == "/" and mnt["dev"] not in mapped:
            layout = _ext4_map(mnt, page_cache)
            if layout:
                mapped.add(mnt["dev"])
                ext4.append(layout)
    return {"timestamp": time.time(), "mounts": nodes, "ext4": ext4, "pagecache_live": bool(page_cache)}
