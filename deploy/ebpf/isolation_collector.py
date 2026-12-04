#!/usr/bin/env python3
"""Root-only collector for Linux namespace worlds.

Reading ``/proc/<pid>/ns/*`` of another user's task needs ptrace-level
access. The kernel-ai backend runs as its own account with no capabilities,
so left to itself it only sees its own gunicorn workers — one world, one
name, in every namespace.

This service walks the machine as root and publishes
``/run/kernel-ai/isolation.json`` for the unprivileged app to read. Same
shape as the hot-files and syscall snapshot collectors. Strictly read-only:
procfs only, no BPF, no kernel writes.
"""

import json
import os
import re
import sys
import time

OUT_PATH = os.environ.get("ISOLATION_OUT", "/run/kernel-ai/isolation.json")
INTERVAL = float(os.environ.get("ISOLATION_INTERVAL", "3"))

NS_KEYS = ["mnt", "pid", "net", "ipc", "uts", "user"]
NS_LABELS = {"mnt": "MNT", "pid": "PID", "net": "NET", "ipc": "IPC", "uts": "UTS", "user": "USER"}
# Names the card should show first when they live in a world.
SAMPLE_RANK = {
    "nginx": 0,
    "gunicorn": 1,
    "sshd": 2,
    "systemd": 3,
    "filebeat": 4,
    "dbus-daemon": 5,
}


def _readlink(path):
    try:
        return os.readlink(path)
    except OSError:
        return None


def _read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _ns_inode(pid, ns_name):
    target = _readlink(f"/proc/{pid}/ns/{ns_name}")
    if not target:
        return None
    match = re.search(r"\[(\d+)\]", target)
    return match.group(1) if match else target


def _is_userspace(pid):
    return _readlink(f"/proc/{pid}/exe") is not None


def _comm(pid):
    return _read_text(f"/proc/{pid}/comm").strip() or "unknown"


def _cgroup_path(pid):
    chosen = "/"
    for line in _read_text(f"/proc/{pid}/cgroup").splitlines():
        if ":" not in line:
            continue
        _id, _ctrl, path = line.split(":", 2)
        if path and path != "/":
            chosen = path
        if _id == "0":
            return path or "/"
    return chosen


def _rank_samples(names):
    userspace = [name for name, user in names.items() if user]
    pool = userspace or list(names)
    pool.sort(key=lambda name: (SAMPLE_RANK.get(name, 80), name))
    return pool[:5]


def _pids():
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            yield int(entry)


def build():
    namespace_counts = {key: {} for key in NS_KEYS}
    namespace_samples = {key: {} for key in NS_KEYS}
    namespace_pids = {key: {} for key in NS_KEYS}
    namespace_cgroups = {key: {} for key in NS_KEYS}
    # Root resolves nearly everything, but a task can exit mid-walk. Report what
    # was actually resolved so the ratio below has a denominator it earned, and
    # so the frontend reads coverage the same way for both collectors.
    namespace_readable = {key: 0 for key in NS_KEYS}
    cgroup_aggregates = {}
    host_inodes = {key: _ns_inode(1, key) for key in NS_KEYS}
    total_scanned = 0

    for pid in _pids():
        total_scanned += 1
        name = _comm(pid)
        userspace = _is_userspace(pid)
        cgroup_path = _cgroup_path(pid)
        agg = cgroup_aggregates.setdefault(
            cgroup_path,
            {"path": cgroup_path, "process_count": 0, "memory_mb_sum": 0.0, "sample_processes": []},
        )
        agg["process_count"] += 1
        if len(agg["sample_processes"]) < 4 and name not in agg["sample_processes"]:
            if userspace or len(agg["sample_processes"]) < 2:
                agg["sample_processes"].append(name)

        for ns_name in NS_KEYS:
            inode = _ns_inode(pid, ns_name)
            if not inode:
                continue
            namespace_readable[ns_name] += 1
            counts = namespace_counts[ns_name]
            counts[inode] = counts.get(inode, 0) + 1
            samples = namespace_samples[ns_name].setdefault(inode, {})
            samples[name] = samples.get(name, False) or userspace
            namespace_pids[ns_name].setdefault(inode, []).append(pid)
            cgroups = namespace_cgroups[ns_name].setdefault(inode, {})
            cgroups[cgroup_path] = cgroups.get(cgroup_path, 0) + 1

    namespaces = []
    for ns_name in NS_KEYS:
        entries = namespace_counts[ns_name]
        unique_count = len(entries)
        host_inode = host_inodes.get(ns_name)
        if host_inode and host_inode in entries:
            dominant_inode = host_inode
            dominant_count = entries[host_inode]
        elif entries:
            dominant_inode, dominant_count = max(entries.items(), key=lambda item: item[1])
        else:
            dominant_inode, dominant_count = None, 0
        readable = namespace_readable[ns_name]
        activity = round((dominant_count / readable), 3) if readable else 0
        worlds = [
            {
                "inode": inode,
                "count": count,
                "sample": _rank_samples(namespace_samples[ns_name].get(inode, {})),
                "pids": namespace_pids[ns_name].get(inode, []),
                "cgroups": [
                    {"path": path, "count": members}
                    for path, members in sorted(
                        namespace_cgroups[ns_name].get(inode, {}).items(),
                        key=lambda item: (-item[1], item[0]),
                    )[:4]
                ],
            }
            for inode, count in sorted(entries.items(), key=lambda item: item[1], reverse=True)[:6]
        ]
        namespaces.append(
            {
                "id": ns_name,
                "label": NS_LABELS[ns_name],
                "unique_count": unique_count,
                "dominant_inode": dominant_inode,
                "dominant_count": dominant_count,
                "activity": activity,
                "isolated": unique_count > 1,
                "worlds": worlds,
                "resolved": readable,
            }
        )

    top_cgroups = sorted(
        cgroup_aggregates.values(),
        key=lambda item: item["process_count"],
        reverse=True,
    )[:4]
    now = time.time()
    return {
        "ts": now,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now)),
        "processes_scanned": total_scanned,
        "processes_resolved": max(namespace_readable.values()) if namespace_readable else 0,
        "namespaces": namespaces,
        "top_cgroups": top_cgroups,
        "source": "collector",
    }


def write_snapshot(payload):
    tmp = OUT_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp, OUT_PATH)
    os.chmod(OUT_PATH, 0o644)


def main():
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    while True:
        try:
            write_snapshot(build())
        except Exception as exc:  # noqa: BLE001 - keep the collector alive
            sys.stderr.write(f"isolation collector error: {exc}\n")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
