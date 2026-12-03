#!/usr/bin/env python3
"""Publish a compact, unprivileged-readable snapshot of the SLUB caches.

``/proc/slabinfo`` is root-only on the kernels this project runs.  The web
application must not gain that privilege, so this read-only collector samples
the file at a deliberately slow cadence and atomically publishes the parsed
counters in tmpfs.
"""

import json
import os
import sys
import time


SLABINFO_PATH = os.environ.get("SLABINFO_PATH", "/proc/slabinfo")
OUT_PATH = os.environ.get("SLABINFO_OUT", "/run/kernel-ai/slabinfo.json")
INTERVAL = float(os.environ.get("SLABINFO_INTERVAL", "5"))
PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")


def parse(text):
    caches = []
    for line in text.splitlines():
        if not line or line.startswith(("slabinfo ", "#")):
            continue
        left, marker, right = line.partition(": slabdata ")
        if not marker:
            continue
        fields = left.split()
        slab_fields = right.split()
        if len(fields) < 6 or len(slab_fields) < 2:
            continue
        try:
            name = fields[0]
            active_objs, num_objs, object_size, objs_per_slab, pages_per_slab = (
                int(value) for value in fields[1:6]
            )
            active_slabs, num_slabs = (int(value) for value in slab_fields[:2])
        except ValueError:
            continue
        reserved_bytes = num_slabs * pages_per_slab * PAGE_SIZE
        active_bytes = active_objs * object_size
        caches.append({
            "name": name,
            "active_objs": active_objs,
            "num_objs": num_objs,
            "object_size": object_size,
            "objs_per_slab": objs_per_slab,
            "pages_per_slab": pages_per_slab,
            "active_slabs": active_slabs,
            "num_slabs": num_slabs,
            "active_bytes": active_bytes,
            "reserved_bytes": reserved_bytes,
            "occupancy": round(active_objs / num_objs, 4) if num_objs else 0.0,
        })
    return caches


def write_snapshot(caches):
    tmp = OUT_PATH + ".tmp"
    payload = {
        "ts": time.time(),
        "page_size": PAGE_SIZE,
        "cache_count": len(caches),
        "caches": caches,
    }
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, separators=(",", ":"))
    os.replace(tmp, OUT_PATH)
    os.chmod(OUT_PATH, 0o644)


def main():
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    while True:
        try:
            with open(SLABINFO_PATH, "r", encoding="utf-8", errors="replace") as handle:
                write_snapshot(parse(handle.read()))
        except FileNotFoundError:
            sys.stderr.write(f"slabinfo not found at {SLABINFO_PATH}\n")
        except PermissionError:
            sys.stderr.write("permission denied reading slabinfo (need root)\n")
        except Exception as error:  # noqa: BLE001 - keep the collector alive
            sys.stderr.write(f"slabinfo collector error: {error}\n")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
