"""Kernel DNA's organism: which units are the machine's body and which are the apparatus that
watches it, and what each costs and suffers, read from cgroup v2.

Roles: the body is what the machine is for (the site, nginx, sshd, the system's own units, the
administrator's sessions); the nervous system is what we run to watch it (the sensor, its
brokers and collectors, the ML worker, the agents shipping telemetry); a stimulus is load made
for the sensor to see. The CPU a unit used is the growth of its cpu.stat usage over the window
between two readings; the waits are the kernel's own ten-second pressure averages."""

import os
import re
import threading
import time

CGROUP_ROOT = os.environ.get("KERNEL_AI_CGROUP_ROOT", "/sys/fs/cgroup")
PROC_STAT = "/proc/stat"
PRESSURE_DIR = "/proc/pressure"
SYS_DEV_BLOCK = "/sys/dev/block"
NERVOUS_PREFIX = "kernel-ai-"
NERVOUS_AGENTS = frozenset({"alloy.service", "filebeat.service", "nginx-prometheus-exporter.service", "es-tunnel.service"})
STIMULUS = frozenset({"kernel-ai-crypto-exerciser.service"})
ROLES = ("body", "nervous", "stimulus")
# A rate takes two readings: a worker without one this recent takes both, half a second apart
WINDOW_MIN_S = 0.5
WINDOW_MAX_S = 60.0
# pages polling together share a reading
CACHE_S = 2.0
_UNIT_SUFFIXES = (".service", ".scope", ".socket", ".mount", ".swap", ".slice")
_RESOURCES = ("cpu", "memory", "io")

_lock = threading.Lock()
_state = {"sample": None, "payload": None, "at": 0.0}
# One unit's anatomy: what the kernel does for it under its calls
UNIT_NAME = re.compile(r"[A-Za-z0-9_.@:-]{1,64}")
ANATOMY_UNITS_MAX = 32
_MEMORY_KERNEL = ("kernel_stack", "pagetables", "slab", "percpu")
_anatomy_lock = threading.Lock()
_anatomy = {}


def role(unit):
    """body, nervous or stimulus; a unit not known as ours is body."""
    unit = str(unit or "")
    if unit in STIMULUS:
        return "stimulus"
    if unit.startswith(NERVOUS_PREFIX) or unit in NERVOUS_AGENTS:
        return "nervous"
    return "body"


def roles(units):
    """The units among ``units`` that are not body, with their role."""
    return {unit: role(unit) for unit in set(units) if unit and role(unit) != "body"}


def _read(path):
    try:
        with open(path, "r", encoding="ascii", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def _keyed(text):
    out = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            out[parts[0]] = int(parts[1])
    return out


def _pressure(text):
    """{"some": {"avg10": .., "avg60": .., "avg300": ..}, "full": {..}} as fractions of time."""
    out = {}
    for line in (text or "").splitlines():
        kind, *fields = line.split()
        values = dict(field.split("=", 1) for field in fields if "=" in field)
        try:
            out[kind] = {key: round(float(values[key]) / 100, 4) for key in ("avg10", "avg60", "avg300") if key in values}
        except ValueError:
            continue
    return out


def _cgroups(root):
    """(unit, path): init.scope and any other top-level slice or scope as itself, user.slice
    whole, and each unit under system.slice, folded as the security stream folds them."""
    # syscall_genome takes its roles from here
    from kernel_ai.services.syscall_genome import public_unit

    try:
        names = sorted(os.listdir(root))
    except OSError:
        return
    def units(path, under):
        # a template's instances sit in their own slice: system.slice/system-getty.slice/getty@tty1.service
        try:
            children = sorted(os.listdir(path))
        except OSError:
            return
        for child in children:
            inner = os.path.join(path, child)
            if not child.endswith(_UNIT_SUFFIXES) or not os.path.isdir(inner):
                continue
            if child.endswith(".slice"):
                yield from units(inner, f"{under}/{child}")
            else:
                yield public_unit(f"{under}/{child}"), inner

    for name in names:
        path = os.path.join(root, name)
        if not os.path.isdir(path):
            continue
        if name == "system.slice":
            yield from units(path, "/system.slice")
        elif name.endswith((".slice", ".scope")):
            yield public_unit(f"/{name}"), path


def _sample(root=None):
    """One reading of every unit's cgroup and of the machine: cumulative counters and the
    kernel's pressure averages, with the monotonic time it was taken."""
    root = root or CGROUP_ROOT
    units = {}
    for unit, path in _cgroups(root):
        cpu = _keyed(_read(os.path.join(path, "cpu.stat")))
        events = _keyed(_read(os.path.join(path, "memory.events")))
        memory = (_read(os.path.join(path, "memory.current")) or "").strip()
        waits = {res: _pressure(_read(os.path.join(path, f"{res}.pressure"))).get("some", {}).get("avg10")
                 for res in _RESOURCES}
        row = units.setdefault(unit, {"usage_usec": 0, "memory": 0, "oom_kills": 0, "waits": {}})
        row["usage_usec"] += cpu.get("usage_usec", 0)
        row["memory"] += int(memory) if memory.isdigit() else 0
        row["oom_kills"] += events.get("oom_kill", 0)
        # pressure does not add up: a unit folded from several cgroups waits as its worst
        for res, value in waits.items():
            if value is not None:
                row["waits"][res] = max(value, row["waits"].get(res, 0.0))
    fields = ((_read(PROC_STAT) or "").splitlines() or [""])[0].split()
    ticks = [int(v) for v in fields[1:9] if v.isdigit()] if fields[:1] == ["cpu"] else []
    ticks += [0] * (8 - len(ticks))
    user, nice, system, idle, iowait, irq, softirq, steal = ticks
    return {
        "t": time.monotonic(),
        "units": units,
        "busy": user + nice + system + irq + softirq + steal,
        "total": user + nice + system + idle + iowait + irq + softirq + steal,
        "steal": steal,
        "pressure": {res: _pressure(_read(os.path.join(PRESSURE_DIR, res))) for res in _RESOURCES},
    }


def compare(before, after, cpus):
    """What the machine and each unit did between two readings."""
    window = max(1e-6, after["t"] - before["t"])
    capacity = window * 1e6 * max(1, cpus)
    total = after["total"] - before["total"]
    busy = (after["busy"] - before["busy"]) / total if total > 0 else 0.0
    steal = (after["steal"] - before["steal"]) / total if total > 0 else 0.0
    rows = []
    shares = {name: {"cpu": 0.0, "units": 0} for name in ROLES}
    for unit, now in after["units"].items():
        was = before["units"].get(unit)
        # a unit started within the window counts from zero
        used = now["usage_usec"] - (was["usage_usec"] if was else 0)
        cpu = max(0.0, used / capacity)
        kind = role(unit)
        shares[kind]["cpu"] += cpu
        shares[kind]["units"] += 1
        # a unit that neither ran nor waited nor lost a process tells nothing
        if not (used > 0 or any(now["waits"].values()) or now["oom_kills"]):
            continue
        rows.append({
            "unit": unit,
            "role": kind,
            "cpu": round(cpu, 4),
            "cpu_wait": now["waits"].get("cpu"),
            "memory": now["memory"],
            "memory_wait": now["waits"].get("memory"),
            "io_wait": now["waits"].get("io"),
            "oom_kills": now["oom_kills"],
        })
    rows.sort(key=lambda r: (-(r["cpu_wait"] or 0), -r["cpu"], r["unit"]))
    attributed = sum(s["cpu"] for s in shares.values())
    return {
        "available": True,
        "window_s": round(window, 2),
        "cpus": cpus,
        "machine": {"busy": round(busy, 4), "steal": round(steal, 4), "pressure": after["pressure"]},
        "roles": {name: {"cpu": round(s["cpu"], 4), "units": s["units"]} for name, s in shares.items()},
        # what was busy but in no unit: kernel threads, interrupts, steal
        "kernel": round(max(0.0, busy - attributed), 4),
        "units": rows,
        "source": {"kind": "cgroup2", "fields": "cpu.stat, cpu/memory/io.pressure, memory.current, memory.events"},
    }


def _below(device):
    """The devices a stacked device (dm, md) sits on, partitions as their whole disks."""
    base = os.path.join(SYS_DEV_BLOCK, device, "slaves")
    try:
        names = os.listdir(base)
    except OSError:
        return set()
    out = set()
    for name in names:
        path = os.path.realpath(os.path.join(base, name))
        for where in (path, os.path.dirname(path)):
            number = (_read(os.path.join(where, "dev")) or "").strip()
            if number:
                out.add(number)
    return out


def _block_bytes(texts):
    """Bytes read and written to the block devices in io.stat; a device under another one listed
    carries the same bytes and is left out."""
    per = {}
    for text in texts:
        for line in (text or "").splitlines():
            if not line.strip():
                continue
            device, *fields = line.split()
            values = dict(field.split("=", 1) for field in fields if "=" in field)
            row = per.setdefault(device, [0, 0])
            for k, key in enumerate(("rbytes", "wbytes")):
                if values.get(key, "").isdigit():
                    row[k] += int(values[key])
    under = set().union(*(_below(device) for device in per)) if per else set()
    top = [row for device, row in per.items() if device not in under]
    return sum(r for r, _ in top), sum(w for _, w in top)


def _unit_reading(unit, root=None):
    """Cumulative counters of every cgroup that folds into ``unit``, summed; None if there is none.
    A controller none of them has is None."""
    root = root or CGROUP_ROOT
    paths = [path for name, path in _cgroups(root) if name == unit]
    if not paths:
        return None
    read = lambda name: [_read(os.path.join(path, name)) for path in paths]
    cpu = [_keyed(text) for text in read("cpu.stat")]
    memory = [_keyed(text) for text in read("memory.stat") if text is not None]
    io = [text for text in read("io.stat") if text is not None]
    tasks = [text.strip() for text in read("pids.current") if text is not None]
    rbytes, wbytes = _block_bytes(io)
    total = lambda key: sum(m.get(key, 0) for m in memory)
    return {
        "t": time.monotonic(),
        "user_usec": sum(c.get("user_usec", 0) for c in cpu),
        "system_usec": sum(c.get("system_usec", 0) for c in cpu),
        "rbytes": rbytes if io else None,
        "wbytes": wbytes if io else None,
        "memory": {key: total(key) for key in ("anon", "file", "sock", "shmem", *_MEMORY_KERNEL)} if memory else None,
        "tasks": sum(int(t) for t in tasks if t.isdigit()) if tasks else None,
    }


def depth(unit, before, after, cpus):
    """Where a unit's CPU went since it started, ring 3 or ring 0, and what the kernel holds or
    moves for each kernel directory its calls go to; rates between the two readings."""
    window = max(1e-6, after["t"] - before["t"])
    grew = lambda key: max(0, (after[key] or 0) - (before[key] or 0))
    used = grew("user_usec") + grew("system_usec")
    # cpu.stat splits the time between user and system by the side each timer tick lands on: a
    # window of a few seconds of a quiet unit is a few ticks, two workers' windows two answers
    life = after["user_usec"] + after["system_usec"]
    share = after["system_usec"] / life if life else None
    memory = after["memory"]
    io = after["rbytes"] is not None and before["rbytes"] is not None
    return {
        "available": True,
        "unit": unit,
        "role": role(unit),
        "window_s": round(window, 2),
        "cpus": cpus,
        "cpu": round(used / (window * 1e6 * max(1, cpus)), 4),
        "ring0": {"share": round(share, 4) if share is not None else None,
                  "system_s": round(after["system_usec"] / 1e6, 1), "user_s": round(after["user_usec"] / 1e6, 1)},
        "depth": {
            "fs": {"cache": memory["file"] if memory else None,
                   "block_bps": round((grew("rbytes") + grew("wbytes")) / window) if io else None,
                   "read": after["rbytes"], "written": after["wbytes"]} if io or memory else None,
            "net": {"sock": memory["sock"]} if memory else None,
            "mm": {"anon": memory["anon"], "kernel": sum(memory[key] for key in _MEMORY_KERNEL)} if memory else None,
            "sched": {"tasks": after["tasks"]} if after["tasks"] is not None else None,
            "ipc": {"shmem": memory["shmem"]} if memory else None,
        },
        "source": {"kind": "cgroup2", "fields": "cpu.stat user/system, io.stat, memory.stat, pids.current"},
    }


def anatomy(unit):
    """One unit's ring 0 share and depth over the window since its last reading in this worker."""
    if not isinstance(unit, str) or not UNIT_NAME.fullmatch(unit):
        raise ValueError("unit must be a unit name")
    if not os.path.exists(os.path.join(CGROUP_ROOT, "cgroup.controllers")):
        return {"available": False, "unit": unit, "source": {"kind": "cgroup2", "reason": "no-cgroup2"}}
    gone = {"available": False, "unit": unit, "source": {"kind": "cgroup2", "reason": "unit-not-found"}}
    with _anatomy_lock:
        now = time.monotonic()
        held = _anatomy.get(unit)
        if held and now - held["at"] < CACHE_S:
            return held["payload"]
        before = held["sample"] if held else None
        if before is None or now - before["t"] > WINDOW_MAX_S:
            before = _unit_reading(unit)
            if before is None:
                return gone
            time.sleep(WINDOW_MIN_S)
        after = _unit_reading(unit)
        if after is None:
            _anatomy.pop(unit, None)
            return gone
        payload = depth(unit, before, after, os.cpu_count() or 1)
        _anatomy[unit] = {"sample": after, "payload": payload, "at": after["t"]}
        while len(_anatomy) > ANATOMY_UNITS_MAX:
            _anatomy.pop(min(_anatomy, key=lambda name: _anatomy[name]["at"]))
        return payload


def vitals():
    if not os.path.exists(os.path.join(CGROUP_ROOT, "cgroup.controllers")):
        return {"available": False, "units": [], "source": {"kind": "cgroup2", "reason": "no-cgroup2"}}
    with _lock:
        now = time.monotonic()
        if _state["payload"] is not None and now - _state["at"] < CACHE_S:
            return _state["payload"]
        before = _state["sample"]
        if before is None or now - before["t"] > WINDOW_MAX_S:
            before = _sample()
            time.sleep(WINDOW_MIN_S)
        after = _sample()
        payload = compare(before, after, os.cpu_count() or 1)
        _state.update(sample=after, payload=payload, at=after["t"])
        return payload
