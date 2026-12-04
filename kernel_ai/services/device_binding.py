"""Which driver holds each device, and which other drivers would fit it.

The kernel's driver model as sysfs shows it: a device on a bus presents its IDs as a
modalias; a driver carries an ID table that the build turns into modules.alias lines.
The bus binds a device to the first matching driver whose probe() accepts it; the other
matching drivers lost, are blacklisted, or are not loaded. On top, the bound driver
registers class devices (a disk, a NIC, an input node) that userspace reaches.

Read without root; nothing is spawned. Resources are reported by kind and size, not
address. IRQs are attributed through the PCI irq/msi files, or else by the action name
the driver gave request_irq(), which is a convention rather than a link.
"""

from __future__ import annotations

import fnmatch
import os
import re
import threading
import time

STATE_TTL_S = 30.0
MAX_DEVICES = 16
MAX_CLASS_DEVICES = 4

SYS = "/sys"
MODULES_DIR = "/lib/modules"
PROC_MODULES = "/proc/modules"
PROC_IRQ = "/proc/irq"
MODPROBE_DIRS = ("/etc/modprobe.d", "/run/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d")

# Buses whose every device is shown; devices on the others only when they carry a class
# device or own an IRQ (platform, acpi and pnp hold hundreds of firmware nodes).
HARDWARE_BUSES = ("pci", "xen", "virtio", "usb", "serio", "amba", "mmc", "sdio", "spi", "i2c", "hid")
OTHER_BUSES = ("platform", "pnp", "acpi", "scsi", "hdaudio")
BUS_ORDER = HARDWARE_BUSES + OTHER_BUSES
CLASSES = ("block", "net", "drm", "input", "tty", "sound")

# request_irq() names that are neither the driver, the module nor a class device.
_IRQ_ACTIONS = {"xen_blkfront": ("blkif",)}

_PCI_CLASS = {
    "00": "unclassified", "01": "storage", "02": "network", "03": "display", "04": "multimedia",
    "05": "memory", "06": "bridge", "07": "communication", "08": "system", "09": "input",
    "0C": "serial bus", "0D": "wireless", "FF": "vendor specific",
}
_VIRTIO_KIND = {1: "network", 2: "block", 3: "console", 4: "entropy", 5: "balloon", 8: "scsi", 9: "9p", 16: "gpu", 18: "input", 19: "vsock"}
_XEN_KIND = {"vbd": "block frontend", "vif": "network frontend", "vkbd": "input frontend", "vfb": "display frontend"}

_FIELD = re.compile(r"([a-z]+)([0-9A-F*?\[\]]+)")
_FIELDED = ("pci", "usb", "serio", "virtio", "hid")

_lock = threading.Lock()
_cache = {"at": 0.0, "value": None, "release": None, "aliases": None, "builtin": None, "matches": {}}
_irq_prev = {"at": None, "totals": {}}


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read().strip()
    except OSError:
        return None


def _listdir(path):
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def _module_name(name):
    return name.replace("-", "_") if name else name


def _link_name(path):
    try:
        return os.path.basename(os.path.realpath(path)) if os.path.islink(path) else None
    except OSError:
        return None


def _fields(modalias):
    """Split a modalias, or an alias pattern, into (key, value) fields: pci, usb, serio,
    virtio and hid carry lowercase keys before uppercase hex; other buses one name."""
    if not modalias or ":" not in modalias:
        return []
    prefix, rest = modalias.split(":", 1)
    if prefix.rstrip("*") in _FIELDED:
        parts = _FIELD.findall(rest)
        if parts and "".join(k + v for k, v in parts) == rest:
            return parts
    return [("name", rest)]


def _load_aliases(release):
    """Alias tables of loadable modules (modules.alias) and of built-in drivers, whose
    aliases live as NUL-separated `module.alias=pattern` entries in modules.builtin.modinfo."""
    pairs = []
    base = os.path.join(MODULES_DIR, release)
    for line in (_read(os.path.join(base, "modules.alias")) or "").splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "alias":
            pairs.append((parts[1], parts[2]))
    for entry in (_read(os.path.join(base, "modules.builtin.modinfo")) or "").split("\0"):
        module, sep, pattern = entry.partition(".alias=")
        if sep and module and pattern:
            pairs.append((pattern, module))
    aliases = {}
    for pattern, module in pairs:
        prefix = pattern.split(":", 1)[0].rstrip("*") if ":" in pattern else ""
        if not prefix:
            continue
        literal = re.split(r"[*?\[]", pattern, maxsplit=1)[0]
        aliases.setdefault(prefix, []).append((literal, pattern, _module_name(module)))
    builtin = set()
    for line in (_read(os.path.join(base, "modules.builtin")) or "").splitlines():
        if line.endswith(".ko"):
            builtin.add(_module_name(os.path.basename(line)[:-3]))
    return aliases, builtin


def _blacklist():
    """module -> the modprobe.d file that blocks its autoload (first one wins)."""
    out = {}
    for d in MODPROBE_DIRS:
        for name in _listdir(d):
            if not name.endswith(".conf"):
                continue
            for line in (_read(os.path.join(d, name)) or "").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "blacklist":
                    out.setdefault(_module_name(parts[1]), name)
                elif len(parts) >= 3 and parts[0] == "install" and parts[2] in ("/bin/true", "/bin/false", "/usr/bin/true", "/usr/bin/false"):
                    out.setdefault(_module_name(parts[1]), name)
    return out


def _loaded_modules():
    text = _read(PROC_MODULES) or ""
    return {_module_name(line.split()[0]) for line in text.splitlines() if line.strip()}


def _matches(modalias, aliases, memo):
    """(pattern, module) pairs whose alias matches, the most specific per module."""
    if modalias in memo:
        return memo[modalias]
    best = {}
    for literal, pattern, module in aliases.get(modalias.split(":", 1)[0], ()):
        if modalias.startswith(literal) and fnmatch.fnmatchcase(modalias, pattern):
            fixed = sum(1 for _, v in _fields(pattern) if not any(c in v for c in "*?["))
            if module not in best or fixed > best[module][1]:
                best[module] = (pattern, fixed)
    memo[modalias] = [(pattern, module) for module, (pattern, _) in sorted(best.items())]
    return memo[modalias]


def _demands(device_fields, pattern):
    """Per device field, whether the alias pins it (True) or leaves it open (False)."""
    pinned = {k: not any(c in v for c in "*?[") for k, v in _fields(pattern)}
    return [pinned.get(k, False) for k, _ in device_fields]


def _display(bus, key, value):
    if (bus, key) in {("pci", "v"), ("pci", "d"), ("pci", "sv"), ("pci", "sd"), ("virtio", "d"), ("virtio", "v"), ("hid", "v"), ("hid", "p")}:
        return value[-4:]
    return value


def _kind(bus, path, fields):
    values = dict(fields)
    if bus == "pci":
        return _PCI_CLASS.get(values.get("bc", "").upper(), "pci")
    if bus == "virtio":
        try:
            return _VIRTIO_KIND.get(int(values.get("d", "0"), 16), "virtio")
        except ValueError:
            return "virtio"
    if bus == "xen":
        devtype = _read(os.path.join(path, "devtype"))
        return _XEN_KIND.get(devtype, devtype or "xen")
    if bus == "serio":
        return _read(os.path.join(path, "description")) or "serio"
    if bus == "usb":
        return "usb interface"
    return bus


def _resources(path):
    out = []
    for line in (_read(os.path.join(path, "resource")) or "").splitlines()[:7]:
        try:
            start, end, flags = (int(x, 16) for x in line.split()[:3])
        except ValueError:
            continue
        if not end:
            continue
        kind = "io" if flags & 0x100 else ("mem" if flags & 0x200 else None)
        if kind:
            out.append({"kind": kind, "size": end - start + 1, "prefetch": bool(flags & 0x2000)})
    return out


def _irq_table():
    table = {}
    base = os.path.join(SYS, "kernel", "irq")
    for name in _listdir(base):
        if not name.isdigit():
            continue
        actions = [a for a in (_read(os.path.join(base, name, "actions")) or "").split(",") if a]
        if actions:
            table[int(name)] = {"actions": actions, "chip": _read(os.path.join(base, name, "chip_name"))}
    return table


def _irq_totals(lines):
    out = {}
    for n in lines:
        counts = _read(os.path.join(SYS, "kernel", "irq", str(n), "per_cpu_count")) or ""
        try:
            out[n] = sum(int(c) for c in counts.split(",") if c)
        except ValueError:
            continue
    return out


def _irq_lines(path, bus, names, table):
    lines = set()
    if bus == "pci":
        line = _read(os.path.join(path, "irq"))
        if line and line.isdigit() and int(line) > 0 and int(line) in table:
            lines.add(int(line))
        lines.update(int(n) for n in _listdir(os.path.join(path, "msi_irqs")) if n.isdigit() and int(n) in table)
    for n, irq in table.items():
        for action in irq["actions"]:
            if any(action == name or action.startswith(name + "-") for name in names if name):
                lines.add(n)
    return sorted(lines)


def _class_devices():
    """realpath -> class devices that live under it, partitions and virtual ones left out."""
    out = []
    for cls in CLASSES:
        base = os.path.join(SYS, "class", cls)
        for name in _listdir(base):
            if cls == "drm" and not re.match(r"^card\d+$", name):
                continue
            if cls == "input" and not re.match(r"^event\d+$", name):
                continue
            entry = os.path.join(base, name)
            real = os.path.realpath(entry)
            if "/devices/virtual/" in real or os.path.exists(os.path.join(real, "partition")):
                continue
            out.append((real, {"class": cls, "name": name, "dev": _read(os.path.join(real, "dev"))}))
    return out


def _bus_devices():
    out = []
    for bus in BUS_ORDER:
        base = os.path.join(SYS, "bus", bus, "devices")
        for name in _listdir(base):
            path = os.path.join(base, name)
            if bus == "usb" and ":" not in name:
                continue
            out.append((bus, name, path, os.path.realpath(path)))
    return out


def _owner(real, devices):
    best = None
    for i, (_, _, _, dev_real) in enumerate(devices):
        if real.startswith(dev_real + "/") and (best is None or len(dev_real) > len(devices[best][3])):
            best = i
    return best


def _status(driver, candidates):
    if driver:
        return "bound"
    states = {c["state"] for c in candidates}
    if "loaded" in states:
        return "refused"
    if "blacklisted" in states:
        return "blacklisted"
    if candidates:
        return "not loaded"
    return "no driver"


def _structure(release):
    if _cache["release"] != release or _cache["aliases"] is None:
        _cache["aliases"], _cache["builtin"] = _load_aliases(release)
        _cache["matches"] = {}
        _cache["release"] = release
    aliases, builtin, memo = _cache["aliases"], _cache["builtin"], _cache["matches"]
    blacklist = _blacklist()
    modules = _loaded_modules()
    loaded = modules | builtin
    table = _irq_table()
    devices = _bus_devices()
    classes = {}
    for real, entry in _class_devices():
        owner = _owner(real, devices)
        if owner is not None:
            classes.setdefault(owner, []).append(entry)

    rows = []
    for i, (bus, name, path, _) in enumerate(devices):
        modalias = _read(os.path.join(path, "modalias")) or ""
        driver = _link_name(os.path.join(path, "driver"))
        if bus == "usb" and driver == "hub":
            continue
        module = _module_name(_link_name(os.path.join(path, "driver", "module")))
        bound = module or _module_name(driver)
        own = sorted(classes.get(i, []), key=lambda c: (c["class"], len(c["name"]), c["name"]))
        names = {driver, module, name} | {c["name"] for c in own} | set(_IRQ_ACTIONS.get(module or "", ()))
        irqs = _irq_lines(path, bus, names, table)
        if bus in OTHER_BUSES and not own and not irqs:
            continue
        fields = _fields(modalias)
        candidates = []
        for pattern, cand in _matches(modalias, aliases, memo) if modalias else ():
            if cand == bound:
                state = "bound"
            elif cand in blacklist:
                state = "blacklisted"
            elif cand in loaded:
                state = "loaded"
            else:
                state = "not loaded"
            entry = {"module": cand, "state": state, "pattern": pattern, "demands": _demands(fields, pattern)}
            if state == "blacklisted":
                entry["blacklisted_by"] = blacklist[cand]
            candidates.append(entry)
        if driver and not any(c["state"] == "bound" for c in candidates):
            candidates.insert(0, {"module": bound, "state": "bound", "pattern": None, "demands": None})
        candidates.sort(key=lambda c: (c["state"] != "bound", c["module"]))
        row = {
            "bus": bus,
            "id": name,
            "name": name[5:] if bus == "pci" and name.startswith("0000:") else name,
            "kind": _kind(bus, path, fields),
            "modalias": modalias,
            "fields": [{"key": k, "value": _display(bus, k, v)} for k, v in fields],
            "driver": driver,
            "module": module,
            "builtin": bool(bound) and bound not in modules,
            "candidates": candidates,
            "status": _status(driver, candidates),
            "irq_lines": [{"line": n, "chip": table[n]["chip"], "action": ",".join(table[n]["actions"])} for n in irqs],
            "class_devices": own[:MAX_CLASS_DEVICES],
            "class_more": max(0, len(own) - MAX_CLASS_DEVICES),
        }
        if bus == "pci":
            row["resources"] = _resources(path)
            bits = _read(os.path.join(path, "dma_mask_bits"))
            row["dma_bits"] = int(bits) if bits and bits.isdigit() else None
        if bus == "xen":
            row["xen_state"] = _read(os.path.join(path, "state"))
        rows.append(row)
    return rows


def _platform():
    dmi = os.path.join(SYS, "class", "dmi", "id")
    return {
        "hypervisor": _read(os.path.join(SYS, "hypervisor", "type")),
        "vendor": _read(os.path.join(dmi, "sys_vendor")),
        "product": _read(os.path.join(dmi, "product_name")),
        "cpus": os.cpu_count(),
    }


def _interest(row):
    contested = any(c["state"] != "bound" for c in row["candidates"])
    return 2 if row["status"] != "bound" or contested or row["class_devices"] else 1


def get_device_binding(now=None):
    now = time.time() if now is None else now
    with _lock:
        if _cache["value"] is None or now - _cache["at"] >= STATE_TTL_S:
            rows = _structure(os.uname().release)
            keep = sorted(range(len(rows)), key=lambda i: (-_interest(rows[i]), i))[:MAX_DEVICES]
            buses, statuses = {}, {}
            for row in rows:
                buses[row["bus"]] = buses.get(row["bus"], 0) + 1
                statuses[row["status"]] = statuses.get(row["status"], 0) + 1
            contested = sum(1 for r in rows if r["status"] == "bound" and any(c["state"] != "bound" for c in r["candidates"]))
            _cache["value"] = {
                "rows": [rows[i] for i in sorted(keep)], "total": len(rows), "buses": buses,
                "statuses": statuses, "contested": contested, "platform": _platform(),
            }
            _cache["at"] = now
        value = _cache["value"]

        lines = sorted({irq["line"] for row in value["rows"] for irq in row["irq_lines"]})
        totals = _irq_totals(lines)
        prev_at, prev = _irq_prev["at"], _irq_prev["totals"]
        dt = now - prev_at if prev_at else None
        _irq_prev["at"], _irq_prev["totals"] = now, totals

    devices = []
    for row in value["rows"]:
        irqs = []
        for irq in row["irq_lines"]:
            total = totals.get(irq["line"])
            rate = None
            if dt and dt > 0.2 and total is not None and irq["line"] in prev:
                rate = round(max(0, total - prev[irq["line"]]) / dt, 2)
            irqs.append({**irq, "total": total, "per_sec": rate})
        devices.append({**{k: v for k, v in row.items() if k != "irq_lines"}, "irqs": irqs})
    return {
        "available": bool(devices),
        "devices": devices,
        "meta": {
            "shown": len(devices),
            "total": value["total"],
            "buses": value["buses"],
            "platform": value["platform"],
            "statuses": value["statuses"],
            "contested": value["contested"],
        },
    }


# --- one device in depth -------------------------------------------------------------

# Per focused device: the last counter sample and the rates derived from it.
_focus_prev = {}
FOCUS_KEEP_S = 120.0
_BLOCK_STAT = ("rd_ios", "rd_merges", "rd_sectors", "rd_ticks", "wr_ios", "wr_merges", "wr_sectors", "wr_ticks",
               "in_flight", "io_ticks")
_NET_STATS = ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_dropped", "tx_dropped", "rx_errors", "tx_errors")
_VIRTIO_STATUS = ((1, "ack"), (2, "driver"), (8, "features ok"), (4, "driver ok"), (64, "needs reset"), (128, "failed"))
_HID_BUS = {"0003": "usb", "0005": "bluetooth", "0018": "i2c", "0006": "virtual"}


def _int(text):
    try:
        return int(text)
    except (TypeError, ValueError):
        return None


def _subsystem(path):
    """('bus' | 'class', name) for a sysfs device directory, or None."""
    link = os.path.join(path, "subsystem")
    if not os.path.islink(link):
        return None
    target = os.path.realpath(link)
    return os.path.basename(os.path.dirname(target)), os.path.basename(target)


def _topology(real):
    """The chain of sysfs devices from the root of /sys/devices down to this one."""
    root = os.path.join(os.path.realpath(SYS), "devices")
    rel = os.path.relpath(real, root)
    if rel.startswith(".."):
        return []
    chain, cur = [], root
    for part in rel.split(os.sep):
        cur = os.path.join(cur, part)
        sub = _subsystem(cur)
        chain.append({
            "name": part,
            "bus": sub[1] if sub and sub[0] == "bus" else None,
            "driver": _link_name(os.path.join(cur, "driver")),
        })
    return chain


def _own_class_devices(real):
    """Class devices registered under this device and not under a deeper bus device."""
    out = []
    for cls in CLASSES:
        base = os.path.join(SYS, "class", cls)
        for name in _listdir(base):
            cr = os.path.realpath(os.path.join(base, name))
            if not cr.startswith(real + "/") or os.path.exists(os.path.join(cr, "partition")):
                continue
            d, deeper = os.path.dirname(cr), False
            while d != real and d.startswith(real):
                sub = _subsystem(d)
                if sub and sub[0] == "bus":
                    deeper = True
                    break
                d = os.path.dirname(d)
            if not deeper:
                out.append({"class": cls, "name": name, "dev": _read(os.path.join(cr, "dev")), "path": cr})
    out.sort(key=lambda c: (c["class"], len(c["name"]), c["name"]))
    return out


def _class_info(nodes, counters):
    """Facts about the subsystem the class devices hand the device to, plus raw counters."""
    if not nodes:
        return None
    first = nodes[0]
    cls, name, path = first["class"], first["name"], first["path"]
    if cls == "block":
        q = os.path.join(path, "queue")
        sched = _read(os.path.join(q, "scheduler")) or ""
        active = re.search(r"\[([^\]]+)\]", sched)
        stat = (_read(os.path.join(path, "stat")) or "").split()
        if len(stat) >= len(_BLOCK_STAT):
            counters.update({f"block.{k}": int(v) for k, v in zip(_BLOCK_STAT, stat)})
        sectors = _int(_read(os.path.join(path, "size")))
        return {
            "class": cls, "name": name,
            "scheduler": active.group(1) if active else (sched or None),
            "hw_queues": len(_listdir(os.path.join(path, "mq"))) or None,
            "tags": _int(_read(os.path.join(q, "nr_requests"))),
            "rotational": _read(os.path.join(q, "rotational")) == "1",
            "capacity": sectors * 512 if sectors is not None else None,
            "partitions": sum(1 for p in _listdir(path) if os.path.exists(os.path.join(path, p, "partition"))),
            "in_flight": [_int(x) for x in (_read(os.path.join(path, "inflight")) or "").split()[:2]] or None,
        }
    if cls == "net":
        stats = os.path.join(path, "statistics")
        for k in _NET_STATS:
            v = _int(_read(os.path.join(stats, k)))
            if v is not None:
                counters[f"net.{k}"] = v
        queues = _listdir(os.path.join(path, "queues"))
        speed = _int(_read(os.path.join(path, "speed")))
        return {
            "class": cls, "name": name,
            "rx_queues": sum(1 for x in queues if x.startswith("rx-")),
            "tx_queues": sum(1 for x in queues if x.startswith("tx-")),
            "mtu": _int(_read(os.path.join(path, "mtu"))),
            "operstate": _read(os.path.join(path, "operstate")),
            "speed": speed if speed and speed > 0 else None,
            "tx_queue_len": _int(_read(os.path.join(path, "tx_queue_len"))),
            "drops": sum(counters.get(f"net.{k}", 0) for k in ("rx_dropped", "tx_dropped")),
            "errors": sum(counters.get(f"net.{k}", 0) for k in ("rx_errors", "tx_errors")),
        }
    if cls == "drm":
        base = os.path.join(SYS, "class", "drm")
        return {"class": cls, "name": name, "connectors": [
            {"name": c[len(name) + 1:], "status": _read(os.path.join(base, c, "status"))}
            for c in _listdir(base) if c.startswith(name + "-")][:6]}
    if cls == "input":
        names = []
        for n in nodes:
            label = _read(os.path.join(os.path.dirname(n["path"]), "name")) if re.match(r"^event\d+$", n["name"]) else None
            if label and label not in names:
                names.append(label)
        return {"class": cls, "name": name, "inputs": names[:4]}
    if cls == "sound":
        streams = [n["name"] for n in nodes if n["name"].startswith("pcm")]
        card = next((n for n in nodes if re.match(r"^card\d+$", n["name"])), None)
        return {"class": cls, "name": name, "card": _read(os.path.join(card["path"], "id")) if card else None,
                "playback": sum(1 for s in streams if s.endswith("p")), "capture": sum(1 for s in streams if s.endswith("c"))}
    if cls == "tty":
        return {"class": cls, "name": name, "ports": sum(1 for n in nodes if n["class"] == "tty")}
    return {"class": cls, "name": name}


def _module_info(module, builtin):
    if not module:
        return None
    if builtin:
        return {"name": module, "builtin": True}
    for line in (_read(PROC_MODULES) or "").splitlines():
        parts = line.split()
        if len(parts) >= 5 and _module_name(parts[0]) == module:
            return {"name": module, "builtin": False, "size": _int(parts[1]), "refcount": _int(parts[2]),
                    "used_by": [m for m in parts[3].split(",") if m and m != "-"], "state": parts[4]}
    return {"name": module, "builtin": False}


def _bound_count(bus, driver):
    base = os.path.join(SYS, "bus", bus, "drivers", driver or "")
    if not driver or not os.path.isdir(base):
        return None
    devices = os.path.realpath(os.path.join(SYS, "devices"))
    return sum(1 for n in _listdir(base) if os.path.islink(os.path.join(base, n))
               and os.path.realpath(os.path.join(base, n)).startswith(devices + "/"))


def _device_facts(bus, path, real):
    """[key, value] pairs the bus publishes about the device itself."""
    facts = []
    add = lambda k, v: facts.append([k, v]) if v not in (None, "", []) else None  # noqa: E731
    if bus == "pci":
        add("revision", _read(os.path.join(path, "revision")))
        add("msi vectors", len(_listdir(os.path.join(path, "msi_irqs"))) or None)
        add("link", " x".join(x for x in (_read(os.path.join(path, "current_link_speed")),
                                           _read(os.path.join(path, "current_link_width"))) if x) or None)
        numa = _int(_read(os.path.join(path, "numa_node")))
        add("numa node", numa if numa is not None and numa >= 0 else None)
    elif bus == "virtio":
        bits = _read(os.path.join(path, "features")) or ""
        add("features", f"{bits.count('1')} of {len(bits)}" if bits else None)
        status = _read(os.path.join(path, "status"))
        try:
            code = int(status, 16) if status else None
        except ValueError:
            code = None
        add("status", " · ".join(n for bit, n in _VIRTIO_STATUS if code is not None and code & bit) or status)
    elif bus == "xen":
        add("xenbus state", _read(os.path.join(path, "state")))
        add("xenstore node", _read(os.path.join(path, "nodename")))
    elif bus == "usb":
        parent = os.path.dirname(real)
        add("product", " ".join(x for x in (_read(os.path.join(parent, "manufacturer")), _read(os.path.join(parent, "product"))) if x))
        speed = _read(os.path.join(parent, "speed"))
        add("speed", f"{speed} Mb/s" if speed else None)
        add("usb", (_read(os.path.join(parent, "version")) or "").strip() or None)
        add("interface", "/".join(x for x in (_read(os.path.join(path, k)) for k in ("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol")) if x) or None)
        add("endpoints", _int(_read(os.path.join(path, "bNumEndpoints"))))
        add("authorized", {"1": "yes", "0": "no"}.get(_read(os.path.join(parent, "authorized"))))
        add("parent power", _read(os.path.join(parent, "power", "runtime_status")))
    elif bus == "hid":
        parts = os.path.basename(path).split(":")
        add("transport", _HID_BUS.get(parts[0], parts[0]) if parts else None)
    elif bus == "serio":
        add("port", _read(os.path.join(path, "description")))
        add("firmware id", _read(os.path.join(path, "firmware_id")))
        add("bind mode", _read(os.path.join(path, "bind_mode")))
    elif bus == "scsi":
        add("model", " ".join(x for x in (_read(os.path.join(path, k)) for k in ("vendor", "model", "rev")) if x))
    if bus in ("platform", "pnp", "acpi", "serio"):
        node = os.path.join(path, "firmware_node") if bus != "acpi" else path
        add("acpi path", _read(os.path.join(node, "path")))
        add("acpi hid", _read(os.path.join(node, "hid")))
    if bus == "pnp":
        add("pnp id", _read(os.path.join(path, "id")))
    add("driver_override", (lambda v: None if v in (None, "(null)") else v)(_read(os.path.join(path, "driver_override"))))
    return facts


def _irq_affinity(line):
    return _read(os.path.join(PROC_IRQ, str(line), "effective_affinity_list")) or _read(
        os.path.join(PROC_IRQ, str(line), "smp_affinity_list"))


def get_device_focus(key, now=None):
    """Depth of one shown device ("bus:id"): /dev nodes, the subsystem behind them, the
    driver and module, IRQ affinity, what the bus says about the device, and the sysfs
    chain it hangs from. Counters come back as per-second rates from the second call on."""
    now = time.time() if now is None else now
    bus, _, dev_id = (key or "").partition(":")
    with _lock:
        value = _cache["value"]
        row = next((r for r in value["rows"] if r["bus"] == bus and r["id"] == dev_id), None) if value else None
    if row is None:
        return None
    path = os.path.join(SYS, "bus", bus, "devices", dev_id)
    real = os.path.realpath(path)
    found = _own_class_devices(real)
    nodes = [n for n in found if n["dev"] or n["class"] == "net"]
    counters = {}
    info = _class_info(nodes[:1] + [n for n in found if n not in nodes[:1]], counters)
    with _lock:
        for stale in [k for k, e in _focus_prev.items() if now - e["at"] > FOCUS_KEEP_S]:
            del _focus_prev[stale]
        prev = _focus_prev.get(key)
        if prev is None:
            rates = None
            _focus_prev[key] = {"at": now, "counters": counters, "rates": None}
        elif now - prev["at"] > 0.2:
            dt = now - prev["at"]
            rates = {k: round(max(0, v - prev["counters"][k]) / dt, 2) for k, v in counters.items() if k in prev["counters"]}
            _focus_prev[key] = {"at": now, "counters": counters, "rates": rates}
        else:
            rates = prev["rates"]
    live = None
    if rates is not None and info and info["class"] == "block" and "block.rd_ios" in rates:
        ios = rates["block.rd_ios"] + rates["block.wr_ios"]
        live = {
            "read_iops": rates["block.rd_ios"], "write_iops": rates["block.wr_ios"],
            "read_bps": rates["block.rd_sectors"] * 512, "write_bps": rates["block.wr_sectors"] * 512,
            "busy_pct": round(min(100.0, rates["block.io_ticks"] / 10.0), 1),
            "await_ms": round((rates["block.rd_ticks"] + rates["block.wr_ticks"]) / ios, 2) if ios else None,
        }
    elif rates is not None and info and info["class"] == "net" and "net.rx_bytes" in rates:
        live = {k: rates[f"net.{k}"] for k in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets") if f"net.{k}" in rates}
    module = row["module"] or _module_name(row["driver"])
    return {
        "key": key,
        "nodes": [{k: n[k] for k in ("class", "name", "dev")} for n in nodes[:12]],
        "nodes_more": max(0, len(nodes) - 12),
        "class_info": info,
        "live": live,
        "driver": {
            "name": row["driver"],
            "module": _module_info(module, row["builtin"]),
            "bound_devices": _bound_count(bus, row["driver"]),
        },
        "irqs": [{"line": irq["line"], "affinity": _irq_affinity(irq["line"])} for irq in row["irq_lines"]],
        "device": _device_facts(bus, path, real),
        "power": {"runtime": _read(os.path.join(path, "power", "runtime_status")),
                  "control": _read(os.path.join(path, "power", "control"))},
        "topology": _topology(real),
    }
