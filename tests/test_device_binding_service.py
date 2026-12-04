"""Tests for ``kernel_ai.services.device_binding``."""

import os
from types import SimpleNamespace

import pytest

from kernel_ai.services import device_binding as db

RELEASE = "6.8.0-test"


def _write(path, text=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def _link(target, link):
    os.makedirs(os.path.dirname(link), exist_ok=True)
    os.makedirs(target, exist_ok=True)
    os.symlink(target, link)


@pytest.fixture
def host(tmp_path, monkeypatch):
    sys_ = tmp_path / "sys"
    root = SimpleNamespace(sys=str(sys_), tmp=tmp_path)

    def device(bus, name, real, files, driver=None, module=None):
        real = os.path.join(root.sys, "devices", real)
        for fname, text in files.items():
            _write(os.path.join(real, fname), text)
        _link(real, os.path.join(root.sys, "bus", bus, "devices", name))
        _link(os.path.join(root.sys, "bus", bus), os.path.join(real, "subsystem"))
        if driver:
            drv = os.path.join(root.sys, "bus", bus, "drivers", driver)
            _link(drv, os.path.join(real, "driver"))
            _link(real, os.path.join(drv, name))
            if module and not os.path.exists(os.path.join(drv, "module")):
                _link(os.path.join(root.sys, "module", module), os.path.join(drv, "module"))
        return real

    def class_device(cls, name, real, dev=None, partition=False):
        real = os.path.join(root.sys, "devices", real)
        _write(os.path.join(real, "dev"), dev or "")
        if partition:
            _write(os.path.join(real, "partition"), "1")
        _link(real, os.path.join(root.sys, "class", cls, name))

    def irq(n, actions, count, chip="IO-APIC"):
        base = os.path.join(root.sys, "kernel", "irq", str(n))
        _write(os.path.join(base, "actions"), actions)
        _write(os.path.join(base, "chip_name"), chip)
        _write(os.path.join(base, "per_cpu_count"), f"{count},0")

    root.device, root.class_device, root.irq = device, class_device, irq

    modules = tmp_path / "lib" / "modules"
    _write(str(modules / RELEASE / "modules.alias"), "\n".join([
        "alias pci:v00001013d000000B8sv00005853sd00000001bc*sc*i* cirrus",
        "alias pci:v00001013d000000B8sv*sd*bc*sc*i* cirrusfb",
        "alias pci:v00008086d00007113sv*sd*bc*sc*i* i2c_piix4",
        "alias acpi*:PNP0C0C:* button_extra",
    ]) + "\n")
    _write(str(modules / RELEASE / "modules.builtin.modinfo"), "xen_blkfront.alias=xen:vbd\0xen_blkfront.license=GPL\0")
    _write(str(modules / RELEASE / "modules.builtin"), "kernel/drivers/block/xen-blkfront.ko\n")
    _write(str(tmp_path / "modprobe.d" / "blacklist-framebuffer.conf"), "# fb\nblacklist cirrusfb\n")
    _write(str(tmp_path / "proc" / "modules"), "cirrus 65536 1 - Live 0x0\ni2c_piix4 32768 0 - Live 0x0\n")

    monkeypatch.setattr(db, "SYS", root.sys)
    monkeypatch.setattr(db, "MODULES_DIR", str(modules))
    monkeypatch.setattr(db, "PROC_MODULES", str(tmp_path / "proc" / "modules"))
    monkeypatch.setattr(db, "MODPROBE_DIRS", (str(tmp_path / "modprobe.d"),))
    monkeypatch.setattr(db.os, "uname", lambda: SimpleNamespace(release=RELEASE))
    monkeypatch.setattr(db, "_cache", {"at": 0.0, "value": None, "release": None, "aliases": None, "builtin": None, "matches": {}})
    monkeypatch.setattr(db, "_irq_prev", {"at": None, "totals": {}})
    monkeypatch.setattr(db, "_focus_prev", {})
    monkeypatch.setattr(db, "PROC_IRQ", str(tmp_path / "proc" / "irq"))
    return root


def _build(host):
    host.device("pci", "0000:00:02.0", "pci0000:00/0000:00:02.0", {
        "modalias": "pci:v00001013d000000B8sv00005853sd00000001bc03sc00i00",
        "irq": "0",
        "dma_mask_bits": "32",
        "resource": "0x00000000f8000000 0x00000000f9ffffff 0x0000000000042208\n"
                    "0x0000000000000000 0x0000000000000000 0x0000000000000000\n"
                    "0x000000000000c100 0x000000000000c1ff 0x0000000000040101\n",
    }, driver="cirrus", module="cirrus")
    host.class_device("drm", "card0", "pci0000:00/0000:00:02.0/drm/card0", "226:0")
    host.class_device("drm", "renderD128", "pci0000:00/0000:00:02.0/drm/renderD128", "226:128")
    host.device("pci", "0000:00:01.3", "pci0000:00/0000:00:01.3", {
        "modalias": "pci:v00008086d00007113sv00001AF4sd00001100bc06sc80i00",
        "irq": "9",
    })
    host.device("xen", "vbd-768", "vbd-768", {"modalias": "xen:vbd", "devtype": "vbd", "state": "Connected"},
                driver="vbd", module="xen_blkfront")
    host.class_device("block", "xvda", "vbd-768/block/xvda", "202:0")
    host.class_device("block", "xvda1", "vbd-768/block/xvda/xvda1", "202:1", partition=True)
    host.class_device("block", "loop0", "virtual/block/loop0", "7:0")
    host.device("platform", "i8042", "platform/i8042", {"modalias": "platform:i8042"}, driver="i8042")
    host.device("platform", "pcspkr", "platform/pcspkr", {"modalias": "platform:pcspkr"})
    host.device("acpi", "PNP0C0C:00", "LNXSYSTM:00/PNP0C0C:00", {"modalias": "acpi:PNP0C0C:"}, driver="button")
    host.class_device("input", "event0", "LNXSYSTM:00/PNP0C0C:00/input/input0/event0", "13:64")
    host.class_device("input", "input0", "LNXSYSTM:00/PNP0C0C:00/input/input0")
    _write(os.path.join(host.sys, "hypervisor", "type"), "xen\n")
    _write(os.path.join(host.sys, "class", "dmi", "id", "sys_vendor"), "Xen\n")
    _write(os.path.join(host.sys, "class", "dmi", "id", "product_name"), "HVM domU\n")
    host.irq(0, "timer", 999)
    host.irq(9, "acpi", 3)
    host.irq(1, "i8042", 10)
    host.irq(55, "blkif", 100, chip="xen-dyn-lateeoi")


def _by_id(out):
    return {d["id"]: d for d in out["devices"]}


def test_fields_split_ids_only_on_buses_that_carry_them():
    assert db._fields("pci:v00001013d000000B8sv*sd*bc*sc*i*")[:3] == [("v", "00001013"), ("d", "000000B8"), ("sv", "*")]
    assert db._fields("serio:ty06pr00id00ex00") == [("ty", "06"), ("pr", "00"), ("id", "00"), ("ex", "00")]
    assert db._fields("platform:i8042") == [("name", "i8042")]
    assert db._fields("acpi:PNP0C0C:") == [("name", "PNP0C0C:")]


def test_a_driver_socket_is_shaped_by_the_ids_its_alias_pins(host):
    _build(host)
    gpu = _by_id(db.get_device_binding(now=1000.0))["0000:00:02.0"]
    assert (gpu["name"], gpu["kind"], gpu["status"], gpu["driver"], gpu["module"]) == ("00:02.0", "display", "bound", "cirrus", "cirrus")
    assert [f["value"] for f in gpu["fields"][:4]] == ["1013", "00B8", "5853", "0001"]
    cirrus, cirrusfb = gpu["candidates"]
    assert (cirrus["module"], cirrus["state"], cirrus["demands"]) == ("cirrus", "bound", [True, True, True, True, False, False, False])
    assert (cirrusfb["module"], cirrusfb["state"], cirrusfb["demands"]) == ("cirrusfb", "blacklisted", [True, True, False, False, False, False, False])
    assert cirrusfb["blacklisted_by"] == "blacklist-framebuffer.conf"
    assert gpu["resources"] == [{"kind": "mem", "size": 32 << 20, "prefetch": True}, {"kind": "io", "size": 256, "prefetch": False}]
    assert gpu["dma_bits"] == 32
    assert gpu["irqs"] == []
    assert gpu["class_devices"] == [{"class": "drm", "name": "card0", "dev": "226:0"}]


def test_unbound_device_whose_driver_is_loaded_was_refused(host):
    _build(host)
    piix = _by_id(db.get_device_binding(now=1000.0))["0000:00:01.3"]
    assert piix["status"] == "refused"
    assert [(c["module"], c["state"]) for c in piix["candidates"]] == [("i2c_piix4", "loaded")]
    assert [(i["line"], i["action"]) for i in piix["irqs"]] == [(9, "acpi")]


def test_builtin_alias_xen_state_class_devices_and_irq_by_action_name(host):
    _build(host)
    vbd = _by_id(db.get_device_binding(now=1000.0))["vbd-768"]
    assert (vbd["kind"], vbd["xen_state"], vbd["builtin"]) == ("block frontend", "Connected", True)
    assert [(c["module"], c["state"], c["demands"]) for c in vbd["candidates"]] == [("xen_blkfront", "bound", [True])]
    assert vbd["class_devices"] == [{"class": "block", "name": "xvda", "dev": "202:0"}]
    assert [(i["line"], i["chip"], i["total"], i["per_sec"]) for i in vbd["irqs"]] == [(55, "xen-dyn-lateeoi", 100, None)]

    _write(os.path.join(host.sys, "kernel", "irq", "55", "per_cpu_count"), "200,0")
    vbd = _by_id(db.get_device_binding(now=1002.0))["vbd-768"]
    assert vbd["irqs"][0]["per_sec"] == 50.0


def test_firmware_buses_show_only_devices_with_a_class_device_or_an_irq(host):
    _build(host)
    out = db.get_device_binding(now=1000.0)
    devices = _by_id(out)
    assert "pcspkr" not in devices
    assert [i["line"] for i in devices["i8042"]["irqs"]] == [1]
    button = devices["PNP0C0C:00"]
    assert button["class_devices"] == [{"class": "input", "name": "event0", "dev": "13:64"}]
    assert [(c["module"], c["state"]) for c in button["candidates"]] == [("button", "bound"), ("button_extra", "not loaded")]
    assert out["meta"]["statuses"] == {"bound": 4, "refused": 1}
    assert out["meta"]["contested"] == 2
    assert {k: out["meta"]["platform"][k] for k in ("hypervisor", "vendor", "product")} == {"hypervisor": "xen", "vendor": "Xen", "product": "HVM domU"}
    assert out["meta"]["buses"] == {"pci": 2, "xen": 1, "platform": 1, "acpi": 1}


def test_structure_is_cached_and_irq_counts_are_not(host):
    _build(host)
    first = db.get_device_binding(now=1000.0)
    host.device("pci", "0000:00:05.0", "pci0000:00/0000:00:05.0", {"modalias": "pci:v00001234d00005678sv*"})
    assert len(db.get_device_binding(now=1010.0)["devices"]) == len(first["devices"])
    assert len(db.get_device_binding(now=1000.0 + db.STATE_TTL_S + 1)["devices"]) == len(first["devices"]) + 1


def test_focus_follows_one_device_from_its_dev_node_down_to_the_bus(host):
    _build(host)
    xvda = os.path.join(host.sys, "devices", "vbd-768", "block", "xvda")
    _write(os.path.join(xvda, "queue", "scheduler"), "none [mq-deadline]\n")
    _write(os.path.join(xvda, "queue", "nr_requests"), "64\n")
    os.makedirs(os.path.join(xvda, "mq", "0"))
    _write(os.path.join(xvda, "inflight"), "       0        1\n")
    _write(os.path.join(xvda, "size"), "16777216\n")
    stat = lambda rd, wr, io_ticks: f"{rd} 0 {rd * 8} 10 {wr} 0 {wr * 8} 20 0 {io_ticks} 0\n"  # noqa: E731
    _write(os.path.join(xvda, "stat"), stat(100, 50, 1000))
    _write(os.path.join(host.tmp, "proc", "irq", "55", "effective_affinity_list"), "0\n")
    db.get_device_binding(now=1000.0)

    assert db.get_device_focus("xen:../../etc", now=1000.0) is None
    first = db.get_device_focus("xen:vbd-768", now=1000.0)
    assert first["live"] is None
    assert first["nodes"] == [{"class": "block", "name": "xvda", "dev": "202:0"}]
    info = first["class_info"]
    assert (info["scheduler"], info["hw_queues"], info["tags"], info["capacity"], info["partitions"], info["in_flight"]) == (
        "mq-deadline", 1, 64, 8 << 30, 1, [0, 1])
    assert first["driver"] == {"name": "vbd", "module": {"name": "xen_blkfront", "builtin": True}, "bound_devices": 1}
    assert first["irqs"] == [{"line": 55, "affinity": "0"}]
    assert ["xenbus state", "Connected"] in first["device"]
    assert first["topology"] == [{"name": "vbd-768", "bus": "xen", "driver": "vbd"}]

    _write(os.path.join(xvda, "stat"), stat(300, 70, 1500))
    live = db.get_device_focus("xen:vbd-768", now=1002.0)["live"]
    assert live == {"read_iops": 100.0, "write_iops": 10.0, "read_bps": 409600.0, "write_bps": 40960.0, "busy_pct": 25.0, "await_ms": 0.0}
    assert db.get_device_focus("xen:vbd-768", now=1002.1)["live"] == live
    assert db.get_device_focus("pci:0000:00:02.0", now=1003.0)["live"] is None
