"""Tests for ``kernel_ai.services.organism``."""

import pytest

from kernel_ai.services import organism as svc

PSI = "some avg10={} avg60=1.00 avg300=0.50 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"


@pytest.fixture(autouse=True)
def fresh_state(monkeypatch):
    monkeypatch.setattr(svc, "_state", {"sample": None, "payload": None, "at": 0.0})


def _cgroup(path, usage, memory=0, cpu_wait="0.00", oom_kills=0):
    path.mkdir(parents=True, exist_ok=True)
    (path / "cpu.stat").write_text(f"usage_usec {usage}\nuser_usec {usage}\nsystem_usec 0\n")
    (path / "memory.current").write_text(f"{memory}\n")
    (path / "memory.events").write_text(f"low 0\nhigh 0\nmax 0\noom 0\noom_kill {oom_kills}\n")
    (path / "cpu.pressure").write_text(PSI.format(cpu_wait))
    (path / "memory.pressure").write_text(PSI.format("0.00"))
    (path / "io.pressure").write_text(PSI.format("0.00"))


def _machine(tmp_path, monkeypatch, busy, idle, steal=0):
    stat = tmp_path / "stat"
    stat.write_text(f"cpu  {busy} 0 0 {idle} 0 0 0 {steal} 0 0\ncpu0 0 0 0 0 0 0 0 0 0 0\n")
    pressure = tmp_path / "pressure"
    pressure.mkdir(exist_ok=True)
    for res in ("cpu", "memory", "io"):
        (pressure / res).write_text(PSI.format("34.62" if res == "cpu" else "0.00"))
    monkeypatch.setattr(svc, "PROC_STAT", str(stat))
    monkeypatch.setattr(svc, "PRESSURE_DIR", str(pressure))


def test_the_apparatus_watching_the_machine_is_not_its_body():
    assert svc.role("kernel-ai-sensor-broker.service") == "nervous"
    assert svc.role("alloy.service") == "nervous"
    assert svc.role("kernel-ai-crypto-exerciser.service") == "stimulus"
    # the site itself is what the machine is for
    assert svc.role("kernel-ai.service") == "body"
    assert svc.role("nginx.service") == "body"
    assert svc.role("user.slice") == "body"
    assert svc.roles(["nginx.service", "kernel-ai-ml.service", None, "kernel-ai-crypto-exerciser.service"]) == {
        "kernel-ai-ml.service": "nervous", "kernel-ai-crypto-exerciser.service": "stimulus"}


def test_a_reading_folds_cgroups_into_the_streams_units(tmp_path, monkeypatch):
    root = tmp_path / "cg"
    _cgroup(root / "system.slice" / "nginx.service", 1000, memory=4096, cpu_wait="0.50")
    _cgroup(root / "system.slice" / "getty@tty1.service", 10, memory=1)
    _cgroup(root / "system.slice" / "getty@tty2.service", 20, memory=2, cpu_wait="3.00")
    _cgroup(root / "user.slice", 500, memory=8)
    _cgroup(root / "init.scope", 5)
    (root / "dev-hugepages.mount").mkdir(parents=True)
    (root / "cgroup.controllers").write_text("cpu memory io\n")
    _machine(tmp_path, monkeypatch, busy=100, idle=900)
    sample = svc._sample(str(root))
    units = sample["units"]
    assert sorted(units) == ["getty@.service", "init.scope", "nginx.service", "user.slice"]
    # two gettys are one unit: their CPU and memory add up, their wait is the worse one's
    assert units["getty@.service"]["usage_usec"] == 30 and units["getty@.service"]["memory"] == 3
    assert units["getty@.service"]["waits"]["cpu"] == 0.03
    assert units["nginx.service"]["waits"]["cpu"] == 0.005
    assert sample["pressure"]["cpu"]["some"]["avg10"] == 0.3462
    assert (sample["busy"], sample["total"]) == (100, 1000)


def test_a_window_shares_the_machine_between_body_and_apparatus():
    def reading(t, busy, total, **usage):
        return {"t": t, "busy": busy, "total": total, "steal": 0, "pressure": {},
                "units": {unit: {"usage_usec": used, "memory": 0, "oom_kills": 0, "waits": {"cpu": 0.0}}
                          for unit, used in usage.items()}}

    before = reading(10.0, 1000, 10000, **{"nginx.service": 0, "kernel-ai-sensor.service": 0,
                                         "kernel-ai-crypto-exerciser.service": 0, "cron.service": 7})
    after = reading(15.0, 6000, 20000, **{"nginx.service": 250_000, "kernel-ai-sensor.service": 2_000_000,
                                        "kernel-ai-crypto-exerciser.service": 500_000, "cron.service": 7,
                                        "sshd.service": 50_000})
    out = svc.compare(before, after, cpus=1)
    assert out["window_s"] == 5.0
    assert out["machine"]["busy"] == 0.5
    # sshd started inside the window: counted from zero
    assert out["roles"] == {"body": {"cpu": 0.06, "units": 3}, "nervous": {"cpu": 0.4, "units": 1},
                            "stimulus": {"cpu": 0.1, "units": 1}}
    # the units account for more than /proc/stat saw: nothing is left for the kernel
    assert out["kernel"] == 0.0
    # cron neither ran nor waited
    assert [r["unit"] for r in out["units"]] == ["kernel-ai-sensor.service", "kernel-ai-crypto-exerciser.service",
                                                 "nginx.service", "sshd.service"]


def test_two_cpus_halve_each_share():
    reading = lambda t, used: {"t": t, "busy": 0, "total": 0, "steal": 0, "pressure": {},
                               "units": {"nginx.service": {"usage_usec": used, "memory": 0, "oom_kills": 0, "waits": {}}}}
    out = svc.compare(reading(0.0, 0), reading(1.0, 1_000_000), cpus=2)
    assert out["units"][0]["cpu"] == 0.5 and out["machine"]["busy"] == 0.0


def test_a_first_reading_takes_two_samples(tmp_path, monkeypatch):
    root = tmp_path / "cg"
    _cgroup(root / "system.slice" / "nginx.service", 1000)
    (root / "cgroup.controllers").write_text("cpu memory io\n")
    _machine(tmp_path, monkeypatch, busy=100, idle=900)
    monkeypatch.setattr(svc, "CGROUP_ROOT", str(root))
    slept = []
    monkeypatch.setattr(svc.time, "sleep", slept.append)
    out = svc.vitals()
    assert slept == [svc.WINDOW_MIN_S] and out["available"]
    assert svc.vitals() is out


def _unit(path, user, system, rbytes=0, wbytes=0, tasks=3, slab=1000, sock=0, shmem=0):
    path.mkdir(parents=True, exist_ok=True)
    (path / "cpu.stat").write_text(f"usage_usec {user + system}\nuser_usec {user}\nsystem_usec {system}\n")
    # the disk 252:0 under its device-mapper volume 253:0, both counting the same bytes
    (path / "io.stat").write_text(f"252:0 rbytes={rbytes} wbytes={wbytes} rios=1 wios=1\n"
                                  f"253:0 rbytes={rbytes} wbytes={wbytes} rios=1 wios=1\n")
    (path / "memory.stat").write_text(f"anon 4096\nfile 8192\nkernel_stack 16384\npagetables 4096\n"
                                      f"percpu 0\nsock {sock}\nshmem {shmem}\nslab {slab}\n")
    (path / "pids.current").write_text(f"{tasks}\n")


def _stacked_disk(tmp_path, monkeypatch):
    dev = tmp_path / "devblock"
    disk = tmp_path / "devices" / "vda"
    (disk / "vda3").mkdir(parents=True)
    (disk / "dev").write_text("252:0\n")
    (disk / "vda3" / "dev").write_text("252:3\n")
    (dev / "253:0" / "slaves").mkdir(parents=True)
    (dev / "253:0" / "slaves" / "vda3").symlink_to(disk / "vda3")
    monkeypatch.setattr(svc, "SYS_DEV_BLOCK", str(dev))


@pytest.fixture
def anatomy_root(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "_anatomy", {})
    root = tmp_path / "cg"
    (root / "system.slice").mkdir(parents=True)
    (root / "cgroup.controllers").write_text("cpu memory io pids\n")
    monkeypatch.setattr(svc, "CGROUP_ROOT", str(root))
    _stacked_disk(tmp_path, monkeypatch)
    return root


def test_a_units_anatomy_sums_what_it_folds_and_counts_a_disk_once(anatomy_root):
    for n, (user, system) in enumerate([(1000, 3000), (500, 500)], 1):
        _unit(anatomy_root / "system.slice" / f"getty@tty{n}.service", user, system, rbytes=100, wbytes=50)
    reading = svc._unit_reading("getty@.service")
    assert (reading["user_usec"], reading["system_usec"]) == (1500, 3500)
    assert (reading["rbytes"], reading["wbytes"]) == (200, 100)
    assert reading["tasks"] == 6 and reading["memory"]["slab"] == 2000
    assert svc._unit_reading("nginx.service") is None


def _reading(t, user, system, rbytes=0, tasks=4):
    return {"t": t, "user_usec": user, "system_usec": system, "rbytes": rbytes, "wbytes": 0, "tasks": tasks,
            "memory": {"anon": 1, "file": 2, "sock": 64, "shmem": 0, "kernel_stack": 10, "pagetables": 20,
                       "slab": 30, "percpu": 0}}


def test_depth_rates_the_window_and_splits_the_units_whole_life():
    out = svc.depth("nginx.service", _reading(0.0, 9_000_000, 1_000_000),
                    _reading(2.0, 9_250_000, 1_750_000, 4_000_000), cpus=2)
    # the window alone would say 75% in the kernel; its ticks are too few to tell
    assert out["ring0"] == {"share": 0.1591, "system_s": 1.8, "user_s": 9.2}
    assert out["cpu"] == 0.25 and out["depth"]["fs"]["block_bps"] == 2_000_000
    assert out["depth"]["fs"]["cache"] == 2
    assert out["depth"]["mm"] == {"anon": 1, "kernel": 60} and out["depth"]["net"] == {"sock": 64}
    assert out["depth"]["sched"] == {"tasks": 4}
    assert svc.depth("nginx.service", _reading(0.0, 0, 0), _reading(1.0, 0, 0), 1)["ring0"]["share"] is None


def test_template_instances_in_their_own_slice_are_their_unit(tmp_path):
    root = tmp_path / "cg"
    _cgroup(root / "system.slice" / "system-postgresql.slice" / "postgresql@14-main.service", 100)
    (root / "system.slice" / "system-modprobe.slice").mkdir(parents=True)
    assert [name for name, _ in svc._cgroups(str(root))] == ["postgresql@.service"]


def test_anatomy_takes_two_readings_once_and_knows_no_stranger(anatomy_root, monkeypatch):
    _unit(anatomy_root / "system.slice" / "nginx.service", 1000, 3000)
    slept = []
    monkeypatch.setattr(svc.time, "sleep", slept.append)
    out = svc.anatomy("nginx.service")
    assert slept == [svc.WINDOW_MIN_S] and out["available"] and out["role"] == "body"
    assert svc.anatomy("nginx.service") is out
    assert svc.anatomy("sshd.service")["source"]["reason"] == "unit-not-found"
    with pytest.raises(ValueError):
        svc.anatomy("../etc")


def test_no_cgroup2_no_vitals(tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "CGROUP_ROOT", str(tmp_path))
    assert svc.vitals() == {"available": False, "units": [], "source": {"kind": "cgroup2", "reason": "no-cgroup2"}}
