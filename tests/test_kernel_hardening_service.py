"""Tests for ``kernel_ai.services.kernel_hardening``."""

from types import SimpleNamespace

import pytest

from kernel_ai.services import kernel_hardening as kh


@pytest.fixture
def files(monkeypatch):
    table = {}
    monkeypatch.setattr(kh, "_read", lambda path: table.get(path, ""))
    monkeypatch.setattr(kh.os, "uname", lambda: SimpleNamespace(release="6.8.0-test", machine="x86_64"))
    monkeypatch.setattr(kh.os.path, "isdir", lambda path: False)
    monkeypatch.setattr(kh.os, "listdir", lambda path: sorted(n.rsplit("/", 1)[1] for n in table if n.startswith(path + "/")))
    monkeypatch.setattr(kh, "_cache", {"at": 0.0, "value": None, "kconfig_release": None, "kconfig": None})
    return table


def _by_name(items):
    return {item["name"]: item for item in items}


def test_apparmor_mode_keeps_the_mode_and_drops_the_profile():
    assert kh.apparmor_mode("unconfined") == "unconfined"
    assert kh.apparmor_mode("/usr/sbin/chronyd (enforce)") == "enforce"
    assert kh.apparmor_mode("snap.amazon-ssm-agent.amazon-ssm-agent (complain)") == "complain"
    assert kh.apparmor_mode("unprivileged_userns (unconfined)") == "unconfined"
    assert kh.apparmor_mode("system_u:system_r:sshd_t:s0") == "other"
    assert kh.apparmor_mode("") is None


def test_confinement_reads_the_label_and_the_uid_map(files):
    files["/proc/7/attr/apparmor/current"] = "/usr/sbin/chronyd (enforce)"
    files["/proc/7/uid_map"] = "         0          0 4294967295"
    files["/proc/8/attr/current"] = "unconfined"
    files["/proc/8/uid_map"] = "         0     100000      65536"
    assert kh.confinement(7) == {"apparmor": "enforce", "userns": False}
    assert kh.confinement(8) == {"apparmor": "unconfined", "userns": True}
    assert kh.confinement(9) == {"apparmor": None, "userns": None}


def test_taint_is_decoded_and_graded_by_what_it_means(files):
    files["/proc/sys/kernel/tainted"] = "512"
    taint = _by_name(kh._integrity())["kernel.tainted"]
    assert taint["flags"] == [{"code": "W", "name": "kernel warning"}]
    assert taint["state"] == "weak"

    files["/proc/sys/kernel/tainted"] = str(1 << 12 | 1 << 13)
    taint = _by_name(kh._integrity())["kernel.tainted"]
    assert [f["code"] for f in taint["flags"]] == ["O", "E"]
    assert taint["state"] == "bad"

    files["/proc/sys/kernel/tainted"] = "0"
    assert _by_name(kh._integrity())["kernel.tainted"]["state"] == "good"


def test_integrity_reads_lockdown_and_module_policy(files):
    files["/sys/kernel/security/lockdown"] = "[none] integrity confidentiality"
    files["/sys/module/module/parameters/sig_enforce"] = "N"
    files["/proc/sys/kernel/kexec_load_disabled"] = "0"
    files["/proc/sys/kernel/modules_disabled"] = "0"
    items = _by_name(kh._integrity())
    assert items["lockdown"]["value"] == "none" and items["lockdown"]["state"] == "bad"
    assert items["module.sig_enforce"]["state"] == "bad"
    assert items["kernel.kexec_load_disabled"]["state"] == "bad"
    assert items["kernel.modules_disabled"]["state"] == "weak"
    assert items["secure boot"]["state"] == "na"

    files["/sys/kernel/security/lockdown"] = "none [integrity] confidentiality"
    assert _by_name(kh._integrity())["lockdown"]["state"] == "weak"
    del files["/sys/kernel/security/lockdown"]
    assert _by_name(kh._integrity())["lockdown"]["state"] == "na"


def test_sysctls_are_graded_against_the_reference(files):
    files["/proc/sys/kernel/kptr_restrict"] = "1"
    files["/proc/sys/kernel/perf_event_paranoid"] = "2"
    files["/proc/sys/kernel/io_uring_disabled"] = "0"
    files["/proc/sys/fs/suid_dumpable"] = "2"
    files["/proc/sys/kernel/sysrq"] = "176"
    items = _by_name(kh._sysctls())
    assert items["kernel.kptr_restrict"]["state"] == "good"
    assert items["kernel.perf_event_paranoid"]["state"] == "weak"
    assert items["kernel.io_uring_disabled"]["state"] == "bad"
    assert items["fs.suid_dumpable"]["state"] == "weak"
    assert items["kernel.sysrq"]["state"] == "weak"
    assert items["kernel.unprivileged_userns_clone"]["state"] == "na"
    assert items["kernel.unprivileged_userns_clone"]["value"] is None


def test_cpu_vulnerabilities_are_classified(files):
    base = "/sys/devices/system/cpu/vulnerabilities"
    files[base + "/mds"] = "Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown"
    files[base + "/meltdown"] = "Mitigation: PTI"
    files[base + "/l1tf"] = "Not affected"
    files[base + "/odd"] = "Unknown: no data"
    files[base + "/itlb_multihit"] = "KVM: Mitigation: VMX unsupported"
    items = _by_name(kh._cpu())
    assert items["itlb_multihit"]["state"] == "good"
    assert items["mds"]["state"] == "bad"
    assert items["meltdown"]["state"] == "good"
    assert items["l1tf"]["state"] == "good"
    assert items["odd"]["state"] == "na"


def test_kconfig_knows_the_old_option_names(files):
    files["/boot/config-6.8.0-test"] = "\n".join(
        [
            "CONFIG_STACKPROTECTOR_STRONG=y",
            "CONFIG_PAGE_TABLE_ISOLATION=y",
            "# CONFIG_CFI_CLANG is not set",
        ]
    )
    out = kh._kconfig()
    assert out["available"] and out["source"] == "boot"
    options = _by_name(out["options"])
    assert options["STACKPROTECTOR_STRONG"]["state"] == "good"
    assert options["MITIGATION_PAGE_TABLE_ISOLATION"]["state"] == "good"
    assert options["CFI_CLANG"] == {"name": "CFI_CLANG", "value": "off", "state": "weak", "want": "y"}


def test_kconfig_leaves_out_options_of_another_architecture(files, monkeypatch):
    monkeypatch.setattr(kh.os, "uname", lambda: SimpleNamespace(release="6.8.0-test", machine="aarch64"))
    files["/boot/config-6.8.0-test"] = "CONFIG_UNMAP_KERNEL_AT_EL0=y"
    options = _by_name(kh._kconfig()["options"])
    assert "MITIGATION_PAGE_TABLE_ISOLATION" not in options and "RANDOMIZE_MEMORY" not in options
    assert options["UNMAP_KERNEL_AT_EL0"]["state"] == "good"


def test_kconfig_without_a_config_says_so(files, monkeypatch):
    monkeypatch.setattr(kh.gzip, "open", lambda *a, **k: (_ for _ in ()).throw(OSError("absent")))
    out = kh._kconfig()
    assert out["available"] is False
    assert {o["state"] for o in out["options"]} == {"na"}


def test_hardening_is_cached_between_requests(files):
    files["/sys/kernel/security/lockdown"] = "[none] integrity confidentiality"
    first = kh.get_kernel_hardening(now=1000.0)
    files["/sys/kernel/security/lockdown"] = "none [integrity] confidentiality"
    assert kh.get_kernel_hardening(now=1010.0) is first
    later = kh.get_kernel_hardening(now=1000.0 + kh.STATE_TTL_S + 1)
    assert _by_name(later["integrity"])["lockdown"]["value"] == "integrity"
