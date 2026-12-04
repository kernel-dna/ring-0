"""Tests for ``kernel_ai.services.host_hardening``."""

import fnmatch
from types import SimpleNamespace

import pytest

from kernel_ai.services import host_hardening as hh

NOW = 1_000_000.0
DAY = 86400.0


@pytest.fixture
def host(monkeypatch):
    state = SimpleNamespace(files={}, mtimes={}, paths=set())

    def exists(path):
        known = set(state.files) | state.paths
        return path in known or any(p.startswith(path.rstrip("/") + "/") for p in known)

    def glob(pattern):
        return sorted(p for p in set(state.files) | state.paths if fnmatch.fnmatch(p, pattern))

    monkeypatch.setattr(hh, "_read", lambda path: state.files.get(path))
    monkeypatch.setattr(hh, "_mtime", lambda path: state.mtimes.get(path))
    monkeypatch.setattr(hh, "glob", SimpleNamespace(glob=glob))
    monkeypatch.setattr(hh.os.path, "exists", exists)
    monkeypatch.setattr(hh.os.path, "isdir", lambda path: path == "/etc/apt")
    monkeypatch.setattr(hh, "_cache", {"at": 0.0, "value": None})
    return state


def _by_name(items):
    return {item["name"]: item for item in items}


UPDATES_TEXT = """
Expanded Security Maintenance for Applications is not enabled.

5 updates can be applied immediately.
To see these additional updates run: apt list --upgradable

3 additional security updates can be applied with ESM Apps.
Learn more about enabling ESM Apps service at https://ubuntu.com/esm
"""


def test_patch_reads_update_counts_pending_reboot_and_unattended_upgrades(host):
    host.files[hh.UPDATES_AVAILABLE] = UPDATES_TEXT
    host.mtimes[hh.UPDATES_AVAILABLE] = NOW - 3 * 3600
    host.files[hh.REBOOT_REQUIRED] = "*** System restart required ***\n"
    host.mtimes[hh.REBOOT_REQUIRED] = NOW - 8 * DAY
    host.files[hh.REBOOT_REQUIRED + ".pkgs"] = "linux-base\nlinux-image\n\n"
    host.files[hh.AUTO_UPGRADES] = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'

    patch = _by_name(hh._patch(NOW))
    assert patch["security updates"] == {"name": "security updates", "value": 0, "state": "good", "want": 0, "note": "as of 3h ago"}
    assert (patch["updates"]["value"], patch["updates"]["state"]) == (5, "weak")
    assert (patch["ESM security updates"]["value"], patch["ESM security updates"]["state"]) == (3, "weak")
    assert patch["reboot required"]["state"] == "weak"
    assert patch["reboot required"]["note"] == "since 8d · 2 packages"
    assert patch["unattended-upgrades"]["state"] == "good"


def test_patch_grades_security_updates_and_missing_files(host):
    host.files[hh.UPDATES_AVAILABLE] = "1 update can be applied immediately.\n1 of these updates is a standard security update.\n"
    host.files[hh.AUTO_UPGRADES] = 'APT::Periodic::Unattended-Upgrade "1";\n'
    patch = _by_name(hh._patch(NOW))
    assert (patch["security updates"]["value"], patch["security updates"]["state"]) == (1, "bad")
    assert "ESM security updates" not in patch
    assert patch["reboot required"]["state"] == "good"
    assert patch["unattended-upgrades"]["state"] == "weak"

    host.files.clear()
    patch = _by_name(hh._patch(NOW))
    assert patch["security updates"]["state"] == "na"
    assert patch["unattended-upgrades"]["state"] == "bad"


def test_ssh_takes_the_first_value_follows_includes_and_stops_at_match(host):
    host.files[hh.SSHD_CONFIG] = "\n".join([
        "# PermitRootLogin yes",
        "Include sshd_config.d/*.conf",
        "PermitRootLogin yes",
        "PasswordAuthentication=no",
        "ChallengeResponseAuthentication no",
        "AllowUsers deploy",
        "X11Forwarding yes",
        "Match User backup",
        "    AllowTcpForwarding no",
        "    MaxAuthTries 2",
    ])
    host.files["/etc/ssh/sshd_config.d/10-root.conf"] = "PermitRootLogin without-password\n"

    ssh = _by_name(hh._ssh())
    assert ssh["permitrootlogin"] == {"name": "permitrootlogin", "value": "without-password", "state": "weak", "want": "no"}
    assert ssh["passwordauthentication"]["state"] == "good"
    assert ssh["kbdinteractiveauthentication"]["state"] == "good"
    assert (ssh["x11forwarding"]["value"], ssh["x11forwarding"]["state"]) == ("yes", "weak")
    assert (ssh["maxauthtries"]["value"], ssh["maxauthtries"]["state"], ssh["maxauthtries"]["note"]) == ("6", "weak", "default")
    assert (ssh["allowtcpforwarding"]["value"], ssh["allowtcpforwarding"]["state"]) == ("yes", "weak")
    assert ssh["allowusers/allowgroups"]["value"] == "set"
    assert "deploy" not in str(ssh)


def test_ssh_values_after_a_root_only_include_are_unknown(host):
    host.files[hh.SSHD_CONFIG] = "PasswordAuthentication no\nInclude /etc/ssh/sshd_config.d/*.conf\nX11Forwarding yes\n"
    host.paths.add("/etc/ssh/sshd_config.d/50-cloud-init.conf")

    ssh = _by_name(hh._ssh())
    assert ssh["passwordauthentication"]["state"] == "good"
    assert ssh["x11forwarding"]["state"] == "na"
    assert ssh["permitrootlogin"]["state"] == "na"
    assert ssh["allowusers/allowgroups"]["state"] == "na"

    host.files.clear()
    assert hh._ssh()[0]["state"] == "na"


def test_mounts_check_the_covering_mount_of_each_path(host):
    host.files["/proc/1/mounts"] = "\n".join([
        "/dev/root / ext4 rw,relatime 0 0",
        "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0",
        "proc /proc proc rw,nosuid,nodev,noexec,hidepid=invisible 0 0",
        "/dev/sdb1 /var/tmp\\040old ext4 rw,nosuid,nodev,noexec 0 0",
    ])
    host.paths.update({"/tmp", "/var/tmp", "/dev/shm", "/var/tmp old"})

    mounts = _by_name(hh._mounts())
    assert mounts["/tmp noexec"] == {"name": "/tmp noexec", "value": "missing", "state": "weak", "want": "set", "note": "on /, no mount of its own"}
    assert (mounts["/dev/shm nodev"]["state"], mounts["/dev/shm nodev"].get("note")) == ("good", None)
    assert mounts["/dev/shm noexec"]["state"] == "weak"
    assert mounts["/var/tmp nosuid"]["state"] == "weak"
    assert mounts["/home nodev"]["state"] == "na"
    assert (mounts["/proc hidepid"]["value"], mounts["/proc hidepid"]["state"]) == ("invisible", "good")
    assert hh._covering(hh._mount_table(), "/var/tmp old/x")[0] == "/var/tmp old"


def test_firewall_wants_one_loader_at_boot(host):
    host.files["/etc/ufw/ufw.conf"] = "ENABLED=no\nLOGLEVEL=low\n"
    host.files["/etc/default/ufw"] = 'DEFAULT_INPUT_POLICY="DROP"\n'
    host.paths.update({
        "/etc/systemd/system/multi-user.target.wants/ufw.service",
        "/lib/systemd/system/ufw.service",
        "/lib/systemd/system/nftables.service",
    })

    firewall = _by_name(hh._firewall())
    assert (firewall["firewall at boot"]["value"], firewall["firewall at boot"]["state"]) == ("none", "bad")
    assert firewall["ufw"]["state"] == "weak"
    assert firewall["ufw default input"]["state"] == "na"
    assert firewall["nftables.service"]["value"] == "disabled"
    assert "firewalld.service" not in firewall

    host.files["/etc/ufw/ufw.conf"] = "ENABLED=yes\n"
    host.paths.add("/etc/systemd/system/sysinit.target.wants/nftables.service")
    firewall = _by_name(hh._firewall())
    assert (firewall["firewall at boot"]["value"], firewall["firewall at boot"]["state"]) == ("ufw, nftables", "good")
    assert firewall["ufw default input"]["state"] == "good"
    assert firewall["nftables.service"]["state"] == "good"


def test_host_hardening_is_cached(host):
    first = hh.get_host_hardening(now=NOW)
    assert set(first) == {"patch", "ssh", "mounts", "firewall"}
    assert hh.get_host_hardening(now=NOW + 10) is first
    assert hh.get_host_hardening(now=NOW + hh.STATE_TTL_S + 1) is not first
