"""How the host around the kernel is kept: patching, the SSH daemon's settings, mount
options on the world-writable paths, and whether a firewall loads at boot.

Read as an unprivileged user from files that are world- or adm-readable; nothing is
spawned. What leaves this module is counts, modes and option names: no package names,
no user names, no addresses. Items carry the same states as kernel_hardening: "good",
"weak", "bad" and "na" (absent, or not knowable without root).

Two limits of reading without root: the SSH settings are sshd_config as written, not
what `sshd -T` resolves (Match blocks are left out), and the firewall's loaded rules
cannot be read, only whether one is set to load.
"""

from __future__ import annotations

import glob
import os
import re
import threading
import time

STATE_TTL_S = 30.0

UPDATES_AVAILABLE = "/var/lib/update-notifier/updates-available"
REBOOT_REQUIRED = "/var/run/reboot-required"
AUTO_UPGRADES = "/etc/apt/apt.conf.d/20auto-upgrades"
SSHD_CONFIG = "/etc/ssh/sshd_config"
MOUNTS = ("/proc/1/mounts", "/proc/self/mounts")

_UPDATES = re.compile(r"(\d+) updates? can be applied immediately")
_SECURITY = re.compile(r"(\d+) of these updates? (?:are|is) (?:a )?standard security updates?")
_ESM = re.compile(r"(\d+) additional security updates? can be applied with ESM")
_PERIODIC = re.compile(r'^\s*APT::Periodic::([A-Za-z-]+)\s+"(\d+)"\s*;', re.M)
_SSH_LINE = re.compile(r"^\s*([A-Za-z0-9]+)\s*(?:=\s*|\s+)(.*?)\s*$")

# OpenSSH's values for a keyword sshd_config leaves out.
_SSH_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "permitemptypasswords": "no",
    "x11forwarding": "no",
    "allowtcpforwarding": "yes",
    "maxauthtries": "6",
    "allowusers": None,
    "allowgroups": None,
}
_SSH_ALIASES = {"challengeresponseauthentication": "kbdinteractiveauthentication"}

# (path, options it should be mounted with): CIS benchmark section 1.1
_MOUNT_WANTS = (
    ("/tmp", ("nodev", "nosuid", "noexec")),
    ("/var/tmp", ("nodev", "nosuid", "noexec")),
    ("/dev/shm", ("nodev", "nosuid", "noexec")),
    ("/home", ("nodev", "nosuid")),
)
_FIREWALL_UNITS = ("nftables", "netfilter-persistent", "firewalld")
_UNIT_DIRS = ("/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/system")

_lock = threading.Lock()
_cache = {"at": 0.0, "value": None}


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return None


def _item(name, value, state, want=None, note=None):
    out = {"name": name, "value": value, "state": state}
    if want is not None:
        out["want"] = want
    if note:
        out["note"] = note
    return out


def _age(seconds):
    if seconds >= 86400:
        return f"{int(seconds // 86400)}d"
    if seconds >= 3600:
        return f"{int(seconds // 3600)}h"
    return f"{int(seconds // 60)}m"


def _mtime(path):
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


def _patch(now):
    items = []
    text = _read(UPDATES_AVAILABLE)
    if text is None:
        items.append(_item("security updates", None, "na", 0, "no update-notifier"))
    else:
        mtime = _mtime(UPDATES_AVAILABLE)
        as_of = f"as of {_age(now - mtime)} ago" if mtime else None
        m = _UPDATES.search(text)
        total = int(m.group(1)) if m else 0
        m = _SECURITY.search(text)
        security = int(m.group(1)) if m else 0
        items.append(_item("security updates", security, "good" if security == 0 else "bad", 0, as_of))
        items.append(_item("updates", total, "good" if total == 0 else "weak", 0, as_of))
        m = _ESM.search(text)
        if m:
            esm = int(m.group(1))
            items.append(_item("ESM security updates", esm, "good" if esm == 0 else "weak", 0, "need Ubuntu Pro"))

    mtime = _mtime(REBOOT_REQUIRED)
    if mtime is None:
        items.append(_item("reboot required", False, "good", False))
    else:
        pkgs = _read(REBOOT_REQUIRED + ".pkgs")
        count = len([ln for ln in (pkgs or "").splitlines() if ln.strip()])
        note = f"since {_age(now - mtime)}" + (f" · {count} packages" if count else "")
        items.append(_item("reboot required", True, "weak", False, note))

    text = _read(AUTO_UPGRADES)
    if text is None:
        items.append(_item("unattended-upgrades", None, "bad" if os.path.isdir("/etc/apt") else "na", 1, "not configured"))
    else:
        periodic = {k.lower(): v for k, v in _PERIODIC.findall(text)}
        on = periodic.get("unattended-upgrade") == "1"
        lists = periodic.get("update-package-lists") == "1"
        state = "good" if on and lists else ("weak" if on else "bad")
        items.append(_item("unattended-upgrades", int(on), state, 1, None if lists else "package lists not refreshed"))
    return items


def _sshd_settings():
    """sshd_config's keywords we judge, first value winning as in sshd. A keyword met
    after an include sshd keeps root-only may have been set in it: such values are
    returned as unknown."""
    found = {}
    walk = {"blind": False}

    def visit(path, depth):
        text = _read(path)
        if text is None:
            walk["blind"] = True
            return
        for ln in text.splitlines():
            if not ln.strip() or ln.lstrip().startswith("#"):
                continue
            m = _SSH_LINE.match(ln)
            if not m:
                continue
            key, value = m.group(1).lower(), m.group(2)
            if key == "match":
                return
            if key == "include" and depth < 4:
                for pattern in value.split():
                    if not pattern.startswith("/"):
                        pattern = "/etc/ssh/" + pattern
                    for path_ in sorted(glob.glob(pattern)):
                        visit(path_, depth + 1)
                continue
            key = _SSH_ALIASES.get(key, key)
            if key in _SSH_DEFAULTS and key not in found:
                found[key] = (value.split()[0].lower() if value else "", walk["blind"])

    if _read(SSHD_CONFIG) is None:
        return None
    visit(SSHD_CONFIG, 0)
    out = {}
    for key, default in _SSH_DEFAULTS.items():
        if key in found:
            value, unknown = found[key]
            out[key] = (value, None, unknown)
        else:
            out[key] = (default, "default", walk["blind"])
    return out


def _ssh():
    settings = _sshd_settings()
    if settings is None:
        return [_item("sshd", None, "na", note="no sshd_config")]
    judges = (
        ("permitrootlogin", "no", lambda v: "good" if v == "no" else ("bad" if v == "yes" else "weak")),
        ("passwordauthentication", "no", lambda v: "good" if v == "no" else "bad"),
        ("kbdinteractiveauthentication", "no", lambda v: "good" if v == "no" else "bad"),
        ("permitemptypasswords", "no", lambda v: "good" if v == "no" else "bad"),
        ("x11forwarding", "no", lambda v: "good" if v == "no" else "weak"),
        ("allowtcpforwarding", "no", lambda v: "good" if v == "no" else "weak"),
        ("maxauthtries", "<=4", lambda v: "good" if v.isdigit() and int(v) <= 4 else "weak"),
    )
    items = []
    for key, want, judge in judges:
        value, how, unknown = settings[key]
        if unknown:
            items.append(_item(key, None, "na", want, "may be set in a root-only include"))
            continue
        items.append(_item(key, value, judge(value), want, how))
    allow = [settings["allowusers"], settings["allowgroups"]]
    if any(unknown for _, _, unknown in allow):
        items.append(_item("allowusers/allowgroups", None, "na", "set", "may be set in a root-only include"))
    else:
        listed = any(how is None for _, how, _ in allow)
        items.append(_item("allowusers/allowgroups", "set" if listed else "unset", "good" if listed else "weak", "set"))
    return items


def _unescape(field):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def _mount_table():
    for path in MOUNTS:
        text = _read(path)
        if text:
            rows = []
            for ln in text.splitlines():
                parts = ln.split()
                if len(parts) >= 4:
                    rows.append((_unescape(parts[1]), set(parts[3].split(","))))
            return rows
    return []


def _covering(rows, path):
    best = None
    for mountpoint, options in rows:
        if path == mountpoint or path.startswith(mountpoint.rstrip("/") + "/"):
            if best is None or len(mountpoint) >= len(best[0]):
                best = (mountpoint, options)
    return best


def _mounts():
    rows = _mount_table()
    if not rows:
        return [_item("mounts", None, "na", note="mount table unreadable")]
    items = []
    for path, wants in _MOUNT_WANTS:
        cover = _covering(rows, path) if os.path.exists(path) else None
        for option in wants:
            name = f"{path} {option}"
            if cover is None:
                items.append(_item(name, None, "na", "set", "no such path"))
                continue
            mountpoint, options = cover
            note = None if mountpoint == path else f"on {mountpoint}, no mount of its own"
            on = option in options
            items.append(_item(name, "set" if on else "missing", "good" if on else "weak", "set", note))
    cover = _covering(rows, "/proc")
    hidepid = next((o.split("=", 1)[1] for o in (cover[1] if cover else ()) if o.startswith("hidepid=")), None)
    hidden = hidepid in ("1", "2", "noaccess", "invisible")
    items.append(_item("/proc hidepid", hidepid or "off", "good" if hidden else "weak", "invisible"))
    return items


def _unit_enabled(unit):
    return bool(glob.glob(f"/etc/systemd/system/*.wants/{unit}.service"))


def _unit_installed(unit):
    return any(os.path.exists(f"{d}/{unit}.service") for d in _UNIT_DIRS)


def _firewall():
    items = []
    loaders = []
    ufw = _read("/etc/ufw/ufw.conf")
    ufw_on = False
    if ufw is not None:
        m = re.search(r"^\s*ENABLED\s*=\s*(\w+)", ufw, re.M)
        ufw_on = bool(m) and m.group(1).lower() == "yes"
        if ufw_on:
            loaders.append("ufw")
    for unit in _FIREWALL_UNITS:
        if _unit_enabled(unit):
            loaders.append(unit)
    items.append(
        _item(
            "firewall at boot",
            ", ".join(loaders) if loaders else "none",
            "good" if loaders else "bad",
            "ufw or nftables",
            "loaded rules need root to read",
        )
    )
    if ufw is None:
        items.append(_item("ufw", "not installed", "na"))
    else:
        items.append(_item("ufw", "enabled" if ufw_on else "disabled", "good" if ufw_on else "weak", "enabled"))
        defaults = _read("/etc/default/ufw") or ""
        m = re.search(r'^\s*DEFAULT_INPUT_POLICY\s*=\s*"?(\w+)"?', defaults, re.M)
        policy = m.group(1).upper() if m else None
        if not ufw_on:
            items.append(_item("ufw default input", policy, "na", "DROP", "ufw is off"))
        else:
            items.append(_item("ufw default input", policy, "good" if policy in ("DROP", "REJECT") else "bad", "DROP"))
    for unit in _FIREWALL_UNITS:
        if _unit_installed(unit):
            on = _unit_enabled(unit)
            items.append(_item(f"{unit}.service", "enabled" if on else "disabled", "good" if on else "weak", "enabled"))
    return items


def get_host_hardening(now=None):
    now = time.time() if now is None else now
    with _lock:
        if _cache["value"] is not None and now - _cache["at"] < STATE_TTL_S:
            return _cache["value"]
        value = {"patch": _patch(now), "ssh": _ssh(), "mounts": _mounts(), "firewall": _firewall()}
        _cache["value"] = value
        _cache["at"] = now
        return value
