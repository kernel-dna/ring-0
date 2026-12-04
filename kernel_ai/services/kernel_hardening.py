"""How the running kernel is hardened, and how each process is confined.

Read as an unprivileged user from /proc, /sys and /boot. What leaves this module is
modes, numbers, booleans and kernel option names, never paths or command lines.

Every hardening item carries a state: "good" (hardened, mitigated, not affected),
"weak" (partial, or a build option that is off), "bad" (open or vulnerable) and
"na" (the knob does not exist on this kernel or cannot be read). The sysctl and
kconfig references follow the KSPP recommended settings.
"""

from __future__ import annotations

import gzip
import os
import re
import threading
import time

STATE_TTL_S = 30.0

_SECUREBOOT = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

# Documentation/admin-guide/tainted-kernels.rst, bit order.
_TAINT = (
    ("P", "proprietary module"),
    ("F", "module force-loaded"),
    ("S", "out-of-spec system"),
    ("R", "module force-unloaded"),
    ("M", "machine check"),
    ("B", "bad page"),
    ("U", "tainted by userspace"),
    ("D", "kernel died (oops)"),
    ("A", "ACPI table overridden"),
    ("W", "kernel warning"),
    ("C", "staging driver"),
    ("I", "firmware workaround"),
    ("O", "out-of-tree module"),
    ("E", "unsigned module"),
    ("L", "soft lockup"),
    ("K", "live patched"),
    ("X", "auxiliary"),
    ("T", "struct randomization plugin"),
    ("N", "in-kernel test"),
    ("J", "fwctl mutating command"),
)
# Taints that mean code the kernel did not vouch for is running in it.
_FOREIGN_CODE = frozenset("PFROEK")


def _at_least(good, weak=None):
    def judge(v):
        if v >= good:
            return "good"
        if weak is not None and v >= weak:
            return "weak"
        return "bad"

    return judge


def _equals(good, weak=()):
    def judge(v):
        if v == good:
            return "good"
        if v in weak:
            return "weak"
        return "bad"

    return judge


# (sysctl, /proc/sys path, judge, recommended value)
_SYSCTLS = (
    ("kernel.kptr_restrict", "kernel/kptr_restrict", _at_least(1), ">=1"),
    ("kernel.dmesg_restrict", "kernel/dmesg_restrict", _at_least(1), "1"),
    ("kernel.perf_event_paranoid", "kernel/perf_event_paranoid", _at_least(3, 2), ">=3"),
    ("kernel.unprivileged_bpf_disabled", "kernel/unprivileged_bpf_disabled", _at_least(1), ">=1"),
    ("kernel.yama.ptrace_scope", "kernel/yama/ptrace_scope", _at_least(2, 1), ">=2"),
    ("kernel.randomize_va_space", "kernel/randomize_va_space", _at_least(2, 1), "2"),
    ("kernel.io_uring_disabled", "kernel/io_uring_disabled", _at_least(2, 1), "2"),
    ("kernel.unprivileged_userns_clone", "kernel/unprivileged_userns_clone", _equals(0), "0"),
    ("kernel.apparmor_restrict_unprivileged_userns", "kernel/apparmor_restrict_unprivileged_userns", _at_least(1), "1"),
    ("user.max_user_namespaces", "user/max_user_namespaces", lambda v: "good" if v == 0 else "weak", "0"),
    ("vm.unprivileged_userfaultfd", "vm/unprivileged_userfaultfd", _equals(0), "0"),
    ("vm.mmap_min_addr", "vm/mmap_min_addr", _at_least(65536, 4096), ">=65536"),
    ("fs.protected_symlinks", "fs/protected_symlinks", _at_least(1), "1"),
    ("fs.protected_hardlinks", "fs/protected_hardlinks", _at_least(1), "1"),
    ("fs.protected_fifos", "fs/protected_fifos", _at_least(2, 1), "2"),
    ("fs.protected_regular", "fs/protected_regular", _at_least(2, 1), "2"),
    ("fs.suid_dumpable", "fs/suid_dumpable", _equals(0, (2,)), "0"),
    ("kernel.sysrq", "kernel/sysrq", lambda v: "good" if v == 0 else ("bad" if v == 1 else "weak"), "0"),
    ("dev.tty.ldisc_autoload", "dev/tty/ldisc_autoload", _equals(0), "0"),
    ("dev.tty.legacy_tiocsti", "dev/tty/legacy_tiocsti", _equals(0), "0"),
)

# Hardening build options; a pair is (current name, name before the 6.9 rename).
# Options of one architecture are left out on the others.
_ARCH_ONLY = {
    "RANDOMIZE_MEMORY": "x86_64",
    "MITIGATION_PAGE_TABLE_ISOLATION": "x86_64",
    "MITIGATION_RETPOLINE": "x86_64",
    "UNMAP_KERNEL_AT_EL0": "aarch64",
    "ARM64_PTR_AUTH_KERNEL": "aarch64",
    "ARM64_BTI_KERNEL": "aarch64",
}
_KCONFIG = (
    "STACKPROTECTOR_STRONG",
    "STRICT_KERNEL_RWX",
    "STRICT_MODULE_RWX",
    "RANDOMIZE_BASE",
    "RANDOMIZE_MEMORY",
    "UNMAP_KERNEL_AT_EL0",
    "ARM64_PTR_AUTH_KERNEL",
    "ARM64_BTI_KERNEL",
    "RANDOMIZE_KSTACK_OFFSET_DEFAULT",
    "VMAP_STACK",
    "HARDENED_USERCOPY",
    "FORTIFY_SOURCE",
    "INIT_STACK_ALL_ZERO",
    "INIT_ON_ALLOC_DEFAULT_ON",
    "INIT_ON_FREE_DEFAULT_ON",
    "ZERO_CALL_USED_REGS",
    "SLAB_FREELIST_RANDOM",
    "SLAB_FREELIST_HARDENED",
    "SHUFFLE_PAGE_ALLOCATOR",
    ("MITIGATION_PAGE_TABLE_ISOLATION", "PAGE_TABLE_ISOLATION"),
    ("MITIGATION_RETPOLINE", "RETPOLINE"),
    "STRICT_DEVMEM",
    "IO_STRICT_DEVMEM",
    "SECCOMP_FILTER",
    "SECURITY_LOCKDOWN_LSM",
    "SECURITY_DMESG_RESTRICT",
    "MODULE_SIG",
    "MODULE_SIG_FORCE",
    "STATIC_USERMODEHELPER",
    "IOMMU_DEFAULT_DMA_STRICT",
    "DEBUG_LIST",
    "LIST_HARDENED",
    "BUG_ON_DATA_CORRUPTION",
    "CFI_CLANG",
    "RANDSTRUCT_FULL",
)

_AA_MODES = frozenset({"enforce", "complain", "kill", "unconfined", "user", "prompt"})
_AA_MODE = re.compile(r"\((\w+)\)\s*$")
_KCONFIG_LINE = re.compile(r"^CONFIG_([A-Z0-9_]+)=(\S+)$")

_lock = threading.Lock()
_cache = {"at": 0.0, "value": None, "kconfig_release": None, "kconfig": None}


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read().strip()
    except OSError:
        return ""


def _item(name, value, state, want=None, **extra):
    out = {"name": name, "value": value, "state": state}
    if want is not None:
        out["want"] = want
    out.update(extra)
    return out


def _flag(path):
    raw = _read(path)
    if raw in ("Y", "1"):
        return True
    if raw in ("N", "0"):
        return False
    return None


def taint_flags(value):
    return [{"code": code, "name": name} for bit, (code, name) in enumerate(_TAINT) if value & (1 << bit)]


def _integrity():
    items = []

    raw = _read("/sys/kernel/security/lockdown")
    m = re.search(r"\[(\w+)\]", raw)
    mode = m.group(1) if m else None
    state = {"confidentiality": "good", "integrity": "weak", "none": "bad"}.get(mode, "na")
    items.append(_item("lockdown", mode, state, "confidentiality"))

    sig = _flag("/sys/module/module/parameters/sig_enforce")
    items.append(_item("module.sig_enforce", sig, "na" if sig is None else ("good" if sig else "bad"), True))

    for name, path, want_on in (
        ("kernel.kexec_load_disabled", "/proc/sys/kernel/kexec_load_disabled", "bad"),
        ("kernel.modules_disabled", "/proc/sys/kernel/modules_disabled", "weak"),
    ):
        on = _flag(path)
        items.append(_item(name, None if on is None else int(on), "na" if on is None else ("good" if on else want_on), 1))

    raw = _read("/proc/sys/kernel/tainted")
    if raw.isdigit():
        value = int(raw)
        flags = taint_flags(value)
        if not flags:
            state = "good"
        elif any(f["code"] in _FOREIGN_CODE for f in flags):
            state = "bad"
        else:
            state = "weak"
        items.append(_item("kernel.tainted", value, state, 0, flags=flags))
    else:
        items.append(_item("kernel.tainted", None, "na", 0, flags=[]))

    if not os.path.isdir("/sys/firmware/efi"):
        items.append(_item("secure boot", None, "na", True, reason="no EFI"))
    else:
        try:
            with open(_SECUREBOOT, "rb") as f:
                data = f.read()
            on = len(data) >= 5 and data[4] == 1
            items.append(_item("secure boot", on, "good" if on else "bad", True))
        except OSError:
            items.append(_item("secure boot", None, "na", True, reason="unreadable"))
    return items


def _sysctls():
    items = []
    for name, rel, judge, want in _SYSCTLS:
        raw = _read("/proc/sys/" + rel)
        try:
            value = int(raw.split()[0])
        except (IndexError, ValueError):
            items.append(_item(name, None, "na", want))
            continue
        items.append(_item(name, value, judge(value), want))
    return items


def _cpu():
    base = "/sys/devices/system/cpu/vulnerabilities"
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    items = []
    for name in names:
        text = _read(os.path.join(base, name))
        # itlb_multihit reads "KVM: Mitigation: ..." on a host
        low = text.lower().removeprefix("kvm: ")
        if low.startswith("not affected"):
            state = "good"
        elif low.startswith("mitigation"):
            state = "good"
        elif low.startswith("vulnerable"):
            state = "bad"
        else:
            state = "na"
        items.append(_item(name, text[:120], state))
    return items


def _kernel_config(release):
    text = _read(f"/boot/config-{release}")
    if text:
        return text, "boot"
    try:
        with gzip.open("/proc/config.gz", "rt", encoding="utf-8", errors="ignore") as f:
            return f.read(), "proc"
    except OSError:
        return "", None


def _kconfig():
    uname = os.uname()
    release = uname.release
    if _cache["kconfig_release"] == release and _cache["kconfig"] is not None:
        return _cache["kconfig"]
    text, source = _kernel_config(release)
    values = {}
    for ln in text.splitlines():
        m = _KCONFIG_LINE.match(ln)
        if m:
            values[m.group(1)] = m.group(2)
    options = []
    for entry in _KCONFIG:
        names = entry if isinstance(entry, tuple) else (entry,)
        value = next((values[n] for n in names if n in values), None)
        arch = _ARCH_ONLY.get(names[0])
        if arch and arch != uname.machine:
            continue
        if source is None:
            state = "na"
        elif value in ("y", "m"):
            state = "good"
        else:
            state = "weak"
        options.append(_item(names[0], value or "off", state, "y"))
    out = {"available": source is not None, "source": source, "options": options}
    _cache["kconfig_release"] = release
    _cache["kconfig"] = out
    return out


def get_kernel_hardening(now=None):
    now = time.time() if now is None else now
    with _lock:
        if _cache["value"] is not None and now - _cache["at"] < STATE_TTL_S:
            return _cache["value"]
        value = {
            "integrity": _integrity(),
            "sysctl": _sysctls(),
            "cpu": _cpu(),
            "kconfig": _kconfig(),
        }
        _cache["value"] = value
        _cache["at"] = now
        return value


def apparmor_mode(label):
    """The AppArmor mode in an /proc/<pid>/attr label: "profile (enforce)" -> enforce."""
    if not label:
        return None
    if label == "unconfined":
        return "unconfined"
    m = _AA_MODE.search(label)
    if m and m.group(1) in _AA_MODES:
        return m.group(1)
    return "other"


def confinement(pid):
    """AppArmor mode and user-namespace membership of one process (None if unreadable)."""
    label = _read(f"/proc/{pid}/attr/apparmor/current") or _read(f"/proc/{pid}/attr/current")
    uid_map = _read(f"/proc/{pid}/uid_map").split()
    return {
        "apparmor": apparmor_mode(label),
        "userns": (uid_map != ["0", "0", "4294967295"]) if uid_map else None,
    }
