"""Write kernel_ai/services/syscall_subsystems.py from a Linux tree: each system call goes to
the subsystem whose directory defines it (SYSCALL_DEFINEn).

    python3 tools/syscall_subsystems.py /opt/repo/tip

net/ is net; fs/, io_uring/ and block/ are fs; mm/ is mm; ipc/ is ipc; drivers/ and sound/
are drv. security/ is sec, and so are the calls elsewhere in kernel/ that change who a
process is or what it may do (credentials, capabilities, filters, namespaces, tracing,
code loaded into the kernel). The rest of kernel/ is sched. arch/ defines a few calls of
its own, named below. A directory not named here stops the run, so a new one is decided.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "kernel_ai", "services", "syscall_subsystems.py")
ORDER = ("net", "fs", "sched", "mm", "ipc", "sec", "drv")
TOP = {"net": "net", "fs": "fs", "io_uring": "fs", "block": "fs", "mm": "mm", "ipc": "ipc",
       "security": "sec", "drivers": "drv", "sound": "drv", "kernel": "sched"}
SEC_IN_KERNEL = ("kernel/capability.c", "kernel/groups.c", "kernel/seccomp.c", "kernel/ptrace.c",
                 "kernel/nsproxy.c", "kernel/kexec.c", "kernel/kexec_file.c", "kernel/bpf/", "kernel/module/")
SEC_CALLS = {"setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid", "setfsuid",
             "setfsgid", "unshare"}
ARCH = {"mmap": "mm", "modify_ldt": "mm", "map_shadow_stack": "mm", "rt_sigreturn": "sched",
        "arch_prctl": "sched", "arm64_personality": "sched", "get_thread_area": "sched",
        "set_thread_area": "sched", "vm86": "sched", "vm86old": "sched", "uprobe": "sched",
        "uretprobe": "sched", "iopl": "drv", "ioperm": "drv"}
# 32-bit compat entry points and the table's filler: no 64-bit process makes them by name
NOT_CALLS = re.compile(r"ia32_\w+|ni_syscall")
# names a syscall table uses for a call the kernel defines under another
ALIASES = {"umount2": "umount", "uname": "newuname", "stat": "newstat", "fstat": "newfstat",
           "lstat": "newlstat", "sendfile": "sendfile64", "fadvise64": "fadvise64_64"}
SKIP = ("/um/", "nommu.c", "posix-stubs.c")
DEFINE = re.compile(r"^\s*SYSCALL_DEFINE\d\(\s*(\w+)", re.M)


def subsystem(path, name):
    top = path.split("/", 1)[0]
    if top == "arch":
        if name not in ARCH:
            raise SystemExit(f"{path}: {name} is arch-defined and not in ARCH")
        return ARCH[name]
    if top not in TOP:
        raise SystemExit(f"{path}: {name} lives in {top}/, which is not decided")
    if top == "kernel" and (name in SEC_CALLS or path.startswith(SEC_IN_KERNEL)):
        return "sec"
    return TOP[top]


def scan(tree):
    found = {}
    for top in sorted(set(TOP) | {"arch/x86", "arch/arm64"}):
        for dirpath, _, files in os.walk(os.path.join(tree, top)):
            for file in files:
                if not file.endswith(".c"):
                    continue
                path = os.path.relpath(os.path.join(dirpath, file), tree)
                if any(s in "/" + path for s in SKIP):
                    continue
                with open(os.path.join(tree, path), errors="ignore") as handle:
                    for name in DEFINE.findall(handle.read()):
                        if NOT_CALLS.fullmatch(name):
                            continue
                        kind = subsystem(path, name)
                        if found.setdefault(name, kind) != kind:
                            raise SystemExit(f"{name}: {found[name]} and {kind} ({path})")
    for alias, name in ALIASES.items():
        if name in found:
            found.setdefault(alias, found[name])
    return found


def render(found, tree):
    head = subprocess.run(["git", "-C", tree, "log", "-1", "--format=%h %cs"], capture_output=True, text=True).stdout.strip()
    with open(os.path.join(tree, "Makefile")) as handle:
        make = dict(re.findall(r"^(VERSION|PATCHLEVEL|EXTRAVERSION) = (\S*)", handle.read(), re.M))
    version = f"{make.get('VERSION')}.{make.get('PATCHLEVEL')}{make.get('EXTRAVERSION', '')}"
    lines = [
        '"""The kernel subsystem of each system call, by the directory that defines it: net/; fs/,',
        "io_uring/ and block/ as fs; mm/; ipc/; drivers/ and sound/ as drv; security/ and the",
        "calls in kernel/ that change a process's credentials, capabilities, filters, namespaces",
        "or tracing, or load code into the kernel, as sec; the rest of kernel/ as sched.",
        "",
        f"Written by tools/syscall_subsystems.py from Linux {version} ({head}); not edited by hand.",
        '"""',
        "",
        f"SUBSYSTEMS = {ORDER!r}",
        "",
        "_CALLS = {",
    ]
    for kind in ORDER:
        names = sorted(n for n, k in found.items() if k == kind)
        lines.append(f'    "{kind}": """')
        row = ""
        for name in names:
            if len(row) + len(name) + 1 > 92:
                lines.append("        " + row.rstrip())
                row = ""
            row += name + " "
        if row:
            lines.append("        " + row.rstrip())
        lines.append('    """,')
    lines += [
        "}",
        "",
        "BY_CALL = {name: kind for kind, names in _CALLS.items() for name in names.split()}",
        "",
        "",
        "def subsystem(name):",
        '    """The subsystem a call belongs to, or None for a name no tree defines."""',
        "    return BY_CALL.get(name)",
        "",
    ]
    return "\n".join(lines)


def main():
    tree = sys.argv[1] if len(sys.argv) > 1 else "/opt/repo/tip"
    found = scan(tree)
    with open(OUT, "w") as handle:
        handle.write(render(found, tree))
    counts = {kind: sum(1 for k in found.values() if k == kind) for kind in ORDER}
    print(f"{OUT}: {len(found)} calls {counts}")


if __name__ == "__main__":
    main()
