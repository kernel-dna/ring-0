"""Tests for ``kernel_ai.services.syscall_subsystems``."""

from kernel_ai.services.kernel_maps import SYSCALL_NAMES_X86_64
from kernel_ai.services.syscall_subsystems import BY_CALL, SUBSYSTEMS, subsystem

# in the x86_64 table, not in the kernel: removed, never built, or a futex op taken for a call
NOT_DEFINED = {"_sysctl", "afs_syscall", "create_module", "epoll_ctl_old", "epoll_wait_old", "get_kernel_syms",
               "getpmsg", "lookup_dcookie", "nfsservctl", "putpmsg", "query_module", "security",
               "tuxcall", "uselib", "vserver"}


def test_each_call_lands_where_the_kernel_defines_it():
    assert [subsystem(n) for n in ("accept4", "epoll_pwait", "execve", "io_uring_enter", "ioprio_set")] == \
        ["net", "fs", "fs", "fs", "fs"]
    assert [subsystem(n) for n in ("futex", "clone3", "sched_yield", "getuid", "rt_sigreturn")] == ["sched"] * 5
    assert [subsystem(n) for n in ("mmap", "brk", "madvise")] == ["mm"] * 3
    assert [subsystem(n) for n in ("msgsnd", "semop", "mq_open")] == ["ipc"] * 3
    assert [subsystem(n) for n in ("setresuid", "capset", "seccomp", "ptrace", "bpf", "keyctl",
                                   "unshare", "finit_module")] == ["sec"] * 8
    assert [subsystem(n) for n in ("getrandom", "iopl")] == ["drv"] * 2
    assert subsystem("no_such_call") is None


def test_the_x86_64_table_is_covered_but_for_calls_no_kernel_defines():
    missing = {name for name in SYSCALL_NAMES_X86_64.values()
               if subsystem(name) is None and not name.startswith("futex_")}
    assert missing <= NOT_DEFINED
    assert set(BY_CALL.values()) == set(SUBSYSTEMS)
