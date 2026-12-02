"""The kernel subsystem of each system call, by the directory that defines it: net/; fs/,
io_uring/ and block/ as fs; mm/; ipc/; drivers/ and sound/ as drv; security/ and the
calls in kernel/ that change a process's credentials, capabilities, filters, namespaces
or tracing, or load code into the kernel, as sec; the rest of kernel/ as sched.

Written by tools/syscall_subsystems.py from Linux 7.3-rc4 (bdde84ce2 2026-11-03); not edited by hand.
"""

SUBSYSTEMS = ('net', 'fs', 'sched', 'mm', 'ipc', 'sec', 'drv')

_CALLS = {
    "net": """
        accept accept4 bind connect getpeername getsockname getsockopt listen recv recvfrom
        recvmmsg recvmmsg_time32 recvmsg send sendmmsg sendmsg sendto setsockopt shutdown socket
        socketcall socketpair
    """,
    "fs": """
        access chdir chmod chown chroot close close_range copy_file_range creat dup dup2 dup3
        epoll_create epoll_create1 epoll_ctl epoll_pwait epoll_pwait2 epoll_wait eventfd eventfd2
        execve execveat faccessat faccessat2 fallocate fanotify_init fanotify_mark fchdir fchmod
        fchmodat fchmodat2 fchown fchownat fchroot fcntl fcntl64 fdatasync fgetxattr file_getattr
        file_setattr flistxattr flock fremovexattr fsconfig fsetxattr fsmount fsopen fspick fstat
        fstat64 fstatat64 fstatfs fstatfs64 fsync ftruncate ftruncate64 futimesat futimesat_time32
        getcwd getdents getdents64 getxattr getxattrat inotify_add_watch inotify_init inotify_init1
        inotify_rm_watch io_cancel io_destroy io_getevents io_getevents_time32 io_pgetevents
        io_pgetevents_time32 io_setup io_submit io_uring_enter io_uring_register io_uring_setup
        ioctl ioprio_get ioprio_set lchown lgetxattr link linkat listmount listxattr listxattrat
        llistxattr llseek lremovexattr lseek lsetxattr lstat lstat64 mkdir mkdirat mknod mknodat
        mount mount_setattr move_mount name_to_handle_at newfstat newfstatat newlstat newstat
        old_readdir old_select oldumount open open_by_handle_at open_tree open_tree_attr openat
        openat2 pipe pipe2 pivot_root poll ppoll ppoll_time32 pread64 preadv preadv2 pselect6
        pselect6_time32 pwrite64 pwritev pwritev2 quotactl quotactl_fd read readlink readlinkat
        readv removexattr removexattrat rename renameat renameat2 rmdir select sendfile sendfile64
        setxattr setxattrat signalfd signalfd4 splice stat stat64 statfs statfs64 statmount statx
        symlink symlinkat sync sync_file_range sync_file_range2 syncfs sysfs tee timerfd_create
        timerfd_gettime timerfd_gettime32 timerfd_settime timerfd_settime32 truncate truncate64
        umount umount2 unlink unlinkat ustat utime utime32 utimensat utimensat_time32 utimes
        utimes_time32 vhangup vmsplice write writev
    """,
    "sched": """
        acct adjtimex adjtimex_time32 alarm arch_prctl arm64_personality chown16 clock_adjtime
        clock_adjtime32 clock_getres clock_getres_time32 clock_gettime clock_gettime32
        clock_nanosleep clock_nanosleep_time32 clock_settime clock_settime32 clone clone3 exit
        exit_group fchown16 fork futex futex_requeue futex_time32 futex_wait futex_waitv futex_wake
        get_robust_list get_thread_area getcpu getegid getegid16 geteuid geteuid16 getgid getgid16
        getgroups16 gethostname getitimer getpgid getpgrp getpid getppid getpriority getresgid
        getresgid16 getresuid getresuid16 getrlimit getrusage getsid gettid gettimeofday getuid
        getuid16 kcmp kill lchown16 listns membarrier nanosleep nanosleep_time32 newuname nice
        old_getrlimit olduname pause perf_event_open personality pidfd_getfd pidfd_open
        pidfd_send_signal prctl prlimit64 reboot restart_syscall rseq rseq_slice_yield rt_sigaction
        rt_sigpending rt_sigprocmask rt_sigqueueinfo rt_sigreturn rt_sigsuspend rt_sigtimedwait
        rt_sigtimedwait_time32 rt_tgsigqueueinfo sched_get_priority_max sched_get_priority_min
        sched_getaffinity sched_getattr sched_getparam sched_getscheduler sched_rr_get_interval
        sched_rr_get_interval_time32 sched_setaffinity sched_setattr sched_setparam
        sched_setscheduler sched_yield set_robust_list set_thread_area set_tid_address
        setdomainname setfsgid16 setfsuid16 setgid16 setgroups16 sethostname setitimer setpgid
        setpriority setregid16 setresgid16 setresuid16 setreuid16 setrlimit setsid settimeofday
        setuid16 sgetmask sigaction sigaltstack signal sigpending sigprocmask sigsuspend ssetmask
        stime stime32 sysinfo syslog tgkill time time32 timer_create timer_delete timer_getoverrun
        timer_gettime timer_gettime32 timer_settime timer_settime32 times tkill umask uname uprobe
        uretprobe vfork vm86 vm86old wait4 waitid waitpid
    """,
    "mm": """
        brk cachestat fadvise64 fadvise64_64 get_mempolicy madvise map_shadow_stack mbind
        memfd_create memfd_secret migrate_pages mincore mlock mlock2 mlockall mmap mmap_pgoff
        modify_ldt move_pages mprotect mremap mseal msync munlock munlockall munmap old_mmap
        pkey_alloc pkey_free pkey_mprotect process_madvise process_mrelease process_vm_readv
        process_vm_writev readahead remap_file_pages set_mempolicy set_mempolicy_home_node swapoff
        swapon userfaultfd
    """,
    "ipc": """
        ipc mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time32 mq_timedsend
        mq_timedsend_time32 mq_unlink msgctl msgget msgrcv msgsnd old_msgctl old_semctl old_shmctl
        semctl semget semop semtimedop semtimedop_time32 shmat shmctl shmdt shmget
    """,
    "sec": """
        add_key bpf capget capset delete_module finit_module getgroups init_module kexec_file_load
        kexec_load keyctl landlock_add_rule landlock_create_ruleset landlock_restrict_self
        lsm_get_self_attr lsm_list_modules lsm_set_self_attr ptrace request_key seccomp setfsgid
        setfsuid setgid setgroups setns setregid setresgid setresuid setreuid setuid unshare
    """,
    "drv": """
        getrandom ioperm iopl pciconfig_read pciconfig_write
    """,
}

BY_CALL = {name: kind for kind, names in _CALLS.items() for name in names.split()}


def subsystem(name):
    """The subsystem a call belongs to, or None for a name no tree defines."""
    return BY_CALL.get(name)
