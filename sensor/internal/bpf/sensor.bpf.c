//go:build ignore

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

/* libbpf reads a kprobe's arguments out of the register frame and expects the
   layout to come from a vmlinux.h generated for the target architecture, which
   would mean carrying a three-megabyte header per architecture to obtain one
   field. Both layouts are stable kernel user ABI from asm/ptrace.h rather than
   internal structure, so they are spelled out here instead and there is
   nothing for CO-RE to relocate. */
#if defined(__TARGET_ARCH_x86)
struct pt_regs {
    __u64 r15, r14, r13, r12, rbp, rbx, r11, r10, r9, r8;
    __u64 rax, rcx, rdx, rsi, rdi, orig_rax, ip, cs, flags, sp, ss;
};
#elif defined(__TARGET_ARCH_arm64)
struct user_pt_regs {
    __u64 regs[31];
    __u64 sp, pc, pstate;
};
#else
#error "the peer distance kprobe needs a register layout for this architecture"
#endif

#include <bpf/bpf_tracing.h>

#define TASK_COMM_LEN 16
#define MAX_INFLIGHT 32768
#define RING_BYTES (8 * 1024 * 1024)
#define LIFE_RING_BYTES (512 * 1024)
#define MAX_PEERS 4096
#define ARG_BYTES 128
#define MAX_ARG_INFLIGHT 4096
/* Above the highest number either ABI has assigned (462 in 6.8); the x32 bit
   and the -1 of a call the tracer cancelled both land outside it. */
#define MAX_SYSCALL_NR 512
#define MAX_CGROUPS 512

/* What capture_args asks to copy out of user memory. Must match the argKind
   constants in cmd/kernel-ai-sensor. */
#define ARG_PATH0 1     /* NUL-terminated string at args[0]: execve */
#define ARG_PATH1 2     /* NUL-terminated string at args[1]: execveat */
#define ARG_SOCKADDR1 3 /* struct sockaddr at args[1], length args[2]: connect, bind */
/* struct sockaddr the kernel writes at args[1], its length at *args[2]:
   accept, accept4. Read at sys_exit and published as ARG_SOCKADDR1. */
#define ARG_SOCKADDR1_OUT 4

/* Wire offsets into the IPv4 header, fixed by RFC 791. These address packet
   bytes rather than a kernel struct, so they are stable and need no CO-RE. */
#define IPV4_TTL_OFFSET 8
#define IPV4_SADDR_OFFSET 12

struct trace_entry {
    __u16 type;
    __u8 flags;
    __u8 preempt_count;
    __s32 pid;
};

struct sys_enter_ctx {
    struct trace_entry common;
    __s64 id;
    __u64 args[6];
};

struct sys_exit_ctx {
    struct trace_entry common;
    __s64 id;
    __s64 ret;
};

struct sched_wakeup_ctx {
    struct trace_entry common;
    char comm[TASK_COMM_LEN];
    __s32 pid;
    __s32 prio;
    __s32 target_cpu;
};

struct inflight_value {
    __u64 start_ns;
    __u64 args[6];
    __u32 pid;
    __u32 uid;
    __u32 nr;
    __u16 lport;
};

struct wakeup_value {
    __u64 ts_ns;
    __u32 waker_pid;
    __u32 waker_tid;
    __u32 target_cpu;
    char waker_comm[TASK_COMM_LEN];
};

struct sensor_event {
    __u64 start_ns;
    __u64 end_ns;
    __u64 duration_ns;
    __u64 args[6];
    __u64 wakeup_ns;
    __u64 cgroup_id;
    __s64 ret;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 cpu;
    __u32 nr;
    __u32 waker_pid;
    __u32 waker_tid;
    __u32 target_cpu;
    __u8 has_wakeup;
    __u8 _pad0;
    __u16 lport;
    __u8 _pad1[4];
    char comm[TASK_COMM_LEN];
    char waker_comm[TASK_COMM_LEN];
    __u32 ppid;
    __u16 arg_kind;
    __u16 arg_len;
    __u8 arg[ARG_BYTES];
};

/* Copied at sys_enter because a successful execve replaces the address space
   the filename pointer points into: by sys_exit it no longer exists. start_ns
   pairs the copy with its own call, since a call that never reaches sys_exit
   leaves its copy behind for the next call on that tid. */
struct arg_value {
    __u64 start_ns;
    __u16 kind;
    __u16 len;
    __u8 _pad[4];
    __u8 data[ARG_BYTES];
};

/* A birth or a death, on the lives ring rather than events: a different record
   for a different consumer, read only when --life-socket asks for it. Must
   match LifeEvent in bpf.go and the life* kinds in cmd/kernel-ai-sensor. */
#define LIFE_FORK 1   /* pid is a new process, ppid the one that forked it */
#define LIFE_EXIT 2   /* the last thread of pid has exited */
#define LIFE_SIGNAL 3 /* pid was sent a signal, by sender_pid or by the kernel */
#define LIFE_CREDS 4  /* pid's credentials changed: the ids and capabilities before and after */

struct life_event {
    __u64 at_ns;
    /* As /proc/<pid>/stat counts it, so with the pid it names one life: pids
       come back, a start time does not. */
    __u64 start_boottime_ns;
    __u64 parent_start_boottime_ns;
    __u64 cgroup_id;
    __u32 kind;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __s32 exit_code; /* wait status: code << 8, or the signal, 0x80 on a core */
    __u32 oom;
    char comm[TASK_COMM_LEN];
    /* LIFE_SIGNAL: the task current was; si_code says whether it sent the signal */
    __u64 sender_start_boottime_ns;
    /* LIFE_CREDS: permitted capabilities, kernel_cap_t's 64 bits */
    __u64 caps_before;
    __u64 caps_after;
    __u32 sender_pid;
    __s32 signal;
    __s32 si_code;
    /* the call current is in, plus one, 0 outside a call: LIFE_FORK the parent's,
       LIFE_SIGNAL the sender's, LIFE_CREDS the process's own */
    __u32 call_nr;
    __u32 ids_before[4]; /* uid, euid, gid, egid */
    __u32 ids_after[4];
    char sender_comm[TASK_COMM_LEN];
};

#define PF_KTHREAD 0x00200000
#define SIGNAL_GROUP_EXIT 0x00000004

struct signal_struct {
    struct {
        int counter;
    } live;
    int group_exit_code;
    unsigned int flags;
} __attribute__((preserve_access_index));

/* kuid_t and kgid_t */
struct kernel_id {
    __u32 val;
};

/* kernel_cap_t is two 32-bit words on 5.15 and one 64-bit word since 6.3: eight
   bytes, the low word first, either way. Read whole, never by its member. */
struct kernel_caps {
    __u64 val;
};

/* The permitted set, not the effective one: what a process may raise, which an
   exec, a set*id call or capset changes, while the effective set is what it has
   raised just now, which ping, for one, lowers and raises around each socket. */
struct cred {
    struct kernel_id uid;
    struct kernel_id gid;
    struct kernel_id euid;
    struct kernel_id egid;
    struct kernel_caps cap_permitted;
} __attribute__((preserve_access_index));

struct kernfs_node {
    __u64 id;
} __attribute__((preserve_access_index));

struct cgroup {
    struct kernfs_node *kn;
} __attribute__((preserve_access_index));

struct css_set {
    struct cgroup *dfl_cgrp;
} __attribute__((preserve_access_index));

/* Only the fields read here, relocated against the running kernel's BTF like
   sk_buff below. */
struct task_struct {
    unsigned int flags;
    __s32 exit_code;
    __s32 pid;
    __s32 tgid;
    struct task_struct *real_parent;
    struct task_struct *group_leader;
    __u64 start_boottime;
    struct signal_struct *signal;
    const struct cred *real_cred;
    struct css_set *cgroups;
    char comm[TASK_COMM_LEN];
} __attribute__((preserve_access_index));

/* Only the two fields the TTL read needs, declared partially and with
   preserve_access_index so libbpf relocates them against the running kernel.
   sk_buff.head sits at bit offset 1536 on the 5.15 dev kernel and 1600 on the
   6.8 kernel in production, so a hardcoded offset would read garbage on one of
   the two. */
struct sk_buff {
    __u16 network_header;
    unsigned char *head;
} __attribute__((preserve_access_index));

/* Only the local port, host order. skc_num sits in an anonymous struct inside
   sock_common; libbpf matches the name through it. */
struct sock_common {
    __u16 skc_num;
} __attribute__((preserve_access_index));

struct sock {
    struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct peer_distance {
    __u64 last_ns;
    __u64 connections;
    __u8 min_ttl;
    __u8 last_ttl;
    __u8 _pad[6];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_INFLIGHT);
    __type(key, __u32);
    __type(value, struct inflight_value);
} inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_INFLIGHT);
    __type(key, __u32);
    __type(value, struct wakeup_value);
} wakeups SEC(".maps");

/* nr -> minimum completed duration in ns. Presence means "traced"; the value
   is the floor below which the span is dropped in-kernel. Two classes share
   one map: the latency set carries the --min-duration floor so the
   visualisation stream stays quiet, the security set carries 0 because
   execve/setresuid/ptrace finish in microseconds and must still be reported. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, __u32);
    __type(value, __u64);
} watched_syscalls SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, __u32);
    __type(value, __u8);
} ignored_tgids SEC(".maps");

/* nr -> ARG_* kind. Filled by userspace, which knows the syscall numbers of
   the architecture it was built for. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, __u32);
    __type(value, __u8);
} capture_args SEC(".maps");

/* LRU so that copies orphaned by calls that never returned age out instead of
   filling the map. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_ARG_INFLIGHT);
    __type(key, __u32);
    __type(value, struct arg_value);
} inflight_args SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RING_BYTES);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, LIFE_RING_BYTES);
} lives SEC(".maps");

/* Processes the OOM killer has chosen, until their exit claims the mark. LRU
   because a victim that never reaches sched_process_exit would stay forever. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} oom_victims SEC(".maps");

/* A process signalled or flipping its capabilities in a loop would crowd births
   and deaths out of the lives ring (one signal to itself in a loop: 6 000 a
   second): each process is told LIFE_BURST of each kind at once and one more every
   LIFE_REFILL_NS. A burst holds a unit's start (setresgid, setgroups, setresuid,
   execve) and a stop (TERM, then KILL). */
#define LIFE_BURST 32
#define LIFE_REFILL_NS (250ULL * 1000 * 1000)

struct life_budget_key {
    __u32 tgid;
    __u32 kind;
};

struct life_budget {
    __u64 at_ns;
    __u64 tokens;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct life_budget_key);
    __type(value, struct life_budget);
} life_budgets SEC(".maps");

/* Processes followed call by call while someone reads their trace, as strace -p
   follows one (--follow-socket): tgid -> what it may still tell. Userspace puts a
   process in and takes it out; the map is the cap on how many at once. Each is told
   FOLLOW_BURST calls at once and one more every FOLLOW_REFILL_NS; the rest are
   counted, not told. */
#define FOLLOW_MAX 4
#define FOLLOW_BURST 256
#define FOLLOW_REFILL_NS (1000ULL * 1000)
#define FOLLOW_RING_BYTES (256 * 1024)
#define FOLLOW_RESUMED (~0ULL)

struct follow_budget {
    __u64 at_ns;
    __u64 tokens;
    __u32 lost;     /* calls not told since the last one that was */
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, FOLLOW_MAX);
    __type(key, __u32);
    __type(value, struct follow_budget);
} followed SEC(".maps");

/* tid -> when its call began; LRU because a call that never returns (exit_group,
   a successful execve of another tid) leaves its entry behind */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} follow_starts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, FOLLOW_RING_BYTES);
} follows SEC(".maps");

/* A followed process's call: no argument, as on the page. Must match FollowEvent
   in bpf.go. */
struct follow_event {
    __u64 at_ns;        /* when it began */
    __u64 duration_ns;
    __s64 ret;
    __u32 tgid;
    __u32 tid;
    __u32 nr;
    __u32 lost;         /* calls before it that the budget did not tell */
};

/* Client IPv4 address (network byte order) -> arriving TTL. LRU rather than
   plain hash: the key space is every address that ever connects, and the
   oldest peer is the right one to forget. Read by userspace on an interval,
   not streamed, because this answers a lookup ("how far is this address")
   rather than describing an event. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_PEERS);
    __type(key, __u32);
    __type(value, struct peer_distance);
} peer_distance SEC(".maps");

/* Every call a cgroup has made, by number, since the sensor first saw the
   cgroup: which calls a unit uses at all, the set a seccomp filter is written
   against. A count rather than an event because the stream classes trace two
   dozen numbers and this one has to see all of them; read by userspace on an
   interval like peer_distance. LRU so that cgroups of finished sessions make
   room for new ones. */
struct syscall_set {
    __u64 calls[MAX_SYSCALL_NR];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_CGROUPS);
    __type(key, __u64);
    __type(value, struct syscall_set);
} syscall_sets SEC(".maps");

/* Never written: the zeroed value a new cgroup starts from, since four
   kilobytes do not fit on the 512-byte BPF stack. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct syscall_set);
} syscall_set_blank SEC(".maps");

static __always_inline void count_drop(void)
{
    __u32 key = 0;
    __u64 *value = bpf_map_lookup_elem(&drops, &key);
    if (value)
        __sync_fetch_and_add(value, 1);
}

/* The number of the call a task is in, from the user registers its entry saved, as
   syscall_get_nr reads it: -1 in a fault or an interrupt. Internal layout rather
   than ABI, so CO-RE finds the field; ___call keeps it apart from the kprobe's
   pt_regs above. */
#if defined(__TARGET_ARCH_x86)
struct pt_regs___call {
    unsigned long orig_ax;
} __attribute__((preserve_access_index));
#define REGS_CALL_NR(regs) ((__s32)BPF_CORE_READ(regs, orig_ax))
#else
struct pt_regs___call {
    __s32 syscallno;
} __attribute__((preserve_access_index));
#define REGS_CALL_NR(regs) BPF_CORE_READ(regs, syscallno)
#endif

/* current's call, plus one; 0 for a kernel thread or outside a call */
static __always_inline __u32 current_call(void)
{
    struct task_struct *task = bpf_get_current_task_btf();
    if (BPF_CORE_READ(task, flags) & PF_KTHREAD)
        return 0;
    struct pt_regs___call *regs = (struct pt_regs___call *)bpf_task_pt_regs(task);
    __s32 nr = REGS_CALL_NR(regs);
    return nr < 0 || nr >= MAX_SYSCALL_NR ? 0 : (__u32)nr + 1;
}

/* Not atomic: two CPUs telling of one process at once may both spend a token. */
static __always_inline int life_spend(__u32 tgid, __u32 kind, __u64 now)
{
    struct life_budget_key key = {.tgid = tgid, .kind = kind};
    struct life_budget *budget = bpf_map_lookup_elem(&life_budgets, &key);
    if (!budget) {
        struct life_budget fresh = {.at_ns = now, .tokens = LIFE_BURST - 1};
        bpf_map_update_elem(&life_budgets, &key, &fresh, BPF_ANY);
        return 1;
    }
    __u64 earned = (now - budget->at_ns) / LIFE_REFILL_NS;
    if (earned) {
        __u64 tokens = budget->tokens + earned;
        budget->tokens = tokens > LIFE_BURST ? LIFE_BURST : tokens;
        budget->at_ns += earned * LIFE_REFILL_NS;
    }
    if (!budget->tokens)
        return 0;
    budget->tokens--;
    return 1;
}

static __always_inline void capture_arg(__u32 tid, __u8 kind, __u64 start_ns,
                                        const __u64 *args)
{
    struct arg_value value;
    __builtin_memset(&value, 0, sizeof(value));
    value.start_ns = start_ns;
    value.kind = kind;
    long copied = 0;
    if (kind == ARG_PATH0) {
        copied = bpf_probe_read_user_str(value.data, sizeof(value.data),
                                         (const void *)args[0]);
    } else if (kind == ARG_PATH1) {
        copied = bpf_probe_read_user_str(value.data, sizeof(value.data),
                                         (const void *)args[1]);
    } else if (kind == ARG_SOCKADDR1) {
        __u32 len = (__u32)args[2];
        /* sa_family alone is two bytes; anything shorter is not an address. */
        if (len < 2)
            return;
        if (len > ARG_BYTES - 1)
            len = ARG_BYTES - 1;
        /* The 5.15 verifier loses the clamp above and rejects the read as
           possibly negative. The mask restores a bound it can see; the empty
           asm stops clang from proving the mask redundant and dropping it. */
        asm volatile("" : "+r"(len));
        len &= ARG_BYTES - 1;
        if (bpf_probe_read_user(value.data, len, (const void *)args[1]) == 0)
            copied = len;
    }
    if (copied <= 0)
        return;
    value.len = (__u16)copied;
    bpf_map_update_elem(&inflight_args, &tid, &value, BPF_ANY);
}

/* accept and accept4 learn the peer only as they return: the address is read
   at sys_exit from the buffer the kernel has just filled. */
static __always_inline void capture_peer(struct sensor_event *event, const __u64 *args)
{
    __u32 len = 0;
    if (!args[1] || !args[2])
        return;
    if (bpf_probe_read_user(&len, sizeof(len), (const void *)args[2]) != 0 || len < 2)
        return;
    if (len > ARG_BYTES - 1)
        len = ARG_BYTES - 1;
    asm volatile("" : "+r"(len));
    len &= ARG_BYTES - 1;
    if (bpf_probe_read_user(event->arg, len, (const void *)args[1]) != 0)
        return;
    event->arg_kind = ARG_SOCKADDR1;
    event->arg_len = (__u16)len;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter(struct sys_enter_ctx *ctx)
{
    __u32 nr = (__u32)ctx->id;
    if (!bpf_map_lookup_elem(&watched_syscalls, &nr))
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    if (bpf_map_lookup_elem(&ignored_tgids, &tgid))
        return 0;
    __u32 tid = (__u32)pid_tgid;
    struct inflight_value value;
    __builtin_memset(&value, 0, sizeof(value));
    value.start_ns = bpf_ktime_get_ns();
    value.pid = tgid;
    value.uid = (__u32)bpf_get_current_uid_gid();
    value.nr = nr;
    __builtin_memcpy(value.args, ctx->args, sizeof(value.args));
    bpf_map_update_elem(&inflight, &tid, &value, BPF_ANY);

    __u8 *kind = bpf_map_lookup_elem(&capture_args, &nr);
    if (kind)
        capture_arg(tid, *kind, value.start_ns, value.args);
    return 0;
}

SEC("tracepoint/sched/sched_wakeup")
int trace_sched_wakeup(struct sched_wakeup_ctx *ctx)
{
    __u32 wakee_tid = (__u32)ctx->pid;
    if (!bpf_map_lookup_elem(&inflight, &wakee_tid))
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct wakeup_value value;
    __builtin_memset(&value, 0, sizeof(value));
    value.ts_ns = bpf_ktime_get_ns();
    value.waker_pid = pid_tgid >> 32;
    value.waker_tid = (__u32)pid_tgid;
    value.target_cpu = (__u32)ctx->target_cpu;
    bpf_get_current_comm(value.waker_comm, sizeof(value.waker_comm));
    bpf_map_update_elem(&wakeups, &wakee_tid, &value, BPF_ANY);
    return 0;
}

/* The local port of a TCP connect, which the accepting side reads back as its
   peer port: the one number both ends of a loopback hop share. tcp_connect
   rather than the SYN_SENT state change, which tcp_v4_connect makes before
   inet_hash_connect has picked the port. It runs in the caller's context
   inside the call, so the port lands on that thread's call in flight. */
SEC("kprobe/tcp_connect")
int BPF_KPROBE(trace_tcp_connect, struct sock *sk)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct inflight_value *started = bpf_map_lookup_elem(&inflight, &tid);
    if (started)
        started->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int trace_sys_exit(struct sys_exit_ctx *ctx)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct inflight_value *started = bpf_map_lookup_elem(&inflight, &tid);
    if (!started)
        return 0;
    if (started->nr != (__u32)ctx->id)
        goto cleanup;

    __u64 end_ns = bpf_ktime_get_ns();
    __u64 duration_ns = end_ns - started->start_ns;
    __u64 *minimum_ns = bpf_map_lookup_elem(&watched_syscalls, &started->nr);
    if (minimum_ns && duration_ns < *minimum_ns)
        goto cleanup;

    struct sensor_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        count_drop();
        goto cleanup;
    }
    __builtin_memset(event, 0, sizeof(*event));
    event->start_ns = started->start_ns;
    event->end_ns = end_ns;
    event->duration_ns = duration_ns;
    __builtin_memcpy(event->args, started->args, sizeof(event->args));
    event->cgroup_id = bpf_get_current_cgroup_id();
    event->ret = ctx->ret;
    event->pid = started->pid;
    event->tid = tid;
    event->uid = started->uid;
    event->cpu = bpf_get_smp_processor_id();
    event->nr = started->nr;
    event->has_wakeup = 0;
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    event->ppid = BPF_CORE_READ(task, real_parent, tgid);

    struct arg_value *arg = bpf_map_lookup_elem(&inflight_args, &tid);
    if (arg && arg->start_ns == started->start_ns) {
        event->arg_kind = arg->kind;
        event->arg_len = arg->len;
        __builtin_memcpy(event->arg, arg->data, sizeof(event->arg));
    }
    __u8 *kind = bpf_map_lookup_elem(&capture_args, &started->nr);
    if (kind && *kind == ARG_SOCKADDR1_OUT && ctx->ret >= 0)
        capture_peer(event, started->args);
    event->lport = started->lport;

    struct wakeup_value *wakeup = bpf_map_lookup_elem(&wakeups, &tid);
    if (wakeup && wakeup->ts_ns >= started->start_ns) {
        event->has_wakeup = 1;
        event->wakeup_ns = wakeup->ts_ns;
        event->waker_pid = wakeup->waker_pid;
        event->waker_tid = wakeup->waker_tid;
        event->target_cpu = wakeup->target_cpu;
        __builtin_memcpy(event->waker_comm, wakeup->waker_comm, sizeof(event->waker_comm));
    }
    bpf_ringbuf_submit(event, 0);

cleanup:
    bpf_map_delete_elem(&wakeups, &tid);
    bpf_map_delete_elem(&inflight, &tid);
    bpf_map_delete_elem(&inflight_args, &tid);
    return 0;
}

/* A program of its own rather than a line in trace_sys_enter, which returns
   for any number outside the two traced classes. The tracepoint fires after
   the seccomp check, so a call a filter refused is never counted: the set is
   what the unit was allowed to do and did. */
SEC("tracepoint/raw_syscalls/sys_enter")
int count_sys_enter(struct sys_enter_ctx *ctx)
{
    __u64 nr = (__u64)ctx->id;
    if (nr >= MAX_SYSCALL_NR)
        return 0;
    __u64 cgroup = bpf_get_current_cgroup_id();
    struct syscall_set *set = bpf_map_lookup_elem(&syscall_sets, &cgroup);
    if (!set) {
        __u32 zero = 0;
        struct syscall_set *blank = bpf_map_lookup_elem(&syscall_set_blank, &zero);
        if (!blank)
            return 0;
        /* NOEXIST: a call on another CPU may have just added it */
        bpf_map_update_elem(&syscall_sets, &cgroup, blank, BPF_NOEXIST);
        set = bpf_map_lookup_elem(&syscall_sets, &cgroup);
        if (!set)
            return 0;
    }
    __sync_fetch_and_add(&set->calls[nr], 1);
    return 0;
}

/* Inbound SYN to a TCP listener: the one point per connection where the
   client's TTL is present and means something. A per-packet hook on
   tcp_v4_rcv answers the same question but fired 54 times for four page loads
   on the dev box, re-deriving a value that cannot change within a connection.

   The generic handler rather than tcp_v4_conn_request, which looks like the
   obvious choice and is not: measured on the dev box, a Go listener reaches
   tcp_conn_request without ever passing through the IPv4 wrapper, where
   gunicorn and python's http.server pass through both. The generic handler
   fired for every listener tried, so it is the one that cannot quietly miss a
   visitor. It serves IPv6 as well, hence the version check below.

   kprobe rather than fentry because the arm64 dev kernel has no BPF
   trampoline and fentry cannot attach there at all; the cost is that
   PT_REGS_PARM4 is arch-specific, which is why the object is generated per
   target architecture. */
SEC("kprobe/tcp_conn_request")
int BPF_KPROBE(trace_conn_request, void *rsk_ops, void *af_ops,
               struct sock *sk, struct sk_buff *skb)
{
    unsigned char *head = BPF_CORE_READ(skb, head);
    if (!head)
        return 0;
    __u16 network_header = BPF_CORE_READ(skb, network_header);

    __u8 version = 0;
    if (bpf_probe_read_kernel(&version, sizeof(version),
                              head + network_header))
        return 0;
    /* High nibble of the first header byte. IPv6 carries a hop limit rather
       than a TTL and a sixteen-byte address, so it needs its own record; the
       production listeners are IPv4-only, so it is skipped rather than
       half-handled. */
    if ((version >> 4) != 4)
        return 0;

    __u8 ttl = 0;
    __u32 saddr = 0;
    if (bpf_probe_read_kernel(&ttl, sizeof(ttl),
                              head + network_header + IPV4_TTL_OFFSET))
        return 0;
    if (bpf_probe_read_kernel(&saddr, sizeof(saddr),
                              head + network_header + IPV4_SADDR_OFFSET))
        return 0;
    if (!ttl || !saddr)
        return 0;

    __u64 now = bpf_ktime_get_ns();
    struct peer_distance *seen = bpf_map_lookup_elem(&peer_distance, &saddr);
    if (seen) {
        /* Minimum, not latest: a longer path can only lower the arriving TTL,
           so the minimum is the longest route seen and the hop count stops
           flickering when a route changes between connections. */
        if (ttl < seen->min_ttl)
            seen->min_ttl = ttl;
        seen->last_ttl = ttl;
        seen->last_ns = now;
        __sync_fetch_and_add(&seen->connections, 1);
        return 0;
    }

    struct peer_distance fresh;
    __builtin_memset(&fresh, 0, sizeof(fresh));
    fresh.min_ttl = ttl;
    fresh.last_ttl = ttl;
    fresh.last_ns = now;
    fresh.connections = 1;
    bpf_map_update_elem(&peer_distance, &saddr, &fresh, BPF_ANY);
    return 0;
}

/* A new process; a new thread shares its process's life and is skipped. Raw,
   because the start times a life is named by are on the tasks, and the
   classic tracepoint's record carries only pids and comm. */
SEC("raw_tracepoint/sched_process_fork")
int trace_process_fork(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *child = (struct task_struct *)ctx->args[1];
    __s32 pid = BPF_CORE_READ(child, pid);
    if (pid != BPF_CORE_READ(child, tgid) || (BPF_CORE_READ(child, flags) & PF_KTHREAD))
        return 0;

    struct life_event *event = bpf_ringbuf_reserve(&lives, sizeof(*event), 0);
    if (!event) {
        count_drop();
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));
    event->at_ns = bpf_ktime_get_ns();
    event->kind = LIFE_FORK;
    event->pid = pid;
    /* real_parent rather than the forking task: CLONE_PARENT makes a sibling */
    struct task_struct *parent = BPF_CORE_READ(child, real_parent);
    event->ppid = BPF_CORE_READ(parent, tgid);
    event->start_boottime_ns = BPF_CORE_READ(child, start_boottime);
    event->parent_start_boottime_ns = BPF_CORE_READ(parent, group_leader, start_boottime);
    event->uid = (__u32)bpf_get_current_uid_gid();
    event->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    event->call_nr = current_call();
    bpf_ringbuf_submit(event, 0);
    return 0;
}

/* Fires in every exiting thread, after do_exit has counted this one out of
   signal->live: zero means no thread of the process remains. Two threads
   dying at once can both read zero, so a death may arrive twice. The status is
   the one wait() would return. */
SEC("tracepoint/sched/sched_process_exit")
int trace_process_exit(void *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if ((BPF_CORE_READ(task, flags) & PF_KTHREAD) || BPF_CORE_READ(task, signal, live.counter) != 0)
        return 0;

    struct life_event *event = bpf_ringbuf_reserve(&lives, sizeof(*event), 0);
    if (!event) {
        count_drop();
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));
    __u32 tgid = BPF_CORE_READ(task, tgid);
    event->at_ns = bpf_ktime_get_ns();
    event->kind = LIFE_EXIT;
    event->pid = tgid;
    event->ppid = BPF_CORE_READ(task, real_parent, tgid);
    event->start_boottime_ns = BPF_CORE_READ(task, group_leader, start_boottime);
    if (BPF_CORE_READ(task, signal, flags) & SIGNAL_GROUP_EXIT)
        event->exit_code = BPF_CORE_READ(task, signal, group_exit_code);
    else
        event->exit_code = BPF_CORE_READ(task, group_leader, exit_code);
    if (bpf_map_lookup_elem(&oom_victims, &tgid)) {
        event->oom = 1;
        bpf_map_delete_elem(&oom_victims, &tgid);
    }
    event->uid = (__u32)bpf_get_current_uid_gid();
    event->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    bpf_ringbuf_submit(event, 0);
    return 0;
}

/* pid is the first field after the common header on 5.15 and on 6.8, which
   appends the victim's memory and uid behind it. */
struct mark_victim_ctx {
    struct trace_entry common;
    __s32 pid;
};

SEC("tracepoint/oom/mark_victim")
int trace_oom_victim(struct mark_victim_ctx *ctx)
{
    __u32 pid = (__u32)ctx->pid;
    __u8 marked = 1;
    bpf_map_update_elem(&oom_victims, &pid, &marked, BPF_ANY);
    return 0;
}

/* The signals that end, stop or steer a process. Left out: SIGCHLD, which every
   death sends its parent, the clock and I/O signals the kernel raises on its own
   (ALRM, URG, VTALRM, PROF, WINCH, IO) and the realtime ones runtimes pass between
   their own threads. */
#define UNTOLD_SIGNALS ((1U << 14) | (1U << 17) | (1U << 23) | (1U << 26) | (1U << 27) | (1U << 28) | (1U << 29))
#define TRACE_SIGNAL_DELIVERED 0
#define SI_KERNEL 0x80

/* A signal as it is generated, for the process it is meant for. Raw, because the
   classic record names the target by its thread's pid alone and the sender not at
   all: the life of each is on the tasks. current is the sender only where si_code
   says a process asked (kill, tgkill, sigqueue); userspace decides. */
SEC("raw_tracepoint/signal_generate")
int trace_signal(struct bpf_raw_tracepoint_args *ctx)
{
    int sig = (int)ctx->args[0];
    if (sig <= 0 || sig >= 32 || ((UNTOLD_SIGNALS >> sig) & 1) || (int)ctx->args[4] != TRACE_SIGNAL_DELIVERED)
        return 0;
    struct task_struct *task = (struct task_struct *)ctx->args[2];
    if (BPF_CORE_READ(task, flags) & PF_KTHREAD)
        return 0;
    __u32 tgid = BPF_CORE_READ(task, tgid);
    __u64 now = bpf_ktime_get_ns();
    if (!life_spend(tgid, LIFE_SIGNAL, now))
        return 0;

    struct life_event *event = bpf_ringbuf_reserve(&lives, sizeof(*event), 0);
    if (!event) {
        count_drop();
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));
    event->at_ns = now;
    event->kind = LIFE_SIGNAL;
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    event->pid = tgid;
    event->ppid = BPF_CORE_READ(task, real_parent, tgid);
    event->start_boottime_ns = BPF_CORE_READ(leader, start_boottime);
    event->uid = BPF_CORE_READ(task, real_cred, uid.val);
    event->cgroup_id = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
    BPF_CORE_READ_STR_INTO(&event->comm, leader, comm);
    event->signal = sig;
    /* SEND_SIG_NOINFO and SEND_SIG_PRIV are 0 and 1 in place of a pointer; si_code
       is the third int of siginfo, which is user ABI */
    __u64 info = ctx->args[1];
    if (info == 1)
        event->si_code = SI_KERNEL;
    else if (info > 1)
        bpf_probe_read_kernel(&event->si_code, sizeof(event->si_code), (const void *)(info + 8));
    struct task_struct *sender = (struct task_struct *)bpf_get_current_task();
    event->sender_pid = BPF_CORE_READ(sender, tgid);
    event->sender_start_boottime_ns = BPF_CORE_READ(sender, group_leader, start_boottime);
    bpf_get_current_comm(event->sender_comm, sizeof(event->sender_comm));
    event->call_nr = current_call();
    bpf_ringbuf_submit(event, 0);
    return 0;
}

/* Every change of credentials passes here: the set*id calls, an execve of a set-id
   or file-capability binary, capset, a new user namespace. Credentials are a
   thread's; a process's change is its main thread's, which glibc and Go make every
   other thread follow, and exec's commit runs once the exec'ing thread leads. An
   exec that changes nothing commits all the same and is dropped here. */
SEC("kprobe/commit_creds")
int BPF_KPROBE(trace_commit_creds, struct cred *new)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;
    if (tid != tgid)
        return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (BPF_CORE_READ(task, flags) & PF_KTHREAD)
        return 0;
    const struct cred *old = BPF_CORE_READ(task, real_cred);
    __u32 before[4] = {BPF_CORE_READ(old, uid.val), BPF_CORE_READ(old, euid.val),
                       BPF_CORE_READ(old, gid.val), BPF_CORE_READ(old, egid.val)};
    __u32 after[4] = {BPF_CORE_READ(new, uid.val), BPF_CORE_READ(new, euid.val),
                      BPF_CORE_READ(new, gid.val), BPF_CORE_READ(new, egid.val)};
    __u64 caps_before = 0, caps_after = 0;
    bpf_core_read(&caps_before, sizeof(caps_before), &old->cap_permitted);
    bpf_core_read(&caps_after, sizeof(caps_after), &new->cap_permitted);
    if (before[0] == after[0] && before[1] == after[1] && before[2] == after[2] &&
        before[3] == after[3] && caps_before == caps_after)
        return 0;
    __u64 now = bpf_ktime_get_ns();
    if (!life_spend(tgid, LIFE_CREDS, now))
        return 0;

    struct life_event *event = bpf_ringbuf_reserve(&lives, sizeof(*event), 0);
    if (!event) {
        count_drop();
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));
    event->at_ns = now;
    event->kind = LIFE_CREDS;
    event->pid = tgid;
    event->ppid = BPF_CORE_READ(task, real_parent, tgid);
    event->start_boottime_ns = BPF_CORE_READ(task, group_leader, start_boottime);
    event->uid = before[0];
    event->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    __builtin_memcpy(event->ids_before, before, sizeof(before));
    __builtin_memcpy(event->ids_after, after, sizeof(after));
    event->caps_before = caps_before;
    event->caps_after = caps_after;
    event->call_nr = current_call();
    bpf_ringbuf_submit(event, 0);
    return 0;
}

/* Every call of a followed process, apart from trace_sys_enter, which returns for
   any number outside the traced classes. An empty map costs a lookup per call. */
SEC("tracepoint/raw_syscalls/sys_enter")
int follow_sys_enter(struct sys_enter_ctx *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    if (!bpf_map_lookup_elem(&followed, &tgid))
        return 0;
    __u32 tid = (__u32)pid_tgid;
    __u64 now = bpf_ktime_get_ns();
    bpf_map_update_elem(&follow_starts, &tid, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int follow_sys_exit(struct sys_exit_ctx *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    struct follow_budget *budget = bpf_map_lookup_elem(&followed, &tgid);
    if (!budget)
        return 0;
    __u32 tid = (__u32)pid_tgid;
    __u64 now = bpf_ktime_get_ns();
    __u64 *start = bpf_map_lookup_elem(&follow_starts, &tid);
    /* a call entered before the process was followed has no start: FOLLOW_RESUMED */
    __u64 began = start && *start <= now ? *start : now;
    __u64 duration = start && *start <= now ? now - began : FOLLOW_RESUMED;
    if (start)
        bpf_map_delete_elem(&follow_starts, &tid);

    /* not atomic, like life_spend: two threads at once may both spend a token */
    __u64 earned = (now - budget->at_ns) / FOLLOW_REFILL_NS;
    if (earned) {
        __u64 tokens = budget->tokens + earned;
        budget->tokens = tokens > FOLLOW_BURST ? FOLLOW_BURST : tokens;
        budget->at_ns += earned * FOLLOW_REFILL_NS;
    }
    if (!budget->tokens) {
        budget->lost++;
        return 0;
    }
    struct follow_event *event = bpf_ringbuf_reserve(&follows, sizeof(*event), 0);
    if (!event) {
        budget->lost++;
        return 0;
    }
    budget->tokens--;
    event->at_ns = began;
    event->duration_ns = duration;
    event->ret = ctx->ret;
    event->tgid = tgid;
    event->tid = tid;
    event->nr = (__u32)ctx->id;
    event->lost = budget->lost;
    budget->lost = 0;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
