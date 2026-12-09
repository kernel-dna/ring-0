#!/usr/bin/env python3
"""Network stack event collector (tracepoints + kprobes, BCC).

Counts the kernel's network events per stack layer in 50 ms bins: frames the
NIC driver passes up and down, NAPI polls, qdisc enqueues, loopback transmits,
netfilter hook runs and drops on the receive and send side, IP
receive/output/forward and route lookups, TCP segments in and out and
retransmissions, UDP datagrams in and out, socket sends, receives,
accepts, connects and receive-queue overflows, and the processes making those
socket calls. Each bin carries a base-4 log histogram of the events' sizes
(bytes; packets for a NAPI poll).

It also follows a few single packets through the stack ("records"): every
1.5 s per CPU one received frame and one sent TCP segment have their sk_buff
copied at each station they reach: lengths, the head/data/tail/end offsets,
header offsets, GSO and fragment counts, how many hold its data, the device.
A record runs from the allocation of the buffer, when it was seen, to its
release, and takes in the buffers derived from it: the clone TCP sends while
the original waits in the retransmit queue (and a new clone per
retransmission), the GRO head a received frame is merged into, the buffer in
the receive queue its data is coalesced into. Each such buffer is an object
of the record with its own number; it ends copied to a process and freed,
consumed, dropped with the kernel's reason, or merged into another.

The BPF side only bumps per-CPU counters and fills a 32-slot array: there is
no perf buffer, so the cost does not depend on how many events a reader wants.
No address or port is read; skb pointers are used only as map keys and never
leave the kernel. Every interval the bins completed since the last one are
written atomically to a JSON snapshot, with per-stream rates and the finished
records.

Requires: python3-bpfcc, root, kernel headers.
"""

from __future__ import annotations

import json
import os
import platform
import re
import signal
import socket
import sys
import time
from collections import deque
from datetime import datetime, timezone

OUT_PATH = os.environ.get("NET_EVENTS_OUT", "/run/kernel-ai/net_events.json")
INTERVAL_S = float(os.environ.get("NET_EVENTS_INTERVAL", "1.0"))
BIN_MS = 50
NBINS = 64  # 3.2 s ring per stream; a slot is read well before it is reused
KEEP_S = 6.0
RATE_S = 10.0
MINUTE_S = 60.0
HIST = 8
TOP_PROCS = 8

# Index order is the BPF stream number.
STREAMS = (
    "nic.rx", "nic.tx",
    "driver.napi", "driver.queue", "driver.lo",
    "nf.in", "nf.out", "nf.drop.in", "nf.drop.out", "nf.ct",
    "ip.in", "ip.out", "ip.route", "ip.fwd",
    "tcp.in", "tcp.out", "tcp.retrans", "udp.in", "udp.out",
    "sock.recv", "sock.send", "sock.accept", "sock.connect", "sock.overflow",
)
# Streams whose events have no size worth a histogram.
UNSIZED = {"nf.in", "nf.out", "nf.drop.in", "nf.drop.out", "nf.ct", "ip.route", "tcp.retrans",
           "sock.accept", "sock.connect", "sock.overflow"}

# Records: stations a followed sk_buff is copied at. Index + 1 is the BPF
# station number; the function name is per family where they differ.
REC_STATIONS = (
    ("netif_rx", "netif_receive_skb", "netif_receive_skb"),
    ("ip_rcv", "ip_rcv", "ipv6_rcv"),
    ("nf", "nf_hook_slow", "nf_hook_slow"),
    ("tcp_rcv", "tcp_v4_rcv", "tcp_v6_rcv"),
    ("udp_rcv", "udp_rcv", "udpv6_rcv"),
    ("copy", "skb_copy_datagram_iter", "skb_copy_datagram_iter"),
    ("tcp_xmit", "__tcp_transmit_skb", "__tcp_transmit_skb"),
    ("ip_queue", "ip_queue_xmit", "inet6_csk_xmit"),
    ("ip_output", "ip_output", "ip6_output"),
    ("ip_fwd", "ip_forward", "ip6_forward"),
    ("dev_queue", "dev_queue_xmit", "dev_queue_xmit"),
    ("dev_xmit", "net_dev_xmit", "net_dev_xmit"),
    ("consume", "consume_skb", "consume_skb"),
    ("kfree", "kfree_skb", "kfree_skb"),
    ("alloc", "alloc", "alloc"),
    ("gro", "napi_gro_receive", "napi_gro_receive"),
    ("gro_merge", "skb_gro_receive", "skb_gro_receive"),
    ("coalesce", "skb_try_coalesce", "skb_try_coalesce"),
    ("free", "__kfree_skb", "__kfree_skb"),
)
REC_LITE = {"dev_xmit", "consume", "kfree", "free"}
# How an object of a record ends, by its last stop.
REC_ENDS = {"consume": "consumed", "kfree": "dropped", "free": "freed"}
# Stations where a new object is taken on from the one in `arg`.
REC_DERIVED = {"ip_queue": "clone", "gro_merge": "gro", "coalesce": "coalesce"}
REC_KINDS = {1: "rx", 2: "tx"}
REC_SLOTS = 32
REC_MAX_STOPS = 24
REC_MAX_OBJS = 8
REC_SAMPLE_MS = 1500
REC_OPEN_MS = 2500
REC_KEEP = 12
# Allocators by the number the BPF side files a birth under; the TCP one is
# named after whichever of the two the kernel has.
BORN_FNS = {1: "__napi_alloc_skb", 2: "__netdev_alloc_skb", 3: "build_skb", 4: "napi_build_skb",
            5: "slab_build_skb", 6: "tcp_stream_alloc_skb"}
NO_OBJ = 0xFF
NO_HDR = 0xFFFF
ETH_P_IPV6 = 0x86DD
NF_HOOKS = ("PRE_ROUTING", "LOCAL_IN", "FORWARD", "LOCAL_OUT", "POST_ROUTING")
TRACEFS_KFREE = ("/sys/kernel/tracing/events/skb/kfree_skb/format",
                 "/sys/kernel/debug/tracing/events/skb/kfree_skb/format")

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
/* bcc 0.18 ships an older uapi bpf.h than the kernel's net/sock.h expects. */
#ifndef BPF_F_BROADCAST
#define BPF_F_BROADCAST (1ULL << 3)
#define BPF_F_EXCLUDE_INGRESS (1ULL << 4)
#endif
#ifndef BPF_PSEUDO_FUNC
#define BPF_PSEUDO_FUNC 4
#endif
struct bpf_timer { __u64 __opaque[2]; } __attribute__((aligned(8)));
#include <linux/sched.h>
#include <linux/skbuff.h>
#include <linux/socket.h>
#include <linux/uio.h>
#include <net/sock.h>
#include <linux/netfilter.h>

#define NBINS __NBINS__
#define BIN_NS (__BIN_MS__ * 1000000ULL)
__STREAM_DEFINES__

struct bin_t {
    u64 bin;
    u32 n;
    u32 h[8];
};
BPF_PERCPU_ARRAY(bins, struct bin_t, NSTREAMS * NBINS);

struct pkey_t {
    char comm[16];
    u64 bin;
};
struct pval_t {
    u32 n;
    u32 h[8];
};
BPF_HASH(procs, struct pkey_t, struct pval_t, 4096);

static __always_inline u32 bucket(u64 v) {
    u32 b = 0;
#pragma unroll
    for (int i = 0; i < 7; i++) {
        if (v >= 4) {
            v >>= 2;
            b++;
        }
    }
    return b & 7;
}

static __always_inline void hit(u32 s, u64 size) {
    u64 b = bpf_ktime_get_ns() / BIN_NS;
    u32 idx = s * NBINS + (u32)(b & (NBINS - 1));
    struct bin_t *v = bins.lookup(&idx);
    if (!v)
        return;
    if (v->bin != b) {
        v->bin = b;
        v->n = 0;
#pragma unroll
        for (int i = 0; i < 8; i++)
            v->h[i] = 0;
    }
    v->n++;
    v->h[bucket(size)]++;
}

static __always_inline void proc_hit(u64 size) {
    struct pkey_t key = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *leader = NULL;
    bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader);
    if (!leader)
        return;
    bpf_probe_read_kernel(&key.comm, sizeof(key.comm), &leader->comm);
    key.bin = bpf_ktime_get_ns() / BIN_NS;
    struct pval_t zero = {};
    struct pval_t *v = procs.lookup_or_try_init(&key, &zero);
    if (!v)
        return;
    __sync_fetch_and_add(&v->n, 1);
    __sync_fetch_and_add(&v->h[bucket(size)], 1);
}

static __always_inline u32 skb_len(struct sk_buff *skb) {
    u32 len = 0;
    bpf_probe_read_kernel(&len, sizeof(len), &skb->len);
    return len;
}

/* Records: single packets followed through the stack. Every SAMPLE_MS per
 * CPU one frame received from a NIC (128 bytes or more) and one TCP segment
 * carrying data are picked, and their sk_buff is copied at each station it
 * reaches, found again by its address. The addresses stay in the kernel:
 * they are only keys.
 *
 * A record holds objects: the buffer picked is object 0, and every buffer
 * taken on from one of its objects gets the next number. TCP transmits a
 * clone and keeps the original for retransmission, so a send is picked on
 * the original in __tcp_transmit_skb, the clone is followed from
 * ip_queue_xmit on and the original until it is freed. `live` counts the
 * objects still followed; the record is finished when it is 0. */
#define NREC __NREC__
#define MAX_STOPS __MAX_STOPS__
#define MAX_OBJS __MAX_OBJS__
#define SAMPLE_NS (__SAMPLE_MS__ * 1000000ULL)
#define FOLLOW_NS (2000ULL * 1000000ULL)
#define BORN_NS (1000ULL * 1000000ULL)
#define NO_HDR 0xffff
#define NO_OBJ 0xff
#define F_COPIED 1

struct stop_t {
    u64 ts;
    u32 len;
    u32 data_len;
    u32 data_off;
    u32 tail;
    u32 end;
    u32 truesize;
    u16 mac;
    u16 net;
    u16 trans;
    u16 gso_size;
    u16 gso_segs;
    u16 proto;
    u8 station;
    u8 arg;
    u8 nr_frags;
    u8 doff;
    u8 obj;
    u8 dataref;
    u8 pad[2];
    char dev[8];
};

struct rec_t {
    u64 id;
    u64 t_start;
    u32 kind;
    u32 n;
    u32 reason;
    u32 copied;
    u32 live;
    u32 nobj;
    char comm[16];
    char scomm[16];
    struct stop_t stops[MAX_STOPS];
};
BPF_ARRAY(recs, struct rec_t, NREC);

struct follow_t {
    u32 slot;
    u8 obj;
    u8 flags;
    u8 pad[2];
    u64 id;
};
BPF_TABLE("lru_hash", u64, struct follow_t, follow, 256);

/* The last allocation at an skb address, for the record's first stop. */
struct born_t {
    u64 ts;
    u64 head;
    u32 data_off;
    u32 tail;
    u32 end;
    u32 truesize;
    u8 fn;
    u8 pad[7];
    char comm[16];
};
BPF_TABLE("lru_hash", u64, struct born_t, born, 2048);

struct cpu_t {
    u64 last[3];
    u64 cnt;
    u64 pend_sk;
    u64 pend_ts;
    u64 pend_id;
    u32 pend_slot;
    u32 pend_obj;
    u64 gro_p;
    u64 gro_skb;
    u64 merge_turn;
};
BPF_PERCPU_ARRAY(cpust, struct cpu_t, 1);

struct pair_t {
    u64 to;
    u64 from;
};
BPF_TABLE("lru_hash", u64, struct pair_t, coalescing, 1024);

/* `tcp`: the transport header is known to be TCP, so its data offset is read. */
static __always_inline void snap(struct stop_t *s, struct sk_buff *skb, u8 station, u8 arg, int tcp) {
    unsigned char *head = NULL, *data = NULL;
    struct net_device *dev = NULL;
    u32 end = 0;
    int dataref = 0;
    s->ts = bpf_ktime_get_ns();
    s->station = station;
    s->arg = arg;
    s->doff = 0;
    bpf_probe_read_kernel(&s->len, sizeof(s->len), &skb->len);
    bpf_probe_read_kernel(&s->data_len, sizeof(s->data_len), &skb->data_len);
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&data, sizeof(data), &skb->data);
    s->data_off = (u32)(data - head);
    bpf_probe_read_kernel(&s->tail, sizeof(s->tail), &skb->tail);
    bpf_probe_read_kernel(&end, sizeof(end), &skb->end);
    s->end = end;
    bpf_probe_read_kernel(&s->truesize, sizeof(s->truesize), &skb->truesize);
    bpf_probe_read_kernel(&s->proto, sizeof(s->proto), &skb->protocol);
    bpf_probe_read_kernel(&s->mac, sizeof(s->mac), &skb->mac_header);
    bpf_probe_read_kernel(&s->net, sizeof(s->net), &skb->network_header);
    bpf_probe_read_kernel(&s->trans, sizeof(s->trans), &skb->transport_header);
    struct skb_shared_info *sh = (struct skb_shared_info *)(head + end);
    bpf_probe_read_kernel(&s->gso_size, sizeof(s->gso_size), &sh->gso_size);
    bpf_probe_read_kernel(&s->gso_segs, sizeof(s->gso_segs), &sh->gso_segs);
    bpf_probe_read_kernel(&s->nr_frags, sizeof(s->nr_frags), &sh->nr_frags);
    /* The low half counts every holder of the data; the high half only
     * those of the payload alone. */
    bpf_probe_read_kernel(&dataref, sizeof(dataref), &sh->dataref);
    dataref &= 0xffff;
    s->dataref = dataref > 255 ? 255 : (u8)dataref;
    if (tcp && s->trans != NO_HDR) {
        u8 b = 0;
        bpf_probe_read_kernel(&b, 1, head + s->trans + 12);
        s->doff = b >> 4;
    }
    bpf_probe_read_kernel(&dev, sizeof(dev), &skb->dev);
    if (dev)
        bpf_probe_read_kernel(s->dev, sizeof(s->dev), dev->name);
    else
        s->dev[0] = 0;
}

/* A stop where the skb may already be freed: only the time is kept. */
static __always_inline void lite(struct stop_t *s, u8 station, u8 arg, u32 len) {
    s->ts = bpf_ktime_get_ns();
    s->len = len;
    s->data_len = 0;
    s->data_off = 0;
    s->tail = 0;
    s->end = 0;
    s->truesize = 0;
    s->mac = NO_HDR;
    s->net = NO_HDR;
    s->trans = NO_HDR;
    s->gso_size = 0;
    s->gso_segs = 0;
    s->proto = 0;
    s->station = station;
    s->arg = arg;
    s->nr_frags = 0;
    s->doff = 0;
    s->dataref = 0;
    s->dev[0] = 0;
}

static __always_inline struct stop_t *next_stop(struct rec_t *r) {
    u32 n = r->n;
    if (n >= MAX_STOPS)
        return NULL;
    r->n = n + 1;
    return &r->stops[n];
}

/* The record an skb address is followed into, if it is still being followed.
 * A record out of stops or time lets go of all its objects. */
static __always_inline struct rec_t *followed(u64 addr, struct follow_t **fp) {
    struct follow_t *f = follow.lookup(&addr);
    if (!f)
        return NULL;
    u32 slot = f->slot;
    struct rec_t *r = recs.lookup(&slot);
    if (!r || r->id != f->id) {
        follow.delete(&addr);
        return NULL;
    }
    if (r->n >= MAX_STOPS || bpf_ktime_get_ns() - r->t_start > FOLLOW_NS) {
        r->live = 0;
        follow.delete(&addr);
        return NULL;
    }
    *fp = f;
    return r;
}

/* One object of the record is no longer followed. */
static __always_inline void let_go(struct rec_t *r, u64 addr) {
    if (r->live)
        r->live--;
    follow.delete(&addr);
}

static __always_inline void follow_skb(u64 addr, u32 slot, u64 id, u8 obj) {
    struct follow_t f = {.slot = slot, .obj = obj, .flags = 0, .id = id};
    follow.update(&addr, &f);
}

static __always_inline void stop_at(struct sk_buff *skb, u8 station, u8 arg, int tcp) {
    struct follow_t *f = NULL;
    struct rec_t *r = followed((u64)skb, &f);
    if (!r)
        return;
    struct stop_t *s = next_stop(r);
    if (s) {
        snap(s, skb, station, arg, tcp);
        s->obj = f->obj;
    }
}

/* Where the buffer was allocated, if that was recorded and is still this
 * buffer: the stop before the first one. */
static __always_inline void birth(struct rec_t *r, struct sk_buff *skb, u64 now) {
    u64 addr = (u64)skb;
    struct born_t *b = born.lookup(&addr);
    if (!b)
        return;
    unsigned char *head = NULL;
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    if (b->head != (u64)head || now - b->ts > BORN_NS)
        return;
    struct stop_t *s = next_stop(r);
    if (!s)
        return;
    lite(s, ST_ALLOC, b->fn, 0);
    s->ts = b->ts;
    s->data_off = b->data_off;
    s->tail = b->tail;
    s->end = b->end;
    s->truesize = b->truesize;
    s->obj = 0;
    __builtin_memcpy(r->scomm, b->comm, sizeof(r->scomm));
}

/* A new record, at most one per kind per SAMPLE_MS on this CPU. Each CPU
 * writes its own eight slots.
 *
 * The first frame after a pause is nearly always the first of a NAPI poll,
 * which GRO makes the head of its flow; the frames merged into it come later
 * in the poll. So every other received record waits, one period at most, for
 * a frame GRO is about to merge (`merge`). */
static __always_inline struct rec_t *start(u32 kind, struct sk_buff *skb, u32 *slot, int merge) {
    u32 zero = 0;
    struct cpu_t *c = cpust.lookup(&zero);
    if (!c || kind > 2)
        return NULL;
    u64 now = bpf_ktime_get_ns();
    if (now - c->last[kind] < SAMPLE_NS)
        return NULL;
    if (kind == 1) {
        if (c->merge_turn && !merge && now - c->last[kind] < 2 * SAMPLE_NS)
            return NULL;
        if (merge && !c->merge_turn)
            return NULL;
        c->merge_turn = !c->merge_turn;
    }
    c->last[kind] = now;
    u32 cpu = bpf_get_smp_processor_id();
    u32 s = ((cpu & 3) << 3) | (u32)(c->cnt & 7);
    c->cnt++;
    struct rec_t *r = recs.lookup(&s);
    if (!r)
        return NULL;
    r->id = (now << 2) | (cpu & 3);
    r->t_start = now;
    r->kind = kind;
    r->n = 0;
    r->reason = 0;
    r->copied = 0;
    r->live = 1;
    r->nobj = 1;
    r->comm[0] = 0;
    r->scomm[0] = 0;
    birth(r, skb, now);
    *slot = s;
    return r;
}

/* The first stop of a new record, on object 0. */
static __always_inline void open_at(struct sk_buff *skb, u32 kind, u8 station, int tcp, int merge) {
    u32 slot = 0;
    struct rec_t *r = start(kind, skb, &slot, merge);
    if (!r)
        return;
    struct stop_t *s = next_stop(r);
    if (s) {
        snap(s, skb, station, 0, tcp);
        s->obj = 0;
    }
    follow_skb((u64)skb, slot, r->id, 0);
}

/* The buffer `from` ended in `to`: a GRO head took the frame's data, or a
 * buffer in the receive queue took a segment's. `to` becomes a new object of
 * the record unless another record follows it already. */
static __always_inline void taken_on(u64 from, struct sk_buff *to, u8 station) {
    struct follow_t *f = NULL;
    struct rec_t *r = followed(from, &f);
    if (!r)
        return;
    u8 parent = f->obj;
    u32 slot = f->slot;
    u64 taddr = (u64)to;
    u8 obj = NO_OBJ;
    if (!follow.lookup(&taddr) && r->nobj < MAX_OBJS) {
        obj = (u8)r->nobj;
        r->nobj++;
        r->live++;
        follow_skb(taddr, slot, r->id, obj);
    }
    struct stop_t *s = next_stop(r);
    if (s) {
        snap(s, to, station, parent, 0);
        s->obj = obj;
    }
    let_go(r, from);
}

/* The device name is copied into the event; the skb may be gone after xmit. */
#define DEV_IS_LO(a) ({                                                   \
    char nm[4] = {};                                                      \
    bpf_probe_read_kernel(nm, sizeof(nm), (char *)(a) + ((a)->data_loc_name & 0xFFFF)); \
    nm[0] == 'l' && nm[1] == 'o' && nm[2] == 0;                           \
})

/* Loopback is counted once, where it is transmitted. A frame from a NIC is
 * picked where its driver hands it to GRO; one that skipped GRO, here. */
TRACEPOINT_PROBE(net, netif_receive_skb) {
    int lo = DEV_IS_LO(args);
    if (!lo)
        hit(S_NIC_RX, args->len);
    struct sk_buff *skb = (struct sk_buff *)args->skbaddr;
    u64 addr = (u64)skb;
    if (follow.lookup(&addr))
        stop_at(skb, ST_NETIF_RX, lo, 0);
    else if (!lo && args->len >= 128)
        open_at(skb, 1, ST_NETIF_RX, 0, 0);
    return 0;
}

TRACEPOINT_PROBE(net, napi_gro_receive_entry) {
    struct sk_buff *skb = (struct sk_buff *)args->skbaddr;
    u64 addr = (u64)skb;
    if (args->len >= 128 && !follow.lookup(&addr))
        open_at(skb, 1, ST_GRO, 0, 0);
    return 0;
}

TRACEPOINT_PROBE(net, net_dev_xmit) {
    if (args->rc != 0)
        return 0;
    int lo = DEV_IS_LO(args);
    hit(lo ? S_DRIVER_LO : S_NIC_TX, args->len);
    struct follow_t *f = NULL;
    struct rec_t *r = followed((u64)args->skbaddr, &f);
    if (r) {
        u8 obj = f->obj;
        struct stop_t *s = next_stop(r);
        if (s) {
            lite(s, ST_DEV_XMIT, lo, args->len);
            s->obj = obj;
            bpf_probe_read_kernel(s->dev, sizeof(s->dev), (char *)args + (args->data_loc_name & 0xFFFF));
        }
    }
    return 0;
}

TRACEPOINT_PROBE(net, net_dev_queue) {
    int lo = DEV_IS_LO(args);
    if (!lo)
        hit(S_DRIVER_QUEUE, args->len);
    stop_at((struct sk_buff *)args->skbaddr, ST_DEV_QUEUE, lo, 0);
    return 0;
}

/* A read can take a buffer in parts; it is drawn where the first one was,
 * and the buffer is followed on until it is freed. */
TRACEPOINT_PROBE(skb, skb_copy_datagram_iovec) {
    u64 addr = (u64)args->skbaddr;
    struct follow_t *f = NULL;
    struct rec_t *r = followed(addr, &f);
    if (!r)
        return 0;
    if (!(f->flags & F_COPIED)) {
        u8 obj = f->obj;
        f->flags |= F_COPIED;
        struct stop_t *s = next_stop(r);
        if (s) {
            snap(s, (struct sk_buff *)args->skbaddr, ST_COPY, 0, 0);
            s->obj = obj;
        }
    }
    if (args->len > 0)
        r->copied += args->len;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *leader = NULL;
    bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader);
    if (leader)
        bpf_probe_read_kernel(r->comm, sizeof(r->comm), &leader->comm);
    return 0;
}

static __always_inline void ended(u64 addr, u8 station, u32 len, u32 truesize) {
    struct follow_t *f = NULL;
    struct rec_t *r = followed(addr, &f);
    if (!r)
        return;
    u8 obj = f->obj;
    struct stop_t *s = next_stop(r);
    if (s) {
        lite(s, station, 0, len);
        s->truesize = truesize;
        s->obj = obj;
    }
    let_go(r, addr);
}

TRACEPOINT_PROBE(skb, consume_skb) {
    ended((u64)args->skbaddr, ST_CONSUME, 0, 0);
    return 0;
}

TRACEPOINT_PROBE(skb, kfree_skb) {
    u64 addr = (u64)args->skbaddr;
    struct follow_t *f = NULL;
    struct rec_t *r = followed(addr, &f);
    if (!r)
        return 0;
    r->reason = args->reason;
    ended(addr, ST_KFREE, 0, 0);
    return 0;
}

/* Freed without either tracepoint: out of TCP's retransmit queue once acked,
 * out of the receive queue once read. The buffer is still whole here. */
int on_free(struct pt_regs *ctx, struct sk_buff *skb) {
    u64 addr = (u64)skb;
    if (!follow.lookup(&addr))
        return 0;
    u32 truesize = 0;
    bpf_probe_read_kernel(&truesize, sizeof(truesize), &skb->truesize);
    ended(addr, ST_FREE, skb_len(skb), truesize);
    return 0;
}

/* Allocations, by address, for the first stop of a record picked later. The
 * process is kept only for TCP's, which runs in the sender's sendmsg. */
static __always_inline int born_ret(struct pt_regs *ctx, u8 fn, int tcp) {
    struct sk_buff *skb = (struct sk_buff *)PT_REGS_RC(ctx);
    if (!skb)
        return 0;
    struct born_t b = {};
    unsigned char *head = NULL, *data = NULL;
    bpf_probe_read_kernel(&head, sizeof(head), &skb->head);
    bpf_probe_read_kernel(&data, sizeof(data), &skb->data);
    b.ts = bpf_ktime_get_ns();
    b.head = (u64)head;
    b.data_off = (u32)(data - head);
    bpf_probe_read_kernel(&b.tail, sizeof(b.tail), &skb->tail);
    bpf_probe_read_kernel(&b.end, sizeof(b.end), &skb->end);
    bpf_probe_read_kernel(&b.truesize, sizeof(b.truesize), &skb->truesize);
    b.fn = fn;
    if (tcp) {
        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        struct task_struct *leader = NULL;
        bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader);
        if (leader)
            bpf_probe_read_kernel(b.comm, sizeof(b.comm), &leader->comm);
    }
    u64 addr = (u64)skb;
    born.update(&addr, &b);
    return 0;
}

int on_born_napi(struct pt_regs *ctx) { return born_ret(ctx, 1, 0); }
int on_born_netdev(struct pt_regs *ctx) { return born_ret(ctx, 2, 0); }
int on_born_build(struct pt_regs *ctx) { return born_ret(ctx, 3, 0); }
int on_born_napi_build(struct pt_regs *ctx) { return born_ret(ctx, 4, 0); }
int on_born_slab_build(struct pt_regs *ctx) { return born_ret(ctx, 5, 0); }
int on_born_tcp(struct pt_regs *ctx) { return born_ret(ctx, 6, 1); }

/* GRO merges a frame into the head of its flow; 0 back means it did. NAPI
 * polls in softirq, so entry and return meet on one CPU. On its turn, a
 * frame about to be merged starts a record here. */
int on_gro_merge(struct pt_regs *ctx, struct sk_buff *p, struct sk_buff *skb) {
    u64 addr = (u64)skb;
    if (!follow.lookup(&addr)) {
        if (skb_len(skb) < 128)
            return 0;
        open_at(skb, 1, ST_GRO, 0, 1);
        if (!follow.lookup(&addr))
            return 0;
    }
    u32 zero = 0;
    struct cpu_t *c = cpust.lookup(&zero);
    if (c) {
        c->gro_p = (u64)p;
        c->gro_skb = addr;
    }
    return 0;
}

int on_gro_merge_ret(struct pt_regs *ctx) {
    u32 zero = 0;
    struct cpu_t *c = cpust.lookup(&zero);
    if (!c || !c->gro_skb)
        return 0;
    u64 from = c->gro_skb;
    struct sk_buff *p = (struct sk_buff *)c->gro_p;
    c->gro_skb = 0;
    if ((int)PT_REGS_RC(ctx) == 0)
        taken_on(from, p, ST_GRO_MERGE);
    return 0;
}

/* TCP appends a segment to the last buffer of the receive queue when it fits;
 * true back means it did. Process context too, so the pair is kept by task. */
int on_coalesce(struct pt_regs *ctx, struct sk_buff *to, struct sk_buff *from) {
    u64 addr = (u64)from;
    if (!follow.lookup(&addr))
        return 0;
    u64 id = bpf_get_current_pid_tgid();
    struct pair_t pr = {.to = (u64)to, .from = addr};
    coalescing.update(&id, &pr);
    return 0;
}

int on_coalesce_ret(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    struct pair_t *pr = coalescing.lookup(&id);
    if (!pr)
        return 0;
    u64 from = pr->from;
    struct sk_buff *to = (struct sk_buff *)pr->to;
    coalescing.delete(&id);
    if ((u8)PT_REGS_RC(ctx))
        taken_on(from, to, ST_COALESCE);
    return 0;
}

TRACEPOINT_PROBE(napi, napi_poll) {
    if (args->work > 0)
        hit(S_DRIVER_NAPI, args->work);
    return 0;
}

TRACEPOINT_PROBE(fib, fib_table_lookup) {
    hit(S_IP_ROUTE, 0);
    return 0;
}

TRACEPOINT_PROBE(fib6, fib6_table_lookup) {
    hit(S_IP_ROUTE, 0);
    return 0;
}

TRACEPOINT_PROBE(tcp, tcp_retransmit_skb) {
    hit(S_TCP_RETRANS, 0);
    return 0;
}

TRACEPOINT_PROBE(sock, sock_rcvqueue_full) {
    hit(S_SOCK_OVERFLOW, 0);
    return 0;
}

/* Which way a hook run faces, kept from entry to return for the drop count.
 * Netdev and ARP number their hooks in, out (, forward); the inet families
 * pre-routing, local-in, forward, local-out, post-routing. Forward counts as
 * received: the packet has not been routed out yet. */
BPF_TABLE("lru_hash", u64, u8, nf_out, 4096);

int on_nf_hook(struct pt_regs *ctx, struct sk_buff *skb, struct nf_hook_state *state) {
    u8 hook = 0, pf = 0;
    bpf_probe_read_kernel(&hook, sizeof(hook), &state->hook);
    bpf_probe_read_kernel(&pf, sizeof(pf), &state->pf);
    u8 out = (pf == NFPROTO_NETDEV || pf == NFPROTO_ARP) ? hook == 1 : hook >= NF_INET_LOCAL_OUT;
    u64 id = bpf_get_current_pid_tgid();
    nf_out.update(&id, &out);
    hit(out ? S_NF_OUT : S_NF_IN, 0);
    stop_at(skb, ST_NF, (out << 7) | (hook & 0x7f), 0);
    return 0;
}

/* nf_hook_slow returns a negative errno when a hook said NF_DROP. */
int on_nf_hook_ret(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    u8 *out = nf_out.lookup(&id);
    u8 o = out ? *out : 0;
    nf_out.delete(&id);
    if ((int)PT_REGS_RC(ctx) < 0)
        hit(o ? S_NF_DROP_OUT : S_NF_DROP_IN, 0);
    return 0;
}

int on_nf_ct(struct pt_regs *ctx) {
    hit(S_NF_CT, 0);
    return 0;
}

int on_ip_in(struct pt_regs *ctx, struct sk_buff *skb) {
    hit(S_IP_IN, skb_len(skb));
    stop_at(skb, ST_IP_RCV, 0, 0);
    return 0;
}

/* Records only follow TCP out, so the transport header here is TCP. */
int on_ip_out(struct pt_regs *ctx, void *net, void *sk, struct sk_buff *skb) {
    hit(S_IP_OUT, skb_len(skb));
    stop_at(skb, ST_IP_OUTPUT, 0, 1);
    return 0;
}

int on_ip_fwd(struct pt_regs *ctx, struct sk_buff *skb) {
    hit(S_IP_FWD, skb_len(skb));
    stop_at(skb, ST_IP_FWD, 0, 0);
    return 0;
}

int on_tcp_in(struct pt_regs *ctx, struct sk_buff *skb) {
    hit(S_TCP_IN, skb_len(skb));
    stop_at(skb, ST_TCP_RCV, 0, 1);
    return 0;
}

/* skb->len is the payload here: headers are pushed onto the clone later. A
 * followed original passing again is a retransmission, with a clone of its
 * own. */
int on_tcp_out(struct pt_regs *ctx, struct sock *sk, struct sk_buff *skb, int clone_it) {
    u32 len = skb_len(skb);
    hit(S_TCP_OUT, len);
    u64 addr = (u64)skb;
    struct follow_t *f = NULL;
    struct rec_t *r = followed(addr, &f);
    u32 slot = 0;
    u8 obj = 0;
    if (r) {
        slot = f->slot;
        obj = f->obj;
        struct stop_t *s = next_stop(r);
        if (s) {
            snap(s, skb, ST_TCP_XMIT, 0, 0);
            s->obj = obj;
        }
    } else {
        if (!len)
            return 0;
        r = start(2, skb, &slot, 0);
        if (!r)
            return 0;
        struct stop_t *s = next_stop(r);
        if (s) {
            snap(s, skb, ST_TCP_XMIT, 0, 0);
            s->obj = 0;
        }
        follow_skb(addr, slot, r->id, 0);
    }
    if (!clone_it)
        return 0;
    u32 zero = 0;
    struct cpu_t *c = cpust.lookup(&zero);
    if (c) {
        c->pend_sk = (u64)sk;
        c->pend_ts = bpf_ktime_get_ns();
        c->pend_id = r->id;
        c->pend_slot = slot;
        c->pend_obj = obj;
    }
    return 0;
}

/* The clone made in __tcp_transmit_skb, on the same CPU and socket: a new
 * object, its first stop naming the original in `arg`. */
int on_queue_xmit(struct pt_regs *ctx, struct sock *sk, struct sk_buff *skb) {
    u32 zero = 0;
    struct cpu_t *c = cpust.lookup(&zero);
    if (c && c->pend_sk == (u64)sk && bpf_ktime_get_ns() - c->pend_ts < 1000000ULL) {
        c->pend_sk = 0;
        u32 slot = c->pend_slot;
        struct rec_t *r = recs.lookup(&slot);
        u64 addr = (u64)skb;
        if (r && r->id == c->pend_id && r->nobj < MAX_OBJS && r->n < MAX_STOPS && !follow.lookup(&addr)) {
            u8 obj = (u8)r->nobj;
            r->nobj++;
            r->live++;
            follow_skb(addr, slot, r->id, obj);
            struct stop_t *s = next_stop(r);
            if (s) {
                snap(s, skb, ST_IP_QUEUE, (u8)c->pend_obj, 1);
                s->obj = obj;
            }
            return 0;
        }
    }
    stop_at(skb, ST_IP_QUEUE, NO_OBJ, 1);
    return 0;
}

int on_udp_in(struct pt_regs *ctx, struct sk_buff *skb) {
    hit(S_UDP_IN, skb_len(skb));
    stop_at(skb, ST_UDP_RCV, 0, 0);
    return 0;
}

int on_udp_out(struct pt_regs *ctx, struct sock *sk, void *msg, size_t len) {
    hit(S_UDP_OUT, len);
    return 0;
}

int on_sock_send(struct pt_regs *ctx, struct socket *sock, struct msghdr *msg, size_t size) {
    hit(S_SOCK_SEND, size);
    proc_hit(size);
    return 0;
}

int on_sock_recv_ret(struct pt_regs *ctx) {
    long ret = PT_REGS_RC(ctx);
    if (ret <= 0)
        return 0;
    hit(S_SOCK_RECV, ret);
    proc_hit(ret);
    return 0;
}

int on_accept_ret(struct pt_regs *ctx) {
    if (PT_REGS_RC(ctx))
        hit(S_SOCK_ACCEPT, 0);
    return 0;
}

int on_connect(struct pt_regs *ctx) {
    hit(S_SOCK_CONNECT, 0);
    return 0;
}
"""

TRACEPOINTS = (
    "net:netif_receive_skb", "net:napi_gro_receive_entry", "net:net_dev_xmit", "net:net_dev_queue",
    "napi:napi_poll",
    "fib:fib_table_lookup", "fib6:fib6_table_lookup", "tcp:tcp_retransmit_skb",
    "sock:sock_rcvqueue_full", "skb:skb_copy_datagram_iovec", "skb:consume_skb", "skb:kfree_skb",
)

# (symbol, function, on return, may be absent: a module or a config option)
KPROBES = (
    ("nf_hook_slow", "on_nf_hook", False, True),
    ("nf_hook_slow", "on_nf_hook_ret", True, True),
    ("nf_conntrack_in", "on_nf_ct", False, True),
    ("ip_rcv", "on_ip_in", False, False),
    ("ipv6_rcv", "on_ip_in", False, True),
    ("ip_output", "on_ip_out", False, False),
    ("ip6_output", "on_ip_out", False, True),
    ("ip_forward", "on_ip_fwd", False, False),
    ("ip6_forward", "on_ip_fwd", False, True),
    ("tcp_v4_rcv", "on_tcp_in", False, False),
    ("tcp_v6_rcv", "on_tcp_in", False, True),
    ("__tcp_transmit_skb", "on_tcp_out", False, False),
    ("ip_queue_xmit", "on_queue_xmit", False, False),
    ("inet6_csk_xmit", "on_queue_xmit", False, True),
    ("udp_rcv", "on_udp_in", False, False),
    ("udpv6_rcv", "on_udp_in", False, True),
    ("udp_sendmsg", "on_udp_out", False, False),
    ("udpv6_sendmsg", "on_udp_out", False, True),
    # inet level: since 6.6 write()/writev() on a socket skip sock_sendmsg.
    ("inet_sendmsg", "on_sock_send", False, False),
    ("inet6_sendmsg", "on_sock_send", False, True),
    ("inet_recvmsg", "on_sock_recv_ret", True, False),
    ("inet6_recvmsg", "on_sock_recv_ret", True, True),
    ("inet_csk_accept", "on_accept_ret", True, False),
    ("tcp_v4_connect", "on_connect", False, False),
    ("tcp_v6_connect", "on_connect", False, True),
    # Records: where buffers are allocated, merged, coalesced and freed.
    ("__napi_alloc_skb", "on_born_napi", True, False),
    ("__netdev_alloc_skb", "on_born_netdev", True, False),
    ("build_skb", "on_born_build", True, False),
    ("napi_build_skb", "on_born_napi_build", True, True),
    ("slab_build_skb", "on_born_slab_build", True, True),
    ("tcp_stream_alloc_skb", "on_born_tcp", True, True),
    ("sk_stream_alloc_skb", "on_born_tcp", True, True),
    ("skb_gro_receive", "on_gro_merge", False, True),
    ("skb_gro_receive", "on_gro_merge_ret", True, True),
    ("skb_try_coalesce", "on_coalesce", False, True),
    ("skb_try_coalesce", "on_coalesce_ret", True, True),
    ("__kfree_skb", "on_free", False, False),
)
# Symbols one kernel has under the name another kernel gave it: missing one is
# not a failure while the other is attached. Old name -> new.
RENAMED = {"sk_stream_alloc_skb (ret)": "tcp_stream_alloc_skb (ret)"}


def program_text():
    defines = [f"#define NSTREAMS {len(STREAMS)}"]
    defines += [f"#define S_{name.upper().replace('.', '_')} {i}" for i, name in enumerate(STREAMS)]
    defines += [f"#define ST_{name.upper()} {i + 1}" for i, (name, _v4, _v6) in enumerate(REC_STATIONS)]
    return (BPF_PROGRAM
            .replace("__STREAM_DEFINES__", "\n".join(defines))
            .replace("__NBINS__", str(NBINS))
            .replace("__BIN_MS__", str(BIN_MS))
            .replace("__SAMPLE_MS__", str(REC_SAMPLE_MS))
            .replace("__NREC__", str(REC_SLOTS))
            .replace("__MAX_STOPS__", str(REC_MAX_STOPS))
            .replace("__MAX_OBJS__", str(REC_MAX_OBJS)))


def drop_reasons(paths=TRACEFS_KFREE):
    """kfree_skb reason numbers to names, from the tracepoint's own print format."""
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        match = re.search(r"__print_symbolic\(REC->reason,(.*)\)", text, re.S)
        if match:
            return {int(k): v for k, v in re.findall(r'\{\s*(\d+)\s*,\s*"(\w+)"\s*\}', match.group(1))}
    return {}


def _cstr(raw):
    return bytes(raw).split(b"\0", 1)[0].decode("utf-8", "replace").strip()


def lineage(stops):
    """The objects of a record in the order they appear: how each began, from
    which object, and how it ended (``open`` while still followed)."""
    objs = {}
    for i, stop in enumerate(stops):
        k = stop.get("obj")
        if k is None:
            continue
        if k not in objs:
            how = "alloc" if stop["at"] == "alloc" else "picked"
            if k and stop["at"] in REC_DERIVED and stop.get("from") is not None:
                how = REC_DERIVED[stop["at"]]
                if how == "clone" and stop.get("dataref") == 1:
                    how = "copy"
            objs[k] = {"obj": k, "how": how, "from": stop.get("from") if k else None,
                       "first": i, "last": i, "end": "open"}
        objs[k]["last"] = i
        if stop["at"] == "copy":
            objs[k]["copied"] = True
    for k, o in objs.items():
        last = stops[o["last"]]
        end = "freed" if last.get("sent") else REC_ENDS.get(last["at"])
        if end:
            o["end"] = end
    for i, stop in enumerate(stops):
        src = stop.get("from")
        if stop["at"] in ("gro_merge", "coalesce") and src in objs:
            objs[src].update({"end": "merged", "into": stop.get("obj"), "last": max(objs[src]["last"], i)})
    return list(objs.values())


def parse_record(leaf, clock, reasons, born=None):
    """One slot of the records array as a dict, or None when it holds no journey.

    Stop times are microseconds after the first stop. Header offsets the
    kernel has not set yet are None. A stop taken where the skb may already be
    freed (``lite``) carries only its time, device and length. Every stop
    names its object; the first stop of a derived object names the one it was
    taken on from. A birth carries the buffer as allocated: no headers yet.
    """
    born = born or BORN_FNS
    rid = int(leaf.id)
    n = min(int(leaf.n), REC_MAX_STOPS)
    if not rid or n < 2 or int(leaf.kind) not in REC_KINDS:
        return None
    t0 = int(leaf.stops[0].ts)
    stops = []
    for raw in leaf.stops[:n]:
        code = int(raw.station)
        if not 1 <= code <= len(REC_STATIONS):
            return None
        name, fn4, fn6 = REC_STATIONS[code - 1]
        proto = socket.ntohs(int(raw.proto))
        obj = int(raw.obj)
        arg = int(raw.arg)
        stop = {"at": name, "fn": fn6 if proto == ETH_P_IPV6 else fn4, "obj": None if obj == NO_OBJ else obj,
                "t_us": round((int(raw.ts) - t0) / 1000, 1), "len": int(raw.len)}
        dev = _cstr(raw.dev)
        if dev:
            stop["dev"] = dev
        if name == "alloc":
            stop["fn"] = born.get(arg, "alloc")
            stop.update({"data_len": 0, "data_off": int(raw.data_off), "tail": int(raw.tail),
                         "end": int(raw.end), "truesize": int(raw.truesize), "mac": None, "net": None,
                         "trans": None, "gso_size": 0, "gso_segs": 0, "nr_frags": 0})
        elif name in REC_LITE:
            stop["lite"] = True
            if int(raw.truesize):
                stop["truesize"] = int(raw.truesize)
        else:
            stop.update({
                "data_len": int(raw.data_len), "data_off": int(raw.data_off),
                "tail": int(raw.tail), "end": int(raw.end), "truesize": int(raw.truesize),
                "mac": None if int(raw.mac) == NO_HDR else int(raw.mac),
                "net": None if int(raw.net) == NO_HDR else int(raw.net),
                "trans": None if int(raw.trans) == NO_HDR else int(raw.trans),
                "gso_size": int(raw.gso_size), "gso_segs": int(raw.gso_segs),
                "nr_frags": int(raw.nr_frags),
            })
            if int(raw.dataref):
                stop["dataref"] = int(raw.dataref)
            # network_header starts at 0 rather than ~0 until IP sets it.
            if stop["net"] == 0 and stop["mac"] is None:
                stop["net"] = None
            if int(raw.doff):
                stop["doff"] = int(raw.doff)
        if name == "nf":
            hook = arg & 0x7F
            stop["hook"] = NF_HOOKS[hook] if hook < len(NF_HOOKS) else str(hook)
            stop["out"] = bool(arg & 0x80)
        elif name in ("netif_rx", "dev_queue", "dev_xmit"):
            stop["lo"] = bool(arg)
        elif name in REC_DERIVED and arg != NO_OBJ:
            stop["from"] = arg
        stops.append(stop)
    # A driver that frees what it sent with dev_kfree_skb_irq or _any (xen-netfront
    # does) reports it through kfree_skb with no reason: sent, not dropped.
    reason = reasons.get(int(leaf.reason), str(int(leaf.reason)))
    before = {}
    for stop in stops:
        prev = before.get(stop["obj"])
        if (stop["at"] == "kfree" and reason == "NOT_SPECIFIED" and prev
                and prev["at"] == "dev_xmit" and not prev.get("lo")):
            stop["sent"] = True
        before[stop["obj"]] = stop
    objs = lineage(stops)
    live = int(getattr(leaf, "live", 0))
    record = {"id": str(rid), "kind": REC_KINDS[int(leaf.kind)], "start_ms": clock(t0),
              "stops": stops, "objs": objs, "open": live > 0}
    copied = int(leaf.copied)
    if copied:
        record["copied"] = copied
        comm = _cstr(leaf.comm)
        if comm:
            record["comm"] = comm
    sender = _cstr(getattr(leaf, "scomm", b""))
    if sender:
        record["sender"] = sender
    if any(o["end"] == "dropped" for o in objs):
        record["reason"] = reasons.get(int(leaf.reason), str(int(leaf.reason)))
        record["end"] = "dropped"
    elif copied:
        record["end"] = "copied"
    elif objs and all(o["end"] != "open" for o in objs):
        record["end"] = "freed"
    else:
        record["end"] = None
    return record


class RecordBook:
    """Journeys read from the records array; each is published once, when finished.

    A journey is finished when none of its objects is followed any more, or
    REC_OPEN_MS after it started: a buffer was freed where nothing traces.
    """

    def __init__(self, keep=REC_KEEP):
        self.done = deque(maxlen=keep)
        self.seen = deque(maxlen=4 * REC_SLOTS)

    def update(self, now_ms, records):
        for rec in records:
            if rec is None or rec["id"] in self.seen:
                continue
            if rec.get("open") and now_ms - rec["start_ms"] < REC_OPEN_MS:
                continue
            self.seen.append(rec["id"])
            self.done.append({**rec, "done_ms": now_ms})

    def view(self):
        return list(self.done)


_running = True


def _stop(_signum, _frame):
    global _running
    _running = False


def _atomic_write(path, payload):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, separators=(",", ":"))
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


def collect_bins(read_slot, first, last, nstreams=len(STREAMS), nbins=NBINS):
    """Completed bins ``first <= b < last`` per stream, summed over CPUs.

    ``read_slot(index)`` returns the per-CPU copies of one array slot. A copy
    still holding an older bin number was not touched in bin ``b`` on that CPU.
    """
    first = max(first, last - nbins + 1)
    out = {}
    for b in range(first, last):
        slot = b % nbins
        for s in range(nstreams):
            n = 0
            hist = [0] * HIST
            for leaf in read_slot(s * nbins + slot):
                if int(leaf.bin) != b or not int(leaf.n):
                    continue
                n += int(leaf.n)
                for i in range(HIST):
                    hist[i] += int(leaf.h[i])
            if n:
                out.setdefault(s, []).append((b, n, hist))
    return out


def collect_procs(items, last):
    """Per-process bins before ``last`` from the procs hash: ({comm: [(b, n, hist)]}, keys to delete)."""
    out, done = {}, []
    for key, val in items:
        b = int(key.bin)
        if b >= last:
            continue
        done.append(key)
        name = bytes(key.comm).split(b"\0", 1)[0].decode("utf-8", "replace").strip()
        if not name or not int(val.n):
            continue
        out.setdefault(name, []).append((b, int(val.n), [int(x) for x in val.h]))
    for rows in out.values():
        rows.sort()
    return out, done


def trim_hist(hist):
    end = len(hist)
    while end and not hist[end - 1]:
        end -= 1
    return list(hist[:end])


class WallClock:
    """Maps bpf_ktime_get_ns (CLOCK_MONOTONIC) to wall-clock milliseconds."""

    def __init__(self):
        self.rebase()

    def rebase(self):
        self.mono_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        self.wall_ms = time.time_ns() / 1e6

    def __call__(self, ts_ns):
        return int((ts_ns - self.mono_ns) / 1e6 + self.wall_ms)


class EventLog:
    """Recent bins per stream, plus per-interval totals for rates and the minute."""

    def __init__(self):
        self.bins = {}
        self.totals = deque()

    def add(self, now_ms, rows):
        """``rows``: {stream: [(t_ms, n, hist)]} for one interval."""
        total = {}
        for name, items in rows.items():
            ring = self.bins.setdefault(name, deque())
            for t, n, hist in items:
                ring.append((t, n, hist))
                total[name] = total.get(name, 0) + n
        self.totals.append((now_ms, total))
        while self.totals and now_ms - self.totals[0][0] > MINUTE_S * 1000:
            self.totals.popleft()
        horizon = now_ms - max(KEEP_S, RATE_S) * 1000
        for name in list(self.bins):
            ring = self.bins[name]
            while ring and ring[0][0] < horizon:
                ring.popleft()
            if not ring and name.startswith("user:"):
                del self.bins[name]

    def view(self, now_ms):
        keep_from = now_ms - KEEP_S * 1000
        rate_from = now_ms - RATE_S * 1000
        t0 = int(keep_from)
        bins, rate = {}, {}
        for name, ring in self.bins.items():
            rows = []
            count = 0
            for t, n, hist in ring:
                if t >= rate_from:
                    count += n
                if t < keep_from:
                    continue
                row = [t - t0, n]
                if name not in UNSIZED and not name.startswith("user:"):
                    row.append(trim_hist(hist))
                rows.append(row)
            if rows:
                bins[name] = rows
            if count:
                rate[name] = round(count / RATE_S, 2)
        minute = {}
        for _t, total in self.totals:
            for name, n in total.items():
                minute[name] = minute.get(name, 0) + n
        span_s = min(MINUTE_S, (now_ms - self.totals[0][0]) / 1000 + INTERVAL_S) if self.totals else 0
        procs = sorted((n, name[5:]) for name, n in minute.items() if name.startswith("user:"))
        procs = [{"name": name, "minute": n} for n, name in reversed(procs[-TOP_PROCS:])]
        return {"t0": t0, "bins": bins, "rate": rate, "minute": minute,
                "minute_span_s": round(span_s, 1), "procs": procs}


def main():
    try:
        from bcc import BPF
    except ImportError:  # pragma: no cover - only meaningful on the target host
        sys.stderr.write("python3-bpfcc (bcc) is required. Install with: apt install python3-bpfcc\n")
        sys.exit(1)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    bpf = BPF(text=program_text())
    attached = list(TRACEPOINTS)
    failed = []
    for symbol, fn, on_return, optional in KPROBES:
        label = f"{symbol}{' (ret)' if on_return else ''}"
        try:
            if on_return:
                bpf.attach_kretprobe(event=symbol, fn_name=fn)
            else:
                bpf.attach_kprobe(event=symbol, fn_name=fn)
            attached.append(label)
        except Exception as exc:  # noqa: BLE001 - symbol may be missing, inlined or in an unloaded module
            failed.append(label)
            if not optional:
                sys.stderr.write(f"warn: could not attach to {symbol}: {exc}\n")
    born = dict(BORN_FNS)
    for old, new in RENAMED.items():
        if old in attached:
            born[6] = old.split(" ", 1)[0]
        if old in attached or new in attached:
            failed = [x for x in failed if x not in (old, new)]

    bins_map = bpf["bins"]
    procs_map = bpf["procs"]
    recs_map = bpf["recs"]
    reasons = drop_reasons()
    clock = WallClock()
    log = EventLog()
    book = RecordBook()
    started = datetime.now(timezone.utc).isoformat()
    bin_ns = BIN_MS * 1_000_000
    next_bin = time.clock_gettime_ns(time.CLOCK_MONOTONIC) // bin_ns

    def read_slot(index):
        return bins_map.getvalue(bins_map.Key(index))

    while _running:
        time.sleep(INTERVAL_S)
        clock.rebase()
        now_ms = time.time_ns() // 1_000_000
        current = time.clock_gettime_ns(time.CLOCK_MONOTONIC) // bin_ns
        rows = {}
        for s, items in collect_bins(read_slot, next_bin, current).items():
            rows[STREAMS[s]] = [(clock(b * bin_ns), n, hist) for b, n, hist in items]
        per_proc, done = collect_procs(procs_map.items(), current)
        for key in done:
            try:
                del procs_map[key]
            except KeyError:
                pass
        for name, items in per_proc.items():
            rows[f"user:{name}"] = [(clock(b * bin_ns), n, hist) for b, n, hist in items]
        log.add(now_ms, rows)
        cursor = clock(current * bin_ns)
        next_bin = current
        book.update(now_ms, [parse_record(leaf, clock, reasons, born) for leaf in recs_map.values()])

        snapshot = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "ts_ms": now_ms,
            "since": started,
            "kernel": platform.release(),
            "source": "bcc",
            "version": 4,
            "bin_ms": BIN_MS,
            "window_s": INTERVAL_S,
            "hist": "log4 of bytes (napi: packets per poll); bucket k holds sizes below 4^(k+1)",
            "probes": {"attached": attached, "failed": failed},
            "cursor": cursor,
            **log.view(now_ms),
            "records": book.view(),
        }
        _atomic_write(OUT_PATH, snapshot)


if __name__ == "__main__":
    main()
