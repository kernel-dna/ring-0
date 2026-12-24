// clone() lab: one system call makes a process or a thread, and its flags decide which. The flags
// are toggled here and copy_process() shares or copies each object the new task_struct points to,
// drawn with what is inside it and what that points to in turn; below, real pairs of tasks on
// this server compared by kcmp(2) (/api/clone-map).
// SVG over a fixed 1440×900 plan, like TASK_STRUCT. No kernel address is shown anywhere.

(function () {
    const NS = 'http://www.w3.org/2000/svg';
    const W = 1440;
    const H = 900;
    const POLL_MS = 3000;
    // copy_process() handles the objects one after another, and so does the picture
    const STEP_MS = 110;
    const DRAW_MS = 420;
    const C = {
        page: '#e6e6e6', panel: '#f4f4ec', well: '#fafaf5', line: '#c4c4bc', faint: '#a3a39d',
        muted: '#6e6e6a', soft: '#4a4a46', text: '#222222', ink: '#333333',
        accent: '#c47d1a', accentDim: '#f3e3c4', alarm: '#c0452c', cell: '#dcdbd2',
    };
    const CARD = { paper: '#333333', text: '#f4f4ec', muted: '#b8b8b2', accent: '#e2a33e' };
    const FONT = "'Share Tech Mono', monospace";
    // advance of one character of 11 px Share Tech Mono
    const CH = 6.6;

    // the caller's task_struct on the left, the child's on the right; the caller's objects start
    // at LX, the child's end at RX, and what both point to sits in the middle
    const PX = 20;
    const CX = 1210;
    const BW = 210;
    const LX = 250;
    const RX = 1190;
    const MX = 720;
    const HY = 156;
    const IY = 178;
    const IH = 15;
    const LY = 257;
    const identY = (k) => IY + k * IH + 7;

    const FLAGS = ['VM', 'FS', 'FILES', 'SIGHAND', 'THREAD', 'VFORK', 'PARENT', 'NEWNS', 'NEWPID', 'NEWNET', 'NEWUSER'];
    const FLAG_INFO = {
        VM: 'Share the address space: copy_mm() takes one more reference on the caller\'s mm_struct instead of calling dup_mm(). Without it the child gets a copy-on-write copy.',
        FS: 'Share root, cwd and umask: a chdir() in one moves the other too.',
        FILES: 'Share the descriptor table: an fd opened or closed in one is opened or closed in both.',
        SIGHAND: 'Share the table of signal handlers. Needs CLONE_VM: a handler is an address in the memory both must see.',
        THREAD: 'Join the caller\'s thread group: the same tgid (what getpid() returns), the same signal_struct, the same credentials. Needs CLONE_SIGHAND.',
        VFORK: 'The caller sleeps until the child calls exec or exits, so it can lend the child its memory (with CLONE_VM) without both writing to it at once.',
        PARENT: 'The child gets the caller\'s parent as its real_parent: it becomes the caller\'s sibling, not its child. A thread always does.',
        NEWNS: 'A new mount namespace, a copy of the caller\'s mount tree. Not with CLONE_FS. Needs CAP_SYS_ADMIN, unless CLONE_NEWUSER comes with it.',
        NEWPID: 'A new pid namespace: the child is PID 1 in it and has an ordinary number outside. Not for a thread.',
        NEWNET: 'A new network namespace: only a loopback device, down; its own routes, sockets and firewall.',
        NEWUSER: 'A new user namespace, kept in cred: the child is root inside it, with capabilities there and none outside. Needs no privilege, and lets the other CLONE_NEW* flags in.',
    };

    const PRESETS = [
        { label: 'fork()', flags: [], note: 'glibc: clone(CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID | SIGCHLD); those two only write the new tid.' },
        { label: 'vfork()', flags: ['VM', 'VFORK'], note: 'Its own system call, the same as clone(CLONE_VM | CLONE_VFORK | SIGCHLD); posix_spawn() passes these too.' },
        { label: 'pthread_create()', flags: ['VM', 'FS', 'FILES', 'SIGHAND', 'THREAD'], note: 'glibc also passes SYSVSEM | SETTLS | PARENT_SETTID | CHILD_CLEARTID, and a stack of its own.' },
        { label: 'new namespaces', flags: ['NEWNS', 'NEWPID', 'NEWNET', 'NEWUSER'], note: 'What a rootless container starts with; unshare(2) takes the same flags for the caller itself.' },
    ];

    // checked by copy_process() in this order, before it allocates anything
    const RULES = [
        { bad: (f) => f.NEWNS && f.FS, flags: ['NEWNS', 'FS'], why: 'CLONE_NEWNS with CLONE_FS: no root directory shared across mount namespaces' },
        { bad: (f) => f.NEWUSER && f.FS, flags: ['NEWUSER', 'FS'], why: 'CLONE_NEWUSER with CLONE_FS: no root directory shared across user namespaces' },
        { bad: (f) => f.THREAD && !f.SIGHAND, flags: ['THREAD'], why: 'CLONE_THREAD needs CLONE_SIGHAND: a thread group has one table of handlers' },
        { bad: (f) => f.SIGHAND && !f.VM, flags: ['SIGHAND'], why: 'CLONE_SIGHAND needs CLONE_VM: a handler is an address in shared memory' },
        { bad: (f) => f.THREAD && (f.NEWPID || f.NEWUSER), flags: ['THREAD', 'NEWPID', 'NEWUSER'], why: 'CLONE_THREAD with a new pid or user namespace: a thread group lives in one' },
    ];

    // nsproxy's namespaces, and the flag that gives the child a new one
    const NSTYPES = ['uts', 'ipc', 'mnt', 'pid', 'net', 'cgroup'];
    const NEW_NS = { mnt: 'NEWNS', pid: 'NEWPID', net: 'NEWNET' };
    // a caller's descriptor table: stdout and stderr are one open file
    const FDS = [0, 1, 1, 2];
    const FILES = ['/dev/null', 'log', 'socket'];
    // the caller's address space: VMAs and the page frames each maps
    const VMAS = [['text', 48, [0, 1]], ['data', 28, [2]], ['heap', 44, [3, 4]], [null, 40, []], ['mmap', 32, [5]], ['stack', 40, [6, 7]]];
    const FRAME = (k) => 596 + k * 26;
    const COPY = (at) => 824 + at * 26;
    // a mapping from a VMA down to a page frame: it leaves the strip downwards, lands from above
    const mapping = (x, y1, to, y2) => `M${x},${y1} C${x},${y1 + 14} ${to},${y2 - 12} ${to},${y2}`;
    const SIGNALS = ['HUP', 'INT', 'QUIT', 'ILL', 'TRAP', 'ABRT', 'BUS', 'FPE', 'KILL', 'USR1', 'SEGV', 'USR2', 'PIPE', 'ALRM', 'TERM', 'STKFLT',
        'CHLD', 'CONT', 'STOP', 'TSTP', 'TTIN', 'TTOU', 'URG', 'XCPU', 'XFSZ', 'VTALRM', 'PROF', 'WINCH', 'IO', 'PWR', 'SYS'];

    const LANES = [
        {
            key: 'cred', title: 'cred', fn: 'copy_creds()', h: 52, port: 27, shared: (f) => f.THREAD,
            text: (f, s) => (s ? 'copy_creds() · CLONE_THREAD: get_cred(), the same cred'
                : `copy_creds() → prepare_creds(): a copy${f.NEWUSER ? ', in a new user namespace' : ''}`),
            info: 'A thread takes the caller\'s credentials, one more reference. Anything else gets prepare_creds(), a copy with the same uids; with CLONE_NEWUSER the copy is moved into a new user namespace. A cred is never changed in place.',
        },
        {
            key: 'files', title: 'files_struct', fn: 'copy_files()', h: 96, port: 16, shared: (f) => f.FILES,
            text: (f, s) => (s ? 'copy_files() · CLONE_FILES: one table, count + 1' : 'copy_files() → dup_fd(): a new table, the same struct files'),
            info: 'With CLONE_FILES one descriptor table for both. Otherwise dup_fd() builds a new table that points to the same struct file objects, one more f_count each: file offsets stay shared, but a close() in one leaves the other\'s descriptor open.',
        },
        {
            key: 'fs', title: 'fs_struct', fn: 'copy_fs()', h: 62, port: 31, shared: (f) => f.FS,
            text: (f, s) => (s ? 'copy_fs() · CLONE_FS: one fs_struct, users + 1' : 'copy_fs() → copy_fs_struct(): its own, the same dentries'),
            info: 'With CLONE_FS one fs_struct: chdir(), chroot() and umask() in one apply to both. Otherwise copy_fs_struct() copies it: the child starts in the same root and cwd and moves on its own.',
        },
        {
            key: 'sighand', title: 'sighand_struct', fn: 'copy_sighand()', h: 60, port: 32, shared: (f) => f.SIGHAND,
            text: (f, s) => (s ? 'copy_sighand() · CLONE_SIGHAND: one table, count + 1' : 'copy_sighand() → a new table, the 64 actions copied'),
            info: 'One action per signal: default, ignored, or a handler in the process\'s code. With CLONE_SIGHAND one table; otherwise the child starts with a copy and changes only its own.',
        },
        {
            key: 'signal', title: 'signal_struct', fn: 'copy_signal()', h: 58, port: 31, shared: (f) => f.THREAD,
            text: (f, s) => (s ? 'copy_signal() · CLONE_THREAD: the caller\'s thread group' : 'copy_signal() → a new signal_struct: a new process'),
            info: 'One per process: the list of its threads (thread_head), process-wide pending signals, limits and accounting. With CLONE_THREAD the child is linked into the caller\'s list; otherwise it heads a list of its own.',
        },
        {
            key: 'mm', title: 'mm_struct', fn: 'copy_mm()', h: 104, port: 35, shared: (f) => f.VM,
            text: (f, s) => (s ? 'copy_mm() · CLONE_VM: mmget(), one address space' : 'copy_mm() → dup_mm(): VMAs copied, pages read-only in both until written'),
            info: 'With CLONE_VM one mm_struct: the same memory, mappings and page tables. Otherwise dup_mm() copies the VMAs and the page tables, and both map the same page frames read-only: the first write to one makes the kernel copy it (copy-on-write).',
        },
        {
            key: 'nsproxy', title: 'nsproxy', fn: 'copy_namespaces()', h: 84, port: 61, shared: (f) => !Object.values(NEW_NS).some((k) => f[k]),
            text: (f, s) => (s ? 'copy_namespaces(): no CLONE_NEW*, get_nsproxy(), the same one'
                : `copy_namespaces() → create_new_namespaces(): new ${NSTYPES.filter((n) => NEW_NS[n] && f[NEW_NS[n]]).join(', ')}, the rest shared`),
            info: 'Pointers to the namespaces the task lives in (pid: the one its children will be in). Without CLONE_NEW* flags the child takes the caller\'s nsproxy, after fork() too. With them a new nsproxy points to new namespaces for those flags and to the caller\'s for the rest.',
        },
    ];

    const IDENT = {
        caller: [
            ['pid', () => 'its own', 'Its own number.'],
            ['group_leader', () => '→ its leader', 'The first thread of the caller\'s process.'],
            ['real_parent', () => '→ its parent', 'Whoever forked the caller.'],
            ['__state', (f) => (f.VFORK ? 'D · in vfork' : 'R · runs on'), 'After clone() the caller runs on with the child\'s pid as the return value; with CLONE_VFORK it first sleeps in wait_for_vfork_done(), uninterruptibly, until the child execs or exits.'],
            ['stack', (f) => (f.VFORK ? 'struct completion' : 'its own'), 'The caller\'s kernel stack. With CLONE_VFORK the struct completion the caller sleeps on lives here, in kernel_clone()\'s frame.'],
        ],
        child: [
            ['pid', (f) => (f.NEWPID ? 'new, 1 inside' : 'new'), 'alloc_pid() gives the new task a number in every pid namespace from its own up to the root: a thread gets one too, its tid. With CLONE_NEWPID it is 1 in the new namespace and an ordinary number in the caller\'s.'],
            ['group_leader', (f) => (f.THREAD ? '→ the caller\'s' : '→ itself'), 'A new process leads its own thread group. A thread points to the caller\'s leader, and its tgid is the leader\'s pid.'],
            ['real_parent', (f) => (f.THREAD || f.PARENT ? '→ the caller\'s' : '→ the caller'), 'Who gets told when it exits: the caller, or with CLONE_PARENT or CLONE_THREAD the caller\'s own parent, so the child is the caller\'s sibling.'],
            ['exit_signal', (f) => (f.THREAD ? '-1' : 'SIGCHLD'), 'Sent to real_parent when it exits, and it stays a zombie until wait(). A thread has -1: no signal, released as soon as it exits.'],
            ['vfork_done', (f) => (f.VFORK ? '→ caller\'s stack' : 'NULL'), 'With CLONE_VFORK it points to the completion on the caller\'s kernel stack; mm_release() completes it when the child execs or exits, and the caller wakes.'],
        ],
    };

    const COLUMNS = [
        { key: 'mm', label: 'mm', how: 'KCMP_VM' },
        { key: 'files', label: 'files', how: 'KCMP_FILES' },
        { key: 'fs', label: 'fs', how: 'KCMP_FS' },
        { key: 'sighand', label: 'sighand', how: 'KCMP_SIGHAND' },
        { key: 'signal', label: 'signal', how: 'tgid' },
        { key: 'ns', label: 'namespaces', how: 'ns' },
    ];
    const ROLE = { parent: 'this server, first worker', thread: 'that worker, first thread' };

    function el(parent, tag, attrs = {}, text) {
        const node = document.createElementNS(NS, tag);
        Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, v));
        if (text !== undefined) node.textContent = text;
        parent.appendChild(node);
        return node;
    }

    function txt(parent, x, y, text, size = 11, fill = C.text, anchor = 'start') {
        return el(parent, 'text', { x, y, 'font-size': size, fill, 'text-anchor': anchor, 'font-family': FONT }, text);
    }

    function clear(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
    }

    function clip(s, n) {
        s = String(s ?? '');
        return s.length > n ? `${s.slice(0, n - 1)}…` : s;
    }

    function group(n) {
        return n === null || n === undefined ? '—' : Number(n).toLocaleString('en-US').replace(/,/g, ' ');
    }

    function sameSet(a, b) {
        return a.length === b.length && a.every((k) => b.includes(k));
    }

    // signal numbers set in a /proc mask such as SigCgt
    function signals(hex) {
        const out = new Set();
        const h = String(hex || '').trim();
        for (let i = 0; i < h.length; i += 1) {
            const v = parseInt(h[h.length - 1 - i], 16);
            for (let b = 0; b < 4; b += 1) if (v & (1 << b)) out.add(i * 4 + b + 1);
        }
        return out;
    }

    function pointer(parent, d, { color = C.ink, width = 1.4, dashed = false, head = true } = {}) {
        const attrs = { d, stroke: color, 'stroke-width': width, fill: 'none', 'stroke-linejoin': 'round' };
        if (dashed) attrs['stroke-dasharray'] = '5 4';
        if (head) attrs['marker-end'] = `url(#cl-head-${{ [C.accent]: 'accent', [C.faint]: 'faint' }[color] || 'ink'})`;
        return el(parent, 'path', attrs);
    }

    function show(node, on) {
        node.style.opacity = on ? 1 : 0;
        node.style.pointerEvents = on ? '' : 'none';
    }

    // a pointer being written: the line runs out from its field, the head lands last
    function drawOn(path) {
        const len = path.getTotalLength();
        if (!len) return;
        const head = path.getAttribute('marker-end');
        if (head) path.removeAttribute('marker-end');
        path.style.transition = 'none';
        path.style.strokeDasharray = `${len} ${len}`;
        path.style.strokeDashoffset = `${len}`;
        path.getBoundingClientRect();
        path.style.transition = `stroke-dashoffset ${DRAW_MS}ms ease`;
        path.style.strokeDashoffset = '0';
        setTimeout(() => {
            path.style.transition = '';
            path.style.strokeDasharray = '';
            path.style.strokeDashoffset = '';
            if (head) path.setAttribute('marker-end', head);
        }, DRAW_MS);
    }

    class CloneLab {
        constructor(container, links = {}) {
            this.container = container;
            this.links = links;
            this.flags = new Set();
            this.data = null;
            this.sample = null;
            this.rate = null;
            // page frames the child has written to since the flags last changed
            this.cow = new Set();
            this.seq = 0;
            // a task asked for by a link from TASK_STRUCT; without one, the task open there
            this.target = null;
            this.adopt = false;
            this.timer = null;
            this.visible = false;
            this.built = false;
            this.hover = null;

            this.layer = document.createElement('div');
            this.layer.style.cssText = `position:absolute;inset:0;background:${C.page};display:none;font-family:${FONT};`;
            this.svg = document.createElementNS(NS, 'svg');
            this.svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
            this.svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
            this.svg.setAttribute('role', 'img');
            this.svg.setAttribute('aria-label', 'clone(): which objects a new task shares with its caller, by flag');
            this.svg.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;';
            this.layer.appendChild(this.svg);
            this.card = document.createElement('div');
            this.card.style.cssText = `position:absolute;display:none;max-width:340px;padding:10px 12px;border-radius:8px;
                background:${CARD.paper};color:${CARD.text};font-size:12px;line-height:1.45;pointer-events:none;
                box-shadow:0 12px 40px rgba(0,0,0,0.16);z-index:3;`;
            this.layer.appendChild(this.card);
            container.appendChild(this.layer);
        }

        show() {
            if (this.visible) return;
            this.visible = true;
            this.layer.style.display = 'block';
            if (!this.built) this.build();
            this.poll();
            this.timer = setInterval(() => { if (!document.hidden) this.poll(); }, POLL_MS);
        }

        hide() {
            this.visible = false;
            this.layer.style.display = 'none';
            clearInterval(this.timer);
            this.timer = null;
        }

        // compare a task with the one that made it, and set the flags to what they share
        open(pid, tid = null) {
            this.target = { pid, tid };
            this.adopt = true;
            if (this.visible) this.poll();
        }

        setFlags(list) {
            this.flags = new Set(list);
            this.update(true);
            this.drawServer();
        }

        poll() {
            const t = this.target || (this.links.taskTarget && this.links.taskTarget());
            const q = new URLSearchParams();
            if (t && t.pid) q.set('pid', t.pid);
            if (t && t.tid && t.tid !== t.pid) q.set('tid', t.tid);
            return fetch(`/api/clone-map?${q}`, { cache: 'no-store' })
                .then((res) => {
                    if (res.status === 404 && t && t.pid) {
                        this.target = { pid: null, tid: null };
                        this.adopt = false;
                        return null;
                    }
                    return res.ok ? res.json() : null;
                })
                .then((data) => {
                    if (!data || !this.visible) return;
                    const prev = this.data;
                    if (prev && prev.forks !== null && data.forks !== null && data.now > prev.now) {
                        this.rate = (data.forks - prev.forks) / (data.now - prev.now);
                    }
                    this.data = data;
                    if (JSON.stringify(data.sample) !== JSON.stringify(this.sample)) {
                        this.sample = data.sample;
                        this.drawSample();
                    }
                    if (this.adopt && t) {
                        const mine = data.pairs.filter((p) => p.b && p.b.tid === (t.tid || t.pid)).pop();
                        this.adopt = false;
                        if (mine && mine.flags) {
                            this.setFlags(mine.flags);
                            return;
                        }
                    }
                    this.drawServer();
                })
                .catch(() => {});
        }

        // ---- the scene, built once; the flags switch its parts --------------------------

        build() {
            this.built = true;
            const svg = this.svg;
            const defs = el(svg, 'defs');
            [['ink', C.ink], ['accent', C.accent], ['faint', C.faint]].forEach(([id, color]) => {
                const m = el(defs, 'marker', {
                    id: `cl-head-${id}`, viewBox: '0 0 10 10', refX: 9, refY: 5,
                    markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse',
                });
                el(m, 'path', { d: 'M0,0 L10,5 L0,10 z', fill: color });
            });
            // left-aligned: the mode buttons end near 500 screen px at any width
            txt(svg, 560, 40, 'clone() · one call makes a process or a thread', 24, C.soft);
            txt(svg, 560, 62, 'copy_process() builds the child from the caller: each flag shares one object instead of copying it', 11, C.muted);
            this.gControls = el(svg, 'g');
            this.gMid = el(svg, 'g');
            this.gCaller = el(svg, 'g');
            this.gChild = el(svg, 'g');
            this.gChild.style.transition = 'opacity 250ms ease';
            this.gHits = el(svg, 'g');
            this.gTop = el(svg, 'g');
            this.gServer = el(svg, 'g');
            this.buildBlocks();
            let top = LY;
            this.lanes = LANES.map((spec) => {
                const lane = { ...spec, T: top, P: top + spec.port, rPaths: [], was: null };
                top += spec.h;
                this.buildLane(lane);
                return lane;
            });
            this.bottom = top;
            this.update(false);
            this.drawServer();
        }

        buildBlocks() {
            const bottom = LY + LANES.reduce((s, l) => s + l.h, 0);
            const block = (parent, x, who) => {
                el(parent, 'rect', { x, y: HY, width: BW, height: bottom - HY, rx: 4, fill: C.well, stroke: C.ink, 'stroke-width': 1.6 });
                el(parent, 'rect', { x, y: HY, width: BW, height: IY - HY, rx: 4, fill: C.ink });
                txt(parent, x + 10, HY + 16, 'task_struct', 12, CARD.text);
                el(parent, 'line', { x1: x + 1, y1: LY - 2, x2: x + BW - 1, y2: LY - 2, stroke: C.line, 'stroke-width': 1 });
                return txt(parent, x + BW - 10, HY + 16, who, 11, CARD.muted, 'end');
            };
            block(this.gCaller, PX, 'the caller');
            this.childTag = block(this.gChild, CX, 'a process');
            this.ident = {};
            [['caller', this.gCaller, PX], ['child', this.gChild, CX]].forEach(([who, g, x]) => {
                this.ident[who] = IDENT[who].map(([name, , info], k) => {
                    txt(g, x + 10, IY + k * IH + 11, name, 11, C.soft);
                    this.hit(this.gHits, x, IY + k * IH, BW, IH, [name, info]);
                    return txt(g, x + BW - 10, IY + k * IH + 11, '', 11, C.text, 'end');
                });
            });
            // pointers between the two task_structs, across the band over the lanes
            const band = (k, label, d, color) => {
                const p = pointer(this.gChild, d, { color, width: 1.3 });
                const t = txt(this.gChild, MX, identY(k) + 4, label, 11, color === C.accent ? C.accent : C.muted, 'middle');
                Object.entries({ stroke: C.page, 'stroke-width': 5, 'stroke-linejoin': 'round', 'paint-order': 'stroke' })
                    .forEach(([a, v]) => t.setAttribute(a, v));
                const g = { p, t };
                show(p, false);
                show(t, false);
                return g;
            };
            const r1 = identY(1);
            const r2 = identY(2);
            const r4 = identY(4);
            this.links2 = {
                leader: band(1, 'group_leader', `M${CX},${r1} H${PX + BW}`),
                self: band(1, '', `M${CX},${r1 - 3} C${CX - 26},${r1 - 12} ${CX - 26},${r1 + 12} ${CX},${r1 + 4}`),
                parent: band(2, 'real_parent', `M${CX},${r2} H${PX + BW + 34} V${HY + 11} H${PX + BW}`),
                grand: band(2, 'real_parent', `M${CX},${r2} H${PX + BW}`),
                vfork: band(4, 'vfork_done → a completion on the caller\'s stack', `M${CX},${r4} H${PX + BW}`, C.accent),
            };
        }

        // one object lane: the field in both blocks, the caller's object, the child's, and the
        // objects both point to further on
        buildLane(lane) {
            const { T, P } = lane;
            [[this.gCaller, PX], [this.gChild, CX]].forEach(([g, x]) => {
                el(g, 'line', { x1: x + 1, y1: T, x2: x + BW - 1, y2: T, stroke: C.line, 'stroke-width': 1 });
                txt(g, x + 12, P + 4, lane.key, 12, C.text);
                el(g, 'circle', { cx: x === PX ? x + BW : x, cy: P, r: 3.2, fill: C.ink });
            });
            txt(this.gCaller, PX + 12, P + 18, `struct ${lane.title} *`, 11, C.muted);
            lane.state = txt(this.gChild, CX + 12, P + 18, '', 11, C.soft);
            lane.label = txt(this.gMid, MX, T + 13, '', 11, C.soft, 'middle');
            pointer(this.gCaller, `M${PX + BW},${P} H${LX}`);
            lane.R = el(this.gChild, 'g');
            lane.R.style.transition = 'opacity 250ms ease';
            lane.short = pointer(this.gChild, `M${CX},${P} H${RX}`);
            this.hit(this.gHits, PX, T, CX + BW - PX, lane.h, [lane.fn, lane.info]);
            this[`lane_${lane.key}`](lane);
            const [bx, by] = lane.under;
            lane.long = pointer(this.gChild, `M${CX},${P} H${CX - 8} V${T + lane.h - 4} H${bx} V${by}`, { color: C.accent });
        }

        box(parent, x, y, w, h, { fill = C.well, stroke = C.ink, sw = 1.3 } = {}) {
            return el(parent, 'rect', { x, y, width: w, height: h, rx: 3, fill, stroke, 'stroke-width': sw });
        }

        lane_cred(lane) {
            const { T, P } = lane;
            this.box(this.gCaller, LX, T + 16, 170, 22);
            txt(this.gCaller, LX + 8, T + 31, 'cred', 11, C.text);
            txt(this.gCaller, LX + 162, T + 31, 'uid · gid · caps', 11, C.muted, 'end');
            this.box(lane.R, RX - 170, T + 16, 170, 22);
            txt(lane.R, RX - 162, T + 31, 'cred', 11, C.text);
            lane.tag = txt(lane.R, RX - 8, T + 31, '', 11, C.muted, 'end');
            lane.copy = pointer(this.gMid, `M${LX + 170},${P} H${RX - 170}`, { color: C.faint, width: 1.2, dashed: true });
            lane.under = [LX + 150, T + 38];
            lane.refresh = (f) => {
                lane.tag.textContent = f.NEWUSER ? 'in a new user_ns' : 'a copy';
                lane.tag.setAttribute('fill', f.NEWUSER ? C.accent : C.muted);
            };
        }

        lane_files(lane) {
            const { T } = lane;
            const fileY = (j) => T + 24 + j * 20;
            lane.counts = FILES.map((name, j) => {
                this.box(this.gMid, 620, fileY(j), 200, 16, { fill: C.panel, stroke: C.ink, sw: 1.1 });
                txt(this.gMid, 628, fileY(j) + 12, `file · ${name}`, 11, C.text);
                return txt(this.gMid, 812, fileY(j) + 12, '', 11, C.muted, 'end');
            });
            const table = (g, x, toward) => {
                this.box(g, x, T + 6, 132, 74);
                txt(g, x + 8, T + 20, 'fd table', 11, C.soft);
                FDS.forEach((file, k) => {
                    const y = T + 26 + k * 13;
                    el(g, 'rect', { x: x + 6, y, width: 120, height: 12, rx: 2, fill: k % 2 ? C.cell : C.panel });
                    txt(g, x + 12, y + 10, `${k}`, 11, C.muted);
                    const from = toward > 0 ? x + 126 : x + 6;
                    const to = toward > 0 ? 620 : 820;
                    const ty = fileY(file) + 8;
                    const p = pointer(g, `M${from},${y + 6} C${from + 90 * toward},${y + 6} ${to - 90 * toward},${ty} ${to},${ty}`, { width: 1.1 });
                    if (g === lane.R) lane.rPaths.push(p);
                });
            };
            table(this.gCaller, LX, 1);
            table(lane.R, RX - 132, -1);
            lane.under = [LX + 118, T + 80];
            lane.refresh = (f, shared) => {
                lane.counts.forEach((t, j) => {
                    const n = FDS.filter((x) => x === j).length * (shared ? 1 : 2);
                    t.textContent = `f_count ${n}`;
                    t.setAttribute('fill', shared ? C.muted : C.accent);
                });
            };
        }

        lane_fs(lane) {
            const { T } = lane;
            const dentry = [['/', T + 20], ['cwd', T + 38]];
            dentry.forEach(([name, y]) => {
                this.box(this.gMid, 650, y, 140, 15, { fill: C.panel, stroke: C.ink, sw: 1.1 });
                txt(this.gMid, 658, y + 11.5, `dentry · ${name}`, 11, C.text);
            });
            const side = (g, x, toward) => {
                this.box(g, x, T + 16, 150, 30);
                const inner = toward > 0 ? x + 142 : x + 8;
                txt(g, toward > 0 ? x + 8 : x + 142, T + 35, 'fs_struct', 11, C.text, toward > 0 ? 'start' : 'end');
                [['root', T + 24], ['pwd', T + 37]].forEach(([name, y], k) => {
                    txt(g, inner, y + 4, name, 11, C.muted, toward > 0 ? 'end' : 'start');
                    const from = toward > 0 ? x + 150 : x;
                    const to = toward > 0 ? 650 : 790;
                    const ty = dentry[k][1] + 7.5;
                    const p = pointer(g, `M${from},${y} C${from + 80 * toward},${y} ${to - 80 * toward},${ty} ${to},${ty}`, { width: 1.1 });
                    if (g === lane.R) lane.rPaths.push(p);
                });
            };
            side(this.gCaller, LX, 1);
            side(lane.R, RX - 150, -1);
            lane.under = [LX + 136, T + 46];
        }

        lane_sighand(lane) {
            const { T, P } = lane;
            const side = (g, x) => {
                this.box(g, x, T + 20, 282, 26);
                txt(g, x + 8, T + 37, 'action[64]', 11, C.soft);
                return el(g, 'g');
            };
            lane.grids = [side(this.gCaller, LX), side(lane.R, RX - 282)];
            lane.gridX = [LX + 80, RX - 202];
            lane.copy = pointer(this.gMid, `M${LX + 282},${P} H${RX - 282}`, { color: C.faint, width: 1.2, dashed: true });
            lane.under = [LX + 268, T + 46];
        }

        lane_signal(lane) {
            const { T, P } = lane;
            this.box(this.gCaller, LX, T + 18, 248, 26);
            txt(this.gCaller, LX + 8, T + 35, 'thread_head', 11, C.soft);
            lane.chain = el(this.gCaller, 'g');
            this.box(lane.R, RX - 120, T + 18, 120, 26);
            txt(lane.R, RX - 112, T + 35, 'thread_head', 11, C.soft);
            el(lane.R, 'rect', { x: RX - 24, y: T + 27, width: 8, height: 8, fill: C.accent });
            lane.joined = el(this.gChild, 'g');
            lane.copy = pointer(this.gMid, `M${LX + 248},${P} H${RX - 120}`, { color: C.faint, width: 1.2, dashed: true });
            lane.under = [LX + 234, T + 44];
            lane.refresh = (f, shared, animate) => {
                const was = lane.joinedOn;
                lane.joinedOn = shared;
                show(lane.joined, shared);
                if (animate && shared && !was && lane.joinLine) drawOn(lane.joinLine);
            };
        }

        lane_mm(lane) {
            const { T } = lane;
            const strip = (g, x) => {
                this.box(g, x, T + 20, 240, 30);
                let sx = x + 4;
                const out = [];
                VMAS.forEach(([name, w, frames]) => {
                    if (name) {
                        el(g, 'rect', { x: sx, y: T + 26, width: w - 2, height: 18, rx: 2, fill: C.panel, stroke: C.ink, 'stroke-width': 1 });
                        if (w >= 40) txt(g, sx + (w - 2) / 2, T + 39, name, 11, C.soft, 'middle');
                    }
                    frames.forEach((k) => out.push([k, sx + (w - 2) / 2]));
                    sx += w;
                });
                return out;
            };
            lane.frames = [];
            for (let k = 0; k < 8; k += 1) {
                const r = this.box(this.gMid, FRAME(k), T + 68, 18, 18, { fill: C.well, stroke: C.ink, sw: 1.3 });
                lane.frames.push(r);
            }
            txt(this.gMid, FRAME(0) - 8, T + 81, 'page frames', 11, C.muted, 'end');
            strip(this.gCaller, LX).forEach(([k, x]) => {
                pointer(this.gCaller, mapping(x, T + 50, FRAME(k) + 9, T + 68), { width: 1, head: false, color: C.faint });
            });
            lane.rMaps = strip(lane.R, RX - 240);
            lane.rLines = el(lane.R, 'g');
            lane.under = [LX + 10, T + 50];
            lane.refresh = (f, shared) => {
                if (lane.wasShared !== shared) this.cow.clear();
                lane.wasShared = shared;
                lane.frames.forEach((r) => {
                    r.setAttribute('stroke', shared ? C.ink : C.accent);
                    if (shared) r.removeAttribute('stroke-dasharray');
                    else r.setAttribute('stroke-dasharray', '3 2');
                });
                this.drawCow(lane);
            };
            // a write by the child to a read-only frame: the fault copies it for the child alone
            for (let k = 0; k < 8; k += 1) {
                this.hit(this.gTop, FRAME(k) - 3, T + 65, 24, 24, ['a page frame', ''], () => {
                    if (lane.wasShared || this.cow.has(k)) return;
                    this.cow.add(k);
                    this.drawCow(lane, k);
                });
            }
            lane.frameInfo = (shared, k) => (shared
                ? ['a page frame', 'One address space: both tasks map it through the same page tables, and a write by one is seen by the other.']
                : ['a page frame, read-only in both', this.cow.has(k)
                    ? 'The child wrote to it: the fault (do_wp_page()) gave the child a copy of its own, writable. The caller still maps the original.'
                    : 'After dup_mm() both map it read-only. Click: the child writes to it, and the fault copies the page for the child alone.']);
        }

        drawCow(lane, fresh) {
            const g = lane.rLines;
            clear(g);
            const T = lane.T;
            const copies = [...this.cow].sort((a, b) => a - b);
            lane.rMaps.forEach(([k, x]) => {
                const at = copies.indexOf(k);
                const to = at < 0 ? FRAME(k) + 9 : COPY(at) + 9;
                const p = pointer(g, mapping(x, T + 50, to, T + 68), { width: at < 0 ? 1 : 1.4, head: false, color: at < 0 ? C.faint : C.accent });
                if (k === fresh) drawOn(p);
            });
            copies.forEach((k, at) => {
                const r = this.box(g, COPY(at), T + 68, 18, 18, { fill: C.accentDim, stroke: C.accent, sw: 1.4 });
                if (k === fresh) {
                    r.style.transition = 'opacity 300ms ease';
                    r.style.opacity = 0;
                    requestAnimationFrame(() => { r.style.opacity = 1; });
                }
            });
            lane.rPaths = [...g.querySelectorAll('path')];
            const hits = [...this.gTop.querySelectorAll('rect')];
            hits.forEach((r, k) => {
                r.style.cursor = lane.wasShared || this.cow.has(k) ? 'default' : 'pointer';
            });
        }

        lane_nsproxy(lane) {
            const { T } = lane;
            const cellW = 44;
            const chipX = (k) => 556 + k * 56;
            NSTYPES.forEach((name, k) => {
                this.box(this.gMid, chipX(k), T + 22, 48, 16, { fill: C.panel, stroke: C.ink, sw: 1.1 });
                txt(this.gMid, chipX(k) + 24, T + 34, name, 11, C.text, 'middle');
            });
            const cells = (g, x) => {
                this.box(g, x, T + 52, cellW * 6, 18);
                NSTYPES.forEach((name, k) => {
                    if (k) el(g, 'line', { x1: x + k * cellW, y1: T + 52, x2: x + k * cellW, y2: T + 70, stroke: C.line, 'stroke-width': 1 });
                    txt(g, x + k * cellW + cellW / 2, T + 65, name, 11, C.soft, 'middle');
                });
            };
            cells(this.gCaller, LX);
            NSTYPES.forEach((name, k) => {
                pointer(this.gCaller, `M${LX + k * cellW + cellW / 2},${T + 52} L${chipX(k) + 24},${T + 38}`, { width: 1 });
            });
            cells(lane.R, RX - cellW * 6);
            lane.rLines = el(lane.R, 'g');
            lane.under = [LX + 250, T + 70];
            lane.refresh = (f) => {
                const g = lane.rLines;
                clear(g);
                NSTYPES.forEach((name, k) => {
                    const x = RX - cellW * 6 + k * cellW + cellW / 2;
                    if (NEW_NS[name] && f[NEW_NS[name]]) {
                        this.box(g, x - 20, T + 22, 40, 16, { fill: C.accentDim, stroke: C.accent, sw: 1.4 });
                        txt(g, x, T + 34, name, 11, C.text, 'middle');
                        pointer(g, `M${x},${T + 52} V${T + 38}`, { width: 1.2, color: C.accent });
                    } else {
                        pointer(g, `M${x},${T + 52} L${chipX(k) + 24},${T + 38}`, { width: 1 });
                    }
                });
                lane.rPaths = [...g.querySelectorAll('path')];
            };
        }

        // the worker's real handler table and thread count, once they are known
        drawSample() {
            const s = this.sample || {};
            const caught = signals(s.caught);
            const ignored = signals(s.ignored);
            const sig = this.lanes.find((l) => l.key === 'sighand');
            sig.grids.forEach((g, i) => {
                clear(g);
                const T = sig.T;
                for (let n = 1; n <= 64; n += 1) {
                    const c = (n - 1) % 32;
                    const r = Math.floor((n - 1) / 32);
                    const fill = caught.has(n) ? C.accent : (ignored.has(n) ? C.muted : C.cell);
                    el(g, 'rect', { x: sig.gridX[i] + c * 6, y: T + 26 + r * 8, width: 5, height: 6, fill });
                }
            });
            const names = (set) => [...set].filter((n) => n <= 31).map((n) => SIGNALS[n - 1]).join(' ') || 'none';
            sig.info = `One action per signal: default (grey), ignored (dark), or a handler in the process's code (amber). Here the table of ${s.comm || 'the worker'}, this page's server: handlers for ${names(caught)}; ignored ${names(ignored)}. With CLONE_SIGHAND one table; otherwise the child starts with a copy.`;

            const lane = this.lanes.find((l) => l.key === 'signal');
            const g = lane.chain;
            clear(g);
            clear(lane.joined);
            const T = lane.T;
            const n = Math.max(1, Math.min(8, s.threads || 1));
            const x0 = LX + 92;
            for (let k = 0; k < n; k += 1) {
                if (k) el(g, 'line', { x1: x0 + k * 14 - 6, y1: T + 31, x2: x0 + k * 14, y2: T + 31, stroke: C.ink, 'stroke-width': 1 });
                el(g, 'rect', { x: x0 + k * 14, y: T + 27, width: 8, height: 8, fill: C.ink });
            }
            if (s.threads > 8) txt(g, x0 + n * 14 + 20, T + 35, `+${s.threads - 8}`, 11, C.muted);
            lane.joinLine = el(lane.joined, 'line', { x1: x0 + n * 14 - 6, y1: T + 31, x2: x0 + n * 14, y2: T + 31, stroke: C.accent, 'stroke-width': 1.4 });
            el(lane.joined, 'rect', { x: x0 + n * 14, y: T + 27, width: 8, height: 8, fill: C.accent });
            show(lane.joined, !!lane.joinedOn);
        }

        update(animate) {
            const f = Object.fromEntries(FLAGS.map((k) => [k, this.flags.has(k)]));
            const bad = RULES.find((r) => r.bad(f)) || null;
            this.seq += 1;
            const seq = this.seq;
            const later = (ms, fn) => (animate ? setTimeout(() => { if (seq === this.seq) fn(); }, ms) : fn());
            this.lanes.forEach((lane, i) => later(i * STEP_MS, () => this.applyLane(lane, f, animate)));
            later(this.lanes.length * STEP_MS, () => this.applyIdent(f, animate));
            this.gChild.style.opacity = bad ? 0.25 : 1;
            this.childTag.textContent = bad ? 'none · EINVAL' : (f.THREAD ? 'a thread' : 'a process');
            this.drawControls(f, bad);
            if (this.hover) this.showCard(this.hover);
        }

        applyLane(lane, f, animate) {
            const shared = lane.shared(f);
            const changed = lane.was !== shared;
            lane.was = shared;
            lane.label.textContent = lane.text(f, shared);
            lane.label.setAttribute('fill', shared ? C.accent : C.soft);
            lane.state.textContent = shared ? '→ the caller\'s' : '→ its own';
            lane.state.setAttribute('fill', shared ? C.accent : C.soft);
            if (lane.refresh) lane.refresh(f, shared, animate);
            if (!changed) return;
            show(lane.R, !shared);
            if (lane.copy) show(lane.copy, !shared);
            show(lane.short, !shared);
            show(lane.long, shared);
            if (!animate) return;
            if (shared) drawOn(lane.long);
            else [lane.short, ...lane.rPaths].forEach(drawOn);
        }

        applyIdent(f, animate) {
            const plain = Object.fromEntries(FLAGS.map((k) => [k, false]));
            Object.entries(this.ident).forEach(([who, texts]) => {
                texts.forEach((t, k) => {
                    const v = IDENT[who][k][1];
                    t.textContent = v(f);
                    t.setAttribute('fill', v(f) !== v(plain) ? C.accent : C.text);
                });
            });
            const want = {
                leader: f.THREAD, self: !f.THREAD, parent: !(f.THREAD || f.PARENT), grand: f.THREAD || f.PARENT, vfork: f.VFORK,
            };
            Object.entries(want).forEach(([key, on]) => {
                const link = this.links2[key];
                const was = link.on;
                link.on = on;
                show(link.p, on);
                show(link.t, on);
                if (animate && on && !was) drawOn(link.p);
            });
        }

        drawControls(f, bad) {
            const g = this.gControls;
            clear(g);
            const on = [...this.flags];
            const preset = PRESETS.find((p) => sameSet(p.flags, on));
            txt(g, 30, 96, 'calls', 11, C.muted);
            let x = 72;
            PRESETS.forEach((p) => {
                const w = p.label.length * CH + 20;
                const active = p === preset;
                el(g, 'rect', { x, y: 81, width: w, height: 20, rx: 10, fill: active ? '#111111' : C.ink });
                txt(g, x + w / 2, 95, p.label, 11, active ? '#ffffff' : '#c8ccd4', 'middle');
                this.hit(g, x, 81, w, 20, [p.label, p.note], () => this.setFlags(p.flags));
                x += w + 8;
            });
            x += 18;
            txt(g, x, 96, 'flags', 11, C.muted);
            x += 42;
            FLAGS.forEach((k) => {
                if (k === 'NEWNS') x += 12;
                const w = k.length * CH + 18;
                const set = this.flags.has(k);
                const wrong = bad && bad.flags.includes(k) && set;
                el(g, 'rect', {
                    x, y: 80, width: w, height: 22, rx: 4, fill: set ? C.accentDim : C.well,
                    stroke: wrong ? C.alarm : (set ? C.accent : C.line), 'stroke-width': wrong || set ? 1.6 : 1.1,
                });
                txt(g, x + w / 2, 95, k, 11, set ? C.text : C.muted, 'middle');
                this.hit(g, x, 80, w, 22, [`CLONE_${k}`, FLAG_INFO[k]], () => {
                    if (this.flags.has(k)) this.flags.delete(k);
                    else this.flags.add(k);
                    this.update(true);
                    this.drawServer();
                });
                x += w + 6;
            });

            const names = [...FLAGS.filter((k) => this.flags.has(k)).map((k) => `CLONE_${k}`), ...(f.THREAD ? [] : ['SIGCHLD'])];
            txt(g, 30, 126, `clone(${names.join(' | ') || '0'})`, 12, C.soft);
            let result;
            if (bad) result = `→ -EINVAL · ${bad.why}; nothing is created`;
            else if (f.THREAD) result = '→ a new thread of the caller\'s process: its own task_struct, everything else shared';
            else if (f.VM) result = `→ a new process in the caller's memory${f.VFORK ? ', while the caller sleeps' : ''}`;
            else if (Object.values(NEW_NS).some((k) => f[k]) || f.NEWUSER) result = '→ a new process in new namespaces';
            else result = '→ a new process: a copy of the caller, sharing what lies under the copies';
            txt(g, 30, 144, result, 11, bad ? C.alarm : C.accent);
        }

        // ---- real pairs, compared by the kernel ----------------------------------------

        drawServer() {
            const g = this.gServer;
            if (!g) return;
            clear(g);
            const d = this.data;
            const y0 = this.bottom + 18;
            txt(g, 30, y0, 'on this server · kcmp(2)', 12, C.soft);
            txt(g, 214, y0, 'asks the kernel whether two tasks point to one object; it compares scrambled pointers, so no address is shown', 11, C.muted);
            this.hit(g, 30, y0 - 12, 900, 16, ['kcmp(2)', 'kcmp(pid1, pid2, type) returns 0 when both tasks point to the same object. It needs ptrace read access to both. It shows what they share now: exec gives a child its own mm, descriptor table and handlers, so fork() + exec and vfork() + exec look alike here.']);
            if (!d) {
                txt(g, 30, y0 + 36, 'asking the kernel…', 11, C.muted);
                return;
            }
            const rate = this.rate !== null && this.rate >= 0 ? ` · ${this.rate < 10 ? this.rate.toFixed(1) : Math.round(this.rate)}/s` : '';
            txt(g, W - 30, y0, `copy_process() since boot: ${group(d.forks)}${rate}`, 11, C.soft, 'end');
            this.hit(g, W - 300, y0 - 12, 270, 16, ['the fork counter', 'total_forks in /proc/stat ("processes"): copy_process() adds one for every task it makes, threads included.']);
            if (!d.kcmp) {
                txt(g, 30, y0 + 36, 'kcmp has no system call number known here for this architecture', 11, C.muted);
                return;
            }
            const colX = (i) => 660 + i * 96;
            COLUMNS.forEach((col, i) => txt(g, colX(i), y0 + 20, col.label, 11, C.muted, 'middle'));
            const on = [...this.flags];
            d.pairs.slice(0, 3).forEach((p, i) => {
                const y = y0 + 26 + i * 26;
                const a = p.a;
                const b = p.b;
                const parts = a ? [a, '→', b] : [b];
                let x = 30;
                parts.forEach((part) => {
                    if (typeof part === 'string') {
                        x += 16 + txt(g, x + 8, y + 14, part, 11, C.muted).getComputedTextLength();
                        return;
                    }
                    const t = txt(g, x, y + 14, `${clip(part.comm, 15)} ${part.tid}`, 11, C.text);
                    const len = t.getComputedTextLength();
                    if (this.links.openTask) {
                        el(g, 'line', { x1: x, y1: y + 17, x2: x + len, y2: y + 17, stroke: C.faint, 'stroke-width': 1 });
                        const r = el(g, 'rect', { x: x - 2, y: y + 2, width: len + 4, height: 18, fill: 'transparent', style: 'cursor:pointer' });
                        r.addEventListener('click', () => this.links.openTask(part.pid, part.tid));
                    }
                    x += len;
                });
                const call = p.flags ? (PRESETS.find((s) => sameSet(s.flags, p.flags)) || {}).label || `clone(${p.flags.join('|') || '0'})` : null;
                const who = p.role === 'open'
                    ? (a ? (b.tid !== b.pid ? 'open, and its leader' : 'open, and its parent') : 'its parent is init_task, PID 0')
                    : ROLE[p.role];
                txt(g, x + 12, y + 14, `${who}${call ? ` · ${call}` : ''}`, 11, C.muted);
                if (!a || !p.objects) return;
                COLUMNS.forEach((col, k) => {
                    const v = p.objects[col.key];
                    const cx = colX(k);
                    const label = { same: 'same', own: 'own', denied: 'EPERM', null: 'NULL', gone: 'gone' }[v] || '?';
                    el(g, 'rect', {
                        x: cx - 42, y: y + 2, width: 84, height: 20, rx: 4,
                        fill: v === 'same' ? C.accentDim : (v === 'own' ? C.well : C.panel),
                        stroke: v === 'same' ? C.accent : (v === 'own' ? C.ink : C.line), 'stroke-width': v === 'same' ? 1.6 : 1.1,
                    });
                    txt(g, cx, y + 16, label, 11, v === 'same' || v === 'own' ? C.text : C.muted, 'middle');
                    this.hit(g, cx - 42, y + 2, 84, 20, this.chipInfo(col, v, p));
                });
                if (p.flags) {
                    const mine = sameSet(p.flags, on);
                    if (mine) el(g, 'rect', { x: 20, y: y + 3, width: 3, height: 18, fill: C.accent });
                    const t = txt(g, 1250, y + 16, mine ? 'the flags above' : 'set these flags', 11, mine ? C.muted : C.accent);
                    if (!mine) {
                        const len = t.getComputedTextLength();
                        el(g, 'line', { x1: 1250, y1: y + 19, x2: 1250 + len, y2: y + 19, stroke: C.accent, 'stroke-width': 1 });
                        const r = el(g, 'rect', { x: 1248, y: y + 3, width: len + 4, height: 20, fill: 'transparent', style: 'cursor:pointer' });
                        r.addEventListener('click', () => this.setFlags(p.flags));
                    }
                } else if (Object.values(p.objects).includes('denied')) {
                    txt(g, 1250, y + 16, 'another user\'s tasks', 11, C.muted);
                }
            });
        }

        chipInfo(col, v, p) {
            const pair = `${p.a.tid} and ${p.b.tid}`;
            if (col.key === 'signal') {
                return ['signal_struct', `One per thread group, so the same tgid means the same signal_struct. ${pair}: ${v === 'same' ? 'one thread group' : 'two processes'}.`];
            }
            if (col.key === 'ns') {
                const own = p.ns_own && p.ns_own.length ? ` Their own: ${p.ns_own.join(', ')}.` : '';
                return ['namespaces', `kcmp has no type for them; the links in /proc/<pid>/ns name each namespace.${v === 'denied' ? ' Another user\'s: not readable.' : own}`];
            }
            const said = {
                same: 'returned 0: both point to the same object.',
                own: 'returned 1 or 2: two objects; the number only says which scrambled pointer is lower.',
                denied: 'failed with EPERM: kcmp needs ptrace read access to both tasks, and one belongs to another user.',
                null: 'not asked: a kernel thread has no mm, and two NULL pointers would compare equal.',
                gone: 'failed with ESRCH: the task is gone.',
            }[v] || 'no answer.';
            return [`kcmp(${p.a.tid}, ${p.b.tid}, ${col.how})`, said];
        }

        // ---- hover cards ----------------------------------------------------------------

        hit(parent, x, y, w, h, info, onClick) {
            const r = el(parent, 'rect', { x, y, width: w, height: h, rx: 4, fill: 'transparent', style: `cursor:${onClick ? 'pointer' : 'default'}` });
            const box = `${x},${y},${w},${h}`;
            const ring = (on) => {
                if (on && onClick) {
                    r.setAttribute('stroke', C.accent);
                    r.setAttribute('stroke-width', 1.6);
                } else r.removeAttribute('stroke');
            };
            r.addEventListener('mouseenter', () => {
                ring(true);
                this.hover = { info: () => this.cardFor(info, x, y), box, x: x + w / 2, y: y + h, h };
                this.showCard(this.hover);
            });
            r.addEventListener('mouseleave', () => {
                ring(false);
                this.hover = null;
                this.card.style.display = 'none';
            });
            if (onClick) {
                r.addEventListener('click', () => {
                    onClick();
                    if (this.hover && this.hover.box === box) this.showCard(this.hover);
                });
            }
            if (this.hover && this.hover.box === box) {
                ring(true);
                this.hover.info = () => this.cardFor(info, x, y);
            }
            return r;
        }

        // cards whose words depend on the state: the frames, and the real handler table
        cardFor(info, x, y) {
            const mm = this.lanes && this.lanes.find((l) => l.key === 'mm');
            if (mm && info[0] === 'a page frame') return mm.frameInfo(mm.wasShared, Math.round((x + 3 - FRAME(0)) / 26));
            const sig = this.lanes && this.lanes.find((l) => l.key === 'sighand');
            if (sig && info[0] === sig.fn && sig.info !== LANES.find((l) => l.key === 'sighand').info) return [sig.fn, sig.info];
            return info;
        }

        showCard({ info, x, y, h }) {
            const words = typeof info === 'function' ? info() : info;
            if (!words) return;
            this.card.innerHTML = '';
            const title = document.createElement('div');
            title.style.cssText = `color:${CARD.accent};margin-bottom:4px;`;
            title.textContent = words[0];
            const body = document.createElement('div');
            body.textContent = words[1];
            this.card.append(title, body);
            const m = this.svg.getScreenCTM();
            const box = this.layer.getBoundingClientRect();
            if (!m) return;
            const sx = m.a * x + m.e - box.left;
            const sy = m.d * y + m.f - box.top;
            this.card.style.display = 'block';
            const cw = this.card.offsetWidth;
            const ch = this.card.offsetHeight;
            this.card.style.left = `${Math.min(Math.max(12, sx - cw / 2), box.width - cw - 12)}px`;
            this.card.style.top = `${sy + 8 + ch < box.height ? sy + 8 : sy - 8 - ch - m.d * h}px`;
        }
    }

    window.CloneLab = CloneLab;
}());
