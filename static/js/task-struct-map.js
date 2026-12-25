// task_struct map: one thread's task_struct with live field values, and every structure the
// kernel links it into, drawn as pointers (/api/task-struct). SVG over a fixed 1440×900 plan.
// No kernel address is shown anywhere: a pointer is an arrow, never a number.

(function () {
    const NS = 'http://www.w3.org/2000/svg';
    const W = 1440;
    const H = 900;
    const POLL_MS = 3000;
    const C = {
        page: '#e6e6e6', panel: '#f4f4ec', well: '#fafaf5', line: '#c4c4bc', faint: '#a3a39d',
        muted2: '#888882', muted: '#6e6e6a', soft: '#4a4a46', text: '#222222', ink: '#333333',
        accent: '#c47d1a', accentDim: '#f3e3c4', alarm: '#c0452c',
    };
    const CARD = { paper: '#333333', text: '#f4f4ec', muted: '#b8b8b2', accent: '#e2a33e' };
    const FONT = "'Share Tech Mono', monospace";

    // the scene: this thread's task_struct in front, the other threads' on edge in a drum behind
    // it like records in a jukebox, the objects they all share on the far wall
    const BX = 560;
    const BW = 320;
    const BY = 364;
    const RY = 390;
    const RH = 18;
    const rowY = (i) => RY + i * RH + RH / 2;
    // the drum turns about the middle of the block's top edge; its lower half is behind the block
    const HUB = [720, BY];
    const DRUM = { r1: 100, r2: 146, tab: 156 };
    const SLOTS_MIN = 24;
    const WALL_Y = 112;
    const WALL_H = 78;
    const WALL_W = 104;
    // each pointer leaves its row on a lane and turns along the top to its box on the wall; higher
    // rows take the inner lanes and turn higher, so no two pointers cross
    const SHARED = [
        { key: 'mm', row: 6, lane: 548, turn: 198, x: 414, title: 'mm_struct' },
        { key: 'cred', row: 17, lane: 540, turn: 204, x: 302, title: 'cred' },
        { key: 'fs', row: 19, lane: 532, turn: 210, x: 190, title: 'fs_struct' },
        { key: 'files', row: 20, lane: 896, turn: 198, x: 940, title: 'files_struct' },
        { key: 'nsproxy', row: 21, lane: 904, turn: 204, x: 1052, title: 'nsproxy' },
        { key: 'signal', row: 22, lane: 912, turn: 210, x: 1164, title: 'signal_struct' },
        { key: 'sighand', row: 23, lane: 920, turn: 216, x: 1276, title: 'sighand_struct' },
    ];
    const STATE = { R: 'running', S: 'sleeping', D: 'disk sleep', I: 'idle', T: 'stopped', t: 'traced', Z: 'zombie' };

    const INFO = {
        __state: ['__state', 'TASK_RUNNING (R), TASK_INTERRUPTIBLE (S), TASK_UNINTERRUPTIBLE (D), TASK_IDLE (I), stopped (T), and EXIT_ZOMBIE (Z) once it has exited.'],
        stack: ['stack → the kernel stack', 'Every thread has its own kernel stack, separate from task_struct. System calls run on it, and the wait entry of a sleeping thread usually lives on it.'],
        on_rq: ['on_rq', '1 while the task is in a run queue (runnable), 0 while it sleeps.'],
        prio: ['prio', 'Fair tasks: 100 + 20 + nice, so 120 is nice 0. Real-time tasks have prio 0–99, lower is stronger.'],
        se: ['se → the run queue', 'se is the sched_entity embedded in task_struct. While runnable it is a node of its cgroup\'s red-black tree; the running one, cfs_rq->curr, is taken out of the tree while it runs. A sleeping task is in no tree.'],
        tasks: ['tasks → the list of every process', 'list_head tasks links every process into one circular doubly linked list headed by init_task (PID 0). New processes go to the tail, so the order is creation order. for_each_process() walks it. Only group leaders are on it, not threads. Grey dots are kernel threads.'],
        access: ['access · ptrace_may_access()', 'Each segment is one question this page\'s worker asks the kernel about the thread, as its own user, on every refresh. Lit: answered. Half-lit: answered with fields masked. Grey: refused. Most refusals come from one check: the same user and a dumpable process, or CAP_SYS_PTRACE.'],
        mm: ['mm → mm_struct', 'The address space: the VMA tree and the page tables. All threads of a process point to the same one. Kernel threads have mm = NULL and borrow the last one in active_mm.'],
        'pid · tgid': ['pid · tgid', 'pid is this thread\'s own number (the TID); tgid is the process\'s, the one getpid() returns.'],
        real_parent: ['real_parent, children, sibling', 'real_parent points to the process that forked it. children is the head of the list of its own children, linked through their sibling fields in fork order. When a parent exits, its children are handed to a subreaper or to PID 1.'],
        group_leader: ['group_leader', 'Points to the first thread of the process, the one whose pid equals tgid.'],
        thread_pid: ['thread_pid → struct pid', 'The pid namespace keeps struct pid in an IDR: a radix tree (xarray) with 64 slots per node, 6 bits of the number per level. kill(1234) and /proc/1234 walk it from the root. struct pid points back to the task.'],
        thread_node: ['thread_node → the thread group', 'Links every thread of the process into one list whose head, thread_head, lives in the shared signal_struct. Every thread is a full task_struct of its own: on the drum each stands on edge, amber running, red in disk sleep, dark asleep.'],
        'utime · stime': ['utime · stime', 'CPU time this thread spent in user mode and in the kernel.'],
        'nvcsw · nivcsw': ['nvcsw · nivcsw', 'Context switches: voluntary (it went to sleep) and involuntary (the scheduler took the CPU away).'],
        start_time: ['start_time', 'When the thread was created, on the boot clock.'],
        cred: ['cred → cred', 'uids, gids, capabilities and security labels. Never changed in place: commit_creds() swaps the pointer to a new copy.'],
        comm: ['comm', 'The 16-byte name: set by exec from the file name, or by prctl(PR_SET_NAME) per thread.'],
        fs: ['fs → fs_struct', 'Root directory, current directory and umask. Shared by the threads (CLONE_FS).'],
        files: ['files → files_struct', 'The descriptor table: fd number → struct file. Shared by the threads (CLONE_FILES).'],
        nsproxy: ['nsproxy → nsproxy', 'Pointers to the namespaces the task lives in: mount, UTS, IPC, network, PID for its children, cgroup, time.'],
        signal: ['signal → signal_struct', 'Process-wide signal state, the head of the thread list, resource limits and accounting. One per process.'],
        sighand: ['sighand → sighand_struct', 'The table of 64 signal handlers. One per process: a handler set by one thread is set for all.'],
        blocked: ['blocked', 'The signal mask is per thread: each thread blocks its own set.'],
        pending: ['pending', 'Signals sent to this thread or to the whole process and not delivered yet.'],
        wait: ['the wait queue', 'To sleep, a thread puts a wait_queue_entry, a local variable on its own kernel stack, on the wait queue of what it waits for, then calls schedule(). The entry points back to the task; wake_up() walks the queue and makes those tasks runnable.'],
    };

    const ACCESS_INFO = {
        status: ['/proc/<pid>/status', 'Names, ids, state, memory and signal masks. No check: every user may read it.'],
        stat: ['/proc/<pid>/stat', 'The scheduler\'s line about the thread. Every user may read it, but without ptrace read access the kernel writes 1 and 0 for the addresses of its code and stack.'],
        sched: ['/proc/<pid>/sched', 'Scheduler statistics: vruntime, switches, migrations. No check.'],
        wchan: ['/proc/<pid>/wchan', 'The kernel function the thread sleeps in. Without ptrace read access the kernel answers 0.'],
        cmdline: ['/proc/<pid>/cmdline', 'The arguments, copied out of the process\'s own memory. No check. A kernel thread has none.'],
        maps: ['/proc/<pid>/maps', 'Its memory map. Opening it takes ptrace read access. A kernel thread has no memory map, so it opens empty.'],
        fd: ['/proc/<pid>/fd', 'Its descriptor table. Listing it takes ptrace read access.'],
        ns: ['/proc/<pid>/ns', 'The links to its namespaces. Reading them takes ptrace read access, the check that also masks stat and wchan.'],
        io: ['/proc/<pid>/io', 'Bytes it read and wrote. Its owner only, and ptrace read access.'],
        stack: ['/proc/<pid>/stack', 'Its kernel stack trace. Only with CAP_SYS_ADMIN, even for the page\'s own threads.'],
        kcmp: ['kcmp(2)', 'Compares kernel objects of two tasks, here the thread with itself. It takes ptrace read access to both. The CLONE() tab asks it about pairs.'],
    };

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

    function clip(s, n) {
        s = String(s ?? '');
        return s.length > n ? `${s.slice(0, n - 1)}…` : s;
    }

    function group(n) {
        return n === null || n === undefined ? '—' : Number(n).toLocaleString('en-US').replace(/,/g, ' ');
    }

    function bytes(kib) {
        if (kib === null || kib === undefined) return '—';
        if (kib >= 1048576) return `${(kib / 1048576).toFixed(1)} GiB`;
        if (kib >= 1024) return `${Math.round(kib / 1024)} MiB`;
        return `${kib} KiB`;
    }

    function ago(s) {
        if (s === null || s === undefined) return '—';
        if (s < 60) return `${Math.round(s)} s ago`;
        if (s < 3600) return `${Math.round(s / 60)} min ago`;
        if (s < 86400) return `${(s / 3600).toFixed(1)} h ago`;
        return `${(s / 86400).toFixed(1)} d ago`;
    }

    function secs(s) {
        if (s === null || s === undefined) return '—';
        return s >= 100 ? `${Math.round(s)} s` : `${s.toFixed(1)} s`;
    }

    class TaskStructMap {
        constructor(container, links = {}) {
            this.container = container;
            this.links = links;
            this.data = null;
            this.pid = null;
            this.tid = null;
            this.timer = null;
            this.visible = false;
            this.hover = null;
            // the walk: every task opened by following a pointer, with the pointer, as C
            this.trail = [];
            this.step = null;
            this.arriving = true;
            // the process the access ring last locked on to; a new one plays the lock-on
            this.lockedPid = null;

            this.layer = document.createElement('div');
            this.layer.style.cssText = `position:absolute;inset:0;background:${C.page};display:none;font-family:${FONT};`;
            this.svg = document.createElementNS(NS, 'svg');
            this.svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
            this.svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
            this.svg.setAttribute('role', 'img');
            this.svg.setAttribute('aria-label', 'task_struct of one thread and the kernel structures it is linked into');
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
            this.poll();
            this.timer = setInterval(() => { if (!document.hidden) this.poll(); }, POLL_MS);
        }

        hide() {
            this.visible = false;
            this.layer.style.display = 'none';
            clearInterval(this.timer);
            this.timer = null;
        }

        // step: the pointer followed to get there; without one a new walk starts
        open(pid, tid = null, step = null) {
            this.pid = pid;
            this.tid = tid;
            this.step = step;
            this.arriving = true;
            this.poll();
        }

        back(i) {
            const c = this.trail[i];
            this.trail = this.trail.slice(0, i + 1);
            this.pid = c.pid;
            this.tid = c.tid;
            this.arriving = false;
            this.poll();
        }

        poll() {
            const want = [this.pid, this.tid];
            const stale = () => want[0] !== this.pid || want[1] !== this.tid;
            const q = new URLSearchParams();
            if (this.pid) q.set('pid', this.pid);
            if (this.tid) q.set('tid', this.tid);
            return fetch(`/api/task-struct?${q}`, { cache: 'no-store' })
                .then((res) => {
                    if (stale()) return null;
                    if (res.status === 404) {
                        this.open(null);
                        return null;
                    }
                    return res.ok ? res.json() : null;
                })
                .then((data) => {
                    if (!data || !this.visible || stale()) return;
                    this.data = data;
                    this.pid = data.pid;
                    this.tid = data.tid;
                    if (this.arriving) {
                        const here = { pid: data.pid, tid: data.tid, comm: data.fields.comm || data.comm, step: this.step };
                        this.trail = this.step && this.trail.length ? [...this.trail, here] : [{ ...here, step: null }];
                        this.arriving = false;
                        this.step = null;
                    }
                    this.render();
                })
                .catch(() => {});
        }

        // ---- drawing helpers -------------------------------------------------------------

        defs() {
            const defs = el(this.svg, 'defs');
            [['lift', 9, 12, 0.24]].forEach(([id, dy, blur, alpha]) => {
                const f = el(defs, 'filter', { id: `tsm-${id}`, x: '-20%', y: '-10%', width: '140%', height: '130%' });
                el(f, 'feDropShadow', { dx: 0, dy, stdDeviation: blur, 'flood-color': '#000000', 'flood-opacity': alpha });
            });
            [['ink', C.ink], ['accent', C.accent]].forEach(([id, color]) => {
                const m = el(defs, 'marker', {
                    id: `tsm-head-${id}`, viewBox: '0 0 10 10', refX: 9, refY: 5,
                    markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse',
                });
                el(m, 'path', { d: 'M0,0 L10,5 L0,10 z', fill: color });
            });
        }

        // a pointer: drawn over a page-coloured halo so crossings read as one line over another
        arrow(d, { color = C.ink, dashed = false, width = 1.6, head = true } = {}) {
            el(this.svg, 'path', { d, stroke: C.page, 'stroke-width': width + 4, fill: 'none', 'stroke-linejoin': 'round' });
            const attrs = { d, stroke: color, 'stroke-width': width, fill: 'none', 'stroke-linejoin': 'round' };
            if (dashed) attrs['stroke-dasharray'] = '5 4';
            if (head) attrs['marker-end'] = `url(#tsm-head-${color === C.accent ? 'accent' : 'ink'})`;
            return el(this.svg, 'path', attrs);
        }

        box(x, y, w, h, { fill = C.well, stroke = C.ink, sw = 1.2, rx = 4 } = {}) {
            return el(this.svg, 'rect', { x, y, width: w, height: h, rx, fill, stroke, 'stroke-width': sw });
        }

        // a hover area with its card; with onClick it is a pointer to follow, and hint names it
        hit(x, y, w, h, key, onClick, hint) {
            const r = el(this.svg, 'rect', { x, y, width: w, height: h, rx: 4, fill: 'transparent', style: `cursor:${onClick ? 'pointer' : 'default'}` });
            const box = `${x},${y},${w},${h}`;
            const ring = (on) => {
                if (on && onClick) {
                    r.setAttribute('stroke', C.accent);
                    r.setAttribute('stroke-width', 1.6);
                } else r.removeAttribute('stroke');
            };
            r.addEventListener('mouseenter', () => {
                ring(true);
                this.hover = { key, hint, box, x: x + w / 2, y: y + h };
                this.showCard(this.hover);
            });
            r.addEventListener('mouseleave', () => {
                ring(false);
                this.hover = null;
                this.card.style.display = 'none';
            });
            if (onClick) r.addEventListener('click', onClick);
            if (this.hover && this.hover.box === box) ring(true);
            return r;
        }

        // a hit area that opens another task by one pointer
        follow(x, y, w, h, key, pid, tid, step) {
            return this.hit(x, y, w, h, key, () => this.open(pid, tid, step), step);
        }

        title(x, y, text, sub) {
            txt(this.svg, x, y, text, 12, C.soft);
            if (sub) txt(this.svg, x, y + 15, sub, 11, C.muted);
        }

        // draws into a group of its own, so the piece can be moved as one
        piece(draw) {
            const root = this.svg;
            const g = el(root, 'g');
            this.svg = g;
            try {
                draw();
            } finally {
                this.svg = root;
            }
            return g;
        }

        // choosing another thread of the group works like a jukebox: the open one folds back into
        // the top slot, the drum turns until the chosen one is under the gripper, and that one is
        // taken out and unfolds in front
        select(before, hero, still) {
            if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
            const threads = this.data.threads;
            const was = threads.findIndex((t) => t.tid === before.tid);
            const now = threads.findIndex((t) => t.tid === this.data.tid);
            if (was < 0 || now < 0) return;
            const turn = (now - was) * (360 / Math.max(threads.length, SLOTS_MIN));
            const fold = 260;
            const spin = Math.min(900, 240 + Math.abs(turn) * 3);
            const lift = 320;
            // slots pass under a still mouse while the drum turns: no cards and no clicks until done
            this.hover = null;
            this.card.style.display = 'none';
            this.svg.style.pointerEvents = 'none';
            clearTimeout(this.busy);
            this.busy = setTimeout(() => { this.svg.style.pointerEvents = ''; }, fold + spin + lift);
            const origin = `${HUB[0]}px ${HUB[1]}px`;
            const height = RY + ROWS.length * RH - BY;
            const slot = `translate(0px, ${-DRUM.r2}px) scale(${4 / BW}, ${(DRUM.r2 - DRUM.r1) / height})`;

            hero.after(before.hero);
            before.hero.setAttribute('pointer-events', 'none');
            before.hero.style.transformOrigin = origin;
            before.hero.animate([{ transform: 'none' }, { transform: slot }], { duration: fold, easing: 'ease-in', fill: 'forwards' })
                .onfinish = () => before.hero.remove();
            const back = this.slots[before.tid];
            if (back) back.animate([{ opacity: 0 }, { opacity: 0 }], { duration: fold });
            this.drum.style.transformOrigin = origin;
            this.drum.animate([{ transform: `rotate(${turn}deg)` }, { transform: 'rotate(0deg)' }],
                { duration: spin, delay: fold, easing: 'cubic-bezier(.45,.05,.25,1)', fill: 'backwards' });
            // the chosen record rides the drum to the top; the empty slot shows once it is out
            const out = this.slots[this.data.tid];
            if (out) out.animate([{ opacity: 1 }, { opacity: 1 }], { duration: fold + spin });
            if (this.gap) this.gap.animate([{ opacity: 0 }, { opacity: 0 }], { duration: fold + spin });
            this.grip.animate([{ transform: 'translateY(0px)' }, { transform: 'translateY(8px)', offset: 0.5 }, { transform: 'translateY(0px)' }],
                { duration: 300, delay: fold + spin - 150 });
            hero.style.transformOrigin = origin;
            hero.animate([{ transform: slot, opacity: 0 }, { transform: slot, opacity: 1, offset: 0.01 }, { transform: 'none', opacity: 1 }],
                { duration: lift, delay: fold + spin, easing: 'ease-out', fill: 'backwards' });
            still.forEach((g) => g.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 200, delay: fold + spin + lift - 80, fill: 'backwards' }));
        }

        // ---- the scene ------------------------------------------------------------------

        render() {
            const d = this.data;
            const svg = this.svg;
            while (svg.firstChild) svg.removeChild(svg.firstChild);
            this.defs();
            this.anchors = {};
            this.late = [];

            // left-aligned over the block: the mode buttons end near 500 screen px at any width
            txt(svg, BX, 40, `task_struct · ${d.comm} · PID ${d.pid}`, 24, C.soft);
            this.drawTrail();
            this.drawPicker(d);

            this.drawAccess(d);
            this.drawRing(d);
            this.drawFamily(d);
            this.drawWait(d);
            this.drawRunQueue(d);
            this.drawIdr(d);
            this.drawShared(d);
            this.drawDrum(d);
            const hero = this.piece(() => this.drawBlock(d));
            const pointers = this.piece(() => this.drawPointers(d));
            this.late.forEach((draw) => draw());
            const before = this.scene;
            this.scene = { pid: d.pid, tid: d.tid, hero };
            if (before && before.pid === d.pid && before.tid !== d.tid) this.select(before, hero, [pointers, this.readout]);
            if (this.hover) this.showCard(this.hover);
        }

        // the walk so far, as the C a kernel reader would write; an earlier task is a link back
        drawTrail() {
            const t = this.trail;
            if (t.length <= 1) {
                txt(this.svg, BX, 62, 'one task_struct per thread, linked into many kernel structures at once · click a box to follow its pointer', 11, C.muted);
                return;
            }
            const items = [];
            t.forEach((c, i) => {
                if (c.step) items.push({ text: c.step, color: C.muted });
                const last = i === t.length - 1;
                items.push({ text: `${clip(c.comm, 15)} ${c.tid}`, color: last ? C.accent : C.text, back: last ? null : i });
            });
            const width = (s) => {
                const probe = txt(this.svg, 0, -100, s, 11);
                const w = probe.getComputedTextLength();
                probe.remove();
                return w;
            };
            const widths = items.map((it) => width(it.text));
            const room = W - 30 - BX - 20;
            let from = items.length;
            let used = 0;
            while (from > 0 && used + widths[from - 1] + 8 <= room) {
                from -= 1;
                used += widths[from] + 8;
            }
            let x = BX;
            if (from > 0) {
                txt(this.svg, x, 62, '…', 11, C.muted);
                x += 16;
            }
            for (let k = from; k < items.length; k += 1) {
                const it = items[k];
                txt(this.svg, x, 62, it.text, 11, it.color);
                if (it.back !== null && it.back !== undefined) {
                    el(this.svg, 'line', { x1: x, y1: 65, x2: x + widths[k], y2: 65, stroke: C.faint, 'stroke-width': 1 });
                    const r = el(this.svg, 'rect', { x: x - 2, y: 50, width: widths[k] + 4, height: 18, fill: 'transparent', style: 'cursor:pointer' });
                    r.addEventListener('click', () => this.back(it.back));
                }
                x += widths[k] + 8;
            }
        }

        drawPicker(d) {
            const chips = d.picker.map((p) => {
                const label = p.self ? `${p.comm} · this page` : (p.pid === 1 ? `${p.comm} · PID 1` : `${p.comm} ×${p.threads}`);
                return { p, label: clip(label, 24), w: clip(label, 24).length * 6.6 + 20 };
            });
            let x = BX;
            chips.forEach(({ p, label, w }) => {
                const on = p.pid === d.pid;
                el(this.svg, 'rect', { x, y: 76, width: w, height: 20, rx: 10, fill: on ? '#111111' : C.ink });
                txt(this.svg, x + w / 2, 90, label, 11, on ? '#ffffff' : '#c8ccd4', 'middle');
                const r = el(this.svg, 'rect', { x, y: 76, width: w, height: 20, fill: 'transparent', style: 'cursor:pointer' });
                r.addEventListener('click', () => this.open(p.pid));
                x += w + 8;
            });
        }

        // this thread's task_struct: the one object in front, dark like the plates of the main page
        drawBlock(d) {
            const f = d.fields;
            const bottom = RY + ROWS.length * RH;
            el(this.svg, 'rect', { x: BX, y: BY, width: BW, height: bottom - BY, rx: 5, fill: C.ink, filter: 'url(#tsm-lift)' });
            el(this.svg, 'rect', { x: BX, y: BY, width: BW, height: RY - BY, rx: 5, fill: '#1f1f1e' });
            txt(this.svg, BX + 12, BY + 17, 'struct task_struct', 12, CARD.text);
            const size = d.slab && d.slab.object_size ? `${group(d.slab.object_size)} B` : '';
            txt(this.svg, BX + BW - 12, BY + 17, size, 11, CARD.muted, 'end');

            ROWS.forEach((row, i) => {
                const y = rowY(i);
                if (i % 2 === 1) el(this.svg, 'rect', { x: BX, y: y - RH / 2, width: BW, height: RH, fill: '#3b3b39' });
                const ptr = !!row.side;
                txt(this.svg, BX + 12, y + 4, row.name, 12, ptr ? CARD.text : CARD.muted);
                const v = row.value(d, f);
                const hot = row.hot && row.hot(d, f);
                txt(this.svg, BX + BW - 12, y + 4, clip(v, 22), 11, hot ? CARD.accent : '#c8ccd4', 'end');
                if (ptr) {
                    const x = row.side === 'left' ? BX : BX + BW;
                    el(this.svg, 'circle', { cx: x, cy: y, r: 3.4, fill: CARD.text, stroke: C.ink, 'stroke-width': 1.2 });
                }
                const go = row.go && row.go(d);
                if (go) this.follow(BX, y - RH / 2, BW, RH, row.info || row.name, go.pid, go.tid ?? null, go.step);
                else this.hit(BX, y - RH / 2, BW, RH, row.info || row.name);
            });
        }

        // the thread group as a jukebox drum: every thread's task_struct on edge in its slot, in
        // thread_node order; the open one's slot is at the top under the gripper, and empty
        drawDrum(d) {
            const [cx, cy] = HUB;
            const { r1, r2, tab } = DRUM;
            const threads = d.threads;
            const n = d.threads_total;
            const here = threads.findIndex((t) => t.tid === d.tid);
            const step = 360 / Math.max(threads.length, SLOTS_MIN);
            const what = (t) => (t.state === 'R' ? 'running' : (t.wait || STATE[t.state] || t.state));
            const way = (i) => {
                const k = i - here;
                return `->thread_node.${k > 0 ? 'next' : 'prev'}${Math.abs(k) > 1 ? ` ×${Math.abs(k)}` : ''}`;
            };
            txt(this.svg, cx, 128, `thread group · ${group(n)} thread${n === 1 ? '' : 's'}`, 12, C.soft, 'middle');
            txt(this.svg, cx, 143, 'thread_node list on a drum · the open one is out', 11, C.muted, 'middle');
            el(this.svg, 'circle', { cx, cy, r: tab + 4, fill: 'none', stroke: C.line, 'stroke-width': 1 });
            el(this.svg, 'circle', { cx, cy, r: r1 - 6, fill: C.well, stroke: C.line, 'stroke-width': 1 });

            this.slots = {};
            this.gap = null;
            const half = Math.max(4, Math.min(10, (r1 * step * Math.PI) / 360));
            this.drum = this.piece(() => threads.forEach((t, i) => {
                const deg = -90 + (i - here) * step;
                const g = el(this.svg, 'g', { transform: `translate(${cx},${cy}) rotate(${deg})` });
                const open = i === here;
                if (open) this.gap = el(g, 'rect', { x: r1, y: -2.5, width: tab - r1, height: 5, fill: 'none', stroke: C.faint, 'stroke-width': 1, 'stroke-dasharray': '3 2' });
                const rec = el(g, 'g', open ? { opacity: 0 } : {});
                el(rec, 'rect', { x: r1, y: -2, width: r2 - r1, height: 4, fill: t.state === 'R' ? C.accent : (t.state === 'D' ? C.alarm : C.ink) });
                const label = el(rec, 'rect', { x: r2 + 1, y: -3, width: tab - r2 - 1, height: 6, rx: 1, fill: CARD.text, stroke: C.faint, 'stroke-width': 0.8 });
                this.slots[t.tid] = rec;
                if (open) return;
                const area = el(g, 'rect', { x: r1 - 4, y: -half, width: tab - r1 + 10, height: half * 2, fill: 'transparent', style: 'cursor:pointer' });
                const a = (deg * Math.PI) / 180;
                area.addEventListener('mouseenter', () => {
                    label.setAttribute('fill', C.accentDim);
                    label.setAttribute('stroke', C.accent);
                    this.hover = { key: 'thread_node', hint: `${way(i)} → ${t.tid} · ${what(t)}`, x: cx + tab * Math.cos(a), y: cy + tab * Math.sin(a) + 8 };
                    this.showCard(this.hover);
                });
                area.addEventListener('mouseleave', () => {
                    label.setAttribute('fill', CARD.text);
                    label.setAttribute('stroke', C.faint);
                    this.hover = null;
                    this.card.style.display = 'none';
                });
                area.addEventListener('click', () => this.open(d.pid, t.tid, way(i)));
            }));
            this.grip = this.piece(() => {
                const y = cy - tab - 6;
                el(this.svg, 'path', { d: `M${cx - 8},${y + 4} V${y - 10} H${cx + 8} V${y + 4} M${cx},${y - 10} V${y - 24}`, stroke: C.ink, 'stroke-width': 2, fill: 'none', 'stroke-linejoin': 'round' });
                el(this.svg, 'rect', { x: cx - 14, y: y - 32, width: 28, height: 8, rx: 2, fill: C.ink });
            });

            const next = threads[here + 1];
            const prev = threads[here - 1];
            this.readout = this.piece(() => {
                txt(this.svg, cx, cy - 46, `thread ${group((d.threads_from || 0) + here + 1)} of ${group(n)}`, 12, C.text, 'middle');
                if (next) {
                    txt(this.svg, cx, cy - 28, clip(`next ${next.tid} · ${what(next)}`, 24), 11, C.soft, 'middle');
                    this.follow(cx - 80, cy - 40, 160, 16, 'thread_node', d.pid, next.tid, way(here + 1));
                }
                if (prev) {
                    txt(this.svg, cx, cy - 12, clip(`prev ${prev.tid} · ${what(prev)}`, 24), 11, C.muted, 'middle');
                    this.follow(cx - 80, cy - 24, 160, 16, 'thread_node', d.pid, prev.tid, way(here - 1));
                }
                if (!next && !prev) txt(this.svg, cx, cy - 28, 'the only one', 11, C.muted, 'middle');
            });
            this.anchors.thread = [cx + Math.sqrt((tab + 4) ** 2 - 40 ** 2), cy - 40];
        }

        drawRing(d) {
            const cx = 150;
            const cy = 340;
            const r = 72;
            const members = d.ring.members;
            const n = members.length;
            const at = d.ring.index;
            const pos = (i) => {
                const a = -Math.PI / 2 + (i / n) * Math.PI * 2;
                return [cx + r * Math.cos(a), cy + r * Math.sin(a)];
            };
            this.title(30, 226, 'tasks · every process, one ring', 'list_head, in creation order');
            el(this.svg, 'circle', { cx, cy, r, fill: 'none', stroke: C.line, 'stroke-width': 1.4 });
            members.forEach(([pid, comm, kernel], i) => {
                if (i === at || i === 0) return;
                const [x, y] = pos(i);
                el(this.svg, 'circle', { cx: x, cy: y, r: 2, fill: kernel ? C.faint : C.ink });
            });
            const [hx, hy] = pos(0);
            el(this.svg, 'circle', { cx: hx, cy: hy, r: 5, fill: C.well, stroke: C.ink, 'stroke-width': 1.6 });
            txt(this.svg, hx + 12, hy - 12, 'init_task · PID 0', 11, C.soft);
            const prev = members[(at - 1 + n) % n];
            const next = members[(at + 1) % n];
            [(at - 1 + n) % n, (at + 1) % n].forEach((i) => {
                const [x, y] = pos(i);
                el(this.svg, 'circle', { cx: x, cy: y, r: 3.4, fill: C.ink });
            });
            const [sx, sy] = pos(at);
            el(this.svg, 'circle', { cx: sx, cy: sy, r: 6, fill: C.accent, stroke: C.well, 'stroke-width': 1.5 });
            this.anchors.ring = [sx, sy];
            // inside the ring: rows at these offsets stay clear of the hover band
            const lines = [
                [-30, `${group(n)} entries`, C.muted],
                [-14, `${group(members.filter((m) => m[2]).length)} kernel threads`, C.muted],
                [8, `prev: ${clip(prev[1], 12)}`, C.soft],
                [24, `next: ${clip(next[1], 12)}`, C.soft],
                [40, `this: entry ${group(at)}`, C.soft],
            ];
            // drawn after the pointers, so the arrow into the ring passes under them
            this.late.push(() => lines.forEach(([dy, s, color]) => {
                const t = txt(this.svg, cx, cy + dy, s, 11, color, 'middle');
                Object.entries({ stroke: C.page, 'stroke-width': 4, 'stroke-linejoin': 'round', 'paint-order': 'stroke', 'pointer-events': 'none' })
                    .forEach(([k, v]) => t.setAttribute(k, v));
            }));
            this.hit(cx - r, cy - r, r * 2, r * 2, 'tasks');

            // walking the list: the entry k steps away, the shorter way round
            const way = (i) => {
                const k = (i - at + n) % n;
                return k <= n / 2 ? `->tasks.next${k > 1 ? ` ×${k}` : ''}` : `->tasks.prev${n - k > 1 ? ` ×${n - k}` : ''}`;
            };
            [[8, (at - 1 + n) % n], [24, (at + 1) % n]].forEach(([dy, i]) => {
                if (members[i][0] > 0) this.follow(cx - 62, cy + dy - 12, 124, 16, 'tasks', members[i][0], null, way(i));
            });
            const mark = el(this.svg, 'circle', { cx: 0, cy: 0, r: 5.5, fill: 'none', stroke: C.accent, 'stroke-width': 1.8, visibility: 'hidden', 'pointer-events': 'none' });
            const band = el(this.svg, 'circle', { cx, cy, r, fill: 'none', stroke: 'transparent', 'stroke-width': 14, 'pointer-events': 'stroke' });
            const entry = (ev) => {
                const m = this.svg.getScreenCTM();
                const px = (ev.clientX - m.e) / m.a;
                const py = (ev.clientY - m.f) / m.d;
                let a = Math.atan2(py - cy, px - cx) + Math.PI / 2;
                if (a < 0) a += Math.PI * 2;
                return Math.round((a / (Math.PI * 2)) * n) % n;
            };
            band.addEventListener('mousemove', (ev) => {
                const i = entry(ev);
                const [mx, my] = pos(i);
                const open = i !== 0 && i !== at;
                mark.setAttribute('cx', mx);
                mark.setAttribute('cy', my);
                mark.setAttribute('visibility', 'visible');
                band.style.cursor = open ? 'pointer' : 'default';
                const [pid, comm] = members[i];
                this.hover = { key: 'tasks', hint: open ? `${way(i)} → ${comm} ${pid}` : null, x: mx, y: my + 8 };
                this.showCard(this.hover);
            });
            band.addEventListener('mouseleave', () => {
                mark.setAttribute('visibility', 'hidden');
                this.hover = null;
                this.card.style.display = 'none';
            });
            band.addEventListener('click', (ev) => {
                const i = entry(ev);
                if (i !== 0 && i !== at) this.open(members[i][0], null, way(i));
            });
        }

        // what the kernel answers this page's worker about the thread: one segment per question
        drawAccess(d) {
            const a = d.access;
            if (!a) return;
            const cx = 150;
            const cy = 770;
            const probes = a.probes;
            const n = probes.length;
            const owner = d.shared.cred && d.shared.cred.uid;
            this.title(30, 656, 'access · what the kernel tells this page', `asked as ${a.as || '?'} · the task is ${owner || '?'}'s`);
            const lock = this.lockedPid !== d.pid && !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
            this.lockedPid = d.pid;
            const g = el(this.svg, 'g');
            const at = (deg, r) => [cx + r * Math.cos(deg * Math.PI / 180), cy + r * Math.sin(deg * Math.PI / 180)];
            const sector = (a0, a1, r1, r2) => {
                const [x0, y0] = at(a0, r2);
                const [x1, y1] = at(a1, r2);
                const [x2, y2] = at(a1, r1);
                const [x3, y3] = at(a0, r1);
                return `M${x0},${y0} A${r2},${r2} 0 0 1 ${x1},${y1} L${x2},${y2} A${r1},${r1} 0 0 0 ${x3},${y3} Z`;
            };

            const outer = el(g, 'circle', { cx, cy, r: 64, fill: 'none', stroke: C.soft, 'stroke-width': 1 });
            for (let deg = 0; deg < 360; deg += 10) {
                const [x1, y1] = at(deg, 64);
                const [x2, y2] = at(deg, deg % 90 ? 66.5 : 68);
                el(g, 'line', { x1, y1, x2, y2, stroke: deg % 90 ? C.faint : C.soft, 'stroke-width': 1 });
            }
            el(g, 'circle', { cx, cy, r: 32, fill: C.well, stroke: C.ink, 'stroke-width': 1.6 });
            const answered = probes.filter(([, s]) => s === 'open' || s === 'masked' || s === 'empty').length;
            const count = txt(g, cx, cy + 3, `${answered}/${n}`, 16, C.text, 'middle');
            const word = txt(g, cx, cy + 17, 'answered', 11, C.muted, 'middle');
            this.hit(cx - 32, cy - 32, 64, 64, 'access');

            const step = 360 / n;
            const style = {
                open: { fill: C.accent, stroke: C.accent, label: C.text },
                masked: { fill: C.accentDim, stroke: C.accent, label: C.soft },
                empty: { fill: 'none', stroke: C.accent, label: C.soft },
                denied: { fill: C.line, stroke: C.line, label: C.muted2 },
            };
            probes.forEach(([name, state], k) => {
                const s = style[state] || { fill: 'none', stroke: C.faint, label: C.muted2, dash: '2 2' };
                const a0 = -90 + k * step + 2;
                const a1 = -90 + (k + 1) * step - 2;
                const seg = el(g, 'g');
                // three cells to a segment, like the bins of a scope ring
                for (let c = 0; c < 3; c += 1) {
                    const w = (a1 - a0) / 3;
                    const attrs = { d: sector(a0 + c * w + 0.8, a0 + (c + 1) * w - 0.8, 42, 54), fill: s.fill, stroke: s.stroke, 'stroke-width': 0.9 };
                    if (s.dash) attrs['stroke-dasharray'] = s.dash;
                    el(seg, 'path', attrs);
                }
                const mid = (a0 + a1) / 2;
                const [lx, ly] = at(mid, 76);
                const cos = Math.cos(mid * Math.PI / 180);
                const anchor = cos > 0.25 ? 'start' : (cos < -0.25 ? 'end' : 'middle');
                txt(seg, lx, ly + 4, name, 11, s.label, anchor);
                const area = el(seg, 'path', { d: sector(a0, a1, 38, 84), fill: 'transparent', style: 'cursor:default' });
                const [hx, hy] = at(mid, 60);
                area.addEventListener('mouseenter', () => { this.hover = { key: `access:${name}`, x: hx, y: hy + 10 }; this.showCard(this.hover); });
                area.addEventListener('mouseleave', () => { this.hover = null; this.card.style.display = 'none'; });
                if (lock) seg.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 160, delay: 140 + k * 55, fill: 'backwards', easing: 'ease-out' });
            });
            if (!lock) return;

            // the lock-on: the scope ring draws itself, one sweep lights the answers in order
            const len = 2 * Math.PI * 64;
            outer.animate([{ strokeDasharray: `${len}`, strokeDashoffset: `${len}` }, { strokeDasharray: `${len}`, strokeDashoffset: '0' }], { duration: 420, easing: 'ease-out' });
            const sweep = el(g, 'g', { 'pointer-events': 'none' });
            el(sweep, 'path', { d: sector(-90 - step, -90, 34, 62), fill: C.accent, opacity: 0.12 });
            const [ex, ey] = at(-90, 62);
            el(sweep, 'line', { x1: cx, y1: cy, x2: ex, y2: ey, stroke: C.accent, 'stroke-width': 1.4 });
            sweep.style.transformOrigin = `${cx}px ${cy}px`;
            const turn = sweep.animate([{ transform: 'rotate(0deg)', opacity: 1 }, { transform: 'rotate(360deg)', opacity: 1 }, { transform: 'rotate(380deg)', opacity: 0 }],
                { duration: 140 + n * 55 + 160, delay: 80, easing: 'linear', fill: 'backwards' });
            turn.onfinish = () => sweep.remove();
            [count, word].forEach((t) => t.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 200, delay: 140 + n * 55, fill: 'backwards' }));
        }

        drawFamily(d) {
            const fam = d.family;
            const parent = fam.ancestors[0];
            const cx = 300;
            const T = 452;
            this.title(30, T, 'family · real_parent, children, sibling');
            if (this.links.openClone) {
                const ly = T + 156;
                const t = txt(this.svg, cx + 210, ly, 'how clone() made it →', 11, C.accent, 'end');
                const len = t.getComputedTextLength();
                el(this.svg, 'line', { x1: cx + 210 - len, y1: ly + 3, x2: cx + 210, y2: ly + 3, stroke: C.accent, 'stroke-width': 1 });
                const r = el(this.svg, 'rect', { x: cx + 208 - len, y: ly - 12, width: len + 4, height: 18, fill: 'transparent', style: 'cursor:pointer' });
                r.addEventListener('click', () => this.links.openClone(d.pid, d.tid));
            }
            this.hit(cx - 210, T + 18, 420, 124, 'real_parent');
            const node = (x, y, w, label, { hot = false, empty = false } = {}) => {
                this.box(x - w / 2, y - 12, w, 24, {
                    fill: hot ? C.accentDim : C.well, stroke: empty ? C.faint : (hot ? C.accent : C.ink), sw: hot ? 1.8 : 1.2,
                });
                txt(this.svg, x, y + 4, label, 11, empty ? C.muted : C.text, 'middle');
            };
            const up = fam.ancestors.slice(1, 3).map((a) => clip(a.comm, 10)).reverse();
            const [y0, y1, y2] = [T + 32, T + 80, T + 128];
            if (up.length) txt(this.svg, cx - 66, y0 + 4, `${up.join(' › ')} ›`, 11, C.muted, 'end');
            node(cx, y0, 120, parent ? clip(`${parent.comm} · ${parent.pid}`, 17) : '—');
            node(cx, y1, 120, clip(`${d.comm} · ${d.pid}`, 17), { hot: true });
            this.anchors.family = [cx + 60, y1];
            node(cx - 150, y1, 104, fam.sibling_prev ? clip(fam.sibling_prev.comm, 14) : 'list head', { empty: !fam.sibling_prev });
            node(cx + 150, y1, 104, fam.sibling_next ? clip(fam.sibling_next.comm, 14) : 'list head', { empty: !fam.sibling_next });
            const child = fam.children[0];
            node(cx, y2, 120, child ? clip(`${child.comm} · ${child.pid}`, 17) : 'empty list', { empty: !child });
            this.arrow(`M${cx},${y1 - 12} V${y0 + 12}`);
            txt(this.svg, cx + 6, y0 + 26, 'real_parent', 11, C.muted);
            this.arrow(`M${cx},${y1 + 12} V${y2 - 12}`);
            txt(this.svg, cx + 6, y1 + 27, 'children', 11, C.muted);
            this.arrow(`M${cx - 60},${y1} H${cx - 98}`);
            this.arrow(`M${cx + 60},${y1} H${cx + 98}`);
            txt(this.svg, cx - 79, y1 - 18, 'sibling', 11, C.muted, 'middle');
            if (fam.children_total > 1) txt(this.svg, cx + 66, y2 + 4, `+${fam.children_total - 1} more`, 11, C.muted);
            if (parent) txt(this.svg, cx + 66, y0 + 4, `${group(fam.siblings_total)} children`, 11, C.muted);
            if (parent && parent.pid > 0) this.follow(cx - 60, y0 - 12, 120, 24, 'real_parent', parent.pid, null, '->real_parent');
            if (fam.sibling_prev) this.follow(cx - 202, y1 - 12, 104, 24, 'real_parent', fam.sibling_prev.pid, null, '->sibling.prev');
            if (fam.sibling_next) this.follow(cx + 98, y1 - 12, 104, 24, 'real_parent', fam.sibling_next.pid, null, '->sibling.next');
            if (child) this.follow(cx - 60, y2 - 12, 120, 24, 'real_parent', child.pid, null, '->children.next');
        }

        drawWait(d) {
            const w = d.wait || {};
            const x0 = 930;
            this.title(x0, 262, 'wait queue', w.waiting ? `asleep in ${w.call} · ${w.wchan || ''}` : '');
            if (!w.available) {
                txt(this.svg, x0, 310, 'no tasks collector here: waits unknown', 11, C.muted);
                return;
            }
            if (!w.waiting) {
                txt(this.svg, x0, 310, d.fields.state === 'R' ? 'runnable: on no wait queue' : 'not in a system call the collector saw', 11, C.muted);
                return;
            }
            const object = {
                epoll: `eventpoll · fd ${w.fd} · watching ${group(w.watching)}`,
                futex: 'futex · a word of this process\'s memory',
                poll: `poll · fd ${w.fd ?? '…'}`,
                ppoll: `poll · fd ${w.fd ?? '…'}`,
                select: 'select · a set of descriptors',
                pselect6: 'select · a set of descriptors',
            }[w.kind] || (w.fd !== null && w.fd !== undefined ? `fd ${w.fd} · ${clip(w.target, 22)}` : w.call);
            this.box(1150, 280, 254, 34, { fill: C.panel });
            txt(this.svg, 1160, 294, 'wait_queue_head', 11, C.muted);
            txt(this.svg, 1160, 308, clip(object, 34), 11, C.text);
            const waiters = (w.waiters.includes(d.tid) ? [d.tid, ...w.waiters.filter((t) => t !== d.tid)] : w.waiters).slice(0, 3);
            let x = x0;
            waiters.forEach((tid, i) => {
                const on = tid === d.tid;
                this.box(x, 336, 112, 36, { fill: on ? C.accentDim : C.well, stroke: on ? C.accent : C.ink, sw: on ? 1.8 : 1.1 });
                txt(this.svg, x + 6, 351, 'wait_queue_entry', 11, C.soft);
                txt(this.svg, x + 6, 365, `tid ${tid}`, 11, C.text);
                if (on) this.anchors.wait = [x, 354];
                if (i > 0) this.arrow(`M${x - 18},354 H${x}`, { width: 1.2 });
                x += 130;
            });
            this.arrow(`M1150,297 C1100,297 ${x0 + 56},306 ${x0 + 56},336`, { width: 1.2 });
            if (w.waiters.length > waiters.length) txt(this.svg, x, 358, `+${w.waiters.length - waiters.length}`, 11, C.muted);
            this.hit(x0, 250, 474, 130, 'wait');
            waiters.forEach((tid, i) => {
                if (tid !== d.tid) this.follow(x0 + i * 130, 336, 112, 36, 'wait', d.pid, tid, 'entry.next->private');
            });
        }

        drawRunQueue(d) {
            const q = d.runqueue || {};
            const x0 = 930;
            const Y = 466;
            const unit = q.cgroup ? clip(q.cgroup.split('/').filter(Boolean).pop() || '/', 30) : '';
            this.title(x0, Y - 48, 'run queue', q.available && q.seen ? `${q.policy} · cfs_rq of ${unit} · rb-tree by ${q.key}` : '');
            if (!q.available || !q.seen) {
                txt(this.svg, x0, Y - 12, q.available ? 'not in the scheduler snapshot' : 'no scheduler collector here', 11, C.muted);
                return;
            }
            const queued = q.state === 'R' && !q.current;
            this.box(x0, Y - 18, 112, 36, { fill: q.state === 'R' ? C.accentDim : C.well, stroke: q.state === 'R' ? C.accent : C.ink, sw: 1.4 });
            txt(this.svg, x0 + 8, Y - 3, 'se.run_node', 11, C.text);
            txt(this.svg, x0 + 8, Y + 11, q.current ? 'running: curr' : (queued ? 'queued: in tree' : 'asleep: no node'), 11, C.soft);
            this.anchors.rq = [x0, Y];

            const nodes = q.queued.slice(0, 7);
            const place = [];
            const build = (lo, hi, depth, xl, xr) => {
                if (lo > hi) return null;
                const mid = Math.floor((lo + hi) / 2);
                const x = (xl + xr) / 2;
                const me = { row: nodes[mid], x, y: Y + depth * 36, kids: [] };
                place.push(me);
                const l = build(lo, mid - 1, depth + 1, xl, x);
                const r = build(mid + 1, hi, depth + 1, x, xr);
                [l, r].forEach((k) => { if (k) me.kids.push(k); });
                return me;
            };
            const root = build(0, nodes.length - 1, 0, 1110, 1294);
            txt(this.svg, x0 + 122, Y - 8, 'rb_root', 11, C.muted);
            if (!root) {
                this.arrow(`M${x0 + 113},${Y} H${x0 + 160}`, { width: 1.1 });
                txt(this.svg, x0 + 166, Y + 4, 'NULL: none of its cgroup queued', 11, C.soft);
            } else {
                this.arrow(`M${x0 + 113},${Y} H${root.x - 11}`, { width: 1.1 });
                place.forEach((p) => p.kids.forEach((k) => el(this.svg, 'line', {
                    x1: p.x, y1: p.y, x2: k.x, y2: k.y, stroke: C.ink, 'stroke-width': 1.1,
                })));
                place.forEach((p) => el(this.svg, 'circle', {
                    cx: p.x, cy: p.y, r: 9, fill: p.row.self ? C.accent : C.well, stroke: C.ink, 'stroke-width': 1.4,
                }));
                place.forEach((p) => {
                    const on = p.row.self;
                    const label = txt(this.svg, p.x, p.y + 19, clip(p.row.comm, 8), 11, on ? C.accent : C.muted, 'middle');
                    // a halo, so the tree's edges pass under the label
                    Object.entries({ stroke: C.page, 'stroke-width': 4, 'stroke-linejoin': 'round', 'paint-order': 'stroke' })
                        .forEach(([k, v]) => label.setAttribute(k, v));
                });
            }
            this.box(1316, Y - 12, 88, 24, { fill: q.current ? C.accentDim : C.panel, stroke: q.current ? C.accent : C.faint });
            txt(this.svg, 1360, Y + 4, 'curr', 11, C.soft, 'middle');
            const curr = q.current ? 'this thread' : (q.curr ? clip(q.curr.comm, 12) : '');
            txt(this.svg, 1360, Y + 28, curr, 11, C.muted, 'middle');
            this.hit(x0, Y - 60, 474, 160, 'se');
            place.forEach((p) => {
                if (!p.row.self) this.follow(p.x - 12, p.y - 12, 24, 24, 'se', null, p.row.tid, 'se.cfs_rq->tasks_timeline');
            });
            if (q.curr && !q.current) this.follow(1316, Y - 12, 88, 24, 'se', null, q.curr.tid, 'se.cfs_rq->curr');
        }

        drawIdr(d) {
            const path = d.pid_tree.path;
            const x0 = 930;
            const cx0 = 1020;
            this.title(cx0, 588, 'PID lookup · the pid namespace\'s IDR', 'a radix tree: 64 slots a node, 6 bits of the PID a level');
            const top = 642;
            const gap = Math.min(44, 132 / Math.max(1, path.length - 1));
            path.forEach((level, k) => {
                const y = top + k * gap;
                const used = new Set(level.used);
                for (let s = 0; s < 64; s += 1) {
                    const on = s === level.slot;
                    el(this.svg, 'rect', {
                        x: cx0 + s * 6, y, width: 5, height: 14,
                        fill: on ? C.accent : (used.has(s) ? C.ink : C.well),
                        stroke: on ? C.accent : (used.has(s) ? C.ink : C.line), 'stroke-width': 0.6,
                    });
                }
                const where = k === 0 ? 'root' : (k === path.length - 1 ? 'leaf' : 'node');
                const label = k === path.length - 1 ? `${where} · slot ${level.slot} = pid & 63` : `${where} · slot ${level.slot} = (pid >> ${level.shift}) & 63`;
                txt(this.svg, cx0, y - 3, `${label} · ${level.used.length} of 64 used`, 11, C.muted);
                if (k < path.length - 1) {
                    const sx = cx0 + level.slot * 6;
                    const ny = top + (k + 1) * gap;
                    el(this.svg, 'path', {
                        d: `M${sx},${y + 14} L${cx0},${ny - 13} M${sx + 5},${y + 14} L${cx0 + 383},${ny - 13}`,
                        stroke: C.accent, 'stroke-width': 0.8, fill: 'none', opacity: 0.7,
                    });
                }
            });
            const last = path[path.length - 1];
            const ly = top + (path.length - 1) * gap;
            const py = ly - 4;
            this.box(x0, py, 84, 36, { fill: C.accentDim, stroke: C.accent, sw: 1.6 });
            txt(this.svg, x0 + 8, py + 15, 'struct pid', 11, C.text);
            txt(this.svg, x0 + 8, py + 29, `nr ${d.tid}`, 11, C.soft);
            const sx = cx0 + last.slot * 6 + 2;
            this.arrow(`M${sx},${ly + 14} V${ly + 24} H${x0 + 85}`, { width: 1.1, color: C.accent });
            this.anchors.idr = [x0 + 40, py];
            this.hit(cx0, top - 68, 384, 210, 'thread_pid');
        }

        drawShared(d) {
            const s = d.shared;
            const n = d.threads_total;
            txt(this.svg, SHARED[2].x, WALL_Y - 8, n > 1 ? `shared · one of each for all ${group(n)} threads` : 'the objects the task points to', 11, C.muted);
            const ns = s.nsproxy || [];
            const own = ns.filter((x) => !x.host);
            const lines = {
                mm: s.mm ? [`${bytes(s.mm.vm_kib)} mapped`, `${bytes(s.mm.rss_kib)} in RAM`] : ['none: kthread', 'uses active_mm'],
                cred: [`uid ${s.cred.uid ?? '?'}`, `gid ${s.cred.gid ?? '?'}`, `${s.cred.caps ?? '?'} capabilities`],
                fs: ['root, cwd', `umask ${s.fs.umask ?? '?'}`],
                files: s.files ? [`${group(s.files.total)} open`, Object.entries(s.files.by).sort((a, b) => b[1] - a[1]).slice(0, 2).map(([k, v]) => `${k} ${v}`).join(' · ')] : ['count unknown'],
                nsproxy: !ns.length ? ['unknown'] : (own.length ? [`own ${own.map((x) => x.type).join(', ')}`, 'rest as PID 1'] : [`all ${ns.length} as PID 1`, 'no container']),
                signal: [`${group(s.signal.threads)} threads`, `queued ${s.signal.sigq ?? '?'}`],
                sighand: [`handlers ${s.sighand.caught ?? '?'}/64`, `${s.sighand.ignored ?? '?'} ignored`],
            };
            SHARED.forEach((b) => {
                const none = b.key === 'mm' && !s.mm;
                const frame = this.box(b.x, WALL_Y, WALL_W, WALL_H, { fill: C.panel, stroke: none ? C.faint : C.muted2, sw: 1 });
                if (none) frame.setAttribute('stroke-dasharray', '5 4');
                txt(this.svg, b.x + 8, WALL_Y + 17, b.title, 11, none ? C.muted : C.text);
                (lines[b.key] || []).forEach((ln, j) => txt(this.svg, b.x + 8, WALL_Y + 35 + j * 15, clip(ln, 14), 11, C.soft));
                this.hit(b.x, WALL_Y, WALL_W, WALL_H, b.key);
            });
        }

        drawPointers(d) {
            const L = BX;
            const R = BX + BW;
            // left: the ring, the family
            if (this.anchors.ring) {
                const [x, y] = this.anchors.ring;
                this.arrow(`M${L},${rowY(5)} C${L - 120},${rowY(5)} ${x + 80},${y} ${x + 9},${y}`, { color: C.accent });
            }
            if (this.anchors.family) {
                const [x, y] = this.anchors.family;
                el(this.svg, 'path', { d: `M${L},${rowY(8)} H${L - 8} V${rowY(10)} H${L}`, stroke: C.ink, 'stroke-width': 1.4, fill: 'none' });
                this.arrow(`M${L - 8},${rowY(9)} C${L - 70},${rowY(9)} ${x + 60},${y} ${x + 2},${y}`, { color: C.accent });
            }
            // right: the next thread behind, the wait entry, the run queue, the IDR
            if (this.anchors.thread) {
                const [x, y] = this.anchors.thread;
                this.arrow(`M${R},${rowY(13)} H${R + 6} V${y} H${x + 2}`, { color: C.accent });
            }
            if (this.anchors.wait) {
                const [x, y] = this.anchors.wait;
                this.arrow(`M${R},${rowY(1)} C${R + 30},${rowY(1)} ${x - 30},${y + 8} ${x - 1},${y + 8}`);
                this.arrow(`M${x},${y - 12} C${x - 30},${y - 12} ${R + 30},${rowY(0)} ${R + 2},${rowY(0)}`, { dashed: true });
            }
            if (this.anchors.rq) {
                const [x, y] = this.anchors.rq;
                this.arrow(`M${R},${rowY(4)} C${R + 30},${rowY(4)} ${x - 30},${y} ${x - 1},${y}`, { color: C.accent });
            }
            if (this.anchors.idr) {
                const [x, y] = this.anchors.idr;
                this.arrow(`M${R},${rowY(12)} C${R + 40},${rowY(12)} ${x},${y - 90} ${x},${y - 1}`, { color: C.accent });
            }
            // back: the shared objects on the far wall, each along its own lane
            SHARED.forEach((b) => {
                const from = b.lane < BX ? L : R;
                const y = rowY(b.row);
                if (b.key === 'mm' && !d.shared.mm) {
                    el(this.svg, 'path', { d: `M${from},${y} H${from - 16} M${from - 16},${y - 6} V${y + 6}`, stroke: C.ink, 'stroke-width': 1.6, fill: 'none' });
                    return;
                }
                this.arrow(`M${from},${y} H${b.lane} V${b.turn} H${b.x + WALL_W / 2} V${WALL_Y + WALL_H + 1}`);
            });
        }

        // a question of the access ring: what it asks, and what the kernel answered just now
        accessInfo(key) {
            const name = key.slice('access:'.length);
            const row = this.data && this.data.access && this.data.access.probes.find((p) => p[0] === name);
            const what = ACCESS_INFO[name];
            if (!row || !what) return null;
            const [, state, err] = row;
            const got = {
                open: 'The kernel answered.',
                masked: 'The kernel answered, with the guarded fields masked.',
                empty: 'Opened, and nothing in it.',
                denied: `Refused: ${err || 'denied'}.`,
                gone: 'The thread is gone.',
            }[state] || 'No answer here.';
            return [what[0].replace('<pid>', this.data.pid), `${what[1]} ${got}`];
        }

        showCard({ key, hint, x, y }) {
            const info = INFO[key] || (key.startsWith('access:') ? this.accessInfo(key) : null);
            if (!info) return;
            this.card.innerHTML = '';
            const title = document.createElement('div');
            title.style.cssText = `color:${CARD.accent};margin-bottom:4px;`;
            title.textContent = info[0];
            const body = document.createElement('div');
            body.textContent = info[1];
            this.card.append(title, body);
            if (hint) {
                const go = document.createElement('div');
                go.style.cssText = `color:${CARD.text};margin-top:6px;`;
                go.textContent = `click to follow: ${hint}`;
                this.card.append(go);
            }
            const m = this.svg.getScreenCTM();
            const box = this.layer.getBoundingClientRect();
            if (!m) return;
            const sx = m.a * x + m.e - box.left;
            const sy = m.d * y + m.f - box.top;
            this.card.style.display = 'block';
            const cw = this.card.offsetWidth;
            const ch = this.card.offsetHeight;
            this.card.style.left = `${Math.min(Math.max(12, sx - cw / 2), box.width - cw - 12)}px`;
            this.card.style.top = `${sy + 8 + ch < box.height ? sy + 8 : sy - 8 - ch - m.d * RH}px`;
        }
    }

    // a task to open from a pointer row; PID 0 (init_task) has no /proc entry to open
    function to(pid, tid, step) {
        return pid > 0 ? { pid, tid, step } : null;
    }

    const ROWS = [
        { name: '__state', value: (d, f) => `${f.state} · ${STATE[f.state] || ''}`, hot: (d, f) => f.state === 'R' },
        { name: 'stack', value: (d) => (d.stack_bytes ? `${d.stack_bytes / 1024} KiB, own` : 'own'), side: 'right' },
        { name: 'on_rq', value: (d, f) => (f.state === 'R' ? '1' : '0') },
        { name: 'prio', value: (d, f) => `${f.prio} · nice ${f.nice}` },
        { name: 'se', value: (d, f) => (f.vruntime_ms !== null && f.vruntime_ms !== undefined ? `vrt ${group(Math.round(f.vruntime_ms))} ms` : 'sched_entity'), side: 'right' },
        { name: 'tasks', value: () => 'next · prev', side: 'left', go: (d) => to(d.ring.members[(d.ring.index + 1) % d.ring.members.length][0], null, '->tasks.next') },
        { name: 'mm', value: (d) => (d.shared.mm ? 'mm_struct' : 'NULL'), side: 'left' },
        { name: 'pid · tgid', value: (d) => `${d.tid} · ${d.pid}` },
        { name: 'real_parent', value: (d) => clip(d.family.ancestors[0] ? d.family.ancestors[0].comm : '—', 15), side: 'left', go: (d) => to(d.family.ancestors[0] && d.family.ancestors[0].pid, null, '->real_parent') },
        { name: 'children', value: (d) => `${group(d.family.children_total)}`, side: 'left', info: 'real_parent', go: (d) => to(d.family.children[0] && d.family.children[0].pid, null, '->children.next') },
        { name: 'sibling', value: (d) => `of ${group(d.family.siblings_total)}`, side: 'left', info: 'real_parent', go: (d) => to(d.family.sibling_next && d.family.sibling_next.pid, null, '->sibling.next') },
        { name: 'group_leader', value: (d) => `${d.pid}`, go: (d) => (d.tid !== d.pid ? to(d.pid, d.pid, '->group_leader') : null) },
        { name: 'thread_pid', value: () => 'struct pid', side: 'right' },
        {
            name: 'thread_node', value: (d) => `${group(d.threads_total)} threads`, side: 'right',
            go: (d) => {
                const next = d.threads[d.threads.findIndex((t) => t.tid === d.tid) + 1];
                return next ? to(d.pid, next.tid, '->thread_node.next') : null;
            },
        },
        { name: 'utime · stime', value: (d, f) => `${secs(f.utime_s)} · ${secs(f.stime_s)}` },
        { name: 'nvcsw · nivcsw', value: (d, f) => `${group(f.nvcsw)} · ${group(f.nivcsw)}` },
        { name: 'start_time', value: (d, f) => ago(f.age_s) },
        { name: 'cred', value: () => 'cred', side: 'left' },
        { name: 'comm', value: (d, f) => `"${f.comm}"` },
        { name: 'fs', value: () => 'fs_struct', side: 'left' },
        { name: 'files', value: () => 'files_struct', side: 'right' },
        { name: 'nsproxy', value: () => 'nsproxy', side: 'right' },
        { name: 'signal', value: () => 'signal_struct', side: 'right' },
        { name: 'sighand', value: () => 'sighand_struct', side: 'right' },
        { name: 'blocked', value: (d, f) => `${f.blocked ?? '?'} of 64` },
        { name: 'pending', value: (d, f) => `${f.pending ?? 0}`, hot: (d, f) => f.pending > 0 },
    ];

    window.TaskStructMap = TaskStructMap;
}());
