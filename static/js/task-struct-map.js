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

    // the block: rows in task_struct's declaration order
    const BX = 600;
    const BW = 240;
    const BY = 112;
    const RY = 138;
    const RH = 20;
    const rowY = (i) => RY + i * RH + RH / 2;
    // lanes from pointer rows down to the shared objects, and the bus they turn along
    const BOX_Y = 728;
    const BOX_W = 185;
    const boxX = (i) => 30 + i * 197;
    const SHARED = [
        { key: 'mm', row: 6, lane: 566, bus: 698, title: 'mm_struct' },
        { key: 'cred', row: 17, lane: 574, bus: 706, title: 'cred' },
        { key: 'fs', row: 19, lane: 582, bus: 714, title: 'fs_struct' },
        { key: 'files', row: 20, lane: 864, bus: 714, title: 'files_struct' },
        { key: 'nsproxy', row: 21, lane: 872, bus: 706, title: 'nsproxy' },
        { key: 'signal', row: 22, lane: 880, bus: 698, title: 'signal_struct' },
        { key: 'sighand', row: 23, lane: 888, bus: 690, title: 'sighand_struct' },
    ];
    const STATE = { R: 'running', S: 'sleeping', D: 'disk sleep', I: 'idle', T: 'stopped', t: 'traced', Z: 'zombie' };

    const INFO = {
        __state: ['__state', 'TASK_RUNNING (R), TASK_INTERRUPTIBLE (S), TASK_UNINTERRUPTIBLE (D), TASK_IDLE (I), stopped (T), and EXIT_ZOMBIE (Z) once it has exited.'],
        stack: ['stack → the kernel stack', 'Every thread has its own kernel stack, separate from task_struct. System calls run on it, and the wait entry of a sleeping thread usually lives on it.'],
        on_rq: ['on_rq', '1 while the task is in a run queue (runnable), 0 while it sleeps.'],
        prio: ['prio', 'Fair tasks: 100 + 20 + nice, so 120 is nice 0. Real-time tasks have prio 0–99, lower is stronger.'],
        se: ['se → the run queue', 'se is the sched_entity embedded in task_struct. While runnable it is a node of its cgroup\'s red-black tree; the running one, cfs_rq->curr, is taken out of the tree while it runs. A sleeping task is in no tree.'],
        tasks: ['tasks → the list of every process', 'list_head tasks links every process into one circular doubly linked list headed by init_task (PID 0). New processes go to the tail, so the order is creation order. for_each_process() walks it. Only group leaders are on it, not threads.'],
        mm: ['mm → mm_struct', 'The address space: the VMA tree and the page tables. All threads of a process point to the same one. Kernel threads have mm = NULL and borrow the last one in active_mm.'],
        'pid · tgid': ['pid · tgid', 'pid is this thread\'s own number (the TID); tgid is the process\'s, the one getpid() returns.'],
        real_parent: ['real_parent, children, sibling', 'real_parent points to the process that forked it. children is the head of the list of its own children, linked through their sibling fields in fork order. When a parent exits, its children are handed to a subreaper or to PID 1.'],
        group_leader: ['group_leader', 'Points to the first thread of the process, the one whose pid equals tgid.'],
        thread_pid: ['thread_pid → struct pid', 'The pid namespace keeps struct pid in an IDR: a radix tree (xarray) with 64 slots per node, 6 bits of the number per level. kill(1234) and /proc/1234 walk it from the root. struct pid points back to the task.'],
        thread_node: ['thread_node → the thread group', 'Links every thread of the process into one list whose head, thread_head, lives in the shared signal_struct. Every thread is a full task_struct of its own.'],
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
        constructor(container) {
            this.container = container;
            this.data = null;
            this.pid = null;
            this.tid = null;
            this.timer = null;
            this.visible = false;
            this.hover = null;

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

        open(pid, tid = null) {
            this.pid = pid;
            this.tid = tid;
            this.poll();
        }

        poll() {
            const q = new URLSearchParams();
            if (this.pid) q.set('pid', this.pid);
            if (this.tid) q.set('tid', this.tid);
            return fetch(`/api/task-struct?${q}`, { cache: 'no-store' })
                .then((res) => {
                    if (res.status === 404 || res.status === 403) {
                        this.pid = null;
                        this.tid = null;
                        return null;
                    }
                    return res.ok ? res.json() : null;
                })
                .then((data) => {
                    if (!data || !this.visible) return;
                    this.data = data;
                    this.pid = data.pid;
                    this.tid = data.tid;
                    this.render();
                })
                .catch(() => {});
        }

        // ---- drawing helpers -------------------------------------------------------------

        defs() {
            const defs = el(this.svg, 'defs');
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

        hit(x, y, w, h, key, onClick) {
            const r = el(this.svg, 'rect', { x, y, width: w, height: h, fill: 'transparent', style: `cursor:${onClick ? 'pointer' : 'default'}` });
            r.addEventListener('mouseenter', () => { this.hover = { key, x: x + w / 2, y: y + h }; this.showCard(this.hover); });
            r.addEventListener('mouseleave', () => { this.hover = null; this.card.style.display = 'none'; });
            if (onClick) r.addEventListener('click', onClick);
        }

        title(x, y, text, sub) {
            txt(this.svg, x, y, text, 12, C.soft);
            if (sub) txt(this.svg, x, y + 15, sub, 11, C.muted);
        }

        // ---- the scene ------------------------------------------------------------------

        render() {
            const d = this.data;
            const svg = this.svg;
            while (svg.firstChild) svg.removeChild(svg.firstChild);
            this.defs();
            this.anchors = {};

            // left-aligned over the block: the mode buttons end near 500 screen px at any width
            txt(svg, BX, 40, `task_struct · ${d.comm} · PID ${d.pid}`, 24, C.soft);
            txt(svg, BX, 62, 'one task_struct per thread, linked into many kernel structures at once · arrows are pointers', 11, C.muted);
            this.drawPicker(d);

            this.drawRing(d);
            this.drawFamily(d);
            this.drawThreads(d);
            this.drawWait(d);
            this.drawRunQueue(d);
            this.drawIdr(d);
            this.drawShared(d);
            this.drawBlock(d);
            this.drawPointers(d);
            if (this.hover) this.showCard(this.hover);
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

        drawBlock(d) {
            const f = d.fields;
            const n = d.threads_total;
            // the other threads' task_structs, stacked behind this one
            for (let k = Math.min(3, n - 1); k >= 1; k -= 1) {
                this.box(BX + 4 * k, BY - 4 * k, BW, RY - BY + ROWS.length * RH, { fill: C.panel, stroke: C.faint, sw: 1 });
            }
            this.box(BX, BY, BW, RY - BY + ROWS.length * RH, { fill: C.well, stroke: C.ink, sw: 1.6 });
            el(this.svg, 'rect', { x: BX, y: BY, width: BW, height: RY - BY, rx: 4, fill: C.ink });
            txt(this.svg, BX + 10, BY + 17, 'struct task_struct', 12, CARD.text);
            const size = d.slab && d.slab.object_size ? `${group(d.slab.object_size)} B` : '';
            txt(this.svg, BX + BW - 10, BY + 17, size, 11, CARD.muted, 'end');

            ROWS.forEach((row, i) => {
                const y = rowY(i);
                if (i % 2 === 1) el(this.svg, 'rect', { x: BX + 1, y: y - RH / 2, width: BW - 2, height: RH, fill: C.panel });
                const ptr = !!row.side;
                txt(this.svg, BX + 10, y + 4, row.name, 12, ptr ? C.text : C.soft);
                const v = row.value(d, f);
                const hot = row.hot && row.hot(d, f);
                txt(this.svg, BX + BW - 10, y + 4, clip(v, 17), 11, hot ? C.accent : C.soft, 'end');
                if (ptr) {
                    const x = row.side === 'left' ? BX : BX + BW;
                    el(this.svg, 'circle', { cx: x, cy: y, r: 3.2, fill: C.ink });
                }
                this.hit(BX, y - RH / 2, BW, RH, row.info || row.name);
            });
            const top = BY + (RY - BY) + ROWS.length * RH;
            const caption = n > 1 ? `this is 1 of ${group(n)}: one per thread` : 'some of its fields, in declaration order';
            txt(this.svg, BX + BW / 2, top + 16, caption, 11, C.muted, 'middle');
        }

        drawRing(d) {
            const cx = 300;
            const cy = 246;
            const r = 86;
            const members = d.ring.members;
            const n = members.length;
            const at = d.ring.index;
            const pos = (i) => {
                const a = -Math.PI / 2 + (i / n) * Math.PI * 2;
                return [cx + r * Math.cos(a), cy + r * Math.sin(a)];
            };
            this.title(30, 132, 'tasks · every process, one ring', 'list_head, circular, in creation order');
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
            const lines = [
                `${group(n)} entries`,
                `${group(members.filter((m) => m[2]).length)} kernel threads`,
                '',
                `prev: ${clip(prev[1], 15)}`,
                `next: ${clip(next[1], 15)}`,
                `this: entry ${group(at)}`,
            ];
            lines.forEach((s, i) => txt(this.svg, 30, 176 + i * 16, s, 11, i >= 3 ? C.soft : C.muted));
            el(this.svg, 'circle', { cx: 36, cy: 280, r: 2, fill: C.ink });
            txt(this.svg, 44, 284, 'process', 11, C.muted);
            el(this.svg, 'circle', { cx: 36, cy: 298, r: 2, fill: C.faint });
            txt(this.svg, 44, 302, 'kernel thread', 11, C.muted);
            this.hit(cx - r, cy - r, r * 2, r * 2, 'tasks');
        }

        drawFamily(d) {
            const fam = d.family;
            const parent = fam.ancestors[0];
            const cx = 300;
            this.title(30, 348, 'family · real_parent, children, sibling');
            const node = (x, y, w, label, { hot = false, empty = false } = {}) => {
                this.box(x - w / 2, y - 12, w, 24, {
                    fill: hot ? C.accentDim : C.well, stroke: empty ? C.faint : (hot ? C.accent : C.ink), sw: hot ? 1.8 : 1.2,
                });
                txt(this.svg, x, y + 4, label, 11, empty ? C.muted : C.text, 'middle');
            };
            const up = fam.ancestors.slice(1, 3).map((a) => clip(a.comm, 10)).reverse();
            if (up.length) txt(this.svg, cx - 66, 384, `${up.join(' › ')} ›`, 11, C.muted, 'end');
            node(cx, 380, 120, parent ? clip(`${parent.comm} · ${parent.pid}`, 17) : '—');
            node(cx, 428, 120, clip(`${d.comm} · ${d.pid}`, 17), { hot: true });
            this.anchors.family = [cx + 60, 428];
            node(cx - 150, 428, 104, fam.sibling_prev ? clip(fam.sibling_prev.comm, 14) : 'list head', { empty: !fam.sibling_prev });
            node(cx + 150, 428, 104, fam.sibling_next ? clip(fam.sibling_next.comm, 14) : 'list head', { empty: !fam.sibling_next });
            const child = fam.children[0];
            node(cx, 476, 120, child ? clip(`${child.comm} · ${child.pid}`, 17) : 'empty list', { empty: !child });
            this.arrow(`M${cx},416 V392`);
            txt(this.svg, cx + 6, 406, 'real_parent', 11, C.muted);
            this.arrow(`M${cx},440 V464`);
            txt(this.svg, cx + 6, 455, 'children', 11, C.muted);
            this.arrow(`M${cx - 60},428 H${cx - 98}`);
            this.arrow(`M${cx + 60},428 H${cx + 98}`);
            txt(this.svg, cx - 79, 410, 'sibling', 11, C.muted, 'middle');
            if (fam.children_total > 1) txt(this.svg, cx + 66, 480, `+${fam.children_total - 1} more`, 11, C.muted);
            if (parent) txt(this.svg, cx + 66, 384, `${group(fam.siblings_total)} children`, 11, C.muted);
            this.hit(cx - 210, 366, 420, 124, 'real_parent');
        }

        drawThreads(d) {
            const threads = d.threads;
            const before = d.threads_from || 0;
            const after = d.threads_total - before - threads.length;
            const shown = d.threads_total > threads.length ? ` · ${threads.length} shown` : '';
            this.title(30, 508, `thread group · ${group(d.threads_total)} thread${d.threads_total === 1 ? '' : 's'}`, `thread_node list, its head in signal_struct${shown}`);
            const hx = 30;
            const hy = 552;
            this.box(hx, hy, 84, 36, { fill: C.panel });
            txt(this.svg, hx + 42, hy + 15, 'signal->', 11, C.soft, 'middle');
            txt(this.svg, hx + 42, hy + 29, 'thread_head', 11, C.soft, 'middle');
            if (before) txt(this.svg, hx, hy + 54, `+${group(before)} before`, 11, C.muted);
            const pos = (i) => [128 + (i % 4) * 104, 552 + Math.floor(i / 4) * 44];
            const pts = [[hx + 84, hy + 18], ...threads.map((_, i) => { const [x, y] = pos(i); return [x, y + 18]; })];
            for (let i = 0; i < pts.length - 1; i += 1) {
                const [x1, y1] = pts[i];
                const [x2, y2] = pts[i + 1];
                const from = i === 0 ? x1 : x1 + 96;
                if (y1 === y2) this.arrow(`M${from},${y1} H${x2}`, { width: 1.2, dashed: i === 0 && before > 0 });
                else this.arrow(`M${from},${y1} H${from + 8} V${y1 + 22} H${x2 - 8} V${y2} H${x2}`, { width: 1.2 });
            }
            if (after > 0) {
                const [x, y] = pos(threads.length - 1);
                txt(this.svg, x + 48, y + 52, `+${group(after)} after`, 11, C.muted, 'middle');
            }
            threads.forEach((t, i) => {
                const [x, y] = pos(i);
                const on = t.tid === d.tid;
                this.box(x, y, 96, 36, { fill: on ? C.accentDim : C.well, stroke: on ? C.accent : C.ink, sw: on ? 1.8 : 1.1 });
                txt(this.svg, x + 6, y + 15, `${t.tid} · ${t.state}`, 11, C.text);
                txt(this.svg, x + 6, y + 29, clip(t.state === 'R' ? 'running' : (t.wait || STATE[t.state] || ''), 13), 11, C.muted);
                if (on) this.anchors.thread = [x + 48, y];
                this.hit(x, y, 96, 36, 'thread_node', () => this.open(d.pid, t.tid));
            });
        }

        drawWait(d) {
            const w = d.wait || {};
            const x0 = 900;
            this.title(x0, 132, 'wait queue', w.waiting ? `asleep in ${w.call} · ${w.wchan || ''}` : '');
            if (!w.available) {
                txt(this.svg, x0, 180, 'no tasks collector here: waits unknown', 11, C.muted);
                return;
            }
            if (!w.waiting) {
                txt(this.svg, x0, 180, d.fields.state === 'R' ? 'runnable: on no wait queue' : 'not in a system call the collector saw', 11, C.muted);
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
            this.box(1150, 150, 254, 34, { fill: C.panel });
            txt(this.svg, 1160, 164, 'wait_queue_head', 11, C.muted);
            txt(this.svg, 1160, 178, clip(object, 34), 11, C.text);
            const waiters = (w.waiters.includes(d.tid) ? [d.tid, ...w.waiters.filter((t) => t !== d.tid)] : w.waiters).slice(0, 3);
            let x = x0;
            waiters.forEach((tid, i) => {
                const on = tid === d.tid;
                this.box(x, 206, 112, 36, { fill: on ? C.accentDim : C.well, stroke: on ? C.accent : C.ink, sw: on ? 1.8 : 1.1 });
                txt(this.svg, x + 6, 221, 'wait_queue_entry', 11, C.soft);
                txt(this.svg, x + 6, 235, `tid ${tid}`, 11, C.text);
                if (on) this.anchors.wait = [x, 224];
                if (i > 0) this.arrow(`M${x - 18},224 H${x}`, { width: 1.2 });
                x += 130;
            });
            this.arrow(`M1150,167 C1100,167 ${x0 + 56},176 ${x0 + 56},206`, { width: 1.2 });
            if (w.waiters.length > waiters.length) txt(this.svg, x, 228, `+${w.waiters.length - waiters.length}`, 11, C.muted);
            this.hit(x0, 120, 504, 130, 'wait');
        }

        drawRunQueue(d) {
            const q = d.runqueue || {};
            const x0 = 900;
            const unit = q.cgroup ? clip(q.cgroup.split('/').filter(Boolean).pop() || '/', 30) : '';
            this.title(x0, 288, 'run queue', q.available && q.seen ? `${q.policy} · cfs_rq of ${unit} · rb-tree by ${q.key}` : '');
            if (!q.available || !q.seen) {
                txt(this.svg, x0, 324, q.available ? 'not in the scheduler snapshot' : 'no scheduler collector here', 11, C.muted);
                return;
            }
            const queued = q.state === 'R' && !q.current;
            this.box(x0, 318, 112, 36, { fill: q.state === 'R' ? C.accentDim : C.well, stroke: q.state === 'R' ? C.accent : C.ink, sw: 1.4 });
            txt(this.svg, x0 + 8, 333, 'se.run_node', 11, C.text);
            txt(this.svg, x0 + 8, 347, q.current ? 'running: curr' : (queued ? 'queued: in tree' : 'asleep: no node'), 11, C.soft);
            this.anchors.rq = [x0, 336];

            const nodes = q.queued.slice(0, 7);
            const place = [];
            const build = (lo, hi, depth, xl, xr) => {
                if (lo > hi) return null;
                const mid = Math.floor((lo + hi) / 2);
                const x = (xl + xr) / 2;
                const me = { row: nodes[mid], x, y: 336 + depth * 36, kids: [] };
                place.push(me);
                const l = build(lo, mid - 1, depth + 1, xl, x);
                const r = build(mid + 1, hi, depth + 1, x, xr);
                [l, r].forEach((k) => { if (k) me.kids.push(k); });
                return me;
            };
            const root = build(0, nodes.length - 1, 0, 1094, 1294);
            txt(this.svg, 1070, 340, 'rb_root', 11, C.muted, 'end');
            if (!root) {
                txt(this.svg, 1078, 340, '→ NULL: none of its cgroup queued', 11, C.soft);
            } else {
                this.arrow(`M1074,336 H${root.x - 11}`, { width: 1.1 });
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
            this.box(1310, 324, 94, 24, { fill: q.current ? C.accentDim : C.panel, stroke: q.current ? C.accent : C.faint });
            txt(this.svg, 1357, 340, 'curr', 11, C.soft, 'middle');
            const curr = q.current ? 'this thread' : (q.curr ? clip(q.curr.comm, 12) : '');
            txt(this.svg, 1357, 364, curr, 11, C.muted, 'middle');
            this.hit(x0, 276, 504, 156, 'se');
        }

        drawIdr(d) {
            const path = d.pid_tree.path;
            const x0 = 900;
            const cx0 = 1020;
            this.title(cx0, 444, 'PID lookup · the pid namespace\'s IDR', 'a radix tree: 64 slots a node, 6 bits of the PID a level');
            const top = 498;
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
            this.box(x0, py, 104, 36, { fill: C.accentDim, stroke: C.accent, sw: 1.6 });
            txt(this.svg, x0 + 8, py + 15, 'struct pid', 11, C.text);
            txt(this.svg, x0 + 8, py + 29, `nr ${d.tid}`, 11, C.soft);
            const sx = cx0 + last.slot * 6 + 2;
            this.arrow(`M${sx},${ly + 14} V${ly + 24} H${x0 + 105}`, { width: 1.1, color: C.accent });
            this.anchors.idr = [x0 + 40, py];
            this.hit(cx0, 430, 384, 210, 'thread_pid');
        }

        drawShared(d) {
            const s = d.shared;
            const n = d.threads_total;
            txt(this.svg, 30, BOX_Y + 104, n > 1
                ? `shared: the same objects for all ${n} threads · every thread's task_struct points here`
                : 'separate objects the task points to', 11, C.muted);
            const ns = s.nsproxy || [];
            const own = ns.filter((x) => !x.host);
            const lines = {
                mm: s.mm ? [`${bytes(s.mm.vm_kib)} mapped`, `${bytes(s.mm.rss_kib)} in RAM`] : ['none: a kernel thread', 'borrows active_mm'],
                cred: [`uid ${s.cred.uid ?? '?'}`, `gid ${s.cred.gid ?? '?'}`, `${s.cred.caps ?? '?'} capabilities`],
                fs: ['root, cwd', `umask ${s.fs.umask ?? '?'}`],
                files: s.files ? [`${group(s.files.total)} open`, clip(Object.entries(s.files.by).sort((a, b) => b[1] - a[1]).slice(0, 2).map(([k, v]) => `${k} ${v}`).join(' · '), 26)] : ['count unknown'],
                nsproxy: !ns.length ? ['unknown'] : (own.length ? [`own ${own.map((x) => x.type).join(', ')}`, `rest as PID 1`] : [`all ${ns.length} as PID 1`, 'not in a container']),
                signal: [`${group(s.signal.threads)} threads`, `queued ${s.signal.sigq ?? '?'}`],
                sighand: [`${s.sighand.caught ?? '?'} handlers of 64`, `${s.sighand.ignored ?? '?'} ignored`],
            };
            SHARED.forEach((b, i) => {
                const x = boxX(i);
                const none = b.key === 'mm' && !s.mm;
                const frame = this.box(x, BOX_Y, BOX_W, 84, { fill: none ? C.panel : C.well, stroke: none ? C.faint : C.ink });
                if (none) frame.setAttribute('stroke-dasharray', '5 4');
                txt(this.svg, x + 10, BOX_Y + 18, b.title, 12, none ? C.muted : C.text);
                (lines[b.key] || []).forEach((ln, j) => txt(this.svg, x + 10, BOX_Y + 38 + j * 16, ln, 11, C.soft));
                this.hit(x, BOX_Y, BOX_W, 84, b.key);
            });
        }

        drawPointers(d) {
            const L = BX;
            const R = BX + BW;
            // left: the ring, the family, the thread group
            if (this.anchors.ring) {
                const [x, y] = this.anchors.ring;
                this.arrow(`M${L},${rowY(5)} C${L - 120},${rowY(5)} ${x + 80},${y} ${x + 9},${y}`, { color: C.accent });
            }
            if (this.anchors.family) {
                const [x, y] = this.anchors.family;
                el(this.svg, 'path', { d: `M${L},${rowY(8)} H${L - 8} V${rowY(10)} H${L}`, stroke: C.ink, 'stroke-width': 1.4, fill: 'none' });
                this.arrow(`M${L - 8},${rowY(9)} C${L - 70},${rowY(9)} ${x + 60},${y} ${x + 2},${y}`, { color: C.accent });
            }
            if (this.anchors.thread) {
                const [x, y] = this.anchors.thread;
                this.arrow(`M${L},${rowY(13)} H${L - 10} V${y - 12} H${x} V${y - 2}`, { color: C.accent });
            }
            // right: the wait entry, the run queue, the IDR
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
            // down: the shared objects, each along its own lane
            SHARED.forEach((b, i) => {
                const left = b.lane < BX;
                const from = left ? L : R;
                const y = rowY(b.row);
                if (b.key === 'mm' && !d.shared.mm) {
                    el(this.svg, 'path', { d: `M${from},${y} H${from - 16} M${from - 16},${y - 6} V${y + 6}`, stroke: C.ink, 'stroke-width': 1.6, fill: 'none' });
                    return;
                }
                const bx = boxX(i) + BOX_W / 2;
                this.arrow(`M${from},${y} H${b.lane} V${b.bus} H${bx} V${BOX_Y - 1}`);
            });
        }

        showCard({ key, x, y }) {
            const info = INFO[key];
            if (!info) return;
            this.card.innerHTML = '';
            const title = document.createElement('div');
            title.style.cssText = `color:${CARD.accent};margin-bottom:4px;`;
            title.textContent = info[0];
            const body = document.createElement('div');
            body.textContent = info[1];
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
            this.card.style.top = `${sy + 8 + ch < box.height ? sy + 8 : sy - 8 - ch - m.d * RH}px`;
        }
    }

    const ROWS = [
        { name: '__state', value: (d, f) => `${f.state} · ${STATE[f.state] || ''}`, hot: (d, f) => f.state === 'R' },
        { name: 'stack', value: (d) => (d.stack_bytes ? `${d.stack_bytes / 1024} KiB, own` : 'own'), side: 'right' },
        { name: 'on_rq', value: (d, f) => (f.state === 'R' ? '1' : '0') },
        { name: 'prio', value: (d, f) => `${f.prio} · nice ${f.nice}` },
        { name: 'se', value: (d, f) => (f.vruntime_ms !== null && f.vruntime_ms !== undefined ? `vrt ${group(Math.round(f.vruntime_ms))} ms` : 'sched_entity'), side: 'right' },
        { name: 'tasks', value: () => 'next · prev', side: 'left' },
        { name: 'mm', value: (d) => (d.shared.mm ? 'mm_struct' : 'NULL'), side: 'left' },
        { name: 'pid · tgid', value: (d) => `${d.tid} · ${d.pid}` },
        { name: 'real_parent', value: (d) => clip(d.family.ancestors[0] ? d.family.ancestors[0].comm : '—', 15), side: 'left' },
        { name: 'children', value: (d) => `${group(d.family.children_total)}`, side: 'left', info: 'real_parent' },
        { name: 'sibling', value: (d) => `of ${group(d.family.siblings_total)}`, side: 'left', info: 'real_parent' },
        { name: 'group_leader', value: (d) => `${d.pid}` },
        { name: 'thread_pid', value: () => 'struct pid', side: 'right' },
        { name: 'thread_node', value: (d) => `${group(d.threads_total)} threads`, side: 'left' },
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
