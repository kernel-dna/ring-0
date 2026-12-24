// Process Metro: the life of a process as a metro line, every station with what this server
// shows at it now (/api/process-metro). Drawn in SVG over a fixed 1440×900 plan.

(function () {
    const NS = 'http://www.w3.org/2000/svg';
    const W = 1440;
    const H = 900;
    // the mode buttons end near 500 screen px at any width; the title starts right of them
    const TITLE_X = 560;
    const Y = 392;
    const X = { fork: 140, exec: 340, run: 630, exit: 965, zombie: 1150, reaped: 1325, orphan: 800 };
    const LOOP_R = 132;
    const POLL_MS = 2000;
    const FORK_WINDOW_S = 60;
    const C = {
        page: '#e6e6e6', well: '#fafaf5', line: '#c4c4bc', faint: '#a3a39d', muted2: '#888882',
        muted: '#6e6e6a', soft: '#4a4a46', text: '#222222', ink: '#333333',
        accent: '#c47d1a', alarm: '#c0452c',
    };
    const CARD = { paper: '#333333', text: '#f4f4ec', muted: '#b8b8b2', accent: '#e2a33e' };
    const FONT = "'Share Tech Mono', monospace";
    const SIGNALS = { 1: 'HUP', 2: 'INT', 3: 'QUIT', 6: 'ABRT', 9: 'KILL', 11: 'SEGV', 13: 'PIPE', 14: 'ALRM', 15: 'TERM' };

    // the loop's stations, by their angle from the bottom (the run station), clockwise
    const LOOP = [
        { key: 'futex', at: 50 }, { key: 'poll', at: 80 }, { key: 'epoll', at: 110 }, { key: 'timer', at: 140 },
        { key: 'read', at: 180 }, { key: 'child', at: 220 }, { key: 'signal', at: 250 },
        { key: 'D', at: 280 }, { key: 'I', at: 310 },
    ];

    const INFO = {
        fork: ['fork() · kernel_clone()', 'copy_process() makes a new task_struct with a new PID. Memory is shared copy-on-write: a page is copied only when one side writes to it. Threads are made by the same call with CLONE_VM | CLONE_THREAD, so the counter counts them too.'],
        exec: ['execve() · load_elf_binary()', 'The old memory map is dropped and the new program is mapped in. The PID, the parent and the open files (except close-on-exec) stay. A vfork() parent sleeps until its child calls exec or exits.'],
        run: ['run · the run queue', 'R counts the task on each CPU and the ones queued for it. The scheduler picks the next one: EEVDF on kernels from 6.6, CFS before.'],
        sleep: ['sleep · schedule() and wake_up()', 'A task that must wait leaves the run queue and sleeps on a wait queue that belongs to what it waits for: a futex word, a socket, a timer. wake_up() puts it back in the run queue. Most tasks spend most of their life here.'],
        D: ['D · TASK_UNINTERRUPTIBLE', 'No signal is delivered until the wait ends: disk I/O, some kernel locks. Not even SIGKILL. These tasks count in the load average.'],
        I: ['I · TASK_IDLE', 'Kernel worker threads with nothing to do. They sleep like D but do not count in the load average.'],
        exit: ['exit() · do_exit()', 'Memory, files and the rest are released. The task keeps its PID and exit code, and the parent gets SIGCHLD.'],
        zombie: ['zombie · EXIT_ZOMBIE', 'Nothing is left but the task_struct with the exit code. It stays until the parent calls wait(). Many zombies mean a parent that never waits.'],
        reaped: ['reaped · wait4() → release_task()', 'The parent reads the exit code, the task_struct is freed and the PID can be used again. PIDs count up to pid_max and then wrap.'],
        orphan: ['orphan · find_new_reaper()', 'If a parent exits first, its children are given to the nearest subreaper or to PID 1, which will wait() for them.'],
    };

    function el(parent, tag, attrs = {}, text) {
        const node = document.createElementNS(NS, tag);
        Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, v));
        if (text !== undefined) node.textContent = text;
        parent.appendChild(node);
        return node;
    }

    function txt(parent, x, y, text, size = 11, fill = C.text, anchor = 'middle', weight = 'normal') {
        return el(parent, 'text', {
            x, y, 'font-size': size, fill, 'text-anchor': anchor, 'font-family': FONT,
            'font-weight': weight,
        }, text);
    }

    function group(n) {
        return n === null || n === undefined ? '—' : Number(n).toLocaleString('en-US').replace(/,/g, ' ');
    }

    function lived(s) {
        if (s === null || s === undefined) return '';
        if (s < 1) return `${Math.max(1, Math.round(s * 1000))} ms`;
        if (s < 60) return `${s.toFixed(1)} s`;
        if (s < 3600) return `${Math.round(s / 60)} min`;
        if (s < 86400) return `${(s / 3600).toFixed(1)} h`;
        return `${Math.round(s / 86400)} d`;
    }

    function clock(t) {
        const d = new Date(t * 1000);
        return [d.getHours(), d.getMinutes(), d.getSeconds()].map((v) => String(v).padStart(2, '0')).join(':');
    }

    function sig(n) {
        return SIGNALS[n] ? `SIG${SIGNALS[n]}` : `signal ${n}`;
    }

    function ending(end) {
        if (!end || end.unseen) return ['end not seen', C.muted];
        if ('signal' in end) return [`${sig(end.signal)}${end.by ? ` from ${end.by}` : ''}`, C.alarm];
        if ('on' in end) return [`${sig(end.on).replace('SIG', '')}${end.by ? ` from ${end.by}` : ''} → exit ${end.code}`, C.soft];
        return [`exit ${end.code}`, end.code === 0 ? C.soft : C.alarm];
    }

    function clip(s, n) {
        s = String(s || '');
        return s.length > n ? `${s.slice(0, n - 1)}…` : s;
    }

    class ProcessMetro {
        constructor(container) {
            this.container = container;
            this.data = null;
            this.forkSamples = [];
            this.timer = null;
            this.hover = null;
            this.visible = false;

            this.layer = document.createElement('div');
            this.layer.style.cssText = `position:absolute;inset:0;background:${C.page};display:none;font-family:${FONT};`;
            this.svg = document.createElementNS(NS, 'svg');
            this.svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
            this.svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
            this.svg.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;';
            this.layer.appendChild(this.svg);
            this.card = document.createElement('div');
            this.card.style.cssText = `position:absolute;display:none;max-width:330px;padding:10px 12px;border-radius:8px;
                background:${CARD.paper};color:${CARD.text};font-size:12px;line-height:1.45;pointer-events:none;
                box-shadow:0 12px 40px rgba(0,0,0,0.16);z-index:3;`;
            this.layer.appendChild(this.card);
            container.appendChild(this.layer);
            this.render();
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

        poll() {
            return fetch('/api/process-metro', { cache: 'no-store' })
                .then((res) => (res.ok ? res.json() : null))
                .then((data) => {
                    if (!data || !this.visible) return;
                    this.data = data;
                    this.forkSamples.push([data.now, data.forks]);
                    while (this.forkSamples.length > 2 && data.now - this.forkSamples[0][0] > FORK_WINDOW_S) {
                        this.forkSamples.shift();
                    }
                    this.render();
                })
                .catch(() => {});
        }

        forkRate() {
            const s = this.forkSamples;
            if (s.length < 2) return null;
            const dt = s[s.length - 1][0] - s[0][0];
            if (dt < 4) return null;
            return Math.max(0, (s[s.length - 1][1] - s[0][1]) / dt);
        }

        render() {
            const d = this.data || {};
            const svg = this.svg;
            while (svg.firstChild) svg.removeChild(svg.firstChild);

            txt(svg, TITLE_X, 44, 'PROCESS LIFE · FROM fork() TO wait()', 24, C.soft, 'start');
            txt(svg, TITLE_X, 70, 'live from this server: /proc, the kernel-ai sensors and the life journal · hover a station', 11, C.muted, 'start');

            this.drawLines();
            this.drawLoop(d);
            this.drawStations(d);
            this.drawJourneys(d);
            if (this.hover) this.showCard(this.hover);
        }

        drawLines() {
            const svg = this.svg;
            el(svg, 'path', { d: `M${X.fork},${Y} H${X.exit}`, stroke: C.ink, 'stroke-width': 8, fill: 'none', 'stroke-linecap': 'round' });
            el(svg, 'path', { d: `M${X.exit},${Y} H${X.reaped}`, stroke: C.faint, 'stroke-width': 8, fill: 'none', 'stroke-linecap': 'round' });
            el(svg, 'path', {
                d: `M${X.orphan - 40},${Y} C${X.orphan},${Y} ${X.orphan},${Y + 40} ${X.orphan},${Y + 90} V${Y + 176}`,
                stroke: C.ink, 'stroke-width': 4, fill: 'none', 'stroke-dasharray': '10 7',
            });
        }

        loopPoint(deg, r = LOOP_R) {
            const a = (deg * Math.PI) / 180;
            return [X.run - r * Math.sin(a), Y - LOOP_R + r * Math.cos(a)];
        }

        drawLoop(d) {
            const svg = this.svg;
            const cx = X.run;
            const cy = Y - LOOP_R;
            el(svg, 'circle', { cx, cy, r: LOOP_R, stroke: C.accent, 'stroke-width': 8, fill: 'none' });
            // the way round, clockwise: up the left into sleep, down the right on a wakeup
            [24, 336].forEach((deg) => {
                const [x, y] = this.loopPoint(deg);
                const a = (deg * Math.PI) / 180;
                const rot = (Math.atan2(-Math.sin(a), -Math.cos(a)) * 180) / Math.PI;
                el(svg, 'path', {
                    d: 'M-5,-5 L2,0 L-5,5', stroke: C.well, 'stroke-width': 2.5, fill: 'none',
                    transform: `translate(${x},${y}) rotate(${rot})`,
                    'stroke-linecap': 'round', 'stroke-linejoin': 'round',
                });
            });

            const states = d.states || {};
            const asleep = (states.S || 0) + (states.D || 0) + (states.I || 0);
            const tasks = Object.values(states).reduce((a, b) => a + b, 0);
            txt(svg, cx, cy - 34, 'sleep', 13, C.soft);
            txt(svg, cx, cy - 6, d.states ? `S ${group(states.S || 0)}` : '…', 26, C.text);
            const share = (asleep / Math.max(1, tasks)) * 100;
            txt(svg, cx, cy + 14, d.states ? `${share > 99 ? share.toFixed(1) : Math.round(share)}% of ${group(tasks)} tasks` : '', 11, C.muted);
            const wk = d.wakeups || {};
            if (wk.available) {
                const by = wk.by || {};
                const all = (by.task || 0) + (by.softirq || 0) + (by.hardirq || 0);
                const hw = all ? Math.round(((by.hardirq || 0) / all) * 100) : 0;
                txt(svg, cx, cy + 44, `woken ${group(wk.per_s)}/s`, 12, C.soft);
                txt(svg, cx, cy + 60, `${hw}% by interrupts`, 11, C.muted);
            }
            txt(svg, cx - 10, Y - 44, 'schedule()', 11, C.muted, 'end');
            txt(svg, cx + 10, Y - 44, 'wake_up()', 11, C.muted, 'start');
            this.hit(cx, cy, 70, 'sleep');

            const kinds = {};
            ((d.waits || {}).kinds || []).forEach((k) => { kinds[k.kind] = k; });
            const names = {
                D: ['D', 'disk, kernel locks'],
                I: ['I', 'idle kernel workers'],
            };
            LOOP.forEach(({ key, at }) => {
                const [x, y] = this.loopPoint(at);
                let label;
                let means;
                let count;
                let alarm = false;
                if (names[key]) {
                    [label, means] = names[key];
                    count = d.states ? (states[key] || 0) : null;
                    alarm = key === 'D' && count > 0;
                } else {
                    label = key;
                    means = kinds[key] ? kinds[key].means : '';
                    count = kinds[key] ? kinds[key].count : null;
                }
                el(svg, 'circle', { cx: x, cy: y, r: 7, fill: alarm ? C.alarm : C.well, stroke: C.accent, 'stroke-width': 3 });
                const side = x < cx - 10 ? -1 : (x > cx + 10 ? 1 : 0);
                const lx = x + side * 16;
                const anchor = side < 0 ? 'end' : (side > 0 ? 'start' : 'middle');
                const ly = side === 0 ? y - 30 : y - 2;
                const line = el(svg, 'text', { x: lx, y: ly, 'font-size': 13, 'text-anchor': anchor, 'font-family': FONT, fill: C.text });
                el(line, 'tspan', {}, `${label} `);
                el(line, 'tspan', { fill: alarm ? C.alarm : C.accent }, count === null ? '·' : group(count));
                txt(svg, lx, ly + 15, means, 11, C.muted, anchor);
                if (key === 'D' || key === 'I') this.hit(x, y, 16, key);
                else this.hit(x, y, 16, 'sleep');
            });
            if (d.waits && d.waits.available === false) {
                txt(svg, cx + LOOP_R + 30, cy - LOOP_R + 10, 'no tasks collector: waits unknown', 11, C.muted, 'start');
            }
        }

        station(x, key, big = false) {
            if (big) {
                el(this.svg, 'rect', { x: x - 22, y: Y - 13, width: 44, height: 26, rx: 13, fill: C.well, stroke: C.ink, 'stroke-width': 4 });
            } else {
                const ghost = key === 'zombie' || key === 'reaped';
                const z = key === 'zombie' && ((this.data || {}).states || {}).Z > 0;
                el(this.svg, 'circle', { cx: x, cy: Y, r: 10, fill: z ? C.alarm : C.well, stroke: ghost ? C.muted2 : C.ink, 'stroke-width': 4 });
            }
            this.hit(x, Y, 24, key);
        }

        block(x, y, name, big, caption, lines, bigColor = C.text) {
            txt(this.svg, x, y, name, 14, C.text);
            txt(this.svg, x, y + 30, big, 24, bigColor);
            txt(this.svg, x, y + 49, caption, 11, C.muted);
            lines.forEach((ln, i) => {
                const [s, color] = Array.isArray(ln) ? ln : [ln, C.soft];
                txt(this.svg, x, y + 68 + i * 16, s, 11, color);
            });
        }

        drawStations(d) {
            const has = !!d.states;
            const states = d.states || {};
            const j = d.journal || {};
            const hour = j.available ? j.hour : null;
            ['fork', 'exec', 'exit', 'zombie', 'reaped'].forEach((k) => this.station(X[k], k));
            this.station(X.run, 'run', true);
            el(this.svg, 'circle', { cx: X.orphan, cy: Y + 176, r: 8, fill: C.well, stroke: C.ink, 'stroke-width': 3.5 });
            this.hit(X.orphan, Y + 176, 22, 'orphan');

            const top = Y + 38;
            const rate = this.forkRate();
            const newest = (d.newborn || [])[0];
            this.block(X.fork, top, 'fork()',
                rate === null ? '…' : `+${rate >= 1 ? rate.toFixed(1) : (rate * 60).toFixed(0)}/${rate >= 1 ? 's' : 'min'}`,
                'a copy of the parent', [
                    `${group(d.forks)} since boot`,
                    hour ? `last hour: clone ${group(hour.clone)} · vfork ${group(hour.vfork)}` : '',
                    newest ? [`newest: ${clip(newest.comm, 10)} ← ${clip(newest.parent, 10)}`, C.muted] : '',
                ]);

            this.block(X.exec, top, 'exec()', hour ? `${group(hour.exec)}/h` : '…',
                'same PID, new program', hour ? [
                    `of ${group(hour.ended)} that ended`,
                    'in the last hour',
                ] : []);

            const run = (d.running || []).map((r) => [
                r.self ? `${clip(r.comm, 12)} · this page` : clip(r.comm, 16), r.self ? C.accent : C.soft]);
            const stopped = (states.T || 0) + (states.t || 0);
            this.block(X.run, top, 'run', has ? `R ${group(states.R || 0)}` : '…',
                `on ${d.cpus || '?'} CPU${d.cpus === 1 ? '' : 's'} or queued for one`, [
                    ...run.slice(0, 3),
                    stopped ? [`stopped T ${stopped}`, C.alarm] : '',
                ]);

            this.block(X.exit, top, 'exit()', hour ? `${group(hour.ended)}/h` : '…',
                'memory and files freed', hour ? [
                    `exit 0: ${group(hour.code0)} · error: ${group(hour.code)}`,
                    [`killed by a signal: ${group(hour.signal)}`, hour.signal ? C.alarm : C.soft],
                    `asked, left cleanly: ${group(hour.asked)}`,
                ] : []);

            const zombies = (d.zombies || []).map((z) => [`${clip(z.comm, 9)} ← ${clip(z.parent, 9)} ${lived(z.age_s)}`, C.alarm]);
            this.block(X.zombie, top, 'zombie', has ? `Z ${group(states.Z || 0)}` : '…',
                'only the exit code left', zombies.length ? zombies.slice(0, 3) : [has ? ['parents wait() in time', C.muted] : '']);

            this.block(X.reaped, top, 'reaped', d.last_pid ? group(d.last_pid) : '…',
                "last PID given out", d.pid_max ? [
                    `wraps at ${group(d.pid_max)}`,
                    ["parent's wait() frees it", C.muted],
                ] : []);

            txt(this.svg, X.orphan, Y + 206, 'orphan', 14, C.text);
            txt(this.svg, X.orphan, Y + 224, 'parent died first: PID 1 adopts', 11, C.muted);
            txt(this.svg, X.orphan, Y + 242, d.init_children ? `${group(d.init_children)} children of PID 1 now` : '', 11, C.soft);
        }

        drawJourneys(d) {
            const svg = this.svg;
            const j = d.journal || {};
            const top = 702;
            el(svg, 'line', { x1: 20, x2: W - 20, y1: top - 46, y2: top - 46, stroke: C.line, 'stroke-width': 1 });
            txt(svg, 20, top - 26, 'LAST JOURNEYS · the life journal of this server', 12, C.soft, 'start');
            const heads = [[X.fork, 'born'], [X.exec, 'exec'], [X.run, 'lived'], [X.exit, 'ended']];
            heads.forEach(([x, s]) => txt(svg, x, top - 8, s, 11, C.muted));
            if (!j.available) {
                txt(svg, X.run, top + 30, 'no life journal on this machine', 11, C.muted);
                return;
            }
            (j.journeys || []).slice(0, 10).forEach((r, i) => {
                const y = top + 14 + i * 17;
                const [endText, endColor] = ending(r.end);
                txt(svg, 20, y + 4, r.ended ? clock(r.ended) : '', 11, C.muted, 'start');
                txt(svg, X.fork - 10, y + 4, r.via || '', 11, C.muted, 'end');
                el(svg, 'path', { d: `M${X.fork},${y} H${X.run - 44} M${X.run + 44},${y} H${X.exit}`, stroke: C.ink, 'stroke-width': 2 });
                el(svg, 'circle', { cx: X.fork, cy: y, r: 4, fill: C.ink });
                const unit = r.unit ? ` · ${String(r.unit).replace(/\.service$/, '')}` : '';
                el(svg, 'rect', { x: X.fork + 8, y: y - 8, width: 170, height: 16, fill: C.page });
                txt(svg, X.fork + 12, y + 4, clip(`${r.name || '?'}${unit}`, 25), 11, C.text, 'start');
                if (r.execs) el(svg, 'circle', { cx: X.exec, cy: y, r: 4.5, fill: C.well, stroke: C.ink, 'stroke-width': 2 });
                txt(svg, X.run, y + 4, lived(r.lived_s), 11, C.soft);
                el(svg, 'circle', { cx: X.exit, cy: y, r: 4, fill: endColor === C.alarm ? C.alarm : C.ink });
                txt(svg, X.exit + 12, y + 4, clip(endText, 34), 11, endColor, 'start');
            });
        }

        hit(x, y, r, key) {
            const c = el(this.svg, 'circle', { cx: x, cy: y, r, fill: 'transparent', style: 'cursor:default' });
            c.addEventListener('mouseenter', () => { this.hover = { key, x, y }; this.showCard(this.hover); });
            c.addEventListener('mouseleave', () => { this.hover = null; this.card.style.display = 'none'; });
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
            const left = Math.min(Math.max(12, sx - cw / 2), box.width - cw - 12);
            const below = sy + 30 + ch < box.height;
            this.card.style.left = `${left}px`;
            this.card.style.top = `${below ? sy + 30 : sy - 30 - ch}px`;
        }
    }

    window.ProcessMetro = ProcessMetro;
}());
