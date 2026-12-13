// Linux memory subsystem: physical memory zone by zone, MemTotal split the way
// the kernel accounts it, the processes holding it, and the page traffic
// between RAM, swap and disk. Everything drawn comes from memory_visual of
// /api/processes-realtime: /proc/zoneinfo, /proc/buddyinfo, /proc/meminfo,
// /proc/vmstat, /proc/pressure/memory and /proc/<pid>/status.
// Histories and traces are the polls this page made since it opened; the
// server keeps none.
// Version: 6

debugLog('💾 memory-belt.js v6: Script loading...');

class MemorySubsystemVisualization {
    // The RAM band, left to right: the LRU lists reclaim works on, then what
    // the kernel keeps for itself. Shmem pages sit on the anon lists, buffers
    // and dirty pages on the file lists, so neither is a segment of its own.
    static get SEGMENTS() {
        return [
            { id: 'anon_a', group: 'anon', label: 'active', keys: ['active_anon_mb'], src: 'Active(anon)' },
            { id: 'anon_i', group: 'anon', label: 'inactive', keys: ['inactive_anon_mb'], src: 'Inactive(anon)' },
            { id: 'file_a', group: 'file', label: 'active', keys: ['active_file_mb'], src: 'Active(file)' },
            { id: 'file_i', group: 'file', label: 'inactive', keys: ['inactive_file_mb'], src: 'Inactive(file)' },
            { id: 'unev', group: 'unev', label: 'unevictable', keys: ['unevictable_mb'], src: 'Unevictable' },
            { id: 'slab_r', group: 'slab', label: 'reclaimable', keys: ['sreclaimable_mb'], src: 'SReclaimable' },
            { id: 'slab_u', group: 'slab', label: 'unreclaimable', keys: ['sunreclaim_mb'], src: 'SUnreclaim' },
            { id: 'kernel', group: 'kernel', label: 'kernel', keys: ['kernel_stack_mb', 'page_tables_mb', 'percpu_mb'], src: 'KernelStack + PageTables + Percpu' },
            { id: 'other', group: 'other', label: 'unaccounted', keys: null, src: 'MemTotal less every other segment' },
            { id: 'free', group: 'free', label: 'free', keys: ['free_mb'], src: 'MemFree' }
        ];
    }
    static get GROUP_NAMES() {
        return { free: 'free', other: 'unaccounted', kernel: 'kernel', slab: 'slab', unev: 'unevictable', file: 'page cache', anon: 'anonymous' };
    }
    // pswp*, pgsteal_*, pgscan_* and workingset_refault_* count pages.
    static get PAGE_KIB() { return 4; }
    static get PROCS_MAX() { return 6; }
    // Strand width per MiB of RSS, at most: RSS counts shared pages once per
    // process, so strands are not to the band's scale.
    static get STRAND_PX_PER_MIB() { return 0.12; }
    static get STRAND_MAX_PX() { return 30; }
    static get LIFE_S() { return 1.5; }
    static get HISTORY_S() { return 600; }
    static get TRACE_S() { return 300; }
    static get BG() { return '#05080d'; }
    // One muted tone per kind of memory; amber only for what goes wrong.
    static get TONES() {
        return {
            anon: [124, 160, 214], file: [104, 186, 164], slab: [164, 146, 204], kernel: [146, 156, 170],
            unev: [128, 140, 172], other: [108, 116, 126], free: [86, 102, 114],
            fiber: [153, 184, 201], amber: [230, 194, 90]
        };
    }
    static get BAND_ALPHA() {
        return { anon: 0.62, file: 0.62, slab: 0.5, kernel: 0.46, unev: 0.46, other: 0.4, free: 0.5 };
    }
    static get RIVER_ALPHA() {
        return { anon: 0.3, file: 0.3, slab: 0.24, kernel: 0.2, unev: 0.2, other: 0.12, free: 0.16 };
    }
    static get STRIP_TONES() {
        return {
            buffers: 'file', cached: 'file', mapped: 'file', dirty_wb: 'file', anon: 'anon', anon_huge: 'anon',
            shmem: 'anon', shmem_huge: 'anon', swap: 'anon', sreclaim: 'slab', sunreclaim: 'slab', slab: 'slab',
            kmeta: 'kernel', vmalloc: 'other'
        };
    }
    // What each strip of the STRIPS view is, in /proc/meminfo terms.
    static get STRIP_SOURCES() {
        return {
            buffers: 'Buffers · on the file LRU',
            cached: 'Cached · includes shmem and mapped pages',
            anon: 'AnonPages',
            sreclaim: 'SReclaimable',
            sunreclaim: 'SUnreclaim',
            slab: 'Slab',
            shmem: 'Shmem · part of Cached, on the anon LRU',
            mapped: 'Mapped · part of Cached',
            dirty_wb: 'Dirty + Writeback + WritebackTmp · part of Cached',
            anon_huge: 'AnonHugePages · part of AnonPages',
            shmem_huge: 'ShmemHugePages · part of Shmem',
            vmalloc: 'VmallocUsed',
            active: 'Active · anon and file lists together',
            inactive: 'Inactive · anon and file lists together',
            swap: 'SwapTotal − SwapFree · on disk, not in RAM',
            kmeta: 'PageTables + KernelStack',
            tasks: 'VmRSS of the six largest tasks · shared pages counted in each'
        };
    }

    constructor() {
        this.container = null;
        this.canvas = null;
        this.ctx = null;
        this.isActive = false;
        this.animationId = null;
        this.telemetryInterval = null;
        this.telemetry = null;
        this.viewMode = 'field';
        this.viewModeButton = null;
        this.field = null;
        this.fieldGeom = null;
        this.hoverCell = null;
        this.spikeQ = null;
        this.spikeAcc = null;
        this.prevSample = null;
        this.rates = {};
        this.procRates = {};
        this.shown = {};
        this.history = [];
        this.fig = null;
        this.figKey = '';
        this.staticCanvas = null;
        this.particles = [];
        this.hops = [];
        this.hopAcc = {};
        this.sweep = {};
        this.lastFrame = 0;
        this.hits = [];
        this.hover = null;
        this.lastMouseX = 0;
        this.lastMouseY = 0;
    }

    init(containerId = 'memory-belt-container') {
        this.container = document.createElement('div');
        this.container.id = containerId;
        this.container.style.cssText = `
            position: fixed;
            inset: 0;
            width: 100%;
            height: 100%;
            z-index: 9999;
            overflow: hidden;
        `;
        document.body.appendChild(this.container);

        this.canvas = document.createElement('canvas');
        this.canvas.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;';
        this.container.appendChild(this.canvas);
        this.ctx = this.canvas.getContext('2d');
        this.canvas.addEventListener('mousemove', (event) => this.onMouseMove(event));
        this.canvas.addEventListener('mouseleave', () => { this.hover = null; });
        this.onResize();
        window.addEventListener('resize', () => this.onResize());

        const modeBtn = document.createElement('button');
        modeBtn.style.cssText = `
            position:absolute;top:18px;right:18px;padding:8px 12px;z-index:10021;
            background: rgba(7, 10, 16, 0.92); border:1px solid rgba(178,190,212,0.45);
            color:#d5dce8; font-family:'Share Tech Mono', monospace; font-size:11px; cursor:pointer;
        `;
        modeBtn.onclick = () => this.toggleViewMode();
        this.container.appendChild(modeBtn);
        this.viewModeButton = modeBtn;
        this.updateViewModeButton();
        return true;
    }

    toggleViewMode() {
        const order = ['field', 'figure', 'strips'];
        this.viewMode = order[(order.indexOf(this.viewMode) + 1) % order.length];
        this.hover = null;
        this.updateViewModeButton();
    }

    updateViewModeButton() {
        if (!this.viewModeButton) return;
        this.viewModeButton.textContent = { field: 'VIEW: FIELD', figure: 'VIEW: FLOW', strips: 'VIEW: STRIPS' }[this.viewMode];
    }

    onMouseMove(event) {
        if (!this.canvas) return;
        const rect = this.canvas.getBoundingClientRect();
        const x = event.clientX - rect.left;
        const y = event.clientY - rect.top;
        this.lastMouseX = x;
        this.lastMouseY = y;
        let best = null;
        let bestD = Infinity;
        this.hits.forEach((hit) => {
            const d = this.hitDistance(hit, x, y);
            if (d < bestD) { bestD = d; best = hit; }
        });
        this.hover = bestD <= 0 ? best : null;
        this.canvas.style.cursor = this.hover ? 'crosshair' : 'default';
    }

    // <= 0 when the point is on the hit.
    hitDistance(hit, x, y) {
        if (hit.test) return hit.test(x, y) ? -1 : Infinity;
        if (hit.rect) {
            const r = hit.rect;
            return x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h ? -1 : Infinity;
        }
        let d = Infinity;
        const pts = hit.line;
        for (let i = 1; i < pts.length; i++) {
            d = Math.min(d, MemorySubsystemVisualization.segDist(x, y, pts[i - 1], pts[i]));
        }
        return d - (hit.half || 0) - 4;
    }

    static segDist(x, y, a, b) {
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const l = dx * dx + dy * dy;
        const t = l > 0 ? Math.max(0, Math.min(1, ((x - a.x) * dx + (y - a.y) * dy) / l)) : 0;
        return Math.hypot(x - (a.x + dx * t), y - (a.y + dy * t));
    }

    fetchTelemetry() {
        return fetch('/api/processes-realtime', { cache: 'no-store' })
            .then((res) => res.json())
            .then((data) => {
                if (!data || data.error) throw new Error(data?.error || 'No data');
                this.telemetry = data;
                this.ingest(data.memory_visual || {});
                this.updateField(data.memory_visual || {});
            })
            .catch(() => {
                if (this.telemetry) return;
                this.telemetry = {
                    memory_visual: {
                        layout: 'strips',
                        rows: [],
                        summary: { total_mb: 0, used_percent: 0, available_mb: 0, swap_percent: 0, source: 'fallback' },
                        process_pressure: [],
                        kernel_memory_workers: [],
                        kernel_memory_state: { psi_memory: {}, vmstat: {}, psi_factor: 1 }
                    }
                };
            });
    }

    // Counters are cumulative: a rate needs two samples and the time between
    // them. Per process the faults are minflt + majflt from /proc/<pid>/stat.
    ingest(mv) {
        const M = MemorySubsystemVisualization;
        const t = Number(mv.sampled_ms) || Date.now();
        const vm = mv.kernel_memory_state?.vmstat || {};
        const procs = Array.isArray(mv.process_pressure) ? mv.process_pressure : [];
        const prev = this.prevSample;
        if (prev && t <= prev.t) return;
        let rates = null;
        if (prev) {
            const dt = (t - prev.t) / 1000;
            rates = {};
            Object.keys(vm).forEach((k) => {
                const d = Number(vm[k]) - Number(prev.vm[k] ?? vm[k]);
                rates[k] = d > 0 ? d / dt : 0;
            });
            const procRates = {};
            procs.forEach((p) => {
                const q = prev.procs[p.pid];
                const f = Number(p.minflt || 0) + Number(p.majflt || 0);
                if (q != null && f >= q) procRates[p.pid] = (f - q) / dt;
            });
            this.rates = rates;
            this.procRates = procRates;
            Object.entries(rates).forEach(([k, r]) => {
                this.shown[k] = this.shown[k] == null ? r : this.shown[k] * 0.5 + r * 0.5;
            });
        }
        const faults = {};
        procs.forEach((p) => { faults[p.pid] = Number(p.minflt || 0) + Number(p.majflt || 0); });
        this.prevSample = { t, vm: { ...vm }, procs: faults };

        const sizes = this.segmentSizes(mv.summary || {});
        const psi = mv.kernel_memory_state?.psi_memory || {};
        this.history.push({
            t,
            mb: sizes ? Object.fromEntries(sizes.segs.map((s) => [s.id, s.mb])) : null,
            avail: Number(mv.summary?.available_mb) || 0,
            some: Number(psi.some_avg10) || 0,
            full: Number(psi.full_avg10) || 0,
            rates
        });
        while (this.history.length && t - this.history[0].t > M.HISTORY_S * 1000) this.history.shift();
    }

    rate(key) { return Number(this.rates[key]) || 0; }
    shownRate(key) { return Number(this.shown[key]) || 0; }
    lruGen() { return Boolean(this.telemetry?.memory_visual?.kernel_memory_state?.lru_gen); }

    static fmtKiB(k) {
        if (!(k > 0.05)) return '0 KiB/s';
        if (k < 10) return `${k.toFixed(1)} KiB/s`;
        if (k < 1024) return `${Math.round(k)} KiB/s`;
        return `${(k / 1024).toFixed(1)} MiB/s`;
    }

    static fmtRate(r) {
        if (!(r > 0.05)) return '0/s';
        if (r < 10) return `${r.toFixed(1)}/s`;
        if (r < 1000) return `${Math.round(r)}/s`;
        return `${(r / 1000).toFixed(1)}k/s`;
    }

    static fmtMiB(m) {
        if (m >= 1024) return `${(m / 1024).toFixed(1)} GiB`;
        if (m >= 10) return `${Math.round(m)} MiB`;
        return `${m.toFixed(1)} MiB`;
    }

    static fmtAgo(ms) {
        const s = Math.round(ms / 1000);
        if (s < 2) return 'now';
        if (s < 60) return `${s} s ago`;
        return `${Math.floor(s / 60)} min ${s % 60} s ago`;
    }

    drawPanel(x, y, w, h, title, opts = {}) {
        const ctx = opts.ctx || this.ctx;
        const alpha = typeof opts.alpha === 'number' ? opts.alpha : 0.88;
        const showTitle = opts.showTitle !== false;
        const r = Math.max(0, Math.min(8, w / 2, h / 2));
        ctx.beginPath();
        ctx.moveTo(x + r, y);
        ctx.lineTo(x + w - r, y);
        ctx.quadraticCurveTo(x + w, y, x + w, y + r);
        ctx.lineTo(x + w, y + h - r);
        ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
        ctx.lineTo(x + r, y + h);
        ctx.quadraticCurveTo(x, y + h, x, y + h - r);
        ctx.lineTo(x, y + r);
        ctx.quadraticCurveTo(x, y, x + r, y);
        ctx.closePath();
        ctx.fillStyle = `rgba(5, 9, 16, ${alpha})`;
        ctx.fill();
        ctx.strokeStyle = 'rgba(140, 168, 210, 0.38)';
        ctx.lineWidth = 1;
        ctx.stroke();
        if (showTitle && title) {
            ctx.fillStyle = '#e8f0fc';
            ctx.font = '12px "Share Tech Mono", monospace';
            ctx.fillText(title, x + 12, y + 20);
        }
    }

    drawKernelHeader() {
        const w = window.innerWidth;
        this.ctx.textAlign = 'center';
        this.ctx.fillStyle = 'rgba(232, 240, 252, 0.92)';
        this.ctx.font = '12px "Share Tech Mono", monospace';
        this.ctx.fillText('linux kernel · memory management subsystem', w * 0.5, 26);
        this.ctx.textAlign = 'start';
    }

    // ---- shared drawing helpers -------------------------------------------------

    // lift mixes the tone toward near-white, for marks and text over fibres.
    static rgba(tone, a, lift = 0) {
        const T = MemorySubsystemVisualization.TONES;
        const t = T[tone] || T.fiber;
        const hi = [236, 244, 248];
        const c = t.map((v, i) => Math.round(v + (hi[i] - v) * lift));
        return `rgba(${c[0]}, ${c[1]}, ${c[2]}, ${Math.max(0, Math.min(1, a)).toFixed(3)})`;
    }

    static bez(p0, p1, p2, p3, n = 24) {
        const out = [];
        for (let i = 0; i <= n; i++) {
            const t = i / n;
            const u = 1 - t;
            out.push({
                x: u * u * u * p0.x + 3 * u * u * t * p1.x + 3 * u * t * t * p2.x + t * t * t * p3.x,
                y: u * u * u * p0.y + 3 * u * u * t * p1.y + 3 * u * t * t * p2.y + t * t * t * p3.y
            });
        }
        return out;
    }

    static polyline(ctx, pts) {
        ctx.beginPath();
        pts.forEach((p, k) => (k ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y)));
    }

    // A label with a dark outline, so it reads over fibres.
    label(ctx, text, x, y, color, align = 'start', size = 10) {
        ctx.font = `${size}px "Share Tech Mono", monospace`;
        ctx.textAlign = align;
        ctx.lineJoin = 'round';
        ctx.lineWidth = 3;
        ctx.strokeStyle = MemorySubsystemVisualization.BG;
        ctx.strokeText(text, x, y);
        ctx.fillStyle = color;
        ctx.fillText(text, x, y);
        ctx.textAlign = 'start';
    }

    // Labels along a row, each over its centre where it fits, else on the
    // next row out with a tick to its segment.
    placeRow(ctx, items, edgeY, dir, L, R) {
        const rows = [];
        items.forEach((it) => {
            ctx.font = `${it.size || 10}px "Share Tech Mono", monospace`;
            const w = ctx.measureText(it.text).width;
            const l = Math.max(L, Math.min(R - w, it.cx - w / 2));
            for (let r = 0; r < 4; r++) {
                const taken = rows[r] || (rows[r] = []);
                if (taken.some((q) => l < q.r + 18 && l + w > q.l - 18)) continue;
                taken.push({ l, r: l + w });
                const y = edgeY + dir * (12 + r * 13);
                if (r > 0 || w > it.span + 6) {
                    ctx.beginPath();
                    ctx.moveTo(it.cx + 0.5, edgeY + dir * 2);
                    ctx.lineTo(it.cx + 0.5, y - (dir > 0 ? 9 : -3));
                    ctx.strokeStyle = 'rgba(127, 149, 162, 0.45)';
                    ctx.lineWidth = 1;
                    ctx.stroke();
                }
                this.label(ctx, it.text, l, y, it.color || '#7f95a2', 'start', it.size || 10);
                return;
            }
        });
    }

    // ---- the figure -------------------------------------------------------------

    segmentSizes(sum) {
        const total = Number(sum.total_mb) || 0;
        if (!(total > 0) || sum.active_anon_mb == null || sum.inactive_file_mb == null) return null;
        const segs = MemorySubsystemVisualization.SEGMENTS.map((s) => ({
            ...s, mb: s.keys ? s.keys.reduce((a, k) => a + (Number(sum[k]) || 0), 0) : 0
        }));
        const known = segs.reduce((a, s) => a + s.mb, 0);
        segs.find((s) => s.id === 'other').mb = Math.max(0, total - known);
        return { total, segs };
    }

    // The processes holding the most RSS, one strand per name.
    procGroups(list, k) {
        const by = new Map();
        list.filter((p) => Number(p.rss_mb) >= 1).forEach((p) => {
            const name = String(p.name || '?');
            const g = by.get(name) || { name, n: 0, rss: 0, anon: 0, file: 0, swap: 0, pids: [] };
            g.n += 1;
            g.rss += Number(p.rss_mb) || 0;
            g.anon += Number(p.anon_mb) || 0;
            g.file += Number(p.file_mb) || 0;
            g.swap += Number(p.swap_mb) || 0;
            g.pids.push(Number(p.pid) || 0);
            by.set(name, g);
        });
        return [...by.values()].sort((a, b) => b.rss - a.rss).slice(0, k);
    }

    layoutFigure(x, y, w, h, mv) {
        const sizes = this.segmentSizes(mv.summary || {});
        if (!sizes) return null;
        const M = MemorySubsystemVisualization;
        const sum = mv.summary;
        const L = x + 36;
        const R = x + w - 24;
        const bottom = y + h - 14;

        const instY = y + 34;
        const gapI = 32;
        const cw = (R - L - gapI * 3) / 4;
        const instruments = ['avail', 'psi', 'faults', 'io'].map((id, i) => ({ id, x: L + i * (cw + gapI), y: instY, w: cw, h: 48 }));

        const namesY = instY + 72;
        const bandH = Math.max(30, Math.min(54, Math.round(h * 0.075)));
        const bandY = Math.max(namesY + 130, Math.round(namesY + (bottom - namesY) * 0.45));
        const band = { y: bandY, h: bandH, y2: bandY + bandH };
        const river = { y: namesY + 18, y2: band.y - 4 };

        const scale = (R - L) / sizes.total;
        let cx = L;
        const segs = sizes.segs.map((s) => {
            const seg = { ...s, x: cx, x2: cx + s.mb * scale };
            cx = seg.x2;
            return seg;
        });
        const seg = (id) => segs.find((s) => s.id === id);
        const span = (group) => {
            const g = segs.filter((s) => s.group === group);
            return { x: g[0].x, x2: g[g.length - 1].x2, mb: g.reduce((a, s) => a + s.mb, 0) };
        };
        const file = span('file');
        const anon = span('anon');

        // Storage row: swap under the anon lists, files under the page cache.
        const storeY = Math.max(band.y2 + 120, bottom - 30);
        const swapTotal = Number(sum.swap_total_mb) || 0;
        const gw = Math.max(120, Math.min(300, anon.x2 - anon.x));
        const gauge = swapTotal > 0 ? {
            x: Math.max(L, Math.min(R - gw, (anon.x + anon.x2) / 2 - gw / 2)), y: storeY, w: gw, h: 22,
            total: swapTotal, used: Number(sum.swap_used_mb) || 0
        } : null;
        const fw = 170;
        let fx = Math.max(L, Math.min(R - fw, (file.x + file.x2) / 2 - fw / 2));
        if (gauge && fx < gauge.x + gauge.w + 24) {
            fx = Math.min(R - fw, gauge.x + gauge.w + 24);
            gauge.w = Math.max(80, Math.min(gauge.w, fx - 24 - gauge.x));
        }
        const files = { x: fx, y: storeY, w: fw, h: 22 };

        // Process strands, the busiest in RSS, named in a row over the
        // anon lists and the page cache.
        const ctx = this.ctx;
        ctx.font = '10px "Share Tech Mono", monospace';
        let groups = this.procGroups(Array.isArray(mv.process_pressure) ? mv.process_pressure : [], M.PROCS_MAX);
        const nameText = (g) => [`${g.name}${g.n > 1 ? ` ×${g.n}` : ''}`, ` ${M.fmtMiB(g.rss)}`];
        const widthOf = (g) => nameText(g).reduce((a, t) => a + ctx.measureText(t).width, 0);
        while (groups.length > 1 && groups.reduce((a, g) => a + widthOf(g) + 30, -30) > R - L) groups = groups.slice(0, -1);
        const rowW = groups.reduce((a, g) => a + widthOf(g) + 30, -30);
        let nx = Math.max(L, Math.min(R - rowW, (anon.x + file.x2) / 2 - rowW / 2));
        const maxMiB = Math.max(1, ...groups.map((g) => Math.max(g.anon, g.file)));
        const px = Math.min(M.STRAND_PX_PER_MIB, M.STRAND_MAX_PX / maxMiB);
        const n = groups.length;
        const names = groups.map((g, i) => {
            const tw = widthOf(g);
            const item = { g, x: nx + tw / 2, w: tw, text: nameText(g) };
            nx += tw + 30;
            const land = (r, k) => r.x + ((k + 0.5) / n) * (r.x2 - r.x);
            item.strands = [
                { kind: 'anon', mb: g.anon, to: { x: land(anon, i), y: band.y + 3 } },
                { kind: 'file', mb: g.file, to: { x: land(file, i), y: band.y + 3 } }
            ].map((s) => ({ ...s, key: `${g.name}|${s.kind}`, width: Math.max(1.5, s.mb * px) }));
            return item;
        });

        const dirty = Number(sum.dirty_writeback_mb) || 0;
        const fi = seg('file_i');
        const fa = seg('file_a');
        const ai = seg('anon_i');
        const aa = seg('anon_a');
        const free = seg('free');
        const dirtyX = fi.x2 - 3;
        const flows = [];
        const flow = (id, from, to, opts) => flows.push({ id, key: id, from, to, ...opts });
        // labelY: where the label sits between the band's sub-labels and the
        // storage row, 0 at the top; side: which side of the line it reads on.
        if (gauge) {
            flow('swapin', { x: gauge.x + gauge.w * 0.3, y: gauge.y }, { x: (aa.x + aa.x2) / 2, y: band.y2 }, {
                label: 'swap in', rateKey: 'pswpin', pages: true, tone: 'anon', labelY: 0.75, side: -1
            });
            flow('swapout', { x: (ai.x + ai.x2) / 2, y: band.y2 }, { x: gauge.x + gauge.w * 0.7, y: gauge.y }, {
                label: 'swap out', rateKey: 'pswpout', pages: true, tone: 'anon', labelY: 0.25, side: 1
            });
        }
        flow('refault', { x: files.x + files.w * 0.2, y: files.y }, { x: (fa.x + fa.x2) / 2, y: band.y2 }, {
            label: 'refault', rateKey: 'workingset_refault_file', pages: true, tone: 'amber', count: true, labelY: 0.55, side: -1
        });
        flow('read', { x: files.x + files.w * 0.5, y: files.y }, { x: fi.x + (fi.x2 - fi.x) * 0.3, y: band.y2 }, {
            label: 'read', rateKey: 'pgpgin', pages: false, tone: 'file', labelY: 0.8, side: -1
        });
        flow('writeback', { x: dirtyX, y: band.y2 }, { x: files.x + files.w * 0.8, y: files.y }, {
            label: 'writeback', rateKey: 'pgpgout', pages: false, tone: 'file', labelY: 0.15, side: 1
        });
        flow('reclaim', { x: fi.x + (fi.x2 - fi.x) * 0.8, y: band.y2 }, { x: (free.x + free.x2) / 2, y: band.y2 }, {
            label: 'reclaim', rateKey: 'pgsteal_file', pages: true, tone: 'file', arc: Math.max(24, Math.min(46, bottom - band.y2 - 60)), dashed: true
        });
        const labelTop = band.y2 + 80;
        const labelBottom = Math.max(labelTop, storeY - 22);
        flows.forEach((f) => {
            const k = f.arc ? f.arc * 1.33 : (f.to.y - f.from.y) * 0.5;
            const p1 = { x: f.from.x, y: f.from.y + k };
            const p2 = { x: f.to.x, y: f.arc ? f.to.y + k : f.to.y - k };
            f.fibres = [-1, 0, 1].map((o) => M.bez(
                { x: f.from.x + o * 2.2, y: f.from.y }, { x: p1.x + o * 2.2, y: p1.y },
                { x: p2.x + o * 2.2, y: p2.y }, { x: f.to.x + o * 2.2, y: f.to.y }, 28
            ));
            f.line = f.fibres[1];
            if (f.arc) {
                const low = f.line.reduce((a, p) => (p.y > a.y ? p : a), f.line[0]);
                f.labelAt = { x: low.x, y: low.y + 14 };
            } else {
                const ty = labelTop + (labelBottom - labelTop) * f.labelY;
                const p = f.line.reduce((a, q) => (Math.abs(q.y - ty) < Math.abs(a.y - ty) ? q : a), f.line[0]);
                f.labelAt = { x: p.x + f.side * 8, y: p.y + 4 };
            }
        });

        return {
            x, y, w, h, L, R, bottom, sum, total: sizes.total, segs, seg, file, anon, band, river, instruments,
            names, namesY, gauge, files, flows, dirty, dirtyX
        };
    }

    figureKey(x, y, w, h, mv) {
        return [x, y, w, h, mv.sampled_ms || 0, (mv.summary || {}).total_mb].join('|');
    }

    // Everything that only moves with a new sample, drawn once per sample.
    renderStatic(G) {
        const M = MemorySubsystemVisualization;
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        if (!this.staticCanvas) this.staticCanvas = document.createElement('canvas');
        const c = this.staticCanvas;
        c.width = Math.floor(window.innerWidth * dpr);
        c.height = Math.floor(window.innerHeight * dpr);
        const ctx = c.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, window.innerWidth, window.innerHeight);
        this.drawPanel(G.x, G.y, G.w, G.h, 'memory · MemTotal split by the kernel · page traffic', { ctx, alpha: 0.9 });
        const hits = [];
        const { band, sum } = G;

        this.drawInstruments(ctx, G, hits);
        this.drawRiver(ctx, G, hits);

        // RAM band: fibres along each segment in its kind's tone, edges brighter.
        const lines = Math.max(2, Math.floor(band.h / 3));
        G.segs.forEach((s) => {
            if (s.x2 - s.x < 0.5) return;
            const a = M.BAND_ALPHA[s.group];
            ctx.setLineDash(s.group === 'free' ? [1, 3] : (s.group === 'other' ? [6, 4] : []));
            for (let i = 0; i <= lines; i++) {
                const yy = band.y + (i * band.h) / lines + 0.5;
                ctx.beginPath();
                ctx.moveTo(s.x + 1.5, yy);
                ctx.lineTo(Math.max(s.x + 1.5, s.x2 - 1.5), yy);
                ctx.strokeStyle = M.rgba(s.group, a * (i === 0 || i === lines ? 1.45 : 1));
                ctx.lineWidth = 0.8;
                ctx.stroke();
            }
            ctx.setLineDash([]);
            hits.push({ rect: { x: s.x, y: band.y, w: s.x2 - s.x, h: band.h }, kind: 'segment', seg: s });
        });
        if (G.dirty > 0) {
            ctx.fillStyle = M.rgba('file', 0.9, 0.6);
            ctx.fillRect(G.dirtyX - 1.25, band.y, 2.5, band.h);
        }

        // Kernel side named above the band, the LRU lists below it.
        const mib = (v) => Math.round(v);
        const groupSpan = (g) => {
            const list = G.segs.filter((s) => s.group === g);
            return { x: list[0].x, x2: list[list.length - 1].x2, mb: list.reduce((a, s) => a + s.mb, 0) };
        };
        const above = ['unev', 'slab', 'kernel', 'other', 'free'].map((g) => {
            const sp = groupSpan(g);
            let text = `${M.GROUP_NAMES[g]} ${mib(sp.mb)}`;
            if (g === 'slab') text += ` · recl ${mib(G.seg('slab_r').mb)}`;
            return { text, cx: (sp.x + sp.x2) / 2, span: sp.x2 - sp.x, color: M.rgba(g, 0.95, 0.35) };
        }).filter((it) => it.span > 0.5);
        this.placeRow(ctx, above, band.y, -1, G.L, G.R);

        [['anon', G.anon], ['file', G.file]].forEach(([kind, sp]) => {
            const yy = band.y2 + 8;
            ctx.beginPath();
            ctx.moveTo(sp.x + 2, yy);
            ctx.lineTo(sp.x + 2, yy + 4);
            ctx.lineTo(sp.x2 - 2, yy + 4);
            ctx.lineTo(sp.x2 - 2, yy);
            ctx.strokeStyle = M.rgba(kind, 0.6);
            ctx.lineWidth = 0.8;
            ctx.stroke();
            const shmem = Number(sum.shmem_mb) || 0;
            const text = kind === 'file' ? `page cache ${M.fmtMiB(sp.mb)}` : `anonymous ${M.fmtMiB(sp.mb)}${shmem > 0 ? ` · shmem ${mib(shmem)}` : ''}`;
            this.label(ctx, text, (sp.x + sp.x2) / 2, yy + 18, M.rgba(kind, 1, 0.55), 'center', 10);
        });
        const subs = ['anon_a', 'anon_i', 'file_a', 'file_i'].map((id) => {
            const s = G.seg(id);
            let text = `${s.label} ${mib(s.mb)}`;
            if (id === 'file_i') text += ` · dirty ${(Number(sum.dirty_writeback_mb) || 0).toFixed(1)}`;
            return { text, cx: (s.x + s.x2) / 2, span: s.x2 - s.x, color: M.rgba(s.group, 0.85, 0.2) };
        });
        this.placeRow(ctx, subs, band.y2 + 30, 1, G.L, G.R);

        // Process strands: the anon part into the anon lists, the file part
        // into the page cache, each in that kind's tone.
        ctx.font = '10px "Share Tech Mono", monospace';
        G.names.forEach((nm) => {
            const l = nm.x - nm.w / 2;
            const w0 = ctx.measureText(nm.text[0]).width;
            this.label(ctx, nm.text[0], l, G.namesY, '#a9bcc8', 'start', 10);
            this.label(ctx, nm.text[1], l + w0, G.namesY, '#d6e2ea', 'start', 10);
            hits.push({ rect: { x: l, y: G.namesY - 10, w: nm.w, h: 14 }, kind: 'proc', g: nm.g });
            nm.strands.forEach((s) => {
                const from = { x: nm.x + (s.kind === 'anon' ? -2 : 2), y: G.namesY + 6 };
                const dy = s.to.y - from.y;
                const count = Math.max(2, Math.round(s.width / 2.2));
                s.fibres = [];
                for (let j = 0; j < count; j++) {
                    const o = (j - (count - 1) / 2) * (s.width / Math.max(1, count - 1));
                    const pts = M.bez(
                        { x: from.x + o * 0.35, y: from.y }, { x: from.x + o * 0.35, y: from.y + dy * 0.5 },
                        { x: s.to.x + o, y: s.to.y - dy * 0.5 }, { x: s.to.x + o, y: s.to.y }, 24
                    );
                    s.fibres.push(pts);
                    M.polyline(ctx, pts);
                    ctx.strokeStyle = M.rgba(s.kind, 0.55 * (j === 0 || j === count - 1 ? 1.4 : 1));
                    ctx.lineWidth = 0.8;
                    ctx.stroke();
                }
                s.line = s.fibres[Math.floor(count / 2)];
                hits.push({ line: s.line, half: s.width / 2, kind: 'proc', g: nm.g, strand: s.kind });
            });
        });

        // Storage row.
        if (G.gauge) {
            const g = G.gauge;
            const uw = Math.max(1, g.w * Math.min(1, g.used / g.total));
            const gl = 7;
            for (let i = 0; i <= gl; i++) {
                const yy = g.y + (i * g.h) / gl + 0.5;
                ctx.beginPath();
                ctx.moveTo(g.x, yy);
                ctx.lineTo(g.x + uw, yy);
                ctx.strokeStyle = M.rgba('anon', 0.55 * (i === 0 || i === gl ? 1.5 : 1));
                ctx.lineWidth = 0.8;
                ctx.stroke();
                ctx.setLineDash([1, 3]);
                ctx.beginPath();
                ctx.moveTo(g.x + uw + 2, yy);
                ctx.lineTo(g.x + g.w, yy);
                ctx.strokeStyle = M.rgba('free', 0.5);
                ctx.stroke();
                ctx.setLineDash([]);
            }
            this.label(ctx, `swap ${M.fmtMiB(g.used)} of ${M.fmtMiB(g.total)}`, g.x, g.y + g.h + 14, M.rgba('anon', 1, 0.55), 'start', 10);
            hits.push({ rect: { x: g.x, y: g.y, w: g.w, h: g.h }, kind: 'swap' });
        }
        const f = G.files;
        ctx.strokeStyle = M.rgba('file', 0.65);
        ctx.lineWidth = 1;
        ctx.strokeRect(f.x + 0.5, f.y + 0.5, f.w - 1, f.h - 1);
        this.label(ctx, 'files on disk', f.x + f.w / 2, f.y + 15, M.rgba('file', 1, 0.45), 'center', 10);
        hits.push({ rect: { x: f.x, y: f.y, w: f.w, h: f.h }, kind: 'files' });

        // Flows between RAM, swap and disk.
        G.flows.forEach((fl) => {
            const r = this.flowRate(fl);
            const live = r > 0.05;
            fl.fibres.forEach((pts, j) => {
                if (fl.dashed) ctx.setLineDash([3, 3]);
                M.polyline(ctx, pts);
                ctx.strokeStyle = M.rgba(fl.tone, (live ? 0.6 : 0.26) * (j === 1 ? 1 : 0.7));
                ctx.lineWidth = 0.8;
                ctx.stroke();
                ctx.setLineDash([]);
            });
            const end = fl.line[fl.line.length - 1];
            const prev = fl.line[fl.line.length - 3];
            const ang = Math.atan2(end.y - prev.y, end.x - prev.x);
            ctx.beginPath();
            ctx.moveTo(end.x - Math.cos(ang - 0.5) * 7, end.y - Math.sin(ang - 0.5) * 7);
            ctx.lineTo(end.x, end.y);
            ctx.lineTo(end.x - Math.cos(ang + 0.5) * 7, end.y - Math.sin(ang + 0.5) * 7);
            ctx.strokeStyle = M.rgba(fl.tone, live ? 0.9 : 0.4);
            ctx.lineWidth = 0.9;
            ctx.stroke();
            let text = `${fl.label} ${fl.count ? M.fmtRate(r) : M.fmtKiB(r)}`;
            if (fl.arc) {
                const scan = this.shownRate('pgscan_anon') + this.shownRate('pgscan_file');
                if (scan > 0.05) text += ` · scanned ${M.fmtRate(scan)}`;
            }
            const color = live ? M.rgba(fl.tone, 1, fl.tone === 'amber' ? 0 : 0.4) : M.rgba(fl.tone, 0.5);
            this.label(ctx, text, fl.labelAt.x, fl.labelAt.y, color, fl.arc ? 'center' : (fl.side > 0 ? 'start' : 'end'), 10);
            if (fl.arc) {
                const stalls = this.shownRate('allocstall');
                const oom = this.rate('oom_kill');
                const alarms = [stalls > 0.05 ? `direct reclaim stalls ${M.fmtRate(stalls)}` : null, oom > 0 ? 'OOM kill' : null].filter(Boolean);
                if (alarms.length) this.label(ctx, alarms.join(' · '), fl.labelAt.x, fl.labelAt.y + 13, M.rgba('amber', 1), 'center', 10);
            }
            hits.push({ line: fl.line, half: 3, kind: 'flow', flow: fl });
        });
        this.hits = hits;
    }

    // Four instruments over the figure, each with its last five minutes.
    drawInstruments(ctx, G, hits) {
        const M = MemorySubsystemVisualization;
        const hist = this.history;
        const now = hist.length ? hist[hist.length - 1].t : 0;
        const last = hist[hist.length - 1] || {};
        const r = (k) => this.shownRate(k);
        const at = (k) => (s) => (s.rates ? s.rates[k] : null);
        const defs = {
            avail: {
                title: 'available', value: `${M.fmtMiB(last.avail || 0)} of ${M.fmtMiB(G.total)}`,
                series: [{ get: (s) => s.avail, tone: 'fiber' }], max: G.total
            },
            psi: {
                title: 'stalled on memory · psi avg10', value: `some ${(last.some || 0).toFixed(2)}% · full ${(last.full || 0).toFixed(2)}%`,
                series: [{ get: (s) => s.some, tone: 'fiber' }, { get: (s) => s.full, tone: 'amber' }], floor: 1
            },
            faults: {
                title: 'page faults · major', value: `${M.fmtRate(r('pgfault'))} · ${M.fmtRate(r('pgmajfault'))}`,
                series: [{ get: at('pgfault'), tone: 'anon' }, { get: at('pgmajfault'), tone: 'file' }], floor: 10
            },
            io: {
                title: 'block i/o · read · written', value: `${M.fmtKiB(r('pgpgin'))} · ${M.fmtKiB(r('pgpgout'))}`,
                series: [{ get: at('pgpgin'), tone: 'file' }, { get: at('pgpgout'), tone: 'fiber' }], floor: 16
            }
        };
        const span = hist.filter((s) => now - s.t <= M.TRACE_S * 1000);
        G.instruments.forEach((ins) => {
            const d = defs[ins.id];
            ctx.save();
            ctx.beginPath();
            ctx.rect(ins.x - 2, ins.y - 4, ins.w + 4, ins.h + 6);
            ctx.clip();
            this.label(ctx, d.title, ins.x, ins.y + 8, M.rgba('fiber', 0.7), 'start', 9);
            this.label(ctx, d.value, ins.x, ins.y + 22, '#d6e2ea', 'start', 11);
            const sy = ins.y + 28;
            const sh = 18;
            ctx.beginPath();
            ctx.moveTo(ins.x, sy + sh + 0.5);
            ctx.lineTo(ins.x + ins.w, sy + sh + 0.5);
            ctx.strokeStyle = M.rgba('fiber', 0.2);
            ctx.lineWidth = 1;
            ctx.stroke();
            let max = d.max || 0;
            if (!d.max) {
                span.forEach((s) => d.series.forEach((se) => { max = Math.max(max, Number(se.get(s)) || 0); }));
                max = Math.max(d.floor, max * 1.15);
            }
            d.series.forEach((se) => {
                ctx.beginPath();
                let open = false;
                span.forEach((s) => {
                    const v = se.get(s);
                    if (v == null || !Number.isFinite(Number(v))) { open = false; return; }
                    const px = ins.x + ins.w * (1 - (now - s.t) / (M.TRACE_S * 1000));
                    const py = sy + sh - sh * Math.min(1, Number(v) / max);
                    if (open) ctx.lineTo(px, py); else { ctx.moveTo(px, py); open = true; }
                });
                ctx.strokeStyle = M.rgba(se.tone, 0.9);
                ctx.lineWidth = 1;
                ctx.stroke();
            });
            ctx.restore();
            hits.push({ rect: { x: ins.x, y: ins.y - 2, w: ins.w, h: ins.h }, kind: 'inst', id: ins.id });
        });
    }

    // The band's own past, stacked upward from it: one fibre per moment, the
    // oldest at the top, as far back as this page has polled.
    drawRiver(ctx, G, hits) {
        const M = MemorySubsystemVisualization;
        const rv = G.river;
        const hist = this.history.filter((s) => s.mb);
        G.riverRows = [];
        if (!hist.length || rv.y2 - rv.y < 20) return;
        const now = hist[hist.length - 1].t;
        const spanMs = M.HISTORY_S * 1000;
        const msPerPx = spanMs / (rv.y2 - rv.y);
        const scale = (G.R - G.L) / G.total;
        const segs = M.SEGMENTS;
        const rows = [];
        let j = hist.length - 1;
        for (let yy = rv.y2; yy >= rv.y; yy -= 3) {
            const t = now - (rv.y2 - yy) * msPerPx;
            while (j > 0 && hist[j].t > t) j--;
            if (hist[j].t > t + 1500) break;
            rows.push({ y: yy, s: hist[j], age: now - t });
        }
        G.riverRows = rows;
        const edges = segs.slice(0, -1).map((s, k) => ({ major: s.group !== segs[k + 1].group, pts: [] }));
        rows.forEach((row) => {
            const fade = 1 - 0.7 * (row.age / spanMs);
            let cx = G.L;
            segs.forEach((s, k) => {
                const x2 = cx + (row.s.mb[s.id] || 0) * scale;
                if (x2 - cx > 0.5) {
                    ctx.beginPath();
                    ctx.moveTo(cx + 1, row.y + 0.5);
                    ctx.lineTo(Math.max(cx + 1, x2 - 1), row.y + 0.5);
                    ctx.strokeStyle = M.rgba(s.group, M.RIVER_ALPHA[s.group] * fade);
                    ctx.lineWidth = 0.8;
                    ctx.stroke();
                }
                if (k < edges.length) edges[k].pts.push({ x: x2, y: row.y });
                cx = x2;
            });
        });
        edges.forEach((e) => {
            if (e.pts.length < 2) return;
            M.polyline(ctx, e.pts);
            ctx.strokeStyle = M.rgba('fiber', e.major ? 0.42 : 0.2);
            ctx.lineWidth = 0.8;
            ctx.stroke();
        });
        const oldest = rows[rows.length - 1].y;
        [[0, 'now'], [60, '−1m'], [300, '−5m'], [600, '−10m']].forEach(([sec, text]) => {
            const yy = rv.y2 - (sec * 1000) / msPerPx;
            if (yy < oldest - 1) return;
            ctx.beginPath();
            ctx.moveTo(G.L - 6, yy + 0.5);
            ctx.lineTo(G.L - 2, yy + 0.5);
            ctx.strokeStyle = M.rgba('fiber', 0.45);
            ctx.lineWidth = 1;
            ctx.stroke();
            this.label(ctx, text, G.L - 8, yy + 3, M.rgba('fiber', 0.6), 'end', 9);
        });
        hits.push({ rect: { x: G.L, y: rv.y, w: G.R - G.L, h: rv.y2 - rv.y }, kind: 'river' });
    }

    // KiB/s for the volume flows, events/s for refaults.
    flowRate(fl) {
        const r = this.shownRate(fl.rateKey);
        if (fl.count) return r;
        return fl.pages ? r * MemorySubsystemVisualization.PAGE_KIB : r;
    }

    // Short marks run along the strands and flows at a pace set by their
    // rates: page faults per process, pages per second between the places.
    spawnParticles(G, dt) {
        const M = MemorySubsystemVisualization;
        const pace = (perS) => (perS > 0.05 ? Math.min(14, 1.4 * Math.sqrt(perS)) : 0);
        const emit = (owner, perS, tone) => {
            owner.acc = (owner.acc || 0) + pace(perS) * dt;
            while (owner.acc >= 1 && this.particles.length < 400) {
                owner.acc -= 1;
                const j = Math.floor(Math.random() * owner.fibres.length);
                this.particles.push({
                    key: owner.key, j, pts: owner.fibres[j], age: -Math.random() * 0.3,
                    life: M.LIFE_S * (0.85 + Math.random() * 0.3), tone
                });
            }
            if (owner.acc > 3) owner.acc = 0;
        };
        G.names.forEach((nm) => {
            const perS = nm.g.pids.reduce((a, pid) => a + (Number(this.procRates[pid]) || 0), 0);
            const tot = Math.max(1e-6, nm.g.anon + nm.g.file);
            nm.strands.forEach((s) => { if (s.fibres) emit(s, (perS * s.mb) / tot, s.kind); });
        });
        G.flows.forEach((fl) => {
            const perS = fl.count || fl.pages ? this.rate(fl.rateKey) : this.rate(fl.rateKey) / M.PAGE_KIB;
            emit(fl, perS, fl.tone);
        });
    }

    // A new sample moves the strands; marks already running follow their
    // owner onto the new path, or go if the owner left the figure.
    rebindParticles(G) {
        const owners = new Map();
        G.names.forEach((nm) => nm.strands.forEach((s) => s.fibres && owners.set(s.key, s.fibres)));
        G.flows.forEach((fl) => owners.set(fl.key, fl.fibres));
        this.particles = this.particles.filter((p) => {
            const fibres = owners.get(p.key);
            if (!fibres) return false;
            p.pts = fibres[Math.min(p.j, fibres.length - 1)];
            return true;
        });
    }

    drawParticles(dt) {
        const ctx = this.ctx;
        const M = MemorySubsystemVisualization;
        for (let i = this.particles.length - 1; i >= 0; i--) {
            const p = this.particles[i];
            p.age += dt;
            if (p.age >= p.life) {
                this.particles[i] = this.particles[this.particles.length - 1];
                this.particles.pop();
                continue;
            }
            if (p.age < 0) continue;
            const k = p.age / p.life;
            const n = p.pts.length - 1;
            const head = Math.min(n, k * n * 1.08);
            const tail = Math.max(0, head - n * 0.12);
            const fade = Math.min(1, k / 0.1) * Math.min(1, (1 - k) / 0.3);
            ctx.beginPath();
            for (let s = 0; s <= 4; s++) {
                const f = tail + ((head - tail) * s) / 4;
                const i0 = Math.floor(f);
                const i1 = Math.min(n, i0 + 1);
                const w = f - i0;
                const x = p.pts[i0].x + (p.pts[i1].x - p.pts[i0].x) * w;
                const y = p.pts[i0].y + (p.pts[i1].y - p.pts[i0].y) * w;
                if (s) ctx.lineTo(x, y); else ctx.moveTo(x, y);
            }
            ctx.strokeStyle = M.rgba(p.tone, 0.95 * fade, p.tone === 'amber' ? 0.2 : 0.55);
            ctx.lineWidth = 1.2;
            ctx.stroke();
        }
    }

    // Inside the band: pages promoted from an inactive list to its active one
    // (pgactivate) and back (pgdeactivate), and a scan line crossing an
    // inactive list while reclaim scans it (pgscan_anon, pgscan_file).
    drawLru(G, dt) {
        const M = MemorySubsystemVisualization;
        const ctx = this.ctx;
        const band = G.band;
        const lines = Math.max(2, Math.floor(band.h / 3));
        const pace = (perS) => (perS > 0.05 ? Math.min(12, 1.2 * Math.sqrt(perS)) : 0);
        const lists = [['anon', G.seg('anon_a'), G.seg('anon_i')], ['file', G.seg('file_a'), G.seg('file_i')]];
        const inactive = lists.reduce((a, l) => a + l[2].mb, 0) || 1;
        const active = lists.reduce((a, l) => a + l[1].mb, 0) || 1;
        lists.forEach(([kind, A, I]) => {
            const wa = A.x2 - A.x;
            const wi = I.x2 - I.x;
            if (wa >= 4 && wi >= 4) {
                const b = A.x2;
                [[this.rate('pgactivate') * (I.mb / inactive), 1], [this.rate('pgdeactivate') * (A.mb / active), -1]].forEach(([perS, dir]) => {
                    const key = `${kind}${dir}`;
                    this.hopAcc[key] = (this.hopAcc[key] || 0) + pace(perS) * dt;
                    while (this.hopAcc[key] >= 1 && this.hops.length < 160) {
                        this.hopAcc[key] -= 1;
                        const from = 2 + Math.random() * Math.min(36, (dir > 0 ? wi : wa) - 3);
                        const into = 2 + Math.random() * Math.min(36, (dir > 0 ? wa : wi) - 3);
                        this.hops.push({
                            kind,
                            x0: dir > 0 ? b + from : b - from,
                            x1: dir > 0 ? b - into : b + into,
                            y: band.y + ((1 + Math.floor(Math.random() * (lines - 1))) * band.h) / lines + 0.5,
                            age: 0,
                            life: 0.8
                        });
                    }
                    if (this.hopAcc[key] > 3) this.hopAcc[key] = 0;
                });
            }
            const scan = this.rate(`pgscan_${kind}`);
            if (scan > 0.05 && wi >= 4) {
                const speed = Math.max(24, Math.min(240, (wi * scan * M.PAGE_KIB) / Math.max(1, I.mb * 1024)));
                let pos = this.sweep[kind] == null ? I.x2 - 1 : this.sweep[kind] - speed * dt;
                if (pos < I.x + 1 || pos > I.x2) pos = I.x2 - 1;
                this.sweep[kind] = pos;
                [[0, 0.9], [3, 0.35], [6, 0.15]].forEach(([o, a]) => {
                    if (pos + o > I.x2) return;
                    ctx.beginPath();
                    ctx.moveTo(pos + o + 0.5, band.y - 2);
                    ctx.lineTo(pos + o + 0.5, band.y2 + 2);
                    ctx.strokeStyle = M.rgba(kind, a, 0.6);
                    ctx.lineWidth = 1;
                    ctx.stroke();
                });
            } else {
                this.sweep[kind] = null;
            }
        });
        for (let i = this.hops.length - 1; i >= 0; i--) {
            const hp = this.hops[i];
            hp.age += dt;
            if (hp.age >= hp.life) {
                this.hops[i] = this.hops[this.hops.length - 1];
                this.hops.pop();
                continue;
            }
            const k = hp.age / hp.life;
            const e = k * k * (3 - 2 * k);
            const x = hp.x0 + (hp.x1 - hp.x0) * e;
            const d = Math.sign(hp.x1 - hp.x0) || 1;
            const fade = Math.min(1, k / 0.15) * Math.min(1, (1 - k) / 0.3);
            ctx.beginPath();
            ctx.moveTo(x - d * 7, hp.y);
            ctx.lineTo(x, hp.y);
            ctx.strokeStyle = M.rgba(hp.kind, 0.95 * fade, 0.6);
            ctx.lineWidth = 1.2;
            ctx.stroke();
        }
    }

    drawMemoryFigure(x, y, w, h, dt) {
        const mv = this.telemetry?.memory_visual || {};
        const key = this.figureKey(x, y, w, h, mv);
        if (key !== this.figKey) {
            const prev = this.fig;
            const G = this.layoutFigure(x, y, w, h, mv);
            this.figKey = key;
            this.fig = G;
            if (G) {
                const keep = new Map(prev ? prev.flows.map((f) => [f.id, f.acc]) : []);
                G.flows.forEach((f) => { f.acc = keep.get(f.id) || 0; });
                this.renderStatic(G);
                this.rebindParticles(G);
            }
        }
        const G = this.fig;
        if (!G) {
            this.drawPanel(x, y, w, h, 'memory · MemTotal split by the kernel · page traffic', { alpha: 0.9 });
            this.label(this.ctx, this.telemetry ? 'no /proc/meminfo split in the payload yet' : 'waiting for /api/processes-realtime',
                x + 16, y + 48, '#7f95a2', 'start', 11);
            this.hits = [];
            return;
        }
        this.ctx.drawImage(this.staticCanvas, 0, 0, window.innerWidth, window.innerHeight);
        this.drawLru(G, dt);
        this.spawnParticles(G, dt);
        this.drawParticles(dt);
        if (this.hover) this.drawHover(G);
    }

    riverAt(G) {
        const rows = G.riverRows || [];
        if (!rows.length || this.lastMouseY < rows[rows.length - 1].y - 3) return null;
        const row = rows.reduce((a, q) => (Math.abs(q.y - this.lastMouseY) < Math.abs(a.y - this.lastMouseY) ? q : a), rows[0]);
        const scale = (G.R - G.L) / G.total;
        let cx = G.L;
        const seg = MemorySubsystemVisualization.SEGMENTS.find((s) => {
            const x2 = cx + (row.s.mb[s.id] || 0) * scale;
            const hit = this.lastMouseX >= cx && this.lastMouseX < x2;
            cx = x2;
            return hit;
        });
        return { row, seg };
    }

    tooltipLines(hit, G) {
        if (['fcell', 'fkind', 'fbud', 'frate', 'fslab', 'fproc'].includes(hit.kind)) return this.fieldTooltip(hit);
        const M = MemorySubsystemVisualization;
        const sum = G ? G.sum : (this.telemetry?.memory_visual?.summary || {});
        const pct = (mb) => `${((100 * mb) / Math.max(1, G ? G.total : Number(sum.total_mb) || 1)).toFixed(1)}% of RAM`;
        const segName = (s) => (['file', 'anon', 'slab'].includes(s.group) ? `${M.GROUP_NAMES[s.group]} · ${s.label}` : M.GROUP_NAMES[s.group]);
        switch (hit.kind) {
        case 'segment': {
            const s = hit.seg;
            const lines = [segName(s), `${M.fmtMiB(s.mb)} · ${pct(s.mb)}`, `/proc/meminfo ${s.src}`];
            if (s.group === 'anon' && Number(sum.shmem_mb) > 0) lines.push(`shmem ${M.fmtMiB(Number(sum.shmem_mb))} sits on the anon lists`);
            if (s.group === 'file') lines.push(`dirty ${Number(sum.dirty_mb || 0).toFixed(2)} · writeback ${Number(sum.writeback_mb || 0).toFixed(2)} MiB on the file lists`);
            if (s.group === 'anon' || s.group === 'file') {
                if (this.lruGen()) {
                    lines.push('multi-gen LRU: active is the two youngest generations;', 'aging between generations has no /proc/vmstat counter');
                } else {
                    lines.push(`activations ${M.fmtRate(this.shownRate('pgactivate'))} · deactivations ${M.fmtRate(this.shownRate('pgdeactivate'))}, both kinds`,
                        'pgactivate, pgdeactivate count anon and file together; split here by list size');
                }
                if (s.id.endsWith('_i')) lines.push(`reclaim scanned ${M.fmtRate(this.shownRate(`pgscan_${s.group}`))} pages · pgscan_${s.group}`);
            }
            if (s.id === 'other') lines.push('vmalloc, driver and other pages /proc/meminfo has no line for');
            return lines;
        }
        case 'river': {
            const at = G && this.riverAt(G);
            if (!at) return ['no history this far back yet', 'kept by this page from its polls since it opened, up to 10 min'];
            const lines = [M.fmtAgo(at.row.age)];
            if (at.seg) lines.push(`${segName(at.seg)} · ${M.fmtMiB(at.row.s.mb[at.seg.id] || 0)}`);
            lines.push('/proc/meminfo as this page polled it, up to 10 min back');
            return lines;
        }
        case 'inst':
            return {
                avail: ['available · MemAvailable, last 5 min', 'the kernel\'s estimate of what can be allocated without swapping', '/proc/meminfo MemAvailable'],
                psi: ['stalled on memory · avg10, last 5 min', 'some: share of time at least one task waited for memory', 'full: share of time all tasks did · /proc/pressure/memory'],
                faults: ['page faults per second, last 5 min', 'major faults wait for the disk · /proc/vmstat pgfault, pgmajfault'],
                io: ['block i/o, last 5 min · swap i/o included', '/proc/vmstat pgpgin, pgpgout (KiB)']
            }[hit.id] || [];
        case 'proc': {
            const g = hit.g;
            const perS = g.pids.reduce((a, pid) => a + (Number(this.procRates[pid]) || 0), 0);
            return [`${g.name}${g.n > 1 ? ` ×${g.n}` : ''} · pid ${g.pids.slice(0, 4).join(', ')}${g.pids.length > 4 ? ' …' : ''}`,
                `RSS ${M.fmtMiB(g.rss)} · anon ${M.fmtMiB(g.anon)} · file ${M.fmtMiB(g.file)}`,
                `swap ${M.fmtMiB(g.swap)} · page faults ${M.fmtRate(perS)}`,
                'VmRSS, RssAnon, RssFile, VmSwap of /proc/<pid>/status'];
        }
        case 'swap':
            return [`swap · ${M.fmtMiB(Number(sum.swap_used_mb) || 0)} of ${M.fmtMiB(Number(sum.swap_total_mb) || 0)} used`,
                `swap cache ${M.fmtMiB(Number(sum.swap_cached_mb) || 0)} · in RAM and in swap both`, '/proc/meminfo SwapTotal − SwapFree'];
        case 'files':
            return ['files on disk · what the page cache reads and writes back', '/proc/vmstat pgpgin, pgpgout (KiB)'];
        case 'flow': {
            const fl = hit.flow;
            const r = this.flowRate(fl);
            const text = {
                swapout: ['swap out · anon pages written to swap by reclaim', '/proc/vmstat pswpout (pages)'],
                swapin: ['swap in · anon pages read back on a fault', '/proc/vmstat pswpin (pages)'],
                read: ['read · pages read from disk, readahead and major faults', 'swap reads included · /proc/vmstat pgpgin (KiB)'],
                writeback: ['writeback · dirty pages written to disk', 'swap writes included · /proc/vmstat pgpgout (KiB)'],
                refault: ['refault · a file page reclaimed lately and read back', 'reclaim threw out what was still in use', '/proc/vmstat workingset_refault_file'],
                reclaim: ['reclaim · inactive file pages freed',
                    `kswapd ${M.fmtRate(this.shownRate('pgsteal_kswapd'))} · direct ${M.fmtRate(this.shownRate('pgsteal_direct'))} pages · stalls ${M.fmtRate(this.shownRate('allocstall'))}`,
                    `scanned anon ${M.fmtRate(this.shownRate('pgscan_anon'))} · file ${M.fmtRate(this.shownRate('pgscan_file'))} pages`,
                    '/proc/vmstat pgsteal_*, pgscan_anon, pgscan_file, allocstall_*']
            }[fl.id] || [fl.label];
            return [`${text[0]} · ${fl.count ? M.fmtRate(r) : M.fmtKiB(r)}`, ...text.slice(1)];
        }
        case 'strip': {
            const row = hit.row;
            const out = [`${row.label} · ${M.fmtMiB(Number(row.kb || 0) / 1024)} · ${Number(row.pct_of_ram || 0).toFixed(1)}% of RAM`,
                `/proc/meminfo ${M.STRIP_SOURCES[row.id] || row.id}`];
            if (hit.blk) out.push(`${hit.blk.name || '?'} · pid ${hit.blk.pid} · ${(Number(hit.blk.w || 0) * 100).toFixed(0)}% of the row`);
            return out;
        }
        default:
            return [];
        }
    }

    drawHover(G) {
        const ctx = this.ctx;
        const hit = this.hover;
        const M = MemorySubsystemVisualization;
        if (hit.kind === 'river' && G) {
            const at = this.riverAt(G);
            if (at) {
                ctx.beginPath();
                ctx.moveTo(G.L, at.row.y + 0.5);
                ctx.lineTo(G.R, at.row.y + 0.5);
                ctx.strokeStyle = M.rgba('fiber', 0.6, 0.5);
                ctx.lineWidth = 1;
                ctx.stroke();
            }
        } else if (hit.rect && !hit.noOutline) {
            ctx.strokeStyle = 'rgba(226, 240, 248, 0.75)';
            ctx.lineWidth = 1;
            ctx.strokeRect(hit.rect.x + 0.5, hit.rect.y + 0.5, hit.rect.w - 1, hit.rect.h - 1);
        }
        if (hit.kind === 'proc' && G) {
            const nm = G.names.find((q) => q.g === hit.g);
            (nm ? nm.strands : []).forEach((s) => (s.fibres || []).forEach((pts) => {
                M.polyline(ctx, pts);
                ctx.strokeStyle = M.rgba(s.kind, 0.6, 0.5);
                ctx.lineWidth = 0.8;
                ctx.stroke();
            }));
        }
        if (hit.kind === 'flow') {
            hit.flow.fibres.forEach((pts) => {
                M.polyline(ctx, pts);
                ctx.strokeStyle = M.rgba(hit.flow.tone, 0.85, 0.4);
                ctx.lineWidth = 1;
                ctx.stroke();
            });
        }
        const lines = this.tooltipLines(hit, G);
        if (!lines.length) return;
        ctx.font = '10px "Share Tech Mono", monospace';
        const tw = Math.max(...lines.map((t) => ctx.measureText(t).width)) + 20;
        const th = 12 + lines.length * 14;
        let tx = this.lastMouseX + 16;
        let ty = this.lastMouseY + 16;
        if (tx + tw > window.innerWidth - 8) tx = this.lastMouseX - tw - 12;
        if (ty + th > window.innerHeight - 8) ty = this.lastMouseY - th - 12;
        this.drawPanel(tx, ty, tw, th, '', { alpha: 0.94, showTitle: false });
        lines.forEach((t, i) => {
            ctx.fillStyle = i === 0 ? '#e2edf3' : '#9fb4c0';
            ctx.fillText(t, tx + 10, ty + 18 + i * 14);
        });
    }

    // ---- FIELD: physical memory in address order, one dash per run of pages ---

    static get FIELD_COLS() { return 128; }
    static get FIELD_CELLS_MAX() { return 12000; }
    // pageblock_order 9: the allocator keeps pages of one mobility together in these.
    static get PAGEBLOCK_PAGES() { return 512; }
    static get FIELD_TILT() { return 0.6; }
    static get FIELD_DEPTH() { return 1.8; }
    static get FLIP_MS() { return 1100; }
    static get SPIKES_PER_S() { return 64; }
    // Index is the kind code in field.kinds. The field has its own, stronger
    // colours: active lists bright, inactive dim, what the kernel keeps grey.
    static get FIELD_KINDS() {
        return [
            { id: 'hole', label: 'no RAM behind these addresses', group: 'hole', rgb: [52, 62, 70], a: 0.6, src: 'spanned − present · /proc/zoneinfo' },
            { id: 'reserved', label: 'reserved at boot', group: 'reserved', rgb: [84, 92, 104], a: 0.6, thin: true, src: 'present − managed · /proc/zoneinfo' },
            { id: 'free', label: 'free · whole blocks', group: 'free', rgb: [66, 84, 98], a: 0.85, thin: true, src: 'nr_free_pages by block size · /proc/buddyinfo' },
            { id: 'frag', label: 'free · smaller pieces', group: 'free', rgb: [104, 126, 140], a: 0.85, dots: true, src: 'nr_free_pages by block size · /proc/buddyinfo' },
            { id: 'slab_u', label: 'slab · unreclaimable', group: 'slab', rgb: [124, 102, 178], a: 0.8, src: 'SUnreclaim · /proc/meminfo' },
            { id: 'kernel', label: 'stacks, page tables, percpu', group: 'kernel', rgb: [150, 158, 172], a: 0.6, src: 'KernelStack + PageTables + Percpu · /proc/meminfo' },
            { id: 'other', label: 'unaccounted', group: 'other', rgb: [96, 104, 114], a: 0.55, src: 'managed less every other kind' },
            { id: 'slab_r', label: 'slab · reclaimable', group: 'slab', rgb: [184, 146, 240], a: 0.92, src: 'SReclaimable · /proc/meminfo' },
            { id: 'unev', label: 'unevictable', group: 'unev', rgb: [140, 140, 200], a: 0.7, src: 'nr_zone_unevictable · /proc/zoneinfo' },
            { id: 'anon_a', label: 'anonymous · active', group: 'anon', rgb: [112, 172, 255], a: 1, src: 'nr_zone_active_anon · /proc/zoneinfo' },
            { id: 'anon_i', label: 'anonymous · inactive', group: 'anon', rgb: [70, 104, 168], a: 0.85, src: 'nr_zone_inactive_anon · /proc/zoneinfo' },
            { id: 'file_a', label: 'page cache · active', group: 'file', rgb: [176, 232, 118], a: 1, src: 'nr_zone_active_file · /proc/zoneinfo' },
            { id: 'file_i', label: 'page cache · inactive', group: 'file', rgb: [70, 150, 128], a: 0.85, src: 'nr_zone_inactive_file · /proc/zoneinfo' }
        ];
    }
    static get FIELD_DIRTY() { return [226, 246, 196]; }
    // Far rows dim: alpha by depth band, far to near.
    static get FIELD_FOG() { return [0.55, 0.7, 0.85, 1]; }

    static rgbOf(rgb, a, lift = 0) {
        const hi = [236, 244, 248];
        const c = rgb.map((v, i) => Math.round(v + (hi[i] - v) * lift));
        return `rgba(${c[0]}, ${c[1]}, ${c[2]}, ${Math.max(0, Math.min(1, a)).toFixed(3)})`;
    }
    static get FK() {
        if (!this.fkCache) this.fkCache = Object.fromEntries(this.FIELD_KINDS.map((k, i) => [k.id, i]));
        return this.fkCache;
    }
    static get FIELD_LEGEND() {
        return ['anon_a', 'anon_i', 'file_a', 'file_i', 'dirty', 'unev', 'slab_r', 'slab_u', 'kernel', 'other', 'reserved', 'free', 'frag', 'hole'];
    }
    // Counters drawn under the field; pages are turned into KiB.
    static get FIELD_RATES() {
        const p = (r, ...ks) => ks.reduce((a, k) => a + (Number(r[k]) || 0), 0);
        return [
            { id: 'faults', label: 'page faults', count: true, get: (r) => p(r, 'pgfault'), src: '/proc/vmstat pgfault · minor and major' },
            { id: 'major', label: 'major faults', count: true, get: (r) => p(r, 'pgmajfault'), src: '/proc/vmstat pgmajfault · waited for the disk' },
            { id: 'refault', label: 'refaults', count: true, tone: 'amber', get: (r) => p(r, 'workingset_refault_file', 'workingset_refault_anon'), src: '/proc/vmstat workingset_refault_* · evicted, then wanted again' },
            { id: 'steal', label: 'reclaimed', get: (r) => p(r, 'pgsteal_kswapd', 'pgsteal_direct') * 4, src: '/proc/vmstat pgsteal_kswapd + pgsteal_direct' },
            { id: 'read', label: 'read from disk', get: (r) => p(r, 'pgpgin'), src: '/proc/vmstat pgpgin (KiB) · swap reads included' },
            { id: 'write', label: 'written back', get: (r) => p(r, 'pgpgout'), src: '/proc/vmstat pgpgout (KiB) · swap writes included' },
            { id: 'swap', label: 'swap in + out', get: (r) => p(r, 'pswpin', 'pswpout') * 4, src: '/proc/vmstat pswpin + pswpout' }
        ];
    }

    static hash01(n) {
        let h = (n | 0) ^ 0x9e3779b9;
        h = Math.imul(h ^ (h >>> 16), 0x85ebca6b);
        h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
        h ^= h >>> 16;
        return (h >>> 0) / 4294967296;
    }

    // Whole numbers in proportion to weights that add up to total.
    static apportion(weights, total) {
        const keys = Object.keys(weights);
        const sum = keys.reduce((a, k) => a + Math.max(0, weights[k]), 0);
        const out = Object.fromEntries(keys.map((k) => [k, 0]));
        if (!(sum > 0) || !(total > 0)) return out;
        let used = 0;
        const rem = keys.map((k) => {
            const exact = (Math.max(0, weights[k]) * total) / sum;
            out[k] = Math.floor(exact);
            used += out[k];
            return [k, exact - out[k]];
        }).sort((a, b) => b[1] - a[1]);
        for (let i = 0; i < total - used; i++) out[rem[i % rem.length][0]] += 1;
        return out;
    }

    static sortedBy(list, key) {
        return list.map((i) => [key(i), i]).sort((a, b) => a[0] - b[0]).map((e) => e[1]);
    }

    static fmtAddr(mib) {
        if (mib < 1024) return `${Math.round(mib)} MiB`;
        return `${+(mib / 1024).toFixed(2)} GiB`;
    }

    static fmtBlock(kib) {
        return kib >= 1024 ? `${+(kib / 1024).toFixed(1)}M` : `${Math.round(kib)}K`;
    }

    static fmtSize(kib) {
        return kib >= 1024 ? `${+(kib / 1024).toFixed(1)} MiB` : `${Math.round(kib)} KiB`;
    }

    // Dashes per zone from /proc/zoneinfo: the field is the physical address
    // range, so rows and zones sit where they are. Inside a zone the kernel
    // reports counts, not addresses, so the kinds are dealt onto its dashes:
    // free blocks aligned to their size, unmovable pages grouped by pageblock.
    // From one poll to the next only as many dashes change as counts did.
    buildField(mv, prev) {
        const M = MemorySubsystemVisualization;
        const FK = M.FK;
        const H = M.hash01;
        const NK = M.FIELD_KINDS.length;
        const UNSET = 255;
        const num = (v) => Number(v) || 0;
        const zones = (Array.isArray(mv.zones) ? mv.zones : [])
            .filter((z) => num(z.present) > 0 && num(z.spanned) > 0)
            .map((z) => ({ ...z, start: num(z.start_pfn), spanned: num(z.spanned) }))
            .sort((a, b) => a.start - b.start);
        if (!zones.length) return null;
        const pageKiB = num(mv.page_kib) || M.PAGE_KIB;
        const cols = M.FIELD_COLS;
        const lo = zones[0].start;
        const hi = Math.max(...zones.map((z) => z.start + z.spanned));
        const cellsFor = (p) => (Math.ceil(hi / (p * cols)) - Math.floor(lo / (p * cols))) * cols;
        let cp = 1;
        while (cellsFor(cp) > M.FIELD_CELLS_MAX) cp *= 2;
        const c = Math.round(Math.log2(cp));
        const base = Math.floor(lo / (cp * cols)) * cp * cols;
        const N = cellsFor(cp);
        const key = `${N}|${cp}|${base}|${zones.map((z) => `${z.name}:${z.start}:${z.spanned}`).join(',')}`;
        const inc = Boolean(prev && prev.key === key);
        const kinds = inc ? Uint8Array.from(prev.kinds) : new Uint8Array(N).fill(UNSET);
        const order = inc ? Uint8Array.from(prev.order) : new Uint8Array(N).fill(UNSET);
        const dirty = inc ? Uint8Array.from(prev.dirty) : new Uint8Array(N);
        const zoneOf = new Int16Array(N).fill(-1);
        const salt = inc ? prev.salt + 1 : 1;

        // Slab and kernel pages are node-wide in /proc/meminfo; each zone gets
        // its share of what its own counters leave over.
        const sum = mv.summary || {};
        const pg = (mb) => (num(mb) * 1024) / pageKiB;
        const node = {
            slab_r: pg(sum.sreclaimable_mb), slab_u: pg(sum.sunreclaim_mb),
            kernel: pg(sum.kernel_stack_mb) + pg(sum.page_tables_mb) + pg(sum.percpu_mb)
        };
        const lruOf = (z) => num(z.active_anon) + num(z.inactive_anon) + num(z.active_file) + num(z.inactive_file) + num(z.unevictable);
        const rest = zones.map((z) => Math.max(0, num(z.managed) - num(z.free) - lruOf(z)));
        const restSum = rest.reduce((a, b) => a + b, 0);
        const known = node.slab_r + node.slab_u + node.kernel;
        const fit = known > 0 ? Math.min(1, restSum / known) : 0;
        const recs = [];
        const blocks = [];
        const totals = {};
        let wpPages = 0;

        zones.forEach((z, zi) => {
            const blocksZ = new Map();
            blocks[zi] = blocksZ;
            const c0 = Math.max(0, Math.floor((z.start - base) / cp));
            let c1 = Math.min(N, Math.ceil((z.start + z.spanned - base) / cp));
            const next = zones[zi + 1];
            if (next) c1 = Math.min(c1, Math.floor((next.start - base) / cp));
            if (c1 <= c0) return;
            for (let i = c0; i < c1; i++) zoneOf[i] = zi;
            const share = restSum > 0 ? rest[zi] / restSum : 0;
            const pages = {
                hole: Math.max(0, z.spanned - num(z.present)),
                reserved: Math.max(0, num(z.present) - num(z.managed)),
                slab_u: node.slab_u * fit * share,
                kernel: node.kernel * fit * share,
                slab_r: node.slab_r * fit * share,
                unev: num(z.unevictable),
                anon_a: num(z.active_anon),
                anon_i: num(z.inactive_anon),
                file_a: num(z.active_file),
                file_i: num(z.inactive_file)
            };
            pages.other = Math.max(0, rest[zi] - pages.slab_u - pages.kernel - pages.slab_r);

            // Free blocks of a dash and up are whole dashes; below that they are
            // pieces among used pages. zoneinfo and buddyinfo are read a moment
            // apart, so the blocks are held to nr_free_pages.
            const buddy = (Array.isArray(z.buddy) ? z.buddy : []).map(num);
            const free = num(z.free);
            const want = [];
            let blockPages = 0;
            for (let o = buddy.length - 1; o >= 0; o--) {
                const n = buddy[o];
                if (!(n > 0)) continue;
                if (o >= c) {
                    want.push({ o, n, cells: 2 ** (o - c) });
                    blockPages += n * 2 ** o;
                } else if (o === buddy.length - 1) {
                    const n2 = Math.floor((n * 2 ** o) / cp);
                    if (n2 > 0) { want.push({ o, n: n2, cells: 1 }); blockPages += n2 * cp; }
                }
            }
            while (blockPages > free && want.length) {
                const w = want[want.length - 1];
                w.n -= 1;
                blockPages -= w.cells * cp;
                if (w.n <= 0) want.pop();
            }
            pages.frag = Math.max(0, free - blockPages);

            const zoneCells = c1 - c0;
            if (!inc) {
                const wantCells = want.reduce((a, w) => a + w.n * w.cells, 0);
                const pre = M.apportion(pages, Math.max(0, zoneCells - wantCells));
                for (let i = c1 - pre.hole; i < c1; i++) kinds[i] = FK.hole;
                for (let i = c0; i < Math.min(c1, c0 + pre.reserved); i++) kinds[i] = FK.reserved;
            }
            const probe = (s, seed) => {
                const first = Math.ceil(c0 / s);
                const m = Math.floor(c1 / s) - first;
                if (m <= 0) return -1;
                let k = Math.floor(H(seed) * m);
                for (let t = 0; t < m; t++, k = (k + 1) % m) {
                    const s0 = (first + k) * s;
                    let ok = true;
                    for (let j = s0; j < s0 + s && ok; j++) {
                        ok = order[j] === UNSET && kinds[j] !== FK.hole && kinds[j] !== FK.reserved;
                    }
                    if (ok) return s0;
                }
                return -1;
            };
            const cellsOf = (o) => (o >= c ? 2 ** (o - c) : 1);
            const pool = [];
            const released = [];
            if (inc) {
                (prev.blocks[zi] || new Map()).forEach((starts, o) => {
                    const w = want.find((q) => q.o === o);
                    const keep = w ? Math.min(w.n, starts.length) : 0;
                    starts.slice(keep).forEach((s0) => {
                        for (let j = s0; j < s0 + cellsOf(o); j++) { order[j] = UNSET; kinds[j] = UNSET; }
                        released.push([s0, cellsOf(o)]);
                    });
                    if (keep) blocksZ.set(o, starts.slice(0, keep));
                });
            }
            // A block that went away was most likely split: smaller new blocks
            // go into its place first.
            const inReleased = (s) => {
                for (const [r0, len] of released) {
                    for (let s0 = r0; s0 + s <= r0 + len; s0 += s) {
                        let ok = true;
                        for (let j = s0; j < s0 + s && ok; j++) ok = order[j] === UNSET;
                        if (ok) return s0;
                    }
                }
                return -1;
            };
            let leftover = 0;
            want.forEach((w) => {
                const have = blocksZ.get(w.o) || [];
                for (let b = have.length; b < w.n; b++) {
                    let s0 = inReleased(w.cells);
                    if (s0 < 0) s0 = probe(w.cells, zi * 104729 + w.o * 7919 + b * 31 + salt * 613);
                    if (s0 < 0) { leftover += w.cells; continue; }
                    for (let j = s0; j < s0 + w.cells; j++) { order[j] = w.o; kinds[j] = FK.free; }
                    have.push(s0);
                }
                if (have.length) blocksZ.set(w.o, have);
            });
            let blockCells = 0;
            blocksZ.forEach((starts, o) => { blockCells += starts.length * cellsOf(o); });
            pages.frag += leftover * cp;
            const cnt = M.apportion(pages, zoneCells - blockCells);

            if (!inc) {
                // First deal: unmovable and reclaimable kinds share pageblocks,
                // free pieces are scattered, the LRU lists come in short runs.
                const need = { ...cnt };
                const open = [];
                for (let i = c0; i < c1; i++) {
                    if (order[i] !== UNSET) continue;
                    if (kinds[i] === FK.hole) need.hole -= 1;
                    else if (kinds[i] === FK.reserved) need.reserved -= 1;
                    else open.push(i);
                }
                const pbC = Math.max(1, M.PAGEBLOCK_PAGES / cp);
                const seq = M.sortedBy(open, (i) => H(Math.floor(i / pbC) * 31 + zi * 1009 + 7) + (i % pbC) * 1e-9);
                let p = 0;
                ['hole', 'reserved', 'slab_u', 'kernel', 'other', 'slab_r'].forEach((id) => {
                    for (let n = 0; n < need[id] && p < seq.length; n++) kinds[seq[p++]] = FK[id];
                });
                const mov = seq.slice(p);
                const byScatter = M.sortedBy(mov, (i) => H(i * 2654435761 + 3));
                byScatter.slice(0, need.frag).forEach((i) => { kinds[i] = FK.frag; });
                const runKey = (i) => {
                    const sh = H((i >> 3) * 7 + 99) < 0.5 ? 1 : 2;
                    return H((i >> sh) * 40503 + zi * 13 + sh) + H(i + 17) * 1e-6;
                };
                const lru = M.sortedBy(byScatter.slice(need.frag), runKey);
                let q = 0;
                ['unev', 'anon_a', 'anon_i', 'file_a', 'file_i'].forEach((id) => {
                    for (let n = 0; n < need[id] && q < lru.length; n++) kinds[lru[q++]] = FK[id];
                });
                while (q < lru.length) kinds[lru[q++]] = FK.other;
            }

            // Every kind to its count, moving as few dashes as possible.
            const have = new Array(NK).fill(0);
            for (let i = c0; i < c1; i++) {
                if (order[i] !== UNSET) continue;
                if (kinds[i] === UNSET || kinds[i] === FK.free) {
                    kinds[i] = UNSET;
                    pool.push({ i, from: FK.free });
                } else {
                    have[kinds[i]] += 1;
                }
            }
            for (let k = 0; k < NK; k++) {
                const s = have[k] - (cnt[M.FIELD_KINDS[k].id] || 0);
                if (k === FK.free || s <= 0) continue;
                const cand = [];
                for (let i = c0; i < c1; i++) if (order[i] === UNSET && kinds[i] === k) cand.push(i);
                M.sortedBy(cand, (i) => H(i * 7 + salt * 977 + k)).slice(0, s).forEach((i) => {
                    kinds[i] = UNSET;
                    pool.push({ i, from: k });
                });
                have[k] -= s;
            }
            for (let k = 0; k < NK && pool.length; k++) {
                const d = (cnt[M.FIELD_KINDS[k].id] || 0) - have[k];
                if (k === FK.free || d <= 0) continue;
                const g = M.FIELD_KINDS[k].group;
                const rank = (e) => (M.FIELD_KINDS[e.from].group === g ? 0 : (M.FIELD_KINDS[e.from].group === 'free' ? 1 : 2));
                const take = M.sortedBy(pool.map((_, j) => j), (j) => rank(pool[j]) + H(pool[j].i + salt) * 0.5).slice(0, d);
                take.forEach((j) => { kinds[pool[j].i] = k; });
                const gone = new Set(take);
                const keep = pool.filter((_, j) => !gone.has(j));
                pool.length = 0;
                pool.push(...keep);
                have[k] += take.length;
            }
            pool.forEach((e) => { kinds[e.i] = FK.other; });

            // Dirty and writeback pages are file pages; any in a dash marks it.
            const wp = num(z.write_pending);
            wpPages += wp;
            const files = [];
            for (let i = c0; i < c1; i++) {
                if (kinds[i] === FK.file_a || kinds[i] === FK.file_i) files.push(i);
                else dirty[i] = 0;
            }
            const wantD = Math.min(files.length, wp > 0 ? Math.ceil(wp / cp) : 0);
            const on = files.filter((i) => dirty[i]);
            if (on.length > wantD) M.sortedBy(on, (i) => H(i + salt * 31)).slice(0, on.length - wantD).forEach((i) => { dirty[i] = 0; });
            if (on.length < wantD) {
                M.sortedBy(files.filter((i) => !dirty[i]), (i) => H(i * 3 + salt * 17)).slice(0, wantD - on.length).forEach((i) => { dirty[i] = 1; });
            }

            Object.entries(pages).forEach(([k, v]) => { totals[k] = (totals[k] || 0) + v; });
            totals.free = (totals.free || 0) + blockPages;
            recs[zi] = {
                name: z.name, node: num(z.node), c0, c1, pages: { ...pages, free: blockPages }, buddy,
                start: z.start, end: z.start + z.spanned, present: num(z.present), managed: num(z.managed), wp
            };
        });
        for (let i = 0; i < N; i++) {
            if (zoneOf[i] < 0) { kinds[i] = FK.hole; order[i] = UNSET; }
        }
        return { key, N, cp, c, cols, base, pageKiB, kinds, order, dirty, zoneOf, zones: recs, blocks, totals, wpPages, salt };
    }

    updateField(mv) {
        const M = MemorySubsystemVisualization;
        const prev = this.field;
        const F = this.buildField(mv, prev);
        if (!F) { this.field = null; return; }
        const now = performance.now();
        if (prev && prev.key === F.key) {
            const shown = prev.shown;
            prev.flips.forEach((f) => { shown[f.i] = f.to; });
            F.shown = shown;
            F.flashes = prev.flashes;
            F.spikes = prev.spikes;
            F.pfnQueue = prev.pfnQueue || [];
            F.flips = [];
            for (let i = 0; i < F.N; i++) {
                if (F.kinds[i] !== shown[i]) F.flips.push({ i, to: F.kinds[i], at: now + Math.random() * M.FLIP_MS });
            }
            F.flips.sort((a, b) => a.at - b.at);
            F.lastFlips = F.flips.length;
        } else {
            F.shown = Uint8Array.from(F.kinds);
            F.flips = [];
            F.flashes = [];
            F.spikes = [];
            F.pfnQueue = [];
            F.lastFlips = 0;
        }
        this.slabInfo = mv.slab && mv.slab.source?.available ? mv.slab : null;
        this.memEvents = mv.mem_events && mv.mem_events.available ? mv.mem_events : null;
        if (this.memEvents && this.memEvents.ts !== this.lastMemEvTs) {
            this.lastMemEvTs = this.memEvents.ts;
            const samples = Array.isArray(this.memEvents.samples) ? this.memEvents.samples : [];
            const n = samples.length;
            samples.forEach((s, idx) => {
                const cell = Math.floor((Number(s.pfn) - F.base) / F.cp);
                if (cell < 0 || cell >= F.N) return;
                F.pfnQueue.push({
                    i: cell, order: Number(s.order) || 0, kind: s.kind, comm: s.comm || '?',
                    at: now + (n > 1 ? (idx / n) * M.FLIP_MS : 0)
                });
            });
            F.pfnQueue.sort((a, b) => a.at - b.at);
            if (F.pfnQueue.length > 240) F.pfnQueue = F.pfnQueue.slice(-240);
        }
        F.paths = null;
        this.field = F;
    }

    // The plane leans back: row 0, the lowest addresses, is the far edge.
    layoutField(x, y, w, h, F) {
        const M = MemorySubsystemVisualization;
        const panelW = Math.max(250, Math.min(360, Math.round(w * 0.25)));
        const labelW = 74;
        const fw = w - panelW - 28;
        const Wp = fw - labelW - 8;
        const rows = F.N / F.cols;
        const cellW = Wp / F.cols;
        const sin = Math.sin(M.FIELD_TILT);
        const cos = Math.cos(M.FIELD_TILT);
        const k = M.FIELD_DEPTH;
        const avail = h - 56;
        const Hp = Math.min((avail * (k + sin)) / (cos * k), rows * cellW * 2.1);
        const D = k * Hp;
        const ph = (Hp * cos * k) / (k + sin);
        const baseY = y + 30 + (avail + ph) / 2;
        const cx = x + labelW + Wp / 2;
        const half = Wp / 2;
        const proj = (u, v) => {
            const a = Hp - v;
            const s = D / (D + a * sin);
            return { x: cx + (u - half) * s, y: baseY - a * cos * s, s };
        };
        const unproj = (X, Y) => {
            const e = baseY - Y;
            const den = cos * D - e * sin;
            if (den <= 0) return null;
            const a = (e * D) / den;
            const s = D / (D + a * sin);
            return { u: (X - cx) / s + half, v: Hp - a };
        };
        const cellH = Hp / rows;
        const thick = Math.max(1.8, Math.min(cellH * 0.42, cellW * 0.5, 4.4));
        const rowsG = [];
        for (let r = 0; r < rows; r++) {
            const vm = (r + 0.5) * cellH;
            const t = proj(0, vm - thick / 2);
            const b = proj(0, vm + thick / 2);
            const m = proj(0, vm);
            rowsG.push({ yT: t.y, sT: t.s, yB: b.y, sB: b.s, yM: m.y, sM: m.s });
        }
        return {
            key: `${x}|${y}|${w}|${h}|${F.N}|${F.cols}`, x, y, w, h, Wp, Hp, cellW, cellH, rows, cx, half, proj, unproj, rowsG,
            gap: cellW * 0.2, panel: { x: x + w - panelW, y, w: panelW, h }
        };
    }

    quadTo(path, G, r, u0, u1, thin = false, up = 1) {
        const R = G.rowsG[r];
        let yT = R.yT;
        let sT = R.sT;
        if (thin) {
            yT = R.yM - (R.yM - R.yT) * 0.42;
            sT = R.sM;
        }
        const yB = thin ? R.yM + (R.yB - R.yM) * 0.42 : R.yB;
        const sB = thin ? R.sM : R.sB;
        if (up !== 1) yT = yB - (yB - yT) * up;
        path.moveTo(G.cx + (u0 - G.half) * sT, yT);
        path.lineTo(G.cx + (u1 - G.half) * sT, yT);
        path.lineTo(G.cx + (u1 - G.half) * sB, yB);
        path.lineTo(G.cx + (u0 - G.half) * sB, yB);
        path.closePath();
    }

    // One cell's mark: dashes leave a gap, whole free blocks run on into one
    // line, free pieces are dotted.
    cellMark(path, G, F, i, kind, up = 1) {
        const r = Math.floor(i / F.cols);
        const u0 = (i % F.cols) * G.cellW;
        const w = G.cellW;
        if (kind.id === 'hole') {
            if (F.zoneOf[i] >= 0) this.quadTo(path, G, r, u0 + w * 0.42, u0 + w * 0.58, true, up);
        } else if (kind.dots) {
            [0.08, 0.4, 0.72].forEach((f) => this.quadTo(path, G, r, u0 + w * f, u0 + w * (f + 0.18), false, up));
        } else if (kind.id === 'free') {
            this.quadTo(path, G, r, u0, u0 + w, true, up);
        } else {
            this.quadTo(path, G, r, u0 + G.gap, u0 + w - G.gap, kind.thin, up);
        }
    }

    buildFieldPaths(F, G) {
        const M = MemorySubsystemVisualization;
        const FK = M.FK;
        const bands = M.FIELD_FOG.length;
        const paths = M.FIELD_KINDS.map(() => M.FIELD_FOG.map(() => new Path2D()));
        const dirtyPath = new Path2D();
        for (let i = 0; i < F.N; i++) {
            const k = F.shown[i];
            const kind = M.FIELD_KINDS[k];
            if (!kind) continue;
            const band = Math.min(bands - 1, Math.floor((Math.floor(i / F.cols) / G.rows) * bands));
            this.cellMark(paths[k][band], G, F, i, kind);
            if (F.dirty[i] && (k === FK.file_a || k === FK.file_i)) {
                const r = Math.floor(i / F.cols);
                const u1 = (i % F.cols) * G.cellW + G.cellW - G.gap;
                this.quadTo(dirtyPath, G, r, u1 - G.cellW * 0.26, u1, false, 2.2);
            }
        }
        F.paths = { paths, dirtyPath, at: performance.now() };
    }

    // Events per spike, 1-2-5 steps, kept until the rate moves well away.
    static spikeQuantum(rate, q) {
        const per = rate / MemorySubsystemVisualization.SPIKES_PER_S;
        if (q && per <= q * 2 && per >= q / 4) return q;
        if (!(per > 1)) return 1;
        for (let e = 1; ; e *= 10) {
            const n = [1, 2, 5].map((m) => m * e).find((v) => v >= per);
            if (n) return n;
        }
    }

    // Spikes stand for counted events at their rate; the dash a spike rises
    // from is any dash of the kind the event touches, not where it happened.
    spawnSpikes(F, dt) {
        const M = MemorySubsystemVisualization;
        const FK = M.FK;
        const lruKinds = [FK.anon_a, FK.anon_i, FK.file_a, FK.file_i];
        const fileKinds = [FK.file_a, FK.file_i];
        const pick = (ok) => {
            for (let t = 0; t < 16; t++) {
                const i = Math.floor(Math.random() * F.N);
                if (ok.includes(F.shown[i])) return i;
            }
            return -1;
        };
        this.spikeQ = this.spikeQ || {};
        this.spikeAcc = this.spikeAcc || {};
        const kinds = [
            ...(this.memEvents ? [] : [{ id: 'fault', rate: Math.max(0, this.shownRate('pgfault') - this.shownRate('pgmajfault')), on: lruKinds, life: 0.6, h: 16, lift: 0.45 }]),
            { id: 'major', rate: this.shownRate('pgmajfault'), on: lruKinds, life: 1.1, h: 36, lift: 0.85 },
            { id: 'refault', rate: this.shownRate('workingset_refault_file') + this.shownRate('workingset_refault_anon'), on: lruKinds, life: 1.1, h: 28, tone: 'amber' }
        ];
        kinds.forEach((s) => {
            const q = M.spikeQuantum(s.rate, this.spikeQ[s.id]);
            this.spikeQ[s.id] = q;
            let acc = (this.spikeAcc[s.id] || 0) + (s.rate * dt) / q;
            for (let n = 0; acc >= 1 && n < 12; n++) {
                acc -= 1;
                const ok = s.id === 'refault' && this.shownRate('workingset_refault_anon') < this.shownRate('workingset_refault_file') ? fileKinds : s.on;
                const i = pick(ok);
                if (i >= 0 && F.spikes.length < 500) {
                    F.spikes.push({ i, t0: performance.now(), life: s.life * (0.8 + Math.random() * 0.4), h: s.h * (0.7 + Math.random() * 0.6), lift: s.lift || 0, tone: s.tone });
                }
            }
            this.spikeAcc[s.id] = Math.min(acc, 4);
        });
    }

    drawFieldView(x, y, w, h, dt) {
        const M = MemorySubsystemVisualization;
        const ctx = this.ctx;
        const F = this.field;
        const hits = [];
        if (!F) {
            this.label(ctx, this.telemetry ? 'no /proc/zoneinfo in the payload yet' : 'waiting for /api/processes-realtime',
                x + 16, y + 48, '#7f95a2', 'start', 11);
            this.hits = hits;
            return;
        }
        let G = this.fieldGeom;
        if (!G || G.key !== `${x}|${y}|${w}|${h}|${F.N}|${F.cols}`) {
            G = this.layoutField(x, y, w, h, F);
            this.fieldGeom = G;
            F.paths = null;
        }
        const now = performance.now();
        let landed = false;
        while (F.flips.length && F.flips[0].at <= now) {
            const f = F.flips.shift();
            F.shown[f.i] = f.to;
            F.flashes.push({ i: f.i, t0: now });
            landed = true;
        }
        if (!F.paths || (landed && now - F.paths.at > 90) || (F.paths.stale && now - F.paths.at > 90)) this.buildFieldPaths(F, G);
        else if (landed) F.paths.stale = true;
        while (F.pfnQueue && F.pfnQueue.length && F.pfnQueue[0].at <= now) {
            const ev = F.pfnQueue.shift();
            if (F.spikes.length < 500) {
                const isCompact = ev.kind === 'compact';
                const isAlloc = ev.kind === 'alloc';
                F.spikes.push({
                    i: ev.i, t0: now,
                    life: isCompact ? 1.2 : (isAlloc ? 0.75 + Math.min(4, ev.order) * 0.12 : 0.55),
                    h: isCompact ? 34 : (isAlloc ? 14 + Math.min(5, ev.order) * 6 : 10 + Math.min(4, ev.order) * 4),
                    rgb: isCompact ? null : (isAlloc ? [126, 212, 255] : [104, 194, 174]),
                    tone: isCompact ? 'amber' : null,
                    lift: isAlloc ? 0.35 : 0.15,
                    comm: ev.comm, realPfn: true
                });
            }
        }
        this.spawnSpikes(F, dt);

        // The plane's edge, then the dashes by kind.
        const corners = [G.proj(0, 0), G.proj(G.Wp, 0), G.proj(G.Wp, G.Hp), G.proj(0, G.Hp)];
        M.polyline(ctx, corners);
        ctx.closePath();
        ctx.strokeStyle = 'rgba(140, 168, 210, 0.12)';
        ctx.lineWidth = 1;
        ctx.stroke();
        const hk = this.hover && this.hover.kind === 'fkind' ? this.hover.id : (this.hover && this.hover.kind === 'fslab' ? 'slab' : null);
        M.FIELD_KINDS.forEach((kd, k) => {
            let a = kd.a;
            let lift = 0;
            if (hk === 'slab') {
                if (kd.group === 'slab') { a = 1; lift = 0.35; } else a *= 0.2;
            } else if (hk && hk !== 'dirty') {
                if (kd.id === hk) { a = 1; lift = 0.35; } else a *= 0.18;
            } else if (hk === 'dirty') a *= 0.3;
            M.FIELD_FOG.forEach((fog, b) => {
                ctx.fillStyle = M.rgbOf(kd.rgb, a * fog, lift);
                ctx.fill(F.paths.paths[k][b]);
            });
        });
        ctx.fillStyle = M.rgbOf(M.FIELD_DIRTY, hk && hk !== 'dirty' ? 0.2 : 1);
        ctx.fill(F.paths.dirtyPath);

        // Dashes that changed kind since the last poll light up as they land.
        F.flashes = F.flashes.filter((f) => now - f.t0 < 700);
        F.flashes.forEach((f) => {
            const kd = M.FIELD_KINDS[F.shown[f.i]];
            if (!kd) return;
            const age = (now - f.t0) / 700;
            const p = new Path2D();
            this.cellMark(p, G, F, f.i, kd, 1 + 1.8 * (1 - age));
            ctx.fillStyle = M.rgbOf(kd.rgb, 1, 0.3 + 0.6 * (1 - age));
            ctx.fill(p);
        });

        F.spikes = F.spikes.filter((s) => (now - s.t0) / 1000 < s.life);
        F.spikes.forEach((s) => {
            const age = (now - s.t0) / 1000 / s.life;
            const r = Math.floor(s.i / F.cols);
            const R = G.rowsG[r];
            const u = ((s.i % F.cols) + 0.5) * G.cellW;
            const sx = G.cx + (u - G.half) * R.sT;
            const len = s.h * R.sM * Math.min(1, age * 7);
            ctx.beginPath();
            ctx.moveTo(sx, R.yT);
            ctx.lineTo(sx, R.yT - len);
            const kd = M.FIELD_KINDS[F.shown[s.i]] || M.FIELD_KINDS[M.FK.anon_a];
            const hProc = this.hover && this.hover.kind === 'fproc' ? this.hover.p.comm : null;
            const dim = hProc && s.comm !== hProc ? 0.2 : 1;
            const alpha = ((1 - age) ** 1.2) * dim;
            ctx.strokeStyle = s.tone ? M.rgba(s.tone, alpha) : M.rgbOf(s.rgb || kd.rgb, alpha, s.lift);
            ctx.lineWidth = (hProc && s.comm === hProc) ? 2 : (s.h > 24 ? 1.6 : 1.2);
            ctx.stroke();
        });

        this.drawFieldMarks(ctx, G, F);
        hits.push({
            kind: 'fcell',
            test: (mx, my) => {
                const p = G.unproj(mx, my);
                if (!p || p.u < 0 || p.u >= G.Wp || p.v < 0 || p.v >= G.Hp) return false;
                const cell = Math.floor(p.v / G.cellH) * F.cols + Math.floor(p.u / G.cellW);
                this.hoverCell = cell;
                return cell >= 0 && cell < F.N;
            }
        });
        this.drawFieldPanel(ctx, G, F, hits);
        this.hits = hits;
        if (this.hover && this.hover.kind === 'fcell' && this.hoverCell != null) {
            const kd = M.FIELD_KINDS[F.shown[this.hoverCell]];
            const p = new Path2D();
            const r = Math.floor(this.hoverCell / F.cols);
            const u0 = (this.hoverCell % F.cols) * G.cellW;
            this.quadTo(p, G, r, u0 - 1, u0 + G.cellW + 1, false, 2.6);
            ctx.strokeStyle = kd ? M.rgbOf(kd.rgb, 1, 0.75) : M.rgba('fiber', 0.95, 0.8);
            ctx.lineWidth = 1;
            ctx.stroke(p);
        }
        if (this.hover) this.drawHover(null);
    }

    // Address ticks down the left edge and a step line where each zone starts.
    drawFieldMarks(ctx, G, F) {
        const M = MemorySubsystemVisualization;
        const step = Math.max(1, Math.round(G.rows / 8));
        const zoneRows = new Set();
        F.zones.forEach((z, zi) => {
            if (!z) return;
            const r0 = Math.floor(z.c0 / F.cols);
            const u0 = (z.c0 % F.cols) * G.cellW;
            const yTop = r0 * G.cellH;
            const yBot = yTop + G.cellH;
            if (zi > 0 || z.c0 > 0) {
                const pts = (u0 > 0
                    ? [[0, yBot], [u0, yBot], [u0, yTop], [G.Wp, yTop]]
                    : [[0, yTop], [G.Wp, yTop]]).map(([u, v]) => G.proj(u, v));
                M.polyline(ctx, pts);
                ctx.strokeStyle = M.rgba('fiber', 0.55, 0.3);
                ctx.lineWidth = 1;
                ctx.stroke();
            }
            const range = `${M.fmtAddr((z.start * F.pageKiB) / 1024)} – ${M.fmtAddr((z.end * F.pageKiB) / 1024)}`;
            if (u0 > G.cellW * 4) {
                const p = G.proj(u0, yTop);
                const top = G.proj(u0, 0).y - 16;
                ctx.beginPath();
                ctx.moveTo(p.x + 0.5, p.y);
                ctx.lineTo(p.x + 0.5, top + 4);
                ctx.strokeStyle = M.rgba('fiber', 0.45, 0.3);
                ctx.stroke();
                this.label(ctx, `${z.name}`, p.x + 5, top, '#c9dde6', 'start', 10);
                ctx.font = '10px "Share Tech Mono", monospace';
                this.label(ctx, range, p.x + 9 + ctx.measureText(z.name).width, top, '#5f7684', 'start', 9);
            } else {
                const p = G.proj(0, yTop + G.cellH * 0.5);
                this.label(ctx, z.name, p.x - 10, p.y - 3, '#c9dde6', 'end', 10);
                this.label(ctx, range, p.x - 10, p.y + 9, '#5f7684', 'end', 9);
                zoneRows.add(r0);
                zoneRows.add(r0 + 1);
            }
        });
        for (let r = step; r < G.rows; r += step) {
            if (zoneRows.has(r) || zoneRows.has(r - 1)) continue;
            const p = G.proj(0, r * G.cellH);
            ctx.beginPath();
            ctx.moveTo(p.x - 6, p.y + 0.5);
            ctx.lineTo(p.x - 2, p.y + 0.5);
            ctx.strokeStyle = 'rgba(127, 149, 162, 0.4)';
            ctx.lineWidth = 1;
            ctx.stroke();
            this.label(ctx, M.fmtAddr(((F.base + r * F.cp * F.cols) * F.pageKiB) / 1024), p.x - 9, p.y + 3, '#4c5d69', 'end', 9);
        }
    }

    drawFieldPanel(ctx, G, F, hits) {
        const M = MemorySubsystemVisualization;
        const P = G.panel;
        const x = P.x;
        const R = P.x + P.w;
        let y = P.y + 18;
        const mib = (p) => M.fmtMiB((p * F.pageKiB) / 1024);
        const totalPages = F.zones.reduce((a, z) => a + (z ? z.present : 0), 0);
        const dash = M.fmtSize(F.cp * F.pageKiB);
        this.label(ctx, 'physical memory', x, y, '#e2edf3', 'start', 12);
        this.label(ctx, `${mib(totalPages)} · ${F.zones.filter(Boolean).length} zones`, R, y, '#7f95a2', 'end', 10);
        y += 16;
        this.label(ctx, `1 dash = ${dash} · a row = ${M.fmtAddr((F.cp * F.cols * F.pageKiB) / 1024)} · address order`, x, y, '#7f95a2', 'start', 10);
        y += 22;

        const legend = M.FIELD_LEGEND.filter((id) => id !== 'hole' || (F.totals.hole || 0) >= F.cp);
        const total = Math.max(1, totalPages);
        const rowH = 15;
        legend.forEach((id) => {
            const kd = id === 'dirty' ? null : M.FIELD_KINDS[M.FK[id]];
            const pages = id === 'dirty' ? F.wpPages : (F.totals[id] || 0);
            const sy = y - 4;
            const sw = new Path2D();
            if (!kd) {
                sw.rect(x, sy - 1.5, 14, 3);
                ctx.fillStyle = M.rgbOf(M.FIELD_KINDS[M.FK.file_i].rgb, 0.85);
                ctx.fill(sw);
                ctx.fillStyle = M.rgbOf(M.FIELD_DIRTY, 1);
                ctx.fillRect(x + 10, sy - 4.5, 4, 6);
            } else {
                if (kd.dots) [0, 6, 12].forEach((o) => sw.rect(x + o, sy - 1.5, 3, 3));
                else if (kd.id === 'hole') sw.rect(x + 6, sy - 0.6, 3, 1.4);
                else sw.rect(x, kd.thin ? sy - 0.7 : sy - 1.5, kd.id === 'free' ? 18 : 14, kd.thin ? 1.4 : 3);
                ctx.fillStyle = M.rgbOf(kd.rgb, kd.a);
                ctx.fill(sw);
            }
            const hot = this.hover && this.hover.kind === 'fkind' && this.hover.id === id;
            this.label(ctx, kd ? kd.label : 'dirty or under writeback', x + 26, y, hot ? '#e2edf3' : '#9fb4c0', 'start', 10);
            this.label(ctx, `${mib(pages)}`, R, y, hot ? '#e2edf3' : '#c9dde6', 'end', 10);
            hits.push({ rect: { x: x - 4, y: y - rowH + 4, w: P.w + 8, h: rowH }, kind: 'fkind', id, pages, pct: (100 * pages) / total, noOutline: true });
            y += rowH;
        });

        // Free blocks by size, per zone: what the buddy allocator can hand out.
        y += 14;
        this.label(ctx, 'free blocks by size · /proc/buddyinfo', x, y, '#7f95a2', 'start', 10);
        y += 6;
        const zs = F.zones.filter((z) => z && z.buddy.length);
        const orders = Math.max(0, ...zs.map((z) => z.buddy.length));
        const rateRows = M.FIELD_RATES.length;
        const slabCaches = this.slabInfo && Array.isArray(this.slabInfo.caches) ? this.slabInfo.caches : [];
        const ebpfProcs = this.memEvents && Array.isArray(this.memEvents.procs) ? this.memEvents.procs : [];
        const extraNeed = (slabCaches.length ? 96 : 0) + (ebpfProcs.length ? 84 : 0);
        const room = P.y + P.h - y - (48 + rateRows * 16 + extraNeed) - zs.length * 18;
        const bh = Math.max(6, Math.min(10, Math.floor(room / Math.max(1, zs.length * orders))));
        const maxPages = Math.max(1, ...zs.flatMap((z) => z.buddy.map((n, o) => n * 2 ** o)));
        const barX = x + 40;
        const barW = P.w - 40 - 52;
        zs.forEach((z) => {
            y += 14;
            this.label(ctx, `${z.name} · free ${mib(z.pages.free + z.pages.frag)}`, x, y, '#9fb4c0', 'start', 10);
            y += 4;
            z.buddy.forEach((n, o) => {
                y += bh;
                const pages = n * 2 ** o;
                const len = n > 0 ? Math.max(1.5, (barW * pages) / maxPages) : 0;
                const whole = o >= F.c;
                if (bh >= 9 || o % 2 === 0 || o === z.buddy.length - 1) {
                    this.label(ctx, M.fmtBlock(2 ** o * F.pageKiB), barX - 8, y, whole ? '#7f95a2' : '#4c5d69', 'end', 9);
                }
                if (len > 0) {
                    if (whole) {
                        ctx.fillStyle = M.rgba('free', 0.75, 0.25);
                        ctx.fillRect(barX, y - 4, len, 2);
                    } else {
                        ctx.fillStyle = M.rgba('free', 0.9, 0.15);
                        for (let px = 0; px < len; px += 4) ctx.fillRect(barX + px, y - 4, Math.min(2, len - px), 2);
                    }
                }
                if (n > 0) this.label(ctx, `${n}`, R, y, '#5f7684', 'end', 9);
                hits.push({ rect: { x: x - 4, y: y - bh + 1, w: P.w + 8, h: bh }, kind: 'fbud', z, o, n, noOutline: true });
            });
        });

        // The counters behind the spikes and the flips, last five minutes.
        y += 26;
        this.label(ctx, 'page traffic · last 5 min', x, y, '#7f95a2', 'start', 10);
        const t1 = this.history.length ? this.history[this.history.length - 1].t : Date.now();
        const hist = this.history.filter((s) => s.rates && t1 - s.t <= M.TRACE_S * 1000);
        const sparkX = x + 112;
        const sparkW = Math.max(40, P.w - 112 - 70);
        M.FIELD_RATES.forEach((rd) => {
            y += 16;
            const now = rd.get(this.shown);
            const vals = hist.map((s) => rd.get(s.rates));
            const peak = Math.max(1e-9, ...vals);
            const hot = this.hover && this.hover.kind === 'frate' && this.hover.rd.id === rd.id;
            this.label(ctx, rd.label, x, y, hot ? '#e2edf3' : '#9fb4c0', 'start', 10);
            ctx.beginPath();
            ctx.moveTo(sparkX, y + 0.5);
            ctx.lineTo(sparkX + sparkW, y + 0.5);
            ctx.strokeStyle = 'rgba(127, 149, 162, 0.16)';
            ctx.lineWidth = 1;
            ctx.stroke();
            if (vals.length > 1) {
                ctx.beginPath();
                hist.forEach((s, j) => {
                    const px = sparkX + sparkW * (1 - (t1 - s.t) / (M.TRACE_S * 1000));
                    const py = y - 9 * (vals[j] / peak);
                    if (j) ctx.lineTo(px, py); else ctx.moveTo(px, py);
                });
                ctx.strokeStyle = M.rgba(rd.tone || 'fiber', 0.8, rd.tone ? 0 : 0.2);
                ctx.stroke();
            }
            this.label(ctx, rd.count ? M.fmtRate(now) : M.fmtKiB(now), R, y, rd.tone ? M.rgba('amber', 0.95) : '#c9dde6', 'end', 10);
            hits.push({ rect: { x: x - 4, y: y - 12, w: P.w + 8, h: 16 }, kind: 'frate', rd, noOutline: true });
        });
        y += 20;
        if (this.memEvents) {
            ctx.fillStyle = M.rgbOf([126, 212, 255], 0.95, 0.35);
            ctx.fillRect(x + 2, y - 10, 1.5, 10);
            this.label(ctx, 'spike: real PFN (kmem alloc/free)', x + 10, y, '#7f95a2', 'start', 9);
            ctx.fillStyle = M.rgba('amber', 0.95);
            ctx.fillRect(x + P.w * 0.68, y - 10, 1.5, 10);
            this.label(ctx, 'compact/refault', x + P.w * 0.68 + 8, y, '#7f95a2', 'start', 9);
        } else {
            const q = this.spikeQ || {};
            ctx.fillStyle = M.rgba('anon', 0.95, 0.55);
            ctx.fillRect(x + 2, y - 10, 1, 10);
            this.label(ctx, `spike: ${(q.fault || 1) > 1 ? `${q.fault} page faults` : 'a page fault'}`, x + 10, y, '#7f95a2', 'start', 9);
            ctx.fillStyle = M.rgba('amber', 0.95);
            ctx.fillRect(x + P.w * 0.56, y - 10, 1, 10);
            this.label(ctx, `${(q.refault || 1) > 1 ? `${q.refault} refaults` : 'a refault'}`, x + P.w * 0.56 + 8, y, '#7f95a2', 'start', 9);
        }

        // Top SLUB caches from /proc/slabinfo.
        const maxSlab = Math.min(slabCaches.length, Math.max(0, Math.floor((P.y + P.h - y - (ebpfProcs.length ? 92 : 24) - 22) / 14)));
        if (maxSlab > 0) {
            y += 22;
            const totMb = ((this.slabInfo.totals?.reserved_bytes || 0) / (1024 * 1024));
            this.label(ctx, 'top slab caches · /proc/slabinfo', x, y, '#7f95a2', 'start', 10);
            this.label(ctx, M.fmtMiB(totMb), R, y, '#5f7684', 'end', 9);
            const maxRes = Math.max(1, slabCaches[0].reserved_bytes || 1);
            const sBarX = x + 132;
            const sBarW = Math.max(30, P.w - 132 - 58);
            slabCaches.slice(0, maxSlab).forEach((c) => {
                y += 14;
                const hot = this.hover && this.hover.kind === 'fslab' && this.hover.c.name === c.name;
                this.label(ctx, String(c.name || '?').slice(0, 18), x, y, hot ? '#e2edf3' : '#9fb4c0', 'start', 9);
                const bw = Math.max(2, (sBarW * (c.reserved_bytes || 0)) / maxRes);
                ctx.fillStyle = M.rgbOf([124, 102, 178], 0.45);
                ctx.fillRect(sBarX, y - 6, bw, 3);
                ctx.fillStyle = M.rgbOf([184, 146, 240], 0.95);
                ctx.fillRect(sBarX, y - 6, bw * Math.max(0, Math.min(1, Number(c.occupancy) || 0)), 3);
                this.label(ctx, M.fmtMiB((c.reserved_bytes || 0) / (1024 * 1024)), R, y, hot ? '#e2edf3' : '#c9dde6', 'end', 9);
                hits.push({ rect: { x: x - 4, y: y - 11, w: P.w + 8, h: 14 }, kind: 'fslab', c, noOutline: true });
            });
        }

        // Top allocating processes from eBPF kmem:mm_page_alloc/free.
        const maxProc = Math.min(ebpfProcs.length, Math.max(0, Math.floor((P.y + P.h - y - 28) / 14)));
        if (maxProc > 0) {
            y += 22;
            const r = this.memEvents.rates || {};
            this.label(ctx, 'live allocator · eBPF kmem', x, y, '#7f95a2', 'start', 10);
            this.label(ctx, `+${M.fmtRate(r.alloc_pages || 0)} pg`, R, y, M.rgbOf([126, 212, 255], 0.9), 'end', 9);
            ebpfProcs.slice(0, maxProc).forEach((p) => {
                y += 14;
                const hot = this.hover && this.hover.kind === 'fproc' && this.hover.p.comm === p.comm;
                this.label(ctx, String(p.comm || '?').slice(0, 16), x, y, hot ? '#e2edf3' : '#9fb4c0', 'start', 9);
                this.label(ctx, `+${M.fmtRate(p.alloc_pages || 0)}  -${M.fmtRate(p.free_pages || 0)}`, R, y, hot ? '#e2edf3' : '#c9dde6', 'end', 9);
                hits.push({ rect: { x: x - 4, y: y - 11, w: P.w + 8, h: 14 }, kind: 'fproc', p, noOutline: true });
            });
        }
    }

    fieldTooltip(hit) {
        const M = MemorySubsystemVisualization;
        const F = this.field;
        if (!F) return [];
        const mib = (p) => M.fmtMiB((p * F.pageKiB) / 1024);
        const dash = M.fmtSize(F.cp * F.pageKiB);
        const lru = (id) => /^(anon|file)_/.test(id);
        const mglru = 'multi-gen LRU: active is the two youngest generations';
        if (hit.kind === 'fcell') {
            const i = this.hoverCell;
            const kd = M.FIELD_KINDS[F.shown[i]];
            const z = F.zones[F.zoneOf[i]];
            const at = M.fmtAddr(((F.base + i * F.cp) * F.pageKiB) / 1024);
            if (!z || !kd) return [`no RAM at ${at}`, 'outside every zone of /proc/zoneinfo'];
            const out = [`${kd.label}${F.dirty[i] ? ' · dirty pages in it' : ''} · zone ${z.name}`];
            if (kd.id === 'free') {
                const o = F.order[i];
                out.push(`free block of ${M.fmtSize(2 ** o * F.pageKiB)}, order ${o} · ${z.buddy[o] || 0} of them in ${z.name}`);
            } else if (kd.id === 'frag') {
                out.push(`${mib(z.pages.frag)} of ${z.name} is free in blocks under ${dash}`);
            } else {
                out.push(`${mib(z.pages[kd.id] || 0)} of ${z.name} · ${kd.src}`);
            }
            if (F.dirty[i]) out.push(`${mib(z.wp)} dirty or under writeback in ${z.name} · nr_zone_write_pending`);
            if (lru(kd.id) && this.lruGen()) out.push(mglru);
            out.push(`dash at ${at} · zone ${z.name} spans ${M.fmtAddr((z.start * F.pageKiB) / 1024)} – ${M.fmtAddr((z.end * F.pageKiB) / 1024)}`);
            out.push('how much of each kind a zone holds is exact;', 'which dash holds it is dealt: page addresses need root');
            return out;
        }
        if (hit.kind === 'fkind') {
            const pct = `${hit.pct.toFixed(1)}% of RAM`;
            if (hit.id === 'dirty') {
                return [`dirty or under writeback · ${mib(hit.pages)} · ${pct}`, 'file pages waiting for the disk, marked at the dash\'s end',
                    'a dash with any is marked · nr_zone_write_pending'];
            }
            const kd = M.FIELD_KINDS[M.FK[hit.id]];
            const out = [`${kd.label} · ${mib(hit.pages)} · ${pct}`, kd.src];
            if (kd.group === 'slab' || kd.id === 'kernel' || kd.id === 'other') out.push('node-wide in /proc/meminfo; each zone gets its share of', 'what its own counters leave over');
            if (kd.id === 'reserved') out.push('taken at boot: kernel image, page structs, firmware', 'drawn at the start of each zone');
            if (kd.id === 'free') out.push(`blocks of ${dash} and up, whole dashes;`, 'a long line is a run of free memory');
            if (kd.id === 'frag') out.push(`blocks under ${dash}: pages among used ones`, 'that cannot go out as one big block');
            if (kd.id === 'hole') out.push('addresses the zone spans with no RAM; drawn at its end');
            if (lru(kd.id) && this.lruGen()) out.push(mglru);
            return out;
        }
        if (hit.kind === 'fbud') {
            const size = M.fmtSize(2 ** hit.o * F.pageKiB);
            return [`${hit.z.name} · ${hit.n} free blocks of ${size} · ${mib(hit.n * 2 ** hit.o)}`,
                `order ${hit.o} · /proc/buddyinfo`,
                hit.o >= F.c ? `${dash} and up: whole dashes on the field` : `under ${dash}: the dotted dashes on the field`];
        }
        if (hit.kind === 'frate') {
            const out = [`${hit.rd.label} · ${hit.rd.count ? M.fmtRate(hit.rd.get(this.shown)) : M.fmtKiB(hit.rd.get(this.shown))}`, hit.rd.src];
            if (hit.rd.id === 'faults') out.push(`each spike on the field is ${(this.spikeQ || {}).fault || 1}`);
            if (hit.rd.id === 'refault') out.push(`each amber spike is ${(this.spikeQ || {}).refault || 1}`);
            if (hit.rd.id === 'steal') out.push(`${F.lastFlips || 0} dashes changed kind at the last poll`);
            return out;
        }
        if (hit.kind === 'fslab') {
            const c = hit.c;
            const res = M.fmtMiB((c.reserved_bytes || 0) / (1024 * 1024));
            const act = M.fmtMiB((c.active_bytes || 0) / (1024 * 1024));
            const occ = `${Math.round((Number(c.occupancy) || 0) * 100)}%`;
            return [
                `${c.name} · ${res} reserved (${act} active, ${occ})`,
                `${c.active_objs} / ${c.num_objs} objects · ${c.object_size} B each · ${c.pages_per_slab} pg/slab`,
                '/proc/slabinfo · hover highlights slab dashes on the field'
            ];
        }
        if (hit.kind === 'fproc') {
            const p = hit.p;
            const maxOrd = p.max_order > 0 ? ` · max order ${p.max_order} (${M.fmtSize((1 << p.max_order) * F.pageKiB)})` : '';
            return [
                `${p.comm} · +${M.fmtRate(p.alloc_pages || 0)} / -${M.fmtRate(p.free_pages || 0)} pages/s`,
                `${M.fmtRate(p.alloc_ev || 0)} alloc calls/s${maxOrd}`,
                'kmem:mm_page_alloc, kmem:mm_page_free (eBPF) · spikes placed at real PFNs'
            ];
        }
        return [];
    }

    // ---- STRIPS: every meminfo field the server sends, to one scale ------------

    drawStripsView(x, y, w, h) {
        const M = MemorySubsystemVisualization;
        const ctx = this.ctx;
        const mv = this.telemetry?.memory_visual || {};
        const rows = Array.isArray(mv.rows) ? mv.rows : [];
        const totalKb = (Number(mv.summary?.total_mb) || 0) * 1024;
        this.drawPanel(x, y, w, h, 'meminfo fields · one scale · rows overlap, hover for what each holds', { alpha: 0.9 });
        const hits = [];
        if (!rows.length || !(totalKb > 0)) {
            this.label(ctx, 'no memory strip data — waiting for /api/processes-realtime', x + 16, y + 48, '#7f95a2', 'start', 11);
            this.hits = hits;
            return;
        }
        const labelCol = 200;
        const barX = x + 16 + labelCol;
        const barW = Math.max(60, w - labelCol - 150);
        const scaleKb = Math.max(totalKb, ...rows.map((r) => Number(r.kb) || 0));
        const top = y + 54;
        const rowH = Math.max(12, Math.min(40, Math.floor((h - 72) / rows.length)));
        const ramX = barX + (barW * totalKb) / scaleKb;
        [0, 0.25, 0.5, 0.75, 1].forEach((q) => {
            const gx = barX + (barW * totalKb * q) / scaleKb + 0.5;
            ctx.beginPath();
            ctx.moveTo(gx, top - 6);
            ctx.lineTo(gx, top + rows.length * rowH);
            ctx.strokeStyle = q === 1 ? 'rgba(159, 180, 192, 0.35)' : 'rgba(159, 180, 192, 0.12)';
            ctx.lineWidth = 1;
            ctx.stroke();
            this.label(ctx, q === 1 ? `MemTotal ${M.fmtMiB(totalKb / 1024)}` : `${q * 100}%`, gx, top - 10, '#4c5d69', 'center', 9);
        });
        rows.forEach((row, i) => {
            const ry = top + i * rowH;
            const kb = Number(row.kb) || 0;
            const bw = Math.max(1, (barW * kb) / scaleKb);
            const bh = Math.max(4, rowH - 6);
            const tone = M.STRIP_TONES[row.id] || 'fiber';
            this.label(ctx, String(row.label || row.id).slice(0, 30), x + 16, ry + bh * 0.5 + 6, M.rgba(tone, 0.95, 0.3), 'start', 10);
            const blocks = row.id === 'tasks' && Array.isArray(row.blocks) && row.blocks.length ? row.blocks : [{ w: 1 }];
            let bx = barX;
            blocks.forEach((blk) => {
                const pw = bw * (Number(blk.w) || 0);
                const lines = Math.max(1, Math.floor(bh / 3));
                for (let k = 0; k <= lines; k++) {
                    const yy = ry + (k * bh) / lines + 0.5;
                    ctx.beginPath();
                    ctx.moveTo(bx + (blk.pid ? 1 : 0), yy);
                    ctx.lineTo(Math.max(bx + 1, bx + pw - (blk.pid ? 1 : 0)), yy);
                    ctx.strokeStyle = M.rgba(tone, (row.id === 'swap' ? 0.4 : 0.58) * (k === 0 || k === lines ? 1.45 : 1));
                    ctx.lineWidth = 0.8;
                    ctx.stroke();
                }
                if (blk.pid && pw > 50) this.label(ctx, String(blk.name || blk.pid).slice(0, 14), bx + 4, ry + bh - 2, '#c9dde6', 'start', 9);
                hits.push({ rect: { x: bx, y: ry, w: Math.max(2, pw), h: bh }, kind: 'strip', row, blk: blk.pid ? blk : null });
                bx += pw;
            });
            this.label(ctx, `${M.fmtMiB(kb / 1024)} · ${Number(row.pct_of_ram || 0).toFixed(1)}%`, Math.max(barX + bw, ramX) + 10, ry + bh * 0.5 + 4, '#c9dde6', 'start', 10);
        });
        this.hits = hits;
        if (this.hover) this.drawHover(null);
    }

    drawScene() {
        if (!this.ctx || !this.canvas) return;
        const w = window.innerWidth;
        const h = window.innerHeight;
        const now = performance.now();
        const dt = this.lastFrame ? Math.min(0.1, (now - this.lastFrame) / 1000) : 0.016;
        this.lastFrame = now;

        const gap = 16;
        const top = 58;
        const graphH = Math.max(320, h - top - 16);

        this.ctx.fillStyle = '#020305';
        this.ctx.fillRect(0, 0, w, h);
        this.drawKernelHeader();
        if (this.viewMode === 'field') {
            this.drawFieldView(gap, top, w - gap * 2, graphH, dt);
        } else if (this.viewMode === 'figure') {
            this.drawMemoryFigure(gap, top, w - gap * 2, graphH, dt);
        } else {
            this.drawStripsView(gap, top, w - gap * 2, graphH);
        }
    }

    animate() {
        if (!this.isActive) return;
        this.animationId = requestAnimationFrame(() => this.animate());
        this.drawScene();
    }

    activate() {
        this.isActive = true;
        this.fetchTelemetry();
        this.telemetryInterval = setInterval(() => {
            if (this.isActive) this.fetchTelemetry();
        }, 1200);
        this.animate();
    }

    onResize() {
        if (!this.canvas || !this.ctx) return;
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        this.canvas.width = Math.floor(window.innerWidth * dpr);
        this.canvas.height = Math.floor(window.innerHeight * dpr);
        this.canvas.style.width = `${window.innerWidth}px`;
        this.canvas.style.height = `${window.innerHeight}px`;
        this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        this.figKey = '';
        this.fieldGeom = null;
        this.hops = [];
        this.sweep = {};
    }
}

window.MemorySubsystemVisualization = MemorySubsystemVisualization;
debugLog('💾 memory-belt.js: MemorySubsystemVisualization exported to window');
