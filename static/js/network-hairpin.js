// The network stack as a hairpin.
//
// Received traffic climbs the left ribbon from the NIC to the processes, sent
// traffic comes down the right one, and the two meet over the top in
// userspace. A ribbon's width at a layer is the rate of the kernel event
// counted there by deploy/ebpf/net_events_collector.py; its fibres carry the
// events themselves, each replayed a fixed delay behind real time in the 50 ms
// bin it happened in, running from its station toward the next one. Loopback
// turns round above the NIC without reaching it, forwarded packets cross from
// one ribbon to the other at IP, the busiest processes branch off the arch,
// and losses leave the ribbon as amber threads. Without the collector the
// ribbons stand pinched to a hairline.

class NetworkHairpin {
    // Bottom to top on the receive side, top to bottom on the send side.
    // `width` sets the ribbon there, `rate` is what the label reports. Netfilter
    // runs its hooks on packets IP is already passing (twice each: pre-routing
    // and local-in), so the ribbon keeps IP's width through it.
    static get STATIONS() {
        return {
            rx: [
                { layer: 'nic', fn: 'netif_receive_skb', width: ['nic.rx'], rate: 'nic.rx' },
                { layer: 'driver', fn: 'napi_poll', width: ['driver.napi'], rate: 'driver.napi' },
                { layer: 'netfilter', fn: 'nf_hook_slow', width: ['ip.in'], rate: 'nf.in', loss: 'nf.drop.in', note: 'drop' },
                { layer: 'ip', fn: 'ip_rcv', width: ['ip.in'], rate: 'ip.in' },
                { layer: 'tcp', fn: 'tcp_v4_rcv', width: ['tcp.in', 'udp.in'], rate: 'tcp.in', extra: { fn: 'udp_rcv', rate: 'udp.in' } },
                { layer: 'socket', fn: 'inet_recvmsg', width: ['sock.recv'], rate: 'sock.recv', loss: 'sock.overflow', note: 'overflow' }
            ],
            tx: [
                { layer: 'socket', fn: 'inet_sendmsg', width: ['sock.send'], rate: 'sock.send' },
                { layer: 'tcp', fn: '__tcp_transmit_skb', width: ['tcp.out', 'udp.out'], rate: 'tcp.out', extra: { fn: 'udp_sendmsg', rate: 'udp.out' }, loss: 'tcp.retrans', note: 'retrans' },
                { layer: 'ip', fn: 'ip_output', width: ['ip.out'], rate: 'ip.out' },
                { layer: 'netfilter', fn: 'nf_hook_slow', width: ['ip.out'], rate: 'nf.out', loss: 'nf.drop.out', note: 'drop' },
                { layer: 'driver', fn: 'dev_queue_xmit', width: ['driver.queue', 'driver.lo'], rate: 'driver.queue' },
                { layer: 'nic', fn: 'net_dev_xmit', width: ['nic.tx'], rate: 'nic.tx' }
            ]
        };
    }

    // Events with no direction, written between the ribbons at their layer.
    static get NOTES() {
        return [
            { layer: 'socket', dy: 0, lines: [['accept', 'sock.accept'], ['connect', 'sock.connect']] },
            { layer: 'ip', dy: 0.3, lines: [['fib_table_lookup', 'ip.route']] },
            { layer: 'netfilter', dy: 0, lines: [['nf_conntrack_in', 'nf.ct']] }
        ];
    }

    // Collector interval + poll interval + one request, rounded up.
    static get REPLAY_DELAY_MS() { return 3200; }
    // Widest half-ribbon in world units. The outer edge then stays inside the
    // old tower's silhouette (layer.plateRadius).
    static get HALF_MAX() { return 0.36; }
    static get HALF_MIN() { return 0.016; }
    static get FIBERS() { return 40; }
    static get SAMPLES() { return 200; }
    // Depth of a ribbon's cross-section against its width. The fibres stay
    // combed: a twist would carry the edge fibres inward and lose the width.
    static get DEPTH() { return 0.45; }
    static get STREAKS_PER_BIN() { return 3; }
    static get MAX_STREAKS() { return 1800; }
    static get STREAK_SEGS() { return 5; }
    static get LIFE_S() { return 1.6; }
    // Where the process strands end along the row of names, in gaps from the
    // middle, the busiest first; and the gap in world units.
    static get PROC_SLOTS() { return [0, -1, 1, -2, 2]; }
    static get PROC_GAP() { return 1.3; }
    // While one fibre is followed, the rest of the fibres and their events.
    static get FOCUS_DIM() { return 0.28; }
    // How near a click must come to an event, else to a fibre, in pixels.
    static get PICK_STREAK_PX() { return 12; }
    static get PICK_FIBER_PX() { return 7; }

    constructor(viz) {
        this.viz = viz;
        this.bundles = [];
        this.targets = new Map();
        this.streaks = [];
        this.pending = [];
        this.offsets = [];
        this.labels = [];
        this.cursor = null;
        this.available = false;
        this.reason = null;
        this.binMs = 50;
        this.rate = {};
        this.minute = {};
        this.ref = 1;
        this.tones = {
            fiber: [0.6, 0.72, 0.79],
            event: [0.86, 0.94, 0.98],
            amber: [0.9, 0.76, 0.35]
        };
    }

    build() {
        const viz = this.viz;
        if (!viz.scene) return;
        const L = {};
        (viz.layers || []).forEach((layer) => { L[layer.id] = layer; });
        if (!L.userspace || !L.nic) return;
        this.L = L;
        const H = NetworkHairpin.HALF_MAX;
        const cx = (id) => Math.max(0.3, (L[id].plateRadius || 1) - H - 0.06);
        const V = (x, y, z = 0) => new THREE.Vector3(x, y, z);
        const yU = L.userspace.y;
        const yS = L.socket.y;
        const yN = L.nic.y;
        const yD = L.driver.y;
        const yI = L.ip.y;
        // The arch tops out under the userspace row, which holds the
        // process names; at its widest the ribbon still clears them.
        const yA = yU - 0.42;

        const left = [
            V(-0.2, yN - 0.55),
            V(-cx('nic'), yN),
            V(-cx('driver'), yD),
            V(-cx('netfilter'), L.netfilter.y),
            V(-cx('ip'), yI),
            V(-cx('tcp'), L.tcp.y),
            V(-cx('socket'), yS),
            V(-cx('socket') * 0.84, yS + 0.42),
            V(-cx('socket') * 0.46, yA - 0.07)
        ];
        const right = left.slice().reverse().map((p) => V(-p.x, p.y, p.z));
        const main = this.addBundle('main', [...left, V(0, yA), ...right], NetworkHairpin.FIBERS, NetworkHairpin.SAMPLES);

        const S = NetworkHairpin.STATIONS;
        const nearest = (x, y, from, to) => {
            let best = from;
            let bestD = Infinity;
            for (let i = from; i <= to; i++) {
                const p = main.P[i];
                const d = (p.x - x) ** 2 + (p.y - y) ** 2;
                if (d < bestD) { bestD = d; best = i; }
            }
            return best / (main.P.length - 1);
        };
        const mid = Math.floor((main.P.length - 1) / 2);
        this.stations = [];
        S.rx.forEach((def) => this.stations.push({ ...def, side: -1, u: nearest(-cx(def.layer), L[def.layer].y, 0, mid) }));
        S.tx.forEach((def) => this.stations.push({ ...def, side: 1, u: nearest(cx(def.layer), L[def.layer].y, mid, main.P.length - 1) }));
        this.byLayer = { '-1': {}, '1': {} };
        this.stations.forEach((st) => { this.byLayer[st.side][st.layer] = st; });

        // Ribbon width is set at the ports, the stations and the top of the arch.
        const rx = this.stations.filter((st) => st.side < 0);
        const tx = this.stations.filter((st) => st.side > 0);
        main.knots = [
            { u: 0, ids: ['nic.rx'] },
            ...rx.map((st) => ({ u: st.u, ids: st.width })),
            { u: 0.5, ids: ['sock.recv', 'sock.send'], mean: true },
            ...tx.map((st) => ({ u: st.u, ids: st.width })),
            { u: 1, ids: ['nic.tx'] }
        ].map((k) => ({ ...k, h: NetworkHairpin.HALF_MIN, a: 0.05 }));

        const xD = cx('driver');
        const lo = this.addBundle('lo', [
            V(xD, yD), V(xD * 0.45, yD - 0.42), V(0, yD - 0.6), V(-xD * 0.45, yD - 0.42), V(-xD, yD)
        ], 14, 60);
        lo.knots = [{ u: 0, ids: ['driver.lo'] }, { u: 1, ids: ['driver.lo'] }].map((k) => ({ ...k, h: 0, a: 0 }));
        lo.gate = 'driver.lo';
        this.loBottom = V(0, yD - 0.6);

        const xI = cx('ip');
        const fwd = this.addBundle('fwd', [V(-xI, yI), V(0, yI - 0.12), V(xI, yI)], 10, 40);
        fwd.knots = [{ u: 0, ids: ['ip.fwd'] }, { u: 1, ids: ['ip.fwd'] }].map((k) => ({ ...k, h: 0, a: 0 }));
        fwd.gate = 'ip.fwd';
        this.fwdMid = V(0, yI - 0.12);

        // Losses leave from inside the ribbon, outward and down.
        this.stations.filter((st) => st.loss).forEach((st) => {
            const p = this.mainPoint(st.u);
            const s = st.side;
            const thread = this.addBundle(`loss:${st.loss}`, [
                p.clone(), V(p.x + s * 0.42, p.y - 0.06), V(p.x + s * 0.62, p.y - 0.32)
            ], 3, 30);
            thread.knots = [{ u: 0, ids: [] }, { u: 1, ids: [] }].map((k) => ({ ...k, h: 0, a: 0 }));
            thread.gate = st.loss;
            thread.taper = true;
            thread.tone = 'amber';
            st.thread = thread;
        });

        // Process strands leave the top of the arch for a row of names on the
        // userspace row. A side strand starts inside the ribbon along its
        // fibres and lifts off where the arch falls away; the outer ones run
        // lower, so none crosses another.
        this.procs = [];
        const yE = yU + 0.12;
        NetworkHairpin.PROC_SLOTS.forEach((slot, k) => {
            const x = slot * NetworkHairpin.PROC_GAP;
            const s = Math.sign(slot);
            const end = V(x, yE);
            const lift = s ? [V(s * 0.05, yA), V(s * (0.2 + 0.15 * Math.abs(slot)), yA + 0.05)] : [V(0, yA), V(0, yA + 0.14)];
            const u = nearest(lift[0].x, lift[0].y, 0, main.P.length - 1);
            const strand = this.addBundle(`proc:${k}`, [
                ...lift, V(x - s * 0.32, yE - 0.19), V(x, yE - 0.08), end
            ], 12, 48);
            strand.knots = [{ u: 0, ids: [] }, { u: 1, ids: [] }].map((q) => ({ ...q, h: 0, a: 0 }));
            // The middle one rises across the ribbon's fibres: at full width
            // it comes out of the ribbon rather than standing on it.
            strand.taper = Boolean(s);
            strand.tip = true;
            strand.side = s;
            strand.end = end;
            strand.u0 = u;
            // Where it crosses the userspace row, for the layer leaders.
            let cross = strand.P[strand.P.length - 1];
            strand.P.forEach((q, i) => { if (i > strand.P.length / 2 && Math.abs(q.y - yU) < Math.abs(cross.y - yU)) cross = q; });
            this.procs.push({ strand, slot, cross: cross.clone(), name: '' });
        });

        this.buildMeshes();
        this.buildPort(yN);
        this.mapTargets();
        this.buildOverlay();
        this.layout(1);
        if (window.NetworkSkbJukebox) {
            this.jukebox = new window.NetworkSkbJukebox(this);
            this.jukebox.build();
        }
    }

    addBundle(id, points, fibers, samples) {
        const curve = new THREE.CatmullRomCurve3(points, false, 'centripetal');
        const P = curve.getSpacedPoints(samples - 1);
        const N = P.map((p, i) => {
            const a = P[Math.max(0, i - 1)];
            const b = P[Math.min(P.length - 1, i + 1)];
            const tx = b.x - a.x;
            const ty = b.y - a.y;
            const l = Math.hypot(tx, ty) || 1;
            return { x: -ty / l, y: tx / l };
        });
        const fib = [];
        for (let j = 0; j < fibers; j++) {
            const a = -1 + (2 * (j + 0.5)) / fibers;
            const b = (Math.random() * 2 - 1) * Math.sqrt(Math.max(0, 1 - a * a));
            fib.push({ a, b, ph: Math.random() * 6.28, fr: 2 + Math.random() * 4 });
        }
        const bundle = {
            id, P, N, fib, length: curve.getLength(),
            half: new Float32Array(samples), alpha: new Float32Array(samples),
            knots: [], gate: null, taper: false, tone: 'fiber', offset: 0
        };
        this.bundles.push(bundle);
        return bundle;
    }

    mainPoint(u) {
        const P = this.bundles[0].P;
        const i = Math.max(0, Math.min(P.length - 1, Math.round(u * (P.length - 1))));
        return P[i].clone();
    }

    buildMeshes() {
        let verts = 0;
        this.bundles.forEach((b) => {
            b.offset = verts;
            verts += b.fib.length * (b.P.length - 1) * 2;
        });
        this.fiberGeom = new THREE.BufferGeometry();
        this.fiberPos = new Float32Array(verts * 3);
        this.fiberCol = new Float32Array(verts * 4);
        this.fiberGeom.setAttribute('position', new THREE.BufferAttribute(this.fiberPos, 3));
        this.fiberGeom.setAttribute('color', new THREE.BufferAttribute(this.fiberCol, 4));
        const fibers = new THREE.LineSegments(this.fiberGeom, new THREE.LineBasicMaterial({
            vertexColors: true, transparent: true, depthWrite: false
        }));
        fibers.frustumCulled = false;
        this.viz.scene.add(fibers);

        const max = NetworkHairpin.MAX_STREAKS * NetworkHairpin.STREAK_SEGS * 2;
        this.streakGeom = new THREE.BufferGeometry();
        this.streakPos = new Float32Array(max * 3);
        this.streakCol = new Float32Array(max * 4);
        this.streakGeom.setAttribute('position', new THREE.BufferAttribute(this.streakPos, 3));
        this.streakGeom.setAttribute('color', new THREE.BufferAttribute(this.streakCol, 4));
        this.streakGeom.setDrawRange(0, 0);
        const streaks = new THREE.LineSegments(this.streakGeom, new THREE.LineBasicMaterial({
            vertexColors: true, transparent: true, depthWrite: false
        }));
        streaks.frustumCulled = false;
        streaks.renderOrder = 2;
        this.viz.scene.add(streaks);
    }

    // Where both ribbons plug in, with the wire leaving below.
    buildPort(yN) {
        const y = yN - 0.62;
        const w = 0.34;
        const h = 0.07;
        const pts = [
            -w, y + h, w, y + h, w, y + h, w, y - h, w, y - h, -w, y - h, -w, y - h, -w, y + h,
            0, y - h, 0, y - h - 0.5
        ];
        const pos = [];
        for (let i = 0; i < pts.length; i += 2) pos.push(pts[i], pts[i + 1], 0);
        const geom = new THREE.BufferGeometry();
        geom.setAttribute('position', new THREE.Float32BufferAttribute(pos, 3));
        this.viz.scene.add(new THREE.LineSegments(geom, new THREE.LineBasicMaterial({
            color: 0x9fb4c0, transparent: true, opacity: 0.42
        })));
    }

    // stream id -> where its events run: a bundle and the stretch of it.
    mapTargets() {
        this.targets.clear();
        const add = (id, bundle, u0, u1, tone = 'event', dir = 1) => {
            if (!this.targets.has(id)) this.targets.set(id, []);
            this.targets.get(id).push({ id, bundle, u0, u1, tone, dir });
        };
        const main = this.bundles[0];
        const rx = this.stations.filter((st) => st.side < 0);
        const tx = this.stations.filter((st) => st.side > 0);
        rx.forEach((st, i) => {
            const u0 = i === 0 ? 0 : st.u;
            const u1 = i + 1 < rx.length ? rx[i + 1].u : 0.5;
            add(st.rate, main, u0, u1);
            if (st.extra) add(st.extra.rate, main, u0, u1);
        });
        tx.forEach((st, i) => {
            const u1 = i + 1 < tx.length ? tx[i + 1].u : 1;
            add(st.rate, main, st.u, u1);
            if (st.extra) add(st.extra.rate, main, st.u, u1);
        });
        this.stations.forEach((st) => { if (st.thread) add(st.loss, st.thread, 0, 1, 'amber'); });
        this.bundles.forEach((b) => {
            if (b.id === 'lo') add('driver.lo', b, 0, 1);
            if (b.id === 'fwd') add('ip.fwd', b, 0, 1);
        });
        this.procs.forEach((p) => { if (p.name) add(`user:${p.name}`, p.strand, 0, 1, 'event', 0); });
    }

    buildOverlay() {
        const svgNS = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(svgNS, 'svg');
        svg.style.cssText = 'position:absolute; inset:0; width:100%; height:100%; z-index:1000; pointer-events:none; font-family:"Share Tech Mono", monospace;';
        const text = () => {
            const t = document.createElementNS(svgNS, 'text');
            t.setAttribute('font-size', '9');
            t.setAttribute('letter-spacing', '0.05em');
            t.setAttribute('paint-order', 'stroke');
            t.setAttribute('stroke', '#0E1114');
            t.setAttribute('stroke-width', '3');
            t.setAttribute('stroke-linejoin', 'round');
            const name = document.createElementNS(svgNS, 'tspan');
            name.setAttribute('fill', '#7f95a2');
            const value = document.createElementNS(svgNS, 'tspan');
            value.setAttribute('dx', '5');
            const note = document.createElementNS(svgNS, 'tspan');
            note.setAttribute('dx', '5');
            note.setAttribute('fill', '#e6c15a');
            t.appendChild(name);
            t.appendChild(value);
            t.appendChild(note);
            svg.appendChild(t);
            return { t, name, value, note };
        };
        const make = (spec) => {
            const label = { ...spec, ...text() };
            this.labels.push(label);
            return label;
        };
        this.scratch = text();
        this.scratch.t.setAttribute('visibility', 'hidden');
        this.stations.forEach((st) => {
            make({ kind: 'station', st, anchor: st.side < 0 ? 'end' : 'start', dyPx: -6 });
            if (st.extra) make({ kind: 'extra', st, anchor: st.side < 0 ? 'end' : 'start', dyPx: 6 });
        });
        NetworkHairpin.NOTES.forEach((n) => n.lines.forEach((line, i) => make({
            kind: 'note', layer: n.layer, dy: n.dy, fn: line[0], rate: line[1], anchor: 'middle',
            dyPx: (i - (n.lines.length - 1) / 2) * 11 + 3
        })));
        make({ kind: 'lo', fn: 'loopback', rate: 'driver.lo', anchor: 'middle', dyPx: 14 });
        make({ kind: 'fwd', fn: 'ip_forward', rate: 'ip.fwd', anchor: 'middle', dyPx: 13 });
        this.procs.forEach((p) => make({ kind: 'proc', proc: p, anchor: 'middle', dyPx: -5 }));
        this.viz.container.appendChild(svg);
        this.viz.overlayNodes.push(svg);
        this.overlay = svg;
    }

    // Cursor for /api/network-stack-realtime?net_since=: only newer bins come back.
    sinceCursor() {
        return this.available && this.cursor != null ? this.cursor : null;
    }

    ingest(block) {
        if (!block || !this.stations) return;
        const wall = Date.now();
        const serverMs = Number(block.server_ms) || wall;
        this.offsets.push(wall - serverMs);
        if (this.offsets.length > 16) this.offsets.shift();
        const offset = Math.min(...this.offsets);
        this.available = Boolean(block.available);
        this.reason = block.reason || null;
        if (!this.available) {
            this.cursor = null;
            this.pending = [];
            this.rate = {};
            this.minute = {};
            this.setTargets();
            return;
        }
        this.binMs = Number(block.bin_ms) || 50;
        this.rate = block.rate || {};
        this.minute = block.minute || {};
        this.assignProcs(Array.isArray(block.procs) ? block.procs : []);
        this.setTargets();
        if (this.jukebox) this.jukebox.ingest(block.records);

        const t0 = Number(block.t0) || 0;
        const late = wall - 1000;
        const added = [];
        Object.entries(block.bins || {}).forEach(([id, rows]) => {
            const targets = this.targets.get(id);
            if (!targets || !Array.isArray(rows)) return;
            rows.forEach((row) => {
                if (!Array.isArray(row) || row.length < 2) return;
                const at = t0 + Number(row[0]) + offset + NetworkHairpin.REPLAY_DELAY_MS;
                if (at < late) return;
                added.push({ at, targets, n: Number(row[1]) || 0, hist: Array.isArray(row[2]) ? row[2] : null });
            });
        });
        if (added.length) this.pending = this.pending.concat(added).sort((a, b) => a.at - b.at);
        const cursor = Number(block.cursor);
        if (Number.isFinite(cursor)) this.cursor = cursor;
    }

    // A process keeps its strand while it stays among the busiest; a free
    // strand goes to the busiest one without one.
    assignProcs(procs) {
        const names = procs.map((p) => String(p && p.name || '')).filter(Boolean);
        let changed = false;
        this.procs.forEach((p) => {
            if (p.name && !names.includes(p.name)) { p.name = ''; changed = true; }
        });
        const held = new Set(this.procs.map((p) => p.name).filter(Boolean));
        const queue = names.filter((name) => !held.has(name));
        this.procs.forEach((p) => {
            if (p.name || !queue.length) return;
            p.name = queue.shift();
            changed = true;
        });
        if (changed) this.mapTargets();
    }

    rateOf(id) {
        return Number(this.rate[id]) || 0;
    }

    // Width is linear in the rate against the busiest station of the last
    // quarter minute, as in a Sankey diagram: where a ribbon narrows, traffic
    // left it.
    setTargets() {
        const HMIN = NetworkHairpin.HALF_MIN;
        const HMAX = NetworkHairpin.HALF_MAX;
        let peak = 0;
        this.stations.forEach((st) => {
            peak = Math.max(peak, st.width.reduce((s, id) => s + this.rateOf(id), 0));
        });
        this.ref = Math.max(1, peak, this.ref * 0.9);
        const share = (r) => Math.min(1, r / this.ref);
        const half = (r) => (r > 0.05 ? HMIN + (HMAX - HMIN) * share(r) : HMIN * 0.6);
        const alpha = (r) => (r > 0.05 ? 0.1 + 0.16 * Math.sqrt(share(r)) : 0.05);
        const sum = (ids) => ids.reduce((s, id) => s + this.rateOf(id), 0);

        const main = this.bundles[0];
        main.knots.forEach((k) => {
            const r = k.mean ? sum(k.ids) / k.ids.length : sum(k.ids);
            k.th = half(r);
            k.ta = alpha(r);
        });
        this.bundles.slice(1).forEach((b) => {
            let r = 0;
            const proc = b.id.startsWith('proc:');
            if (proc) {
                const p = this.procs.find((q) => q.strand === b);
                r = p && p.name ? this.rateOf(`user:${p.name}`) : 0;
            } else if (b.gate) {
                r = this.rateOf(b.gate);
            }
            const seen = b.gate ? Number(this.minute[b.gate]) > 0 : r > 0;
            const thin = b.tone === 'amber';
            b.knots.forEach((k) => {
                if (!seen) {
                    k.th = 0;
                    k.ta = 0;
                } else if (thin) {
                    k.th = 0.02;
                    k.ta = 0.55;
                } else if (proc) {
                    // Capped: wider, the fibres would cross in the hook
                    // under the name.
                    k.th = Math.max(0.035, Math.min(0.14, half(r)));
                    k.ta = Math.max(0.2, alpha(r) + 0.06);
                } else {
                    k.th = Math.max(HMIN, half(r));
                    k.ta = Math.max(0.1, alpha(r));
                }
            });
        });
    }

    // Widths ease toward their targets; fibres are rewritten while they move.
    layout(blend) {
        let moved = false;
        this.bundles.forEach((b) => {
            b.knots.forEach((k) => {
                const th = k.th ?? k.h;
                const ta = k.ta ?? k.a;
                const dh = (th - k.h) * blend;
                const da = (ta - k.a) * blend;
                if (Math.abs(dh) > 1e-4 || Math.abs(da) > 1e-4) moved = true;
                k.h += dh;
                k.a += da;
            });
        });
        if (!moved && this.laidOut) return;
        this.laidOut = true;
        this.bundles.forEach((b) => this.writeBundle(b));
        this.fiberGeom.attributes.position.needsUpdate = true;
        this.fiberGeom.attributes.color.needsUpdate = true;
    }

    writeBundle(b) {
        const S = b.P.length;
        const knots = b.knots;
        let k = 0;
        for (let i = 0; i < S; i++) {
            const u = i / (S - 1);
            while (k < knots.length - 2 && u > knots[k + 1].u) k++;
            const k0 = knots[k];
            const k1 = knots[Math.min(knots.length - 1, k + 1)];
            const span = k1.u - k0.u;
            const t = span > 0 ? Math.max(0, Math.min(1, (u - k0.u) / span)) : 0;
            const s = t * t * (3 - 2 * t);
            let h = k0.h + (k1.h - k0.h) * s;
            if (b.taper) h *= 0.35 + 0.65 * Math.min(1, u / 0.3);
            if (b.tip) h *= 0.3 + 0.7 * Math.min(1, (1 - u) / 0.2);
            b.half[i] = h;
            b.alpha[i] = k0.a + (k1.a - k0.a) * s;
        }
        const pos = this.fiberPos;
        const col = this.fiberCol;
        const tone = this.tones[b.tone] || this.tones.fiber;
        const q = { x: 0, y: 0, z: 0, d: 0 };
        const dim = this.focus ? NetworkHairpin.FOCUS_DIM : 1;
        let v = b.offset;
        b.fib.forEach((f) => {
            // The outermost fibres draw the ribbon's edges, so its width reads.
            const edge = (Math.abs(f.a) > 0.9 ? 1.8 : 1) * dim;
            for (let i = 0; i < S - 1; i++) {
                for (let e = 0; e < 2; e++) {
                    const idx = i + e;
                    this.fiberAt(b, f, idx, q);
                    pos[v * 3] = q.x;
                    pos[v * 3 + 1] = q.y;
                    pos[v * 3 + 2] = q.z;
                    const c = v * 4;
                    col[c] = tone[0];
                    col[c + 1] = tone[1];
                    col[c + 2] = tone[2];
                    // Fibres on the near side of the ribbon read a little brighter.
                    col[c + 3] = Math.min(1, b.alpha[idx] * edge * (0.7 + 0.3 * q.d));
                    v++;
                }
            }
        });
    }

    // A fibre's position at sample index `i` (fractional allowed).
    fiberAt(b, f, i, out) {
        const S = b.P.length;
        const i0 = Math.max(0, Math.min(S - 1, Math.floor(i)));
        const i1 = Math.min(S - 1, i0 + 1);
        const w = Math.max(0, Math.min(1, i - i0));
        const P0 = b.P[i0];
        const P1 = b.P[i1];
        const N0 = b.N[i0];
        const N1 = b.N[i1];
        const px = P0.x + (P1.x - P0.x) * w;
        const py = P0.y + (P1.y - P0.y) * w;
        const pz = P0.z + (P1.z - P0.z) * w;
        const nx = N0.x + (N1.x - N0.x) * w;
        const ny = N0.y + (N1.y - N0.y) * w;
        const h = b.half[i0] + (b.half[i1] - b.half[i0]) * w;
        const u = i / (S - 1);
        const across = f.a + 0.025 * Math.sin(u * f.fr * 6.283 + f.ph);
        const depth = f.b;
        out.x = px + nx * across * h;
        out.y = py + ny * across * h;
        out.z = pz + depth * h * NetworkHairpin.DEPTH;
        out.d = (depth + 1) / 2;
        return out;
    }

    release(bin) {
        const count = Math.min(bin.n, NetworkHairpin.STREAKS_PER_BIN);
        let sizes = null;
        if (bin.hist) {
            sizes = [];
            bin.hist.forEach((c, k) => { for (let j = 0; j < c; j++) sizes.push(k); });
        }
        bin.targets.forEach((target) => {
            for (let j = 0; j < count; j++) {
                let size = null;
                if (sizes && sizes.length) size = sizes[Math.floor(Math.random() * sizes.length)];
                this.spawn(target, size, Math.random() * this.binMs / 1000);
            }
        });
    }

    spawn(target, size, delayS) {
        if (this.streaks.length >= NetworkHairpin.MAX_STREAKS) return;
        const b = target.bundle;
        const world = size == null ? 0.26 : 0.16 + size * 0.09;
        const dir = target.dir === 0 ? (Math.random() < 0.5 ? 1 : -1) : 1;
        this.streaks.push({
            b, f: b.fib[Math.floor(Math.random() * b.fib.length)], id: target.id,
            u0: target.u0, u1: target.u1, dir, tone: target.tone,
            len: Math.min(0.5, world / Math.max(0.1, b.length)),
            age: -delayS,
            life: NetworkHairpin.LIFE_S * (0.85 + Math.random() * 0.3)
        });
    }

    update(dt) {
        if (!this.streakGeom) return;
        this.layout(Math.min(1, dt * 1.6));
        const wall = Date.now();
        while (this.pending.length && this.pending[0].at <= wall) this.release(this.pending.shift());

        const SEGS = NetworkHairpin.STREAK_SEGS;
        const pos = this.streakPos;
        const col = this.streakCol;
        const q = { x: 0, y: 0, z: 0, d: 0 };
        let v = 0;
        for (let i = this.streaks.length - 1; i >= 0; i--) {
            const st = this.streaks[i];
            st.age += dt;
            if (st.age >= st.life) {
                this.streaks[i] = this.streaks[this.streaks.length - 1];
                this.streaks.pop();
                continue;
            }
            if (st.age < 0) continue;
            const k = st.age / st.life;
            const span = st.u1 - st.u0;
            const lenU = st.len * Math.sign(span || 1);
            const travel = k * (span + lenU);
            const head = st.dir > 0 ? st.u0 + travel : st.u1 - travel;
            const tail = st.dir > 0 ? head - lenU : head + lenU;
            const lo = Math.min(st.u0, st.u1);
            const hi = Math.max(st.u0, st.u1);
            const a = Math.max(lo, Math.min(hi, tail));
            const z = Math.max(lo, Math.min(hi, head));
            if (Math.abs(z - a) < 1e-5) continue;
            const S = st.b.P.length - 1;
            const fade = Math.min(1, k / 0.1) * Math.min(1, (1 - k) / 0.3);
            const tone = this.tones[st.tone] || this.tones.event;
            const focused = !this.focus || (st.b === this.focus.b && st.f === this.focus.f);
            const peak = 0.95 * fade * (focused ? 1 : NetworkHairpin.FOCUS_DIM);
            for (let s = 0; s < SEGS; s++) {
                for (let e = 0; e < 2; e++) {
                    const t = (s + e) / SEGS;
                    this.fiberAt(st.b, st.f, (a + (z - a) * t) * S, q);
                    pos[v * 3] = q.x;
                    pos[v * 3 + 1] = q.y;
                    pos[v * 3 + 2] = q.z;
                    const c = v * 4;
                    col[c] = tone[0];
                    col[c + 1] = tone[1];
                    col[c + 2] = tone[2];
                    col[c + 3] = peak * t;
                    v++;
                }
            }
        }
        this.streakGeom.setDrawRange(0, v);
        this.streakGeom.attributes.position.needsUpdate = true;
        this.streakGeom.attributes.color.needsUpdate = true;
        if (this.jukebox) this.jukebox.update(dt);
    }

    // The canvas point of an event, a pointer position in canvas pixels.
    projector() {
        const el = this.viz.renderer && this.viz.renderer.domElement;
        if (!el || !this.viz.camera) return null;
        const W = el.clientWidth || el.width;
        const H = el.clientHeight || el.height;
        const p = new THREE.Vector3();
        const cam = this.viz.camera;
        return {
            el, W, H,
            at: (q) => {
                p.set(q.x, q.y, q.z).project(cam);
                return { x: (p.x * 0.5 + 0.5) * W, y: (-p.y * 0.5 + 0.5) * H };
            }
        };
    }

    // The fibre under the pointer: the one carrying the nearest event, else
    // the nearest fibre. Its bundle, fibre, the place along it and the stream
    // the event was of.
    pick(clientX, clientY) {
        const pr = this.projector();
        if (!pr || !this.streakGeom) return null;
        const box = pr.el.getBoundingClientRect();
        const x = clientX - box.left;
        const y = clientY - box.top;
        const q = { x: 0, y: 0, z: 0, d: 0 };
        let best = null;
        let bestD = NetworkHairpin.PICK_STREAK_PX;
        this.streaks.forEach((st) => {
            if (st.age < 0) return;
            const k = st.age / st.life;
            const span = st.u1 - st.u0;
            const lenU = st.len * Math.sign(span || 1);
            const head = st.dir > 0 ? st.u0 + k * (span + lenU) : st.u1 - k * (span + lenU);
            const lo = Math.min(st.u0, st.u1);
            const hi = Math.max(st.u0, st.u1);
            const u = Math.max(lo, Math.min(hi, head - (st.dir > 0 ? lenU : -lenU) / 2));
            const s = pr.at(this.fiberAt(st.b, st.f, u * (st.b.P.length - 1), q));
            const d = Math.hypot(s.x - x, s.y - y);
            if (d < bestD) { bestD = d; best = { b: st.b, f: st.f, u, id: st.id }; }
        });
        if (!best) {
            bestD = NetworkHairpin.PICK_FIBER_PX;
            this.bundles.forEach((b) => {
                if (!(Math.max(...b.alpha) > 0.04)) return;
                const S = b.P.length - 1;
                b.fib.forEach((f) => {
                    for (let i = 0; i <= S; i += 2) {
                        if (!(b.alpha[i] > 0.04)) continue;
                        const s = pr.at(this.fiberAt(b, f, i, q));
                        const d = Math.hypot(s.x - x, s.y - y);
                        if (d < bestD) { bestD = d; best = { b, f, u: i / S, id: null }; }
                    }
                });
            });
        }
        if (best) best.fi = best.b.fib.indexOf(best.f);
        return best;
    }

    // Whether the pointer is over a ribbon with something on it, for the cursor.
    overRibbon(clientX, clientY) {
        const now = performance.now();
        if (now - (this.overAt || 0) < 40) return this.overWas;
        this.overAt = now;
        const pr = this.projector();
        if (!pr || !this.bundles.length) return false;
        const box = pr.el.getBoundingClientRect();
        const x = clientX - box.left;
        const y = clientY - box.top;
        this.overWas = this.bundles.some((b) => {
            const S = b.P.length - 1;
            for (let i = 0; i <= S; i += 2) {
                if (!(b.alpha[i] > 0.04)) continue;
                const c = pr.at(b.P[i]);
                const e = pr.at({ x: b.P[i].x + b.N[i].x * b.half[i], y: b.P[i].y + b.N[i].y * b.half[i], z: b.P[i].z });
                if (Math.hypot(c.x - x, c.y - y) <= Math.hypot(e.x - c.x, e.y - c.y) + 4) return true;
            }
            return false;
        });
        return this.overWas;
    }

    // A click on a fibre follows an sk_buff along it; a click beside the
    // ribbons while one is followed lets it go. True when the click was taken.
    onClick(event) {
        const jb = this.jukebox;
        if (!jb) return false;
        const hit = this.pick(event.clientX, event.clientY);
        if (hit) {
            this.setFocus(hit);
            jb.select(hit);
            return true;
        }
        if (jb.inspect) {
            this.unfollow();
            return true;
        }
        return false;
    }

    unfollow() {
        if (this.jukebox) this.jukebox.release();
        this.setFocus(null);
    }

    setFocus(hit) {
        this.focus = hit ? { b: hit.b, f: hit.f, fi: hit.fi } : null;
        this.laidOut = false;
    }

    // Outer edge of a ribbon at a layer, for the leader lines from the layer
    // cards and metric chain. Userspace has no station: its edge is the
    // outermost process strand on that side still showing, else the top of
    // the arch.
    edgePoint(layerId, side) {
        if (!this.stations) return null;
        const s = side < 0 ? -1 : 1;
        const st = this.byLayer[s][layerId];
        if (!st && layerId === 'userspace') {
            const p = [2 * s, s, 0].map((slot) => this.procs.find((q) => q.slot === slot))
                .find((q) => q && q.strand.knots[0].a > 0.04);
            if (p) return p.cross.clone();
        }
        const u = st ? st.u : (layerId === 'userspace' ? 0.5 : null);
        if (u == null) return null;
        const b = this.bundles[0];
        const i = Math.round(u * (b.P.length - 1));
        const h = b.half[i] + 0.03;
        return new THREE.Vector3(b.P[i].x + b.N[i].x * h, b.P[i].y + b.N[i].y * h, 0);
    }

    formatRate(r) {
        if (!(r > 0.05)) return '0';
        if (r < 10) return `${r.toFixed(1)}/s`;
        if (r < 1000) return `${Math.round(r)}/s`;
        return `${(r / 1000).toFixed(1)}k/s`;
    }

    // Panels drawn over the scene (layer cards, metric chain, KPI bar, ...),
    // in container pixels. A label under one is hidden. A bare box holding
    // only painted ones (the KPI bar) covers just those: its tallest tile
    // would otherwise hide the row under the shorter ones.
    measurePanels(W, H) {
        const host = this.viz.container;
        const box = host.getBoundingClientRect();
        const out = [];
        const painted = (cs) => cs.backgroundColor !== 'rgba(0, 0, 0, 0)' || cs.backgroundImage !== 'none'
            || ['Top', 'Right', 'Bottom', 'Left'].some((s) => cs[`border${s}Style`] !== 'none' && parseFloat(cs[`border${s}Width`]) > 0);
        host.querySelectorAll('div, button').forEach((node) => {
            if (node.closest('[data-hp-ignore]')) return;
            const cs = getComputedStyle(node);
            if (cs.position !== 'absolute' && cs.position !== 'fixed') return;
            if (cs.display === 'none' || cs.visibility === 'hidden' || Number(cs.opacity) === 0) return;
            const r = node.getBoundingClientRect();
            if (r.width < 20 || r.height < 10 || (r.width > W * 0.9 && r.height > H * 0.5)) return;
            const kids = [...node.children].filter((k) => k.getBoundingClientRect().width > 0);
            const bare = kids.length && !painted(cs) && kids.every((k) => painted(getComputedStyle(k)));
            (bare ? kids.map((k) => k.getBoundingClientRect()) : [r]).forEach((q) => {
                out.push({ l: q.left - box.left, r: q.right - box.left, t: q.top - box.top, b: q.bottom - box.top });
            });
        });
        return { W, H, at: performance.now(), rects: out };
    }

    textWidth(label) {
        const text = label.t.textContent;
        if (label.wFor !== text) {
            let w = 0;
            // The box, not the text length: that leaves out the dx before the value and the note.
            try { w = label.t.getBBox().width; } catch (e) { w = 0; }
            if (w > 0) label.wFor = text;
            label.w = w > 0 ? w : text.length * 5.2;
        }
        return label.w;
    }

    // The labels beside the ribbon at their widest: every rate at six
    // characters, the loss note showing, a process name at the 15 characters
    // of comm. Anchor, alignment and width, for the sk_buff cards to stand
    // outside of.
    reachList() {
        const out = [];
        this.labels.forEach((label) => {
            if (label.kind !== 'station' && label.kind !== 'extra' && label.kind !== 'proc') return;
            if (!label.reach) {
                const rate = '9.9k/s';
                const st = label.st;
                let parts = ['x'.repeat(15), rate, ''];
                if (label.kind === 'station') parts = [st.fn, rate, st.loss ? `${st.note} ${rate}` : ''];
                if (label.kind === 'extra') parts = [st.extra.fn, rate, ''];
                const s = this.scratch;
                [s.name.textContent, s.value.textContent, s.note.textContent] = parts;
                let w = 0;
                try { w = s.t.getBBox().width; } catch (e) { w = 0; }
                label.reach = w > 0 ? w : null;
            }
            const anchor = this.labelAnchor(label);
            if (!anchor || !label.reach) return;
            out.push({
                anchor, align: label.anchor, dyPx: label.dyPx, w: label.reach,
                side: label.st ? label.st.side : label.proc.strand.side
            });
        });
        return out;
    }

    labelContent(label) {
        const live = this.available;
        const r = (id) => this.rateOf(id);
        switch (label.kind) {
        case 'station': {
            const st = label.st;
            const loss = st.loss && r(st.loss) > 0.05 ? `${st.note} ${this.formatRate(r(st.loss))}` : '';
            return { name: st.fn, value: live ? this.formatRate(r(st.rate)) : '', note: loss, idle: !(r(st.rate) > 0.05) };
        }
        case 'extra':
            if (!(r(label.st.extra.rate) > 0.05)) return null;
            return { name: label.st.extra.fn, value: this.formatRate(r(label.st.extra.rate)), note: '', idle: false };
        case 'note':
        case 'lo':
        case 'fwd':
            if (!live || !(r(label.rate) > 0.05)) return null;
            return { name: label.fn, value: this.formatRate(r(label.rate)), note: '', idle: false };
        case 'proc': {
            const name = label.proc.name;
            if (!live || !name) return null;
            const rate = r(`user:${name}`);
            return { name, value: this.formatRate(rate), note: '', idle: !(rate > 0.05), strong: true };
        }
        default:
            return null;
        }
    }

    labelAnchor(label) {
        const V = (x, y) => new THREE.Vector3(x, y, 0);
        switch (label.kind) {
        case 'station':
        case 'extra':
            return this.edgePoint(label.st.layer, label.st.side);
        case 'note':
            return this.L[label.layer] ? V(0, this.L[label.layer].y + label.dy) : null;
        case 'lo':
            return this.loBottom;
        case 'fwd':
            return this.fwdMid;
        case 'proc':
            return label.proc.strand.end;
        default:
            return null;
        }
    }

    drawOverlay() {
        if (!this.overlay || !this.viz.renderer || !this.viz.camera) return;
        const el = this.viz.renderer.domElement;
        const W = el.clientWidth || el.width;
        const H = el.clientHeight || el.height;
        if (!W || !H) return;
        const p = new THREE.Vector3();
        const project = (v) => {
            p.copy(v).project(this.viz.camera);
            return { x: (p.x * 0.5 + 0.5) * W, y: (-p.y * 0.5 + 0.5) * H };
        };
        const now = performance.now();
        const m = this.panels;
        if (!m || m.W !== W || m.H !== H || now - m.at > 1000) this.panels = this.measurePanels(W, H);
        const rects = this.panels.rects;
        const hits = (bx, list) => list.some((q) => bx.l < q.r && bx.r > q.l && bx.t < q.b && bx.b > q.t);

        const placed = this.labels.map((label) => {
            const content = this.labelContent(label);
            const anchor = content ? this.labelAnchor(label) : null;
            if (!content || !anchor) return null;
            const key = `${content.name}|${content.value}|${content.note}|${content.idle}`;
            if (key !== label.content) {
                label.content = key;
                label.t.setAttribute('text-anchor', label.anchor);
                label.name.textContent = content.name;
                label.value.textContent = content.value;
                label.value.setAttribute('fill', content.idle ? '#4c5d69' : '#c9dde6');
                label.name.setAttribute('fill', content.idle ? '#4c5d69' : (content.strong ? '#9fb4c0' : '#7f95a2'));
                label.note.textContent = content.note;
            }
            const a = project(anchor);
            const gap = label.anchor === 'end' ? -8 : (label.anchor === 'start' ? 8 : 0);
            const x = a.x + gap;
            const y = a.y + label.dyPx;
            const w = this.textWidth(label);
            const l = label.anchor === 'end' ? x - w : (label.anchor === 'start' ? x : x - w / 2);
            return { x, y, bx: { l, r: l + w, t: y - 8, b: y + 2 }, row: label.kind === 'proc' };
        });
        this.spreadRow(placed.filter((q) => q && q.row));
        placed.forEach((q, i) => { if (q && hits(q.bx, rects)) placed[i] = null; });
        const cards = this.jukebox ? this.jukebox.draw(W, H, rects, () => this.reachList()) : [];

        this.labels.forEach((label, i) => {
            const q = placed[i];
            const shown = Boolean(q) && !hits(q.bx, cards);
            const x = q ? q.x : 0;
            const y = q ? q.y : 0;
            const at = shown ? `${Math.round(x)}|${Math.round(y)}` : 'off';
            if (at === label.at) return;
            label.at = at;
            if (shown) {
                label.t.setAttribute('x', x.toFixed(1));
                label.t.setAttribute('y', y.toFixed(1));
            }
            label.t.style.display = shown ? '' : 'none';
        });
        this.drawCaption();
    }

    // Names in the process row that would touch are pushed apart, each pair
    // by half of what they overlap.
    spreadRow(row) {
        row.sort((a, b) => a.x - b.x);
        for (let pass = 0; pass < 4; pass++) {
            for (let i = 1; i < row.length; i++) {
                const over = row[i - 1].bx.r + 10 - row[i].bx.l;
                if (over <= 0) continue;
                [[row[i - 1], -over / 2], [row[i], over / 2]].forEach(([q, d]) => {
                    q.x += d;
                    q.bx.l += d;
                    q.bx.r += d;
                });
            }
        }
    }

    // While an sk_buff is followed, the caption names it and its lineage in
    // place of the stream lines.
    drawCaption() {
        const host = this.viz.stackCaptionNode;
        if (!host) return;
        if (!this.captionNode) {
            const line = document.createElement('div');
            line.style.cssText = 'margin-top:5px; font-size:9px; letter-spacing:0.8px; color:#6f8494;';
            host.appendChild(line);
            this.captionNode = line;
            const box = document.createElement('div');
            box.style.cssText = 'display:none; max-width:270px; font-size:9px; letter-spacing:0.6px; line-height:12px; color:#7f95a2;';
            host.appendChild(box);
            this.inspectNode = box;
        }
        const lines = this.jukebox ? this.jukebox.captionLines() : null;
        const key = lines ? JSON.stringify(lines) : '';
        if (key !== this.inspectKey) {
            this.inspectKey = key;
            [...host.children].forEach((n) => { if (n !== this.inspectNode) n.style.display = lines ? 'none' : ''; });
            this.inspectNode.style.display = lines ? '' : 'none';
            this.inspectNode.replaceChildren();
            (lines || []).forEach((ln, i) => {
                const row = document.createElement('div');
                row.style.cssText = 'display:flex; gap:6px; white-space:nowrap;';
                const text = document.createElement('span');
                text.style.cssText = `min-width:0; overflow:hidden; text-overflow:ellipsis; color:${ln.color || '#7f95a2'};${i ? ' margin-top:2px;' : ' letter-spacing:1px;'}`;
                text.textContent = ln.text;
                row.appendChild(text);
                if (i === 0) {
                    const close = document.createElement('span');
                    close.textContent = '✕';
                    close.style.cssText = 'margin-left:auto; padding-left:8px; color:#9fb4c0; cursor:pointer; pointer-events:auto;';
                    close.addEventListener('click', (e) => { e.stopPropagation(); this.unfollow(); });
                    row.appendChild(close);
                }
                this.inspectNode.appendChild(row);
            });
        }
        if (lines) return;
        const delay = NetworkHairpin.REPLAY_DELAY_MS / 1000;
        const text = this.available
            ? `FLOW · rx up, tx down · ${delay} s behind`
            : `FLOW · event collector ${this.reason === 'stale' ? 'stalled' : 'not running'}`;
        if (this.captionNode.textContent !== text) this.captionNode.textContent = text;
    }
}

window.NetworkHairpin = NetworkHairpin;
