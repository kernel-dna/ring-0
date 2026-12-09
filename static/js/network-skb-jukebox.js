// The sk_buff record player.
//
// deploy/ebpf/net_events_collector.py follows a few single packets through
// the stack and copies their struct sk_buff at every station they reach:
// lengths, where data, tail and end sit from head, which headers are set,
// GSO and fragments, how many hold the data. A journey runs from the
// allocation to the free and takes in the buffers derived on the way (the
// clone TCP transmits, the GRO head a frame is merged into, the queued
// buffer one is coalesced into): each is an object of the record, #0 first.
// The player loads the records one after another, alternating received and
// sent, and plays each along the hairpin: a needle crosses the ribbon where
// the copy was taken, and the card standing at that station takes the buffer
// as it was there. Every station keeps its own card, so the column reads as
// headers pushed into the headroom on the way down and pulled past on the
// way up. The gaps shown are the real ones between stops; the playback is
// slowed to be read.
//
// A click on a fibre follows one record instead: the newest that passed
// where the fibre was clicked plays along that fibre alone, each object on
// a fibre of its own beside it, and only the cards it reaches show.

class NetworkSkbJukebox {
    static get RACK() { return 8; }
    static get DWELL_S() { return 0.85; }
    static get FLASH_S() { return 0.7; }
    static get HOLD_S() { return 2.0; }
    static get GAP_S() { return 0.7; }
    static get TRAIL_S() { return 0.35; }
    // Compact drops the device and the fields line, mini the title line too.
    static get MODES() { return ['full', 'compact', 'mini']; }
    static get WIDTHS() { return { full: 252, compact: 176, mini: 132 }; }
    // Every station a stop can be drawn at (placeOf), top down.
    static get SEATS() {
        return { '-1': ['socket', 'tcp', 'ip', 'netfilter', 'driver', 'nic'], 1: ['socket', 'tcp', 'ip', 'netfilter', 'driver', 'nic'] };
    }
    // A followed record: its fibre, the way its objects went, the connector
    // where one was taken on from another.
    static get LIT() { return { fibre: 0.38, path: 0.92, branch: 0.7 }; }
    // Fibres between one object's and the next one's.
    static get OBJ_SPREAD() { return 3; }
    // Bytes copied out run up to the reader this long.
    static get SEND_S() { return 0.9; }
    // How long a click waits for a record that passed its station before
    // taking any of its side.
    static get WANT_EXACT_MS() { return 6000; }
    static get VERTS() { return 8192; }
    // Camera poses sampled over its sway when finding how far labels reach.
    static get POSES() { return 16; }
    // A card left by an earlier record than the last one on its side.
    static get STALE_OPACITY() { return 0.45; }
    static get SLOTS() { return ['headroom', 'eth', 'net', 'l4', 'payload', 'tailroom', 'frags']; }

    constructor(hp) {
        this.hp = hp;
        this.viz = hp.viz;
        this.rack = [];
        this.ids = [];
        this.play = null;
        this.pos = null;
        this.trail = [];
        this.lastKind = null;
        this.wait = 0;
        this.cards = new Map();
        this.active = null;
        this.sideRec = { '-1': null, 1: null };
        this.seats = null;
        this.inspect = null;
        this.sends = [];
    }

    build() {
        const max = NetworkSkbJukebox.VERTS;
        this.geom = new THREE.BufferGeometry();
        this.vPos = new Float32Array(max * 3);
        this.vCol = new Float32Array(max * 4);
        this.geom.setAttribute('position', new THREE.BufferAttribute(this.vPos, 3));
        this.geom.setAttribute('color', new THREE.BufferAttribute(this.vCol, 4));
        this.geom.setDrawRange(0, 0);
        const mesh = new THREE.LineSegments(this.geom, new THREE.LineBasicMaterial({
            vertexColors: true, transparent: true, depthWrite: false, depthTest: false
        }));
        mesh.frustumCulled = false;
        mesh.renderOrder = 3;
        this.viz.scene.add(mesh);
    }

    // The card of a station, made the first time a stop lands there.
    card(side, layer) {
        const key = `${side}:${layer}`;
        const had = this.cards.get(key);
        if (had) return had;
        const node = document.createElement('div');
        node.setAttribute('data-hp-ignore', '');
        node.style.cssText = 'position:absolute; left:0; top:0; z-index:1001; pointer-events:none; display:none; box-sizing:border-box; padding:6px 8px 7px; background:rgba(14,17,20,0.92); border:1px solid rgba(127,149,162,0.3); font-family:"Share Tech Mono", monospace; font-size:9px; letter-spacing:0.04em; color:#7f95a2; white-space:nowrap; transition:opacity 0.35s ease, border-color 0.35s ease;';
        node.innerHTML = `
            <div data-r="title" style="display:flex; align-items:flex-end; gap:6px;">
                <span data-r="name" style="color:#c9dde6;">struct sk_buff</span>
                <span data-r="kind" style="color:#9fb4c0;"></span>
                <span data-r="dev" style="color:#4c5d69;"></span>
            </div>
            <div data-r="head" style="display:flex; gap:6px; margin-top:4px;">
                <span data-r="fn" style="color:#dbeef6; flex:0 1 auto; min-width:0; overflow:hidden; text-overflow:ellipsis;"></span>
                <span data-r="hook" style="color:#7f95a2; flex:0 1000 auto; min-width:0; overflow:hidden; text-overflow:ellipsis;"></span>
                <span data-r="dt" style="margin-left:auto; color:#9fb4c0; flex:none;"></span>
                <span data-r="fate" style="margin-left:auto; flex:0 1 auto; min-width:0; overflow:hidden; text-overflow:ellipsis; display:none;"></span>
            </div>
            <div data-r="ptrs" style="position:relative; height:10px; margin-top:5px; font-size:8px; color:#6f8494;"></div>
            <div data-r="strip" style="position:relative; display:flex; height:15px; font-size:8px; line-height:15px;"></div>
            <div data-r="foot" style="margin-top:5px; overflow:hidden; text-overflow:ellipsis;"></div>`;
        const ref = (r) => node.querySelector(`[data-r="${r}"]`);
        const el = {};
        ['title', 'name', 'kind', 'dev', 'head', 'fn', 'hook', 'dt', 'fate', 'ptrs', 'strip', 'foot'].forEach((r) => { el[r] = ref(r); });
        const slots = {};
        NetworkSkbJukebox.SLOTS.forEach((k) => {
            const d = document.createElement('div');
            d.style.cssText = 'flex:none; width:0; overflow:hidden; text-align:center; box-sizing:border-box; transition:width 0.35s ease, opacity 0.35s ease, margin 0.35s ease;';
            el.strip.appendChild(d);
            slots[k] = d;
        });
        const caret = document.createElement('div');
        caret.style.cssText = 'position:absolute; top:-3px; width:1px; height:21px; background:#dbf0fa; left:0; transition:left 0.35s ease;';
        el.strip.appendChild(caret);
        const ptrs = ['head', 'data', 'tail', 'end'].map(() => {
            const s = document.createElement('span');
            s.style.cssText = 'position:absolute; top:0; transition:left 0.35s ease;';
            el.ptrs.appendChild(s);
            return s;
        });
        this.viz.container.appendChild(node);
        this.viz.overlayNodes.push(node);
        const c = {
            key, side, layer, node, el, slots, caret, ptrs,
            mode: null, data: null, v: 0, hv: '', hs: {}, stripFor: '', at: '', look: ''
        };
        this.cards.set(key, c);
        return c;
    }

    // Records finished since the last poll; the windows overlap, so ids repeat.
    ingest(list) {
        if (!Array.isArray(list)) return;
        list.forEach((r) => {
            if (!r || !r.id || !Array.isArray(r.stops) || r.stops.length < 2 || this.ids.includes(r.id)) return;
            this.ids.push(r.id);
            if (this.ids.length > 64) this.ids.shift();
            this.rack.push({ ...r, played: false });
        });
        const playing = this.play && this.play.rec;
        while (this.rack.length > NetworkSkbJukebox.RACK) {
            const i = this.rack.findIndex((r) => r !== playing);
            this.rack.splice(i, 1);
        }
    }

    // The newest record not played yet, of the other kind than the last one if there is one.
    next() {
        const fresh = this.rack.filter((r) => !r.played).reverse();
        if (!fresh.length) return;
        const rec = fresh.find((r) => r.kind !== this.lastKind) || fresh[0];
        const steps = this.plan(rec);
        if (!steps.length) {
            rec.played = true;
            return;
        }
        this.start(rec, steps);
        this.lastKind = rec.kind;
    }

    start(rec, steps) {
        this.play = { rec, steps, i: 0, phase: 'travel', t: 0 };
        this.trail = [];
        this.pos = steps[0].legs.length ? { ...steps[0].legs[0], u: steps[0].legs[0].u0, li: 0 } : { ...steps[0].at };
    }

    // Follow a record on the fibre clicked; a click while one plays or holds
    // takes the next that passed there.
    select(hit) {
        const want = this.want(hit);
        const after = this.inspect ? this.inspect.rec || this.inspect.after : null;
        this.inspect = { hit, want, rec: null, after, since: performance.now() };
        this.play = null;
        this.sends = [];
        this.clearCards();
        this.follow();
    }

    release() {
        if (!this.inspect) return;
        this.inspect = null;
        this.play = null;
        this.sends = [];
        this.clearCards();
        this.wait = 0;
    }

    clearCards() {
        this.cards.forEach((c) => { c.data = null; c.look = ''; });
        this.sideRec = { '-1': null, 1: null };
        this.active = null;
        this.trail = [];
    }

    // The newest record that suits the click, newer than the one shown
    // before; false while none has come yet.
    follow() {
        const ins = this.inspect;
        const exact = performance.now() - ins.since < NetworkSkbJukebox.WANT_EXACT_MS;
        const from = ins.after ? this.rack.indexOf(ins.after) + 1 : 0;
        let best = null;
        let bestScore = exact ? 3 : 1;
        this.rack.slice(from).forEach((r) => {
            const s = this.score(r, ins.want);
            if (s >= bestScore) { best = r; bestScore = s; }
        });
        if (!best) return false;
        const steps = this.plan(best);
        if (!steps.length) return false;
        ins.rec = best;
        this.start(best, steps);
        return true;
    }

    // What a click on a fibre asks for: the process on its strand, the
    // loopback or the forward path, the drops, or a station on a side of the
    // stack: the one the event clicked left, else the one nearest.
    want(hit) {
        const hp = this.hp;
        const b = hit.b;
        if (b.id.startsWith('proc:')) {
            const p = (hp.procs || []).find((q) => q.strand === b);
            if (p && p.name) return { comm: p.name, where: p.name };
        }
        if (b.id === 'lo') return { lo: true, where: 'loopback' };
        if (b.id === 'fwd') return { fwd: true, where: 'ip_forward' };
        // A loss strand asks for its loss, else for the station it leaves.
        const lost = b.id.startsWith('loss:') ? hp.stations.find((s) => s.loss === b.id.slice(5)) : null;
        if (lost) {
            const retrans = /retrans/.test(lost.loss);
            return { side: lost.side, layer: lost.layer, [retrans ? 'retrans' : 'drop']: true, where: retrans ? 'a retransmit' : `a drop at ${lost.fn}` };
        }
        const side = b.id === 'main' ? (hit.u < 0.5 ? -1 : 1) : (b.side || -1);
        const mine = hp.stations.filter((s) => s.side === side);
        let st = mine.find((s) => hit.id && (s.rate === hit.id || (s.extra && s.extra.rate === hit.id)));
        const udp = Boolean(st && st.extra && st.extra.rate === hit.id);
        if (!st && b.id === 'main') {
            mine.forEach((s) => { if (!st || Math.abs(s.u - hit.u) < Math.abs(st.u - hit.u)) st = s; });
        }
        if (!st) return { side, where: side < 0 ? 'receive' : 'transmit' };
        return { side, layer: st.layer, udp, where: udp ? st.extra.fn : st.fn };
    }

    // 3 when a record went where the click asks, 2 when it passed the
    // station a loss strand leaves, 1 when only by its side.
    score(rec, want) {
        const stops = rec.stops || [];
        if (want.comm) return rec.comm === want.comm || rec.sender === want.comm ? 3 : 0;
        if (want.lo) return stops.some((s) => s.lo) ? 3 : 0;
        if (want.fwd) return stops.some((s) => s.at === 'ip_fwd') ? 3 : 0;
        if (want.drop && rec.end === 'dropped') return 3;
        if (want.retrans && stops.filter((s) => s.at === 'tcp_xmit' && !s.obj).length > 1) return 3;
        const lossy = want.drop || want.retrans;
        let score = 0;
        const prev = {};
        stops.forEach((s) => {
            const o = s.obj ?? -1;
            const place = this.placeOf(s, prev[o], rec);
            prev[o] = s;
            if (!place || place[0] !== want.side) return;
            score = Math.max(score, 1);
            if (place[1] === want.layer && (!want.udp || s.at === 'udp_rcv')) score = Math.max(score, lossy ? 2 : 3);
        });
        return score;
    }

    // Where a stop is drawn on the hairpin: [side, layer], or null to stay
    // put. prev is the stop before it of the same object.
    placeOf(stop, prev, rec) {
        switch (stop.at) {
        // A driver allocates for a frame; TCP for what a socket sends.
        case 'alloc': return /tcp|stream/.test(stop.fn) || (rec.kind === 'tx' && stop.fn === 'alloc') ? [1, 'socket'] : [-1, 'nic'];
        case 'gro':
        case 'gro_merge': return [-1, 'nic'];
        case 'coalesce': return [-1, 'tcp'];
        case 'netif_rx': return [-1, stop.lo ? 'driver' : 'nic'];
        case 'ip_rcv': return [-1, 'ip'];
        case 'nf': return [stop.out ? 1 : -1, 'netfilter'];
        case 'tcp_rcv':
        case 'udp_rcv': return [-1, 'tcp'];
        case 'copy': return [-1, 'socket'];
        case 'tcp_xmit': return [1, 'tcp'];
        case 'ip_queue':
        case 'ip_output':
        case 'ip_fwd': return [1, 'ip'];
        case 'dev_queue': return [1, 'driver'];
        case 'dev_xmit': return [1, stop.lo ? 'driver' : 'nic'];
        // Freed right after the qdisc on a NIC: handed to the device.
        case 'consume': return prev && prev.at === 'dev_queue' && !prev.lo && rec.kind === 'tx' ? [1, 'nic'] : null;
        default: return null;
        }
    }

    // The steps of a record: how the needle gets to each stop, how long it
    // stays, and which station's card takes the stop. Every object keeps its
    // own place; one taken on from another starts where that one is. A stop
    // drawn nowhere goes to the card of its object's stop before it.
    plan(rec) {
        const hp = this.hp;
        const main = hp.bundles[0];
        const lo = hp.bundles.find((b) => b.id === 'lo');
        const fwd = hp.bundles.find((b) => b.id === 'fwd');
        const stU = (side, layer) => {
            const st = hp.byLayer[side] && hp.byLayer[side][layer];
            return st ? st.u : null;
        };
        const leg = (b, u0, u1) => ({ b, u0, u1, len: b.length * Math.abs(u1 - u0) });
        const steps = [];
        const cur = {};
        const view = {};
        const prev = {};
        const slot = {};
        const lastOf = {};
        let key = 0;
        const keys = rec.stops.map((stop) => {
            if (stop.obj != null) key = stop.obj;
            return key;
        });
        keys.forEach((o, i) => { lastOf[o] = i; });
        let was = null;
        rec.stops.forEach((stop, i) => {
            const o = keys[i];
            if (!stop.lite) view[o] = stop;
            const place = this.placeOf(stop, prev[o], rec);
            const u = place ? stU(place[0], place[1]) : null;
            if (u != null) slot[o] = { side: place[0], layer: place[1] };
            else if (!slot[o] && stop.from != null && slot[stop.from]) slot[o] = slot[stop.from];
            const legs = [];
            let flash = null;
            let c = cur[o] ?? (stop.from != null ? cur[stop.from] : null);
            if (c == null) {
                const start = u == null ? stU(rec.kind === 'rx' ? -1 : 1, rec.kind === 'rx' ? 'nic' : 'tcp') : u;
                if (i === 0 && rec.kind === 'rx' && !stop.lo && place && place[0] < 0 && place[1] === 'nic') legs.push(leg(main, 0, start));
                c = start;
            } else if (u != null) {
                const rxDrv = stU(-1, 'driver');
                const txDrv = stU(1, 'driver');
                if (stop.at === 'ip_fwd' && c < 0.5) {
                    const rxIp = stU(-1, 'ip');
                    if (rxIp > c) legs.push(leg(main, c, rxIp));
                    if (fwd) legs.push(leg(fwd, 0, 1));
                    c = u;
                } else if (c > 0.5 && u < 0.5) {
                    if (txDrv > c) legs.push(leg(main, c, txDrv));
                    if (lo) legs.push(leg(lo, 0, 1));
                    if (u > rxDrv) legs.push(leg(main, rxDrv, u));
                    c = u;
                } else if (u > c + 1e-4) {
                    legs.push(leg(main, c, u));
                    c = u;
                } else if (u < c - 1e-4) {
                    flash = { b: main, u };
                }
            }
            cur[o] = c;
            const travel = legs.length ? Math.min(1.1, 0.3 + 0.16 * legs.reduce((s, l) => s + l.len, 0)) : 0;
            const dwell = flash ? NetworkSkbJukebox.FLASH_S : NetworkSkbJukebox.DWELL_S;
            const at = { b: main, u: c };
            // The needle moves to another object's place without a way there.
            const jump = Boolean(was) && !legs.length && (was.b !== at.b || Math.abs(was.u - at.u) > 1e-4);
            steps.push({
                stop, obj: o, view: view[o], slot: slot[o], legs, travel, dwell, flash, at, jump,
                index: i, last: false, objLast: lastOf[o] === i, born: !(o in prev)
            });
            was = legs.length ? { b: legs[legs.length - 1].b, u: legs[legs.length - 1].u1 } : at;
            prev[o] = stop;
        });
        if (!steps.length) return steps;
        steps[steps.length - 1].last = true;
        steps[steps.length - 1].dwell = NetworkSkbJukebox.HOLD_S;
        return steps;
    }

    // A followed record holds at its last stop until it is let go or another
    // fibre is clicked.
    update(dt) {
        if (!this.geom) return;
        const ins = this.inspect;
        if (ins && !ins.rec) this.follow();
        if (!this.play && !ins) {
            this.wait -= dt;
            if (this.wait <= 0 && this.hp.stations) this.next();
        }
        const p = this.play;
        if (p && !p.held) {
            p.t += dt;
            for (;;) {
                const step = p.steps[p.i];
                if (p.phase === 'travel' && p.t >= step.travel) {
                    p.t -= step.travel;
                    p.phase = 'dwell';
                    this.arrive(step);
                } else if (p.phase === 'dwell' && p.t >= step.dwell) {
                    if (ins && p.i === p.steps.length - 1) {
                        p.held = true;
                        break;
                    }
                    p.t -= step.dwell;
                    p.i++;
                    this.active = null;
                    if (p.i >= p.steps.length) {
                        p.rec.played = true;
                        this.play = null;
                        this.wait = NetworkSkbJukebox.GAP_S;
                        break;
                    }
                    p.phase = 'travel';
                } else {
                    break;
                }
            }
            if (this.play) {
                const step = p.steps[p.i];
                if (p.phase === 'travel' && step.legs.length) {
                    const k = p.t / step.travel;
                    this.pos = this.along(step.legs, k * k * (3 - 2 * k));
                } else {
                    this.pos = step.at;
                }
            }
        }
        this.sends.forEach((s) => { s.t += dt; });
        this.sends = this.sends.filter((s) => s.t < NetworkSkbJukebox.SEND_S);
        this.drawNeedle(dt);
    }

    arrive(step) {
        const rec = this.play.rec;
        if (step.jump) this.trail = [];
        if (step.stop.at === 'copy') this.send(rec, step);
        if (!step.slot) return;
        const c = this.card(step.slot.side, step.slot.layer);
        this.fill(c, rec, step);
        this.sideRec[c.side] = rec;
        this.active = c;
    }

    // Bytes copied to the reader run on from the socket to its strand.
    send(rec, step) {
        const hp = this.hp;
        const main = hp.bundles[0];
        const proc = rec.comm && (hp.procs || []).find((p) => p.name === rec.comm);
        const top = proc ? proc.strand.u0 : 0.5;
        const legs = [{ b: main, u0: step.at.u, u1: top, len: main.length * Math.abs(top - step.at.u) }];
        if (proc) legs.push({ b: proc.strand, u0: 0, u1: 1, len: proc.strand.length });
        this.sends.push({ legs, obj: step.obj, t: 0 });
    }

    along(legs, k) {
        const total = legs.reduce((s, l) => s + l.len, 0);
        let d = Math.max(0, Math.min(1, k)) * total;
        for (let i = 0; i < legs.length; i++) {
            const l = legs[i];
            if (d <= l.len || i === legs.length - 1) {
                const t = l.len > 0 ? Math.min(1, d / l.len) : 1;
                return { b: l.b, u: l.u0 + (l.u1 - l.u0) * t, li: i };
            }
            d -= l.len;
        }
        return { b: legs[0].b, u: legs[0].u0, li: 0 };
    }

    // Centre, normal and half-width of a bundle at u.
    frame(b, u) {
        const S = b.P.length - 1;
        const f = Math.max(0, Math.min(S, u * S));
        const i0 = Math.floor(f);
        const i1 = Math.min(S, i0 + 1);
        const w = f - i0;
        const P0 = b.P[i0];
        const P1 = b.P[i1];
        const nx = b.N[i0].x + (b.N[i1].x - b.N[i0].x) * w;
        const ny = b.N[i0].y + (b.N[i1].y - b.N[i0].y) * w;
        const nl = Math.hypot(nx, ny) || 1;
        return {
            x: P0.x + (P1.x - P0.x) * w, y: P0.y + (P1.y - P0.y) * w, z: P0.z + (P1.z - P0.z) * w,
            nx: nx / nl, ny: ny / nl, h: b.half[i0] + (b.half[i1] - b.half[i0]) * w
        };
    }

    drawNeedle(dt) {
        const pos = this.vPos;
        const col = this.vCol;
        let v = 0;
        const put = (x, y, z, c, a) => {
            pos[v * 3] = x;
            pos[v * 3 + 1] = y;
            pos[v * 3 + 2] = z;
            col[v * 4] = c[0];
            col[v * 4 + 1] = c[1];
            col[v * 4 + 2] = c[2];
            col[v * 4 + 3] = a;
            v++;
        };
        const tones = this.hp.tones;
        const dropped = this.play && this.play.rec.end === 'dropped' && this.play.steps[this.play.i].last;
        const tone = dropped ? tones.amber : tones.event;
        const q = { x: 0, y: 0, z: 0, d: 0 };
        // Room kept for the needle, the ticks and the connectors.
        const cap = NetworkSkbJukebox.VERTS - 96;
        // A stretch of one fibre, sampled at the bundle's own spacing.
        const run = (b, fi, u0, u1, alpha, c = tone) => {
            const S = b.P.length - 1;
            const f = b.fib[fi];
            if (!f) return;
            const i0 = Math.min(u0, u1) * S;
            const i1 = Math.max(u0, u1) * S;
            let a = this.hp.fiberAt(b, f, i0, q);
            let ax = a.x, ay = a.y, az = a.z;
            for (let i = Math.floor(i0) + 1; ; i++) {
                const t = Math.min(i, i1);
                a = this.hp.fiberAt(b, f, t, q);
                if (v >= cap) return;
                put(ax, ay, az, c, alpha);
                put(a.x, a.y, a.z, c, alpha);
                ax = a.x; ay = a.y; az = a.z;
                if (t >= i1) return;
            }
        };
        this.sends.forEach((s) => {
            const k = s.t / NetworkSkbJukebox.SEND_S;
            const e = k * k * (3 - 2 * k);
            const head = this.along(s.legs, e);
            const tail = this.along(s.legs, Math.max(0, e - 0.2));
            const a = 0.9 * Math.min(1, (1 - k) / 0.3);
            for (let li = tail.li; li <= head.li; li++) {
                const l = s.legs[li];
                run(l.b, this.fibreOf(l.b, s.obj), li === tail.li ? tail.u : l.u0, li === head.li ? head.u : l.u1, a);
            }
        });
        if (this.inspect) {
            this.drawFollowed(put, run);
            this.geom.setDrawRange(0, v);
            this.geom.attributes.position.needsUpdate = true;
            this.geom.attributes.color.needsUpdate = true;
            return;
        }
        const cross = (at, alpha) => {
            const f = this.frame(at.b, at.u);
            const reach = Math.max(0.06, f.h) + 0.08;
            const tx = -f.ny;
            const ty = f.nx;
            [-0.012, 0, 0.012].forEach((o, k) => {
                const a = alpha * (k === 1 ? 1 : 0.4);
                put(f.x + f.nx * reach + tx * o, f.y + f.ny * reach + ty * o, f.z, tone, a);
                put(f.x - f.nx * reach + tx * o, f.y - f.ny * reach + ty * o, f.z, tone, a);
            });
            return f;
        };
        if (this.play && this.pos) {
            const f = cross(this.pos, 0.95);
            const last = this.trail[this.trail.length - 1];
            if (!last || Math.hypot(last.x - f.x, last.y - f.y) > 0.004) this.trail.push({ x: f.x, y: f.y, z: f.z, age: 0 });
            const step = this.play.steps[this.play.i];
            if (step.flash && this.play.phase === 'dwell') cross(step.flash, 0.7 * Math.max(0, 1 - this.play.t / step.dwell));
        }
        this.trail.forEach((q) => { q.age += dt; });
        this.trail = this.trail.filter((q) => q.age < NetworkSkbJukebox.TRAIL_S).slice(-24);
        for (let i = 1; i < this.trail.length; i++) {
            const a = this.trail[i - 1];
            const b = this.trail[i];
            const k = 1 - b.age / NetworkSkbJukebox.TRAIL_S;
            put(a.x, a.y, a.z, tone, 0.6 * k * k);
            put(b.x, b.y, b.z, tone, 0.6 * k * k);
        }
        this.geom.setDrawRange(0, v);
        this.geom.attributes.position.needsUpdate = true;
        this.geom.attributes.color.needsUpdate = true;
    }

    // The fibre an object runs on in a bundle: the one clicked for #0, the
    // others a few fibres beside it, at the same place across every bundle.
    fibreOf(b, o) {
        const focus = this.hp.focus;
        const n = b.fib.length;
        let base = Math.floor(n / 2);
        if (focus && focus.b === b) base = focus.fi;
        else if (focus) base = Math.round(((focus.fi + 0.5) / focus.b.fib.length) * n - 0.5);
        const off = NetworkSkbJukebox.OBJ_SPREAD * (o > 0 ? o : 0);
        return Math.max(0, Math.min(n - 1, base + off < n ? base + off : base - off));
    }

    // The followed record: its fibre end to end, the way each object has
    // come so far, where one was taken on from another, and a tick where
    // each object still followed is.
    drawFollowed(put, run) {
        const hp = this.hp;
        const main = hp.bundles[0];
        const L = NetworkSkbJukebox.LIT;
        const tones = hp.tones;
        const focus = hp.focus;
        if (focus) run(focus.b, focus.fi, 0, 1, L.fibre);
        if (focus && focus.b !== main) run(main, this.fibreOf(main, 0), 0, 1, L.fibre);
        const p = this.play;
        if (!p) return;
        const q = { x: 0, y: 0, z: 0, d: 0 };
        const point = (b, o, u) => {
            const f = b.fib[this.fibreOf(b, o)];
            const a = hp.fiberAt(b, f, u * (b.P.length - 1), q);
            return { x: a.x, y: a.y, z: a.z };
        };
        const objs = p.rec.objs || [];
        const at = new Map();
        const gone = new Set();
        for (let j = 0; j <= p.i; j++) {
            const st = p.steps[j];
            const moving = j === p.i && p.phase === 'travel';
            if (st.born && st.stop.from != null) {
                const b = st.legs.length ? st.legs[0].b : st.at.b;
                const u = st.legs.length ? st.legs[0].u0 : st.at.u;
                const a = point(b, st.stop.from, u);
                const c = point(b, st.obj, u);
                put(a.x, a.y, a.z, tones.event, L.branch);
                put(c.x, c.y, c.z, tones.event, L.branch);
                if (st.stop.at === 'gro_merge' || st.stop.at === 'coalesce') gone.add(st.stop.from);
            }
            st.legs.forEach((l, li) => {
                if (moving && li > this.pos.li) return;
                run(l.b, this.fibreOf(l.b, st.obj), l.u0, moving && li === this.pos.li ? this.pos.u : l.u1, L.path);
            });
            at.set(st.obj, moving && st.legs.length ? this.pos : st.at);
            if (st.objLast && !moving) {
                const o = objs.find((x) => x.obj === st.obj);
                if (o && o.end !== 'open' && o.end !== 'merged') gone.add(st.obj);
            }
        }
        at.forEach((pos, o) => {
            if (gone.has(o)) return;
            const f = this.frame(pos.b, pos.u);
            const c = point(pos.b, o, pos.u);
            const r = 0.035;
            const alpha = p.held ? 0.55 : 1;
            put(c.x + f.nx * r, c.y + f.ny * r, c.z, tones.event, alpha);
            put(c.x - f.nx * r, c.y - f.ny * r, c.z, tones.event, alpha);
        });
        const last = p.steps[p.i];
        if (last.stop.at === 'kfree' && !last.stop.sent && p.phase !== 'travel') {
            const f = this.frame(last.at.b, last.at.u);
            const c = point(last.at.b, last.obj, last.at.u);
            put(c.x + f.nx * 0.05, c.y + f.ny * 0.05, c.z, tones.amber, 1);
            put(c.x - f.nx * 0.05, c.y - f.ny * 0.05, c.z, tones.amber, 1);
        }
    }

    static fmtUs(us) {
        if (!(us >= 0)) return '';
        if (us < 1000) return `${us.toFixed(1)} µs`;
        return `${(us / 1000).toFixed(2)} ms`;
    }

    // What a stop did to its object: how it was made or taken on, the bytes
    // the data pointer moved over since its stop before, the bytes copied
    // out. Only what the copies show; empty when nothing moved.
    static change(rec, step, before) {
        const stop = step.stop;
        const from = stop.from != null ? `#${stop.from}` : '';
        switch (stop.at) {
        case 'alloc': return rec.sender && /tcp|stream/.test(stop.fn) ? `by ${rec.sender}` : 'new';
        case 'ip_queue':
            if (!from) break;
            return stop.dataref > 1 ? `clone of ${from} · data ×${stop.dataref}` : `copy of ${from}`;
        case 'gro_merge': return `took ${from}`;
        case 'coalesce': return `took ${from}'s bytes`;
        case 'copy': return `${stop.len} B → ${rec.comm || 'user'}`;
        case 'free': return stop.truesize ? `${stop.truesize} B back` : 'freed';
        case 'kfree': return stop.sent ? 'sent, no reason' : rec.reason || '';
        default: break;
        }
        let moved = '';
        if (before && !stop.lite && before.data_off != null && stop.data_off != null) {
            const d = stop.data_off - before.data_off;
            if (d < 0) moved = `push ${-d}`;
            else if (d > 0) moved = `pull ${d}`;
            else if (stop.tail != null && before.tail != null && stop.tail > before.tail) {
                // Grown from the fragments (a header pulled in), else appended.
                const n = stop.tail - before.tail;
                moved = before.data_len - stop.data_len === n ? `linear +${n}` : `put ${n}`;
            }
        }
        return [stop.hook, moved].filter(Boolean).join(' · ');
    }

    // How an object ended, long for the fields line and short in place of
    // the time.
    // Records without objects end as a whole.
    static ending(rec, o) {
        const user = rec.comm || 'userspace';
        const end = o ? o.end : ({ copied: 'copied', consumed: 'consumed', dropped: 'dropped' })[rec.end];
        switch (end) {
        case 'freed':
            if (rec.stops[o.last] && rec.stops[o.last].sent) return { text: '→ sent: the driver freed it (kfree_skb, no reason)', fate: 'sent', color: '#9fb4c0' };
            if (o.copied) return { text: `→ ${rec.copied} B read by ${user}, freed`, fate: `→ ${user}`, color: '#c9dde6' };
            if (rec.kind === 'tx' && !o.obj && o.how === 'alloc') return { text: '→ left the retransmit queue, freed', fate: 'freed', color: '#9fb4c0' };
            return { text: '→ __kfree_skb: freed', fate: 'freed', color: '#9fb4c0' };
        case 'copied': return { text: `→ ${rec.copied} B copied to ${user}`, fate: `→ ${user}`, color: '#c9dde6' };
        case 'consumed': return { text: '→ consume_skb: freed', fate: 'freed', color: '#9fb4c0' };
        case 'dropped': return { text: `→ kfree_skb: ${rec.reason || 'dropped'}`, fate: rec.reason || 'dropped', color: '#e6c15a' };
        case 'merged': return { text: `→ merged into #${o.into}`, fate: `→ #${o.into}`, color: '#9fb4c0' };
        default: return { text: '→ not seen again: freed untraced', fate: 'untraced', color: '#6f8494' };
        }
    }

    // A station's card takes the stop the needle has reached.
    fill(c, rec, step) {
        const stop = step.stop;
        const prev = step.index > 0 ? rec.stops[step.index - 1] : null;
        const own = rec.stops.slice(0, step.index).reverse().find((s) => (s.obj ?? step.obj) === step.obj && !s.lite);
        const obj = (rec.objs || []).find((o) => o.obj === step.obj);
        const el = c.el;
        const tagged = (rec.objs || []).length > 1 || this.inspect;
        el.name.textContent = tagged ? `sk_buff #${step.obj}` : 'struct sk_buff';
        el.kind.textContent = rec.kind === 'rx' ? 'RX' : 'TX';
        el.dev.textContent = stop.dev || (rec.stops.slice(0, step.index + 1).reverse().find((s) => s.dev) || {}).dev || '';
        el.fn.textContent = stop.fn;
        el.hook.textContent = NetworkSkbJukebox.change(rec, step, own);
        el.dt.textContent = prev ? `+${NetworkSkbJukebox.fmtUs(stop.t_us - prev.t_us)}` : 't 0';
        const v = step.view;
        let fields = `len ${stop.len}`;
        if (v && !stop.lite) {
            fields += ` · truesize ${v.truesize}`;
            if (v.gso_segs > 1) fields += ` · gso ${v.gso_segs}×${v.gso_size}`;
        }
        // How the object ended, on the card of its last stop: in the fields
        // line on a full card, short in place of the time on the narrow ones,
        // so no card changes height.
        let foot = fields;
        let footColor = '#7f95a2';
        let fate = '';
        const ends = obj ? step.objLast && obj.end !== 'merged' : step.last;
        if (ends) {
            const first = obj ? rec.stops[obj.first] : rec.stops[0];
            const e = NetworkSkbJukebox.ending(rec, obj);
            foot = `${e.text} · ${NetworkSkbJukebox.fmtUs(stop.t_us - first.t_us)}`;
            fate = e.fate;
            footColor = e.color;
        }
        el.foot.textContent = foot;
        el.foot.style.color = footColor;
        el.fate.textContent = fate;
        el.fate.style.color = footColor;
        c.data = { rec, view: v, last: ends };
        this.rows(c);
        c.v++;
    }

    // The caption while a record is followed: what it is, then a line per
    // object reached so far, how it came about and how it ended.
    captionLines() {
        const ins = this.inspect;
        if (!ins) return null;
        const fmt = NetworkSkbJukebox.fmtUs;
        if (!ins.rec) return [{ text: `SKB LIFECYCLE · waiting for an sk_buff at ${ins.want.where}`, color: '#c9dde6' }];
        const rec = ins.rec;
        const p = this.play;
        const upto = p ? p.steps[p.i].index - (p.phase === 'travel' ? 1 : 0) : rec.stops.length - 1;
        const dev = (rec.stops.find((s) => s.dev) || {}).dev;
        const who = (rec.kind === 'tx' ? [rec.sender, dev, rec.comm] : [dev, rec.comm]).filter(Boolean).join(' → ');
        const lines = [{ text: `SKB LIFECYCLE · ${rec.kind.toUpperCase()}`, color: '#c9dde6' }];
        if (who) lines.push({ text: who, color: '#9fb4c0' });
        const objs = rec.objs || [];
        objs.forEach((o) => {
            if (o.first > upto) return;
            const first = rec.stops[o.first];
            const how = {
                alloc: first.fn,
                picked: `seen at ${first.fn}`,
                clone: `skb_clone of #${o.from}`,
                copy: `copy of #${o.from}`,
                gro: `GRO head, took #${o.from}`,
                coalesce: `queued buffer, took #${o.from}`
            }[o.how] || first.fn;
            let tail = ' …';
            if (o.last <= upto) {
                const e = NetworkSkbJukebox.ending(rec, o);
                tail = ` ${e.fate.startsWith('→') ? e.fate : `→ ${e.fate}`}`;
                if (o.end !== 'open' && o.end !== 'merged') tail += ` · ${fmt(rec.stops[o.last].t_us - first.t_us)}`;
            } else if (p && p.held) {
                tail = ' → untraced';
            }
            lines.push({ text: `${o.from != null ? '└ ' : ''}#${o.obj} ${how}${tail}`, color: o.last <= upto ? '#9fb4c0' : '#7f95a2' });
        });
        if (p && p.held && rec.open) lines.push({ text: 'still followed when the record was read', color: '#6f8494' });
        return lines;
    }

    // Byte ranges of the linear buffer, head to end, and the paged part.
    segments(rec, v) {
        const v6 = rec.stops.some((s) => /v6/.test(s.fn));
        const udp = rec.stops.some((s) => s.at === 'udp_rcv');
        const tcp = rec.kind === 'tx' || rec.stops.some((s) => s.at === 'tcp_rcv');
        const doff = Math.max(0, ...rec.stops.map((s) => s.doff || 0));
        const hdr = [];
        if (v.mac != null) hdr.push({ key: 'eth', name: 'eth', off: v.mac });
        if (v.net != null) hdr.push({ key: 'net', name: v6 ? 'ipv6' : 'ip', off: v.net });
        if (v.trans != null) hdr.push({ key: 'l4', name: udp ? 'udp' : (tcp ? 'tcp' : 'l4'), off: v.trans });
        const heads = hdr.filter((h) => h.off >= 0 && h.off < v.end).sort((a, b) => a.off - b.off);
        const out = {};
        const first = heads.length ? Math.min(heads[0].off, v.data_off) : v.data_off;
        out.headroom = { name: 'headroom', b0: 0, b1: first };
        let edge = first;
        heads.forEach((h, k) => {
            let end = k + 1 < heads.length ? heads[k + 1].off : null;
            if (end == null) {
                if (h.key === 'l4' && doff && !udp) end = h.off + doff * 4;
                else if (h.key === 'l4' && udp) end = h.off + 8;
                else if (h.key === 'eth') end = h.off + 14;
                else end = v.tail;
            }
            end = Math.max(h.off, Math.min(end, v.tail));
            out[h.key] = { name: h.name, b0: h.off, b1: end, pulled: end <= v.data_off && end > h.off };
            edge = end;
        });
        out.payload = { name: 'payload', b0: Math.max(edge, v.data_off), b1: v.tail };
        out.tailroom = { name: 'tailroom', b0: v.tail, b1: v.end };
        if (v.data_len > 0) out.frags = { name: v.nr_frags > 1 ? `${v.nr_frags} frags` : 'frags', bytes: v.data_len };
        return out;
    }

    renderStrip(c) {
        c.stripFor = `${c.v}|${c.mode}`;
        const v = c.data && c.data.view;
        if (!v) return;
        const segs = this.segments(c.data.rec, v);
        const width = NetworkSkbJukebox.WIDTHS[c.mode] - 18;
        const keys = NetworkSkbJukebox.SLOTS;
        const bytes = (k) => {
            const s = segs[k];
            if (!s) return 0;
            return s.bytes != null ? s.bytes : Math.max(0, s.b1 - s.b0);
        };
        const min = (k) => (!bytes(k) ? 0 : (k === 'eth' || k === 'net' || k === 'l4' ? 24 : (k === 'frags' ? 34 : 4)));
        const gap = segs.frags ? 4 : 0;
        // Square-root widths with a floor, so a 14-byte header shows beside a 1400-byte payload.
        const w = {};
        const fixed = new Set();
        for (let pass = 0; pass < 4; pass++) {
            const free = keys.filter((k) => bytes(k) && !fixed.has(k));
            const room = width - gap - [...fixed].reduce((s, k) => s + min(k), 0);
            const sum = free.reduce((s, k) => s + Math.sqrt(bytes(k)), 0);
            const scale = sum > 0 ? room / sum : 0;
            let again = false;
            keys.forEach((k) => {
                if (!bytes(k)) { w[k] = 0; return; }
                if (fixed.has(k)) { w[k] = min(k); return; }
                w[k] = Math.sqrt(bytes(k)) * scale;
                if (w[k] < min(k)) { fixed.add(k); again = true; }
            });
            if (!again) break;
        }
        let x = 0;
        const span = {};
        keys.forEach((k) => {
            const s = segs[k];
            const d = c.slots[k];
            const px = Math.max(0, Math.round(w[k] || 0));
            if (k === 'frags') x += px ? gap : 0;
            span[k] = { x0: x, x1: x + px };
            x += px;
            d.style.width = `${px}px`;
            d.style.marginLeft = k === 'frags' && px ? `${gap}px` : '0';
            if (!s || !px) { d.textContent = ''; return; }
            const room = k === 'headroom' || k === 'tailroom';
            const label = [`${s.name} ${bytes(k)}`, s.name, k === 'headroom' ? 'head' : (k === 'tailroom' ? 'tail' : '')]
                .find((t) => t && t.length * 4.9 + 4 <= px) || '';
            d.textContent = label;
            d.style.opacity = s.pulled ? '0.38' : '1';
            d.style.textDecoration = s.pulled ? 'line-through' : 'none';
            if (room) {
                d.style.background = 'repeating-linear-gradient(90deg, rgba(127,149,162,0.16) 0 1px, transparent 1px 4px)';
                d.style.color = '#4c5d69';
                d.style.border = 'none';
            } else if (k === 'frags') {
                d.style.background = 'rgba(159,180,192,0.12)';
                d.style.color = '#9fb4c0';
                d.style.border = '1px dashed rgba(159,180,192,0.45)';
            } else if (k === 'payload') {
                d.style.background = 'rgba(159,180,192,0.16)';
                d.style.color = '#9fb4c0';
                d.style.border = 'none';
            } else {
                d.style.background = 'rgba(159,180,192,0.34)';
                d.style.color = '#e3f0f5';
                d.style.border = 'none';
                d.style.borderLeft = '1px solid #0E1114';
            }
        });
        // head, data, tail and end as offsets into the linear buffer.
        const linear = ['headroom', 'eth', 'net', 'l4', 'payload', 'tailroom'];
        const xOf = (byte) => {
            for (const k of linear) {
                const s = segs[k];
                const sp = span[k];
                if (!s || sp.x1 <= sp.x0 || s.b1 <= s.b0) continue;
                if (byte >= s.b0 && byte < s.b1) return sp.x0 + ((byte - s.b0) / (s.b1 - s.b0)) * (sp.x1 - sp.x0);
            }
            return byte <= 0 ? 0 : span.tailroom.x1;
        };
        const xEnd = span.tailroom.x1;
        const xData = Math.min(xEnd, xOf(v.data_off));
        const xTail = v.tail >= v.end ? xEnd : xOf(v.tail);
        c.caret.style.left = `${xData.toFixed(1)}px`;
        const marks = [['head', 0], ['data', xData], ['tail', xTail], ['end', xEnd]];
        const groups = [];
        marks.forEach(([name, mx]) => {
            const g = groups[groups.length - 1];
            if (g && mx - g.x < 1) g.names.push(name); else groups.push({ x: mx, names: [name] });
        });
        // Centred on their offsets, then pushed apart: right, and back left from the strip's end.
        groups.forEach((g, i) => {
            g.text = g.names.join('=');
            g.tw = g.text.length * 4.9;
            g.left = i === 0 ? 0 : Math.max(g.x - g.tw / 2, groups[i - 1].left + groups[i - 1].tw + 5);
        });
        for (let i = groups.length - 1; i >= 0; i--) {
            const bound = i === groups.length - 1 ? width : groups[i + 1].left - 5;
            groups[i].left = Math.min(groups[i].left, bound - groups[i].tw);
        }
        c.ptrs.forEach((s, i) => {
            const g = groups[i];
            if (!g || g.left < (i ? groups[i - 1].left + groups[i - 1].tw : -1)) { s.style.display = 'none'; return; }
            s.style.display = '';
            s.textContent = g.text;
            s.style.left = `${Math.max(0, g.left).toFixed(1)}px`;
            s.style.color = g.names.includes('data') ? '#dbf0fa' : '#6f8494';
        });
    }

    applyMode(c, mode) {
        if (c.mode === mode) return;
        c.mode = mode;
        c.node.style.width = `${NetworkSkbJukebox.WIDTHS[mode]}px`;
        c.el.title.style.display = mode === 'mini' ? 'none' : 'flex';
        c.el.head.style.marginTop = mode === 'mini' ? '0' : '4px';
        c.el.dev.style.display = mode === 'full' ? '' : 'none';
        this.rows(c);
    }

    rows(c) {
        const full = c.mode === 'full';
        const fate = !full && Boolean(c.data && c.data.last);
        c.el.foot.style.display = full ? '' : 'none';
        c.el.dt.style.display = fate ? 'none' : '';
        c.el.fate.style.display = fate ? '' : 'none';
    }

    // Height of the card in every mode. Its rows do not change with the
    // content, so once per card and size of the view.
    measure(c, W, H) {
        const size = `${W}x${H}`;
        if (c.hv === size) return;
        const keep = c.mode;
        NetworkSkbJukebox.MODES.forEach((m) => {
            this.applyMode(c, m);
            c.hs[m] = c.node.offsetHeight;
        });
        if (keep) this.applyMode(c, keep);
        c.hv = size;
    }

    // Outer edge of the ribbon at u, for keeping the cards off it.
    edge(pos) {
        const f = this.frame(pos.b, pos.u);
        const h = Math.max(0.04, f.h) + 0.1;
        return new THREE.Vector3(f.x + f.nx * h, f.y + f.ny * h, 0);
    }

    // Where every station's card stands, worked out once for the size of
    // the view and the panels on it, so a card never moves: one width for
    // all, the widest that fits; two columns, each card on its layer's row,
    // the whole set raised only as far as the hop ruler under the lowest row
    // needs; each column just outside the labels at their widest over the
    // camera's whole sway. Where even the narrowest has no room, the columns
    // stand against the panels and hide the labels they cover.
    arrange(W, H, rects, reach, hs) {
        const hp = this.hp;
        const drift = this.viz.constructor.CAMERA_DRIFT;
        const cam = this.viz.camera.clone();
        const v = new THREE.Vector3();
        const at = (pose) => {
            cam.position.set(pose[0], pose[1], pose[2]);
            cam.lookAt(0, 0, 0);
            cam.updateMatrixWorld(true);
            return (q) => {
                v.copy(q).project(cam);
                return { x: (v.x * 0.5 + 0.5) * W, y: (-v.y * 0.5 + 0.5) * H };
            };
        };
        const n = drift ? NetworkSkbJukebox.POSES : 1;
        const poses = [];
        for (let k = 0; k < n; k++) {
            const t = (k / n) * Math.PI * 2;
            poses.push(drift ? [Math.sin(t) * drift.x, drift.y, drift.z + Math.cos(t) * drift.dz] : this.viz.camera.position.toArray());
        }
        const main = hp.bundles[0];
        const edges = { '-1': [], 1: [] };
        for (let k = 0; k <= 60; k++) {
            edges['-1'].push(this.edge({ b: main, u: k / 120 }));
            edges[1].push(this.edge({ b: main, u: 0.5 + k / 120 }));
        }
        const swept = reach.map((q) => ({ side: q.side, l: Infinity, r: -Infinity, t: Infinity, b: -Infinity }));
        const rim = { '-1': [], 1: [] };
        poses.forEach((pose) => {
            const pr = at(pose);
            reach.forEach((q, i) => {
                const a = pr(q.anchor);
                const x = a.x + (q.align === 'end' ? -8 : (q.align === 'start' ? 8 : 0));
                const l = q.align === 'end' ? x - q.w : (q.align === 'start' ? x : x - q.w / 2);
                const y = a.y + q.dyPx;
                const bx = swept[i];
                bx.l = Math.min(bx.l, l);
                bx.r = Math.max(bx.r, l + q.w);
                bx.t = Math.min(bx.t, y - 9);
                bx.b = Math.max(bx.b, y + 3);
            });
            [-1, 1].forEach((s) => edges[s].forEach((e) => rim[s].push(pr(e))));
        });
        const rest = at(drift ? [0, drift.y, drift.z] : this.viz.camera.position.toArray());
        const seats = NetworkSkbJukebox.SEATS;
        const rowY = {};
        new Set([...seats['-1'], ...seats[1]]).forEach((id) => {
            const ys = [-1, 1].map((s) => hp.edgePoint(id, s)).filter(Boolean).map((e) => rest(e).y);
            if (ys.length) rowY[id] = ys.reduce((a, b) => a + b, 0) / ys.length;
        });
        const ys = Object.values(rowY).sort((a, b) => a - b);
        const step = Math.min(...ys.slice(1).map((y, i) => y - ys[i]));
        const meet = (a, b, pad) => a.l < b.r + pad && a.r > b.l - pad && a.t < b.b + pad && a.b > b.t - pad;
        const floor = Math.min(H, ...rects.filter((q) => q.l <= W * 0.05 && q.r >= W * 0.95 && q.t > H / 2).map((q) => q.t));
        const rimEdge = { '-1': Math.min(...rim['-1'].map((q) => q.x)), 1: Math.max(...rim[1].map((q) => q.x)) };
        const tops = rects.filter((q) => q.b < H / 2);
        const columns = (mode, hug) => {
            const w = NetworkSkbJukebox.WIDTHS[mode];
            const h = hs[mode];
            if (!(h > 0) || step < h + 6) return null;
            const lift = Math.max(0, Math.max(...ys) + h / 2 - (floor - 6));
            const boxes = {};
            for (const s of [-1, 1]) {
                const bands = seats[s].filter((id) => rowY[id] != null)
                    .map((id) => ({ id, t: rowY[id] - lift - h / 2, b: rowY[id] - lift + h / 2 }));
                const top = Math.min(...bands.map((q) => q.t));
                const bottom = Math.max(...bands.map((q) => q.b));
                const walls = rects.filter((q) => q.t < bottom + 6 && q.b > top - 6
                    && (s < 0 ? q.r < rimEdge['-1'] : q.l > rimEdge[1]) && q.r - q.l < W * 0.5);
                const wall = s < 0 ? Math.max(4, ...walls.map((q) => q.r + 6)) : Math.min(W - 4, ...walls.map((q) => q.l - 6));
                let inner = s < 0 ? Infinity : -Infinity;
                bands.forEach((band) => {
                    rim[s].filter((q) => q.y >= band.t - 4 && q.y <= band.b + 4)
                        .forEach((q) => { inner = s < 0 ? Math.min(inner, q.x - 14) : Math.max(inner, q.x + 14); });
                    swept.filter((q) => q.side === s && q.t < band.b + 3 && q.b > band.t - 3)
                        .forEach((q) => { inner = s < 0 ? Math.min(inner, q.l - 10) : Math.max(inner, q.r + 10); });
                });
                let l = s < 0 ? inner - w : inner;
                if (hug) l = s < 0 ? wall : wall - w;
                else if (s < 0 ? l < wall : l + w > wall) return null;
                for (const band of bands) {
                    const bx = { l, r: l + w, t: band.t, b: band.b };
                    if (!hug && tops.some((q) => meet(bx, q, 6))) return null;
                    boxes[`${s}:${band.id}`] = bx;
                }
            }
            return boxes;
        };
        for (const mode of NetworkSkbJukebox.MODES) {
            const boxes = columns(mode, false);
            if (boxes) return { mode, boxes };
        }
        return { mode: 'mini', boxes: columns('mini', true) || {} };
    }

    // Shows each card that has a stop at its seat, unless a panel opened over
    // it (a layer map). Returns their boxes, so labels under them hide.
    draw(W, H, rects, reach) {
        const live = [];
        this.cards.forEach((c) => {
            if (c.data) live.push(c);
            else if (c.node.style.display !== 'none') c.node.style.display = 'none';
        });
        if (!live.length) return [];
        const probe = live[0];
        if (probe.node.style.display === 'none') probe.node.style.display = '';
        this.measure(probe, W, H);
        const sig = `${W}x${H}|${rects.map((q) => [q.l, q.t, q.r, q.b].map(Math.round).join(',')).join(';')}`;
        if (!this.seats || this.seats.sig !== sig) {
            this.seats = { sig, ...this.arrange(W, H, rects, typeof reach === 'function' ? reach() : reach, probe.hs) };
        }
        const { mode, boxes } = this.seats;
        const out = [];
        live.forEach((c) => {
            const bx = boxes[c.key];
            if (!bx || rects.some((q) => bx.l < q.r && bx.r > q.l && bx.t < q.b && bx.b > q.t)) {
                if (c.node.style.display !== 'none') c.node.style.display = 'none';
                return;
            }
            if (c.node.style.display === 'none') c.node.style.display = '';
            this.applyMode(c, mode);
            if (c.stripFor !== `${c.v}|${mode}`) this.renderStrip(c);
            const move = `translate(${Math.round(bx.l)}px, ${Math.round(bx.t)}px)`;
            if (c.at !== move) {
                c.at = move;
                c.node.style.transform = move;
            }
            out.push(bx);
        });
        this.style();
        return out;
    }

    // Cards a later record on their side passed by dim; the one the needle
    // stands at has a lit border.
    style() {
        this.cards.forEach((c) => {
            const fresh = Boolean(c.data) && c.data.rec === this.sideRec[c.side];
            const look = `${fresh}|${c === this.active}`;
            if (c.look === look) return;
            c.look = look;
            c.node.style.opacity = fresh ? '1' : String(NetworkSkbJukebox.STALE_OPACITY);
            c.node.style.borderColor = c === this.active ? 'rgba(201,221,230,0.7)' : 'rgba(127,149,162,0.3)';
        });
    }
}

window.NetworkSkbJukebox = NetworkSkbJukebox;
