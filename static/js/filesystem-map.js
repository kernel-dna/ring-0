// Filesystem Block Map Visualization
// Version: 5

debugLog('🗂️ filesystem-map.js v5: Script loading...');

class FilesystemMapVisualization {
    constructor() {
        this.container = null;
        this.canvas = null;
        this.ctx = null;
        this.isActive = false;
        this.animationId = null;
        this.telemetryInterval = null;
        this.structureInterval = null;
        this.exitButton = null;
        this.overlayNodes = [];
        this.resizeHandler = null;
        this.keyHandler = null;
        this.telemetry = null;
        this.structure = null;
        this.structureError = null;
        this.legendNode = null;
        this.infoNode = null;
        this.canvasClickHandler = null;
        this.canvasMouseMoveHandler = null;
        this.canvasLeaveHandler = null;
        this.stageHitAreas = [];
        this.wbHistory = [];
        this.fxScrim = null;
        this.fxCanvas = null;
        this.fxCtx = null;
        this.fxMode = null;
        this.fxRaf = null;
        this.fxW = 0;
        this.fxH = 0;
        this.hoveredStageId = null;
        this.ext4Data = null;
        this.jbd2Data = null;
        this.hotFilesData = null;
        this.pathWalkData = null;
        this.fxInterval = null;
        this.fxOpenTime = 0;
        this.fxHitAreas = [];
        this.fxHoverKey = null;
        this.stageOverlayMap = { vfs: 'pathwalk', pagecache: 'writeback', writeback: 'writeback', block: 'jbd2' };

        this.mouse = null;
        this.tree = null;
        this.treeKey = '';
        this.expandedFolds = new Set();
        this.selectedMountId = null;
        this.hoverNodeId = null;
        this.hoverCell = -1;
        this.hoverFile = -1;
        this.hex = null;
        this.hexCache = null;
        this.hexCacheKey = '';
        this.fileHitAreas = [];
        this.stripHitAreas = [];
        this.hoverStrip = null;
        this.groupView = null;
        this.hoverUnit = -1;
        this.groupHistory = new Map();
        this.prevFree = new Map();
        this.cellFlash = new Map();
        this.changeLog = [];
        this.flashMs = 3200;
        this.fileRowH = 32;
        this.kindStyle = {
            disk: { color: '#222222', name: 'block device' },
            memory: { color: '#111111', name: 'RAM' },
            image: { color: '#6e6e6a', name: 'image on loop' },
            kernel: { color: '#888882', name: 'kernel view' },
            union: { color: '#4a4a46', name: 'overlay' },
            remote: { color: '#4a4a46', name: 'network / FUSE' }
        };
        // Kinds differ by glyph shape and value; amber is reserved for what is happening now.
        this.accent = '#c47d1a';
        this.fileInk = '#6e6e6a';
        this.ink = { paper: '#333333', text: '#f4f4ec', muted: '#b8b8b2', accent: '#e2a33e', alarm: '#f08a6c' };
        this.hexUnit = Array.from({ length: 6 }, (_, i) => {
            const a = (Math.PI / 180) * (60 * i - 90);
            return [Math.cos(a), Math.sin(a)];
        });
    }

    _rr(ctx, x, y, w, h, r) {
        const radius = Math.max(0, Math.min(r, w / 2, h / 2));
        ctx.beginPath();
        ctx.moveTo(x + radius, y);
        ctx.lineTo(x + w - radius, y);
        ctx.quadraticCurveTo(x + w, y, x + w, y + radius);
        ctx.lineTo(x + w, y + h - radius);
        ctx.quadraticCurveTo(x + w, y + h, x + w - radius, y + h);
        ctx.lineTo(x + radius, y + h);
        ctx.quadraticCurveTo(x, y + h, x, y + h - radius);
        ctx.lineTo(x, y + radius);
        ctx.quadraticCurveTo(x, y, x + radius, y);
        ctx.closePath();
    }

    init(containerId = 'filesystem-map-container') {
        const existing = document.getElementById(containerId);
        if (existing) {
            this.container = existing;
        } else {
            this.container = document.createElement('div');
            this.container.id = containerId;
            this.container.style.cssText = `
                position: fixed;
                inset: 0;
                width: 100%;
                height: 100%;
                background: #e6e6e6;
                z-index: 9999;
                display: none;
                visibility: hidden;
                pointer-events: none;
                overflow: hidden;
            `;
            document.body.appendChild(this.container);
        }

        this.canvas = document.createElement('canvas');
        this.canvas.style.cssText = `
            position: absolute;
            inset: 0;
            width: 100%;
            height: 100%;
        `;
        this.container.appendChild(this.canvas);
        this.ctx = this.canvas.getContext('2d');
        this.canvasClickHandler = (event) => this.onCanvasClick(event);
        this.canvasMouseMoveHandler = (event) => this.onCanvasMouseMove(event);
        this.canvasLeaveHandler = () => this.clearHover();
        this.canvas.addEventListener('click', this.canvasClickHandler);
        this.canvas.addEventListener('mousemove', this.canvasMouseMoveHandler);
        this.canvas.addEventListener('mouseleave', this.canvasLeaveHandler);

        this.createOverlayUI();
        this.addExitButton();

        this.keyHandler = (event) => {
            if (event.key !== 'Escape') return;
            if (this.fxMode) this.closeFx();
            else if (this.groupView) this.closeGroupView();
        };
        window.addEventListener('keydown', this.keyHandler);

        this.resizeHandler = () => this.onResize();
        window.addEventListener('resize', this.resizeHandler);
        this.onResize();
        return true;
    }

    createOverlayUI() {
        const title = document.createElement('div');
        title.style.cssText = `
            position: absolute;
            top: 20px;
            left: 50%;
            transform: translateX(-50%);
            color: #4a4a46;
            font-family: 'Share Tech Mono', monospace;
            font-size: 24px;
            letter-spacing: 1px;
            z-index: 1001;
            white-space: nowrap;
        `;
        title.textContent = 'FILESYSTEM · MOUNT TREE · DISK MAP';
        this.container.appendChild(title);
        this.overlayNodes.push(title);

        const legend = document.createElement('div');
        legend.style.cssText = `
            position: absolute;
            top: 64px;
            left: 50%;
            transform: translateX(-50%);
            color: #6e6e6a;
            font-family: 'Share Tech Mono', monospace;
            font-size: 11px;
            z-index: 1001;
            white-space: nowrap;
        `;
        legend.textContent = 'mounts grow down from /  ·  click one to map its disk  ·  one cell = one ext4 block group, filled to its used share';
        this.container.appendChild(legend);
        this.overlayNodes.push(legend);
        this.legendNode = legend;

        const featureRow = document.createElement('div');
        featureRow.style.cssText = `
            position: absolute;
            display: flex;
            align-items: center;
            gap: 8px;
            z-index: 1001;
            pointer-events: auto;
        `;
        [['LIVE WRITERS', 'hotfiles'], ['PATH WALK', 'pathwalk']].forEach(([label, mode]) => {
            const b = document.createElement('button');
            b.textContent = `▸ ${label}`;
            b.style.cssText = `
                min-width: 118px;
                padding: 5px 10px;
                background: #333333;
                border: 1px solid #333333;
                border-radius: 12px;
                color: #c8ccd4;
                font-family: 'Share Tech Mono', monospace;
                font-size: 10px;
                letter-spacing: 0.45px;
                cursor: pointer;
                text-align: center;
            `;
            b.onmouseenter = () => {
                b.style.borderColor = '#e2a33e';
                b.style.color = '#ffffff';
                b.style.background = '#111111';
            };
            b.onmouseleave = () => {
                b.style.borderColor = '#333333';
                b.style.color = '#c8ccd4';
                b.style.background = '#333333';
            };
            b.onclick = () => this.openFx(mode);
            featureRow.appendChild(b);
            this.overlayNodes.push(b);
        });
        this.container.appendChild(featureRow);
        this.overlayNodes.push(featureRow);
        this.featureRow = featureRow;
        this.layoutFeatureRow();

        const info = document.createElement('div');
        info.style.cssText = `
            position: absolute;
            bottom: 14px;
            left: 50%;
            transform: translateX(-50%);
            color: #6e6e6a;
            font-family: 'Share Tech Mono', monospace;
            font-size: 10px;
            z-index: 1001;
            opacity: 0.9;
            max-width: 90vw;
            text-align: center;
            white-space: nowrap;
        `;
        this.container.appendChild(info);
        this.overlayNodes.push(info);
        this.infoNode = info;

        // ---- Feature overlay (animated canvas: writeback / ext4 / jbd2) -----
        const fxScrim = document.createElement('div');
        fxScrim.style.cssText = `
            position: absolute;
            inset: 0;
            z-index: 1300;
            display: none;
            pointer-events: auto;
            background: radial-gradient(ellipse at 50% 46%, rgba(230,230,230,0.6) 0%, rgba(220,220,212,0.88) 60%, rgba(220,220,212,0.96) 100%);
            backdrop-filter: blur(2px);
            font-family: 'Share Tech Mono', monospace;
        `;
        const fxWrap = document.createElement('div');
        fxWrap.style.cssText = 'position:absolute; left:50%; top:50%; transform:translate(-50%,-50%);';
        const fxCanvas = document.createElement('canvas');
        fxCanvas.style.cssText = 'display:block; border-radius:10px; box-shadow:0 12px 40px rgba(0,0,0,0.16);';
        const fxClose = document.createElement('div');
        fxClose.textContent = '✕';
        fxClose.style.cssText = `
            position:absolute; top:12px; right:12px; width:28px; height:28px;
            border:1px solid rgba(110,110,106,0.4); border-radius:5px;
            display:flex; align-items:center; justify-content:center;
            color:#4a4a46; cursor:pointer; font-size:14px; z-index:2;
        `;
        fxWrap.appendChild(fxCanvas);
        fxWrap.appendChild(fxClose);
        fxScrim.appendChild(fxWrap);
        this.container.appendChild(fxScrim);
        this.overlayNodes.push(fxScrim);
        fxClose.onclick = () => this.closeFx();
        fxScrim.addEventListener('click', (e) => {
            if (e.target === fxScrim) this.closeFx();
        });
        this.fxScrim = fxScrim;
        this.fxCanvas = fxCanvas;
        this.fxCtx = fxCanvas.getContext('2d');
        fxCanvas.addEventListener('click', (e) => this.onFxClick(e));
        fxCanvas.addEventListener('mousemove', (e) => this.onFxMove(e));
    }

    onFxClick(event) {
        const rect = this.fxCanvas.getBoundingClientRect();
        const x = event.clientX - rect.left;
        const y = event.clientY - rect.top;
        for (const hit of this.fxHitAreas) {
            if (x >= hit.x && x <= hit.x + hit.w && y >= hit.y && y <= hit.y + hit.h) {
                if ((hit.action === 'pathwalk' || hit.action === 'ext4') && hit.path) this.openFx(hit.action, hit.path);
                return;
            }
        }
    }

    onFxMove(event) {
        const rect = this.fxCanvas.getBoundingClientRect();
        const x = event.clientX - rect.left;
        const y = event.clientY - rect.top;
        let over = null;
        for (const hit of this.fxHitAreas) {
            if (x >= hit.x && x <= hit.x + hit.w && y >= hit.y && y <= hit.y + hit.h) { over = hit; break; }
        }
        this.fxHoverKey = over ? over.key : null;
        this.fxCanvas.style.cursor = over ? 'pointer' : 'default';
    }

    addExitButton() {
        if (this.exitButton && this.exitButton.parentNode) {
            this.exitButton.parentNode.removeChild(this.exitButton);
        }
        const btn = document.createElement('button');
        btn.textContent = 'EXIT VIEW';
        btn.style.cssText = `
            position: absolute;
            top: 20px;
            right: 20px;
            padding: 10px 20px;
            background: #333333;
            border: 1px solid #333333;
            border-radius: 14px;
            color: #c8ccd4;
            font-family: 'Share Tech Mono', monospace;
            font-size: 12px;
            cursor: pointer;
            z-index: 1001;
            transition: all 0.25s ease;
        `;
        btn.onmouseenter = () => {
            btn.style.background = '#111111';
            btn.style.color = '#ffffff';
        };
        btn.onmouseleave = () => {
            btn.style.background = '#333333';
            btn.style.color = '#c8ccd4';
        };
        btn.onclick = () => {
            if (window.kernelContextMenu) {
                window.kernelContextMenu.deactivateViews();
            } else {
                // Standalone page (e.g. /linux-filesystem-subsystem): go home like
                // the other subsystem pages instead of leaving a blank view.
                window.location.assign('/');
            }
        };
        this.container.appendChild(btn);
        this.exitButton = btn;
    }

    fetchTelemetry() {
        return window.fetchJson('/api/filesystem-blocks', { cache: 'no-store' }, {
            timeoutMs: 6000,
            suppressToast: true,
            context: 'filesystem-blocks'
        })
            .then((data) => {
                if (!data || data.error) {
                    throw new Error(data?.error || 'No filesystem data');
                }
                this.telemetry = data;
                const wb = data.writeback;
                if (wb) {
                    this.wbHistory.push({ dirty: Number(wb.dirty_mb || 0), wb: Number(wb.writeback_mb || 0), t: Date.now() });
                    if (this.wbHistory.length > 240) this.wbHistory.shift();
                }
                const m = data.meta || {};
                if (this.infoNode) {
                    this.infoNode.textContent =
                        `used ${(m.used_gb || 0).toFixed(1)}/${(m.total_gb || 0).toFixed(1)} GB (${m.used_percent || 0}%)` +
                        ` · free ${(m.free_gb || 0).toFixed(1)} GB` +
                        ` · write ${(m.write_mb_s || 0).toFixed(2)} MB/s` +
                        ` · dirty ${(m.dirty_mb || 0).toFixed(1)} MB` +
                        ` · inode(/) ${(m.inode_percent || 0).toFixed(1)}%`;
                }
            })
            .catch((err) => {
                if (this.infoNode) {
                    this.infoNode.textContent = `filesystem telemetry fallback: ${err.message}`;
                }
            });
    }

    fetchStructure() {
        return window.fetchJson('/api/fs-structure', { cache: 'no-store' }, {
            timeoutMs: 6000,
            suppressToast: true,
            context: 'fs-structure'
        })
            .then((data) => {
                if (!data || data.error || !Array.isArray(data.mounts)) {
                    throw new Error(data?.error || 'No mount data');
                }
                this.noteGroupChanges(data);
                this.keepIo(data);
                this.structure = data;
                this.structureError = null;
                if (this.groupView && !this.groupView.closingAt) this.fetchGroup();
            })
            .catch((err) => {
                this.structureError = err.message;
            });
    }

    // Each server worker measures I/O since its own previous request, so a reply from a
    // worker that sat idle has none: keep the last figure for a while instead of blinking.
    keepIo(data) {
        const prev = this.structure;
        if (!prev) return;
        const old = new Map(prev.mounts.filter((m) => m.io).map((m) => [m.id, m]));
        data.mounts.forEach((m) => {
            const o = old.get(m.id);
            const at = o && (o.ioAt || prev.timestamp);
            if (!m.io && o && at > data.timestamp - 20) {
                m.io = o.io;
                m.ioAt = at;
            }
        });
    }

    fetchGroup() {
        const gv = this.groupView;
        if (!gv) return;
        const url = `/api/fs-group?device=${encodeURIComponent(gv.device)}&group=${gv.group}`;
        window.fetchJson(url, { cache: 'no-store' }, { timeoutMs: 6000, suppressToast: true, context: 'fs-group' })
            .then((data) => {
                if (this.groupView === gv) gv.data = data || { available: false, reason: 'empty answer' };
            })
            .catch((err) => {
                if (this.groupView === gv) gv.data = { available: false, reason: err.message };
            });
    }

    openGroupView(map, g) {
        const L = this.hex;
        const c = this.cellCenter(L, g);
        this.groupView = {
            device: map.device,
            group: g,
            t0: performance.now(),
            closingAt: 0,
            from: { x: L.x + c.x, y: L.y + c.y, r: L.r * 0.9 },
            data: null,
            pack: null,
            packKey: '',
            box: null,
            backHit: null
        };
        this.hoverCell = -1;
        this.fetchGroup();
    }

    closeGroupView() {
        if (this.groupView && !this.groupView.closingAt) this.groupView.closingAt = performance.now();
        this.hoverUnit = -1;
    }

    // Groups whose free count moved since the last poll: ext4 allocated
    // (delalloc writeback) or released blocks there.
    noteGroupChanges(data) {
        const now = performance.now();
        (data.ext4 || []).forEach((map) => {
            const free = Array.isArray(map.free) ? map.free : [];
            const prev = this.prevFree.get(map.device);
            if (prev && prev.length === free.length) {
                let alloc = 0;
                let freed = 0;
                for (let g = 0; g < free.length; g += 1) {
                    if (prev[g] < 0 || free[g] < 0 || prev[g] === free[g]) continue;
                    const kind = free[g] < prev[g] ? 'alloc' : 'free';
                    if (kind === 'alloc') alloc += 1;
                    else freed += 1;
                    this.cellFlash.set(`${map.device}:${g}`, { t: now, kind, delta: Math.abs(free[g] - prev[g]) });
                    const hist = this.groupHistory.get(`${map.device}:${g}`) || [];
                    hist.push({ at: Date.now(), delta: free[g] - prev[g] });
                    if (hist.length > 8) hist.shift();
                    this.groupHistory.set(`${map.device}:${g}`, hist);
                }
                this.changeLog.push({ t: now, device: map.device, alloc, freed });
            }
            this.prevFree.set(map.device, free.slice());
        });
        const cutoff = now - 60000;
        this.changeLog = this.changeLog.filter((c) => c.t >= cutoff);
    }

    drawRoundedRect(x, y, w, h, r) {
        this._rr(this.ctx, x, y, w, h, r);
    }

    // ---- helpers ---------------------------------------------------------
    fmtBytes(bytes) {
        const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
        let v = Math.max(0, Number(bytes) || 0);
        let i = 0;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
        return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
    }

    fmtRate(bps) {
        return `${this.fmtBytes(bps)}/s`;
    }

    // Live figures beside a mount: fill for disks, RAM in use for tmpfs, device I/O.
    liveNote(m, withFill = true) {
        if (!m || m.kind === 'kernel') return '';
        const parts = [];
        const total = Number(m.total_bytes || 0);
        const used = Number(m.used_bytes || 0);
        if (withFill && total && m.kind === 'disk') parts.push(`${Math.round((100 * used) / total)}%`);
        if (withFill && m.kind === 'memory' && used) parts.push(this.fmtBytes(used));
        const io = m.io;
        if (io && io.write_bps >= 1024) parts.push(`w ${this.fmtRate(io.write_bps)}`);
        if (io && io.read_bps >= 1024) parts.push(`r ${this.fmtRate(io.read_bps)}`);
        return parts.join(' · ');
    }

    mix(hex, a) {
        const n = parseInt(hex.slice(1), 16);
        const bg = [230, 230, 230];
        const c = [(n >> 16) & 255, (n >> 8) & 255, n & 255].map((v, i) => Math.round(bg[i] + (v - bg[i]) * a));
        return `rgb(${c[0]}, ${c[1]}, ${c[2]})`;
    }

    hash(n) {
        const s = Math.sin(n * 12.9898) * 43758.5453;
        return s - Math.floor(s);
    }

    // Share of a pointy-top hexagon's (or circle's) height whose area below is `frac`.
    levelFor(kind, frac) {
        const f = Math.max(0, Math.min(1, Number(frac) || 0));
        if (kind === 'memory') {
            let lo = 0;
            let hi = 1;
            for (let i = 0; i < 20; i += 1) {
                const mid = (lo + hi) / 2;
                const c = 1 - 2 * mid;
                if ((Math.acos(c) - c * Math.sqrt(1 - c * c)) / Math.PI < f) lo = mid;
                else hi = mid;
            }
            return (lo + hi) / 2;
        }
        if (f <= 1 / 6) return 0.25 * Math.sqrt(6 * f);
        if (f <= 5 / 6) return 0.25 + (f - 1 / 6) * 0.75;
        return 1 - 0.25 * Math.sqrt(6 * (1 - f));
    }

    hexPath(ctx, x, y, r) {
        this.hexUnit.forEach(([ux, uy], i) => {
            if (i === 0) ctx.moveTo(x + r * ux, y + r * uy);
            else ctx.lineTo(x + r * ux, y + r * uy);
        });
        ctx.closePath();
    }

    ellipsize(ctx, text, maxW) {
        if (ctx.measureText(text).width <= maxW) return text;
        let t = text;
        while (t.length > 1 && ctx.measureText(`${t}…`).width > maxW) t = t.slice(0, -1);
        return `${t}…`;
    }

    eventPoint(event) {
        const rect = this.canvas.getBoundingClientRect();
        return { x: event.clientX - rect.left, y: event.clientY - rect.top };
    }

    clearHover() {
        this.mouse = null;
        this.hoverNodeId = null;
        this.hoverCell = -1;
        this.hoverFile = -1;
        this.hoverStrip = null;
        this.hoverUnit = -1;
        this.hoveredStageId = null;
    }

    // ---- selection -------------------------------------------------------
    selectedMount() {
        const s = this.structure;
        if (!s) return null;
        const mounts = s.mounts || [];
        let m = mounts.find((x) => x.id === this.selectedMountId);
        if (!m) {
            const maps = s.ext4 || [];
            const rootMap = maps.find((e) => e.mountpoint === '/') || maps[0];
            m = (rootMap && mounts.find((x) => x.id === rootMap.mount_id))
                || mounts.find((x) => x.mountpoint === '/') || mounts[0] || null;
            if (m) this.selectedMountId = m.id;
        }
        return m;
    }

    mapFor(mount) {
        if (!mount || mount.fstype !== 'ext4' || !this.structure) return null;
        const maps = this.structure.ext4 || [];
        const direct = maps.find((e) => e.mount_id === mount.id);
        if (direct) return direct;
        const byId = new Map((this.structure.mounts || []).map((m) => [m.id, m]));
        return maps.find((e) => (byId.get(e.mount_id) || {}).dev === mount.dev) || null;
    }

    filesInGroup(map, g) {
        const out = [];
        (map.files || []).forEach((f, fi) => {
            const span = (f.groups || []).find((p) => p[0] === g);
            if (span) out.push({ file: f, index: fi, blocks: span[1] });
        });
        return out;
    }

    // ---- input -----------------------------------------------------------
    onCanvasClick(event) {
        if (!this.canvas) return;
        const { x, y } = this.eventPoint(event);
        const stage = this.getStageHitAt(x, y);
        if (stage && this.stageOverlayMap[stage.id]) {
            this.openFx(this.stageOverlayMap[stage.id]);
            return;
        }
        const node = this.getNodeAt(x, y);
        if (node) {
            if (node.fold) {
                if (this.expandedFolds.has(node.id)) this.expandedFolds.delete(node.id);
                else this.expandedFolds.add(node.id);
                this.treeKey = '';
            } else {
                if (node.mount.id !== this.selectedMountId) this.groupView = null;
                this.selectedMountId = node.mount.id;
            }
            return;
        }
        const row = this.fileHitAreas.find((hit) => x >= hit.x && x <= hit.x + hit.w && y >= hit.y && y <= hit.y + hit.h);
        if (row) {
            this.openFx('ext4', row.path);
            return;
        }
        const gv = this.groupView;
        if (gv) {
            if (!gv.closingAt && !(gv.box && this.inBigHex(gv.box, x, y))) this.closeGroupView();
            return;
        }
        const cell = this.getCellAt(x, y);
        if (cell >= 0 && this.hex) this.openGroupView(this.hex.map, cell);
    }

    inBigHex(box, x, y) {
        const dx = Math.abs(x - box.x);
        const dy = Math.abs(y - box.y);
        return dx <= box.r * Math.sqrt(3) / 2 && dy <= box.r - dx / Math.sqrt(3);
    }

    hitIn(list, x, y) {
        return list.find((hit) => x >= hit.x && x <= hit.x + hit.w && y >= hit.y && y <= hit.y + hit.h) || null;
    }

    onCanvasMouseMove(event) {
        if (!this.canvas) return;
        const { x, y } = this.eventPoint(event);
        this.mouse = { x, y };
        const stage = this.getStageHitAt(x, y);
        const stageClickable = stage && !!this.stageOverlayMap[stage.id];
        this.hoveredStageId = stageClickable ? stage.id : null;
        const node = stageClickable ? null : this.getNodeAt(x, y);
        this.hoverNodeId = node ? node.id : null;
        const row = (stageClickable || node) ? null : this.hitIn(this.fileHitAreas, x, y);
        const strip = row ? this.hitIn(this.stripHitAreas, x, y) : null;
        this.hoverFile = row ? row.index : -1;
        this.hoverStrip = strip ? { index: strip.index, frac: Math.max(0, Math.min(0.9999, (x - strip.x) / strip.w)) } : null;
        const gv = this.groupView;
        const free = !(stageClickable || node || row);
        this.hoverCell = free && !gv ? this.getCellAt(x, y) : -1;
        this.hoverUnit = free && gv && !gv.closingAt ? this.getUnitAt(x, y) : -1;
        const closes = free && gv && !gv.closingAt && gv.box && !this.inBigHex(gv.box, x, y) && this.getCellAt(x, y) >= 0;
        const back = free && gv && gv.backHit && this.hitIn([gv.backHit], x, y);
        this.canvas.style.cursor = (stageClickable || node || row || this.hoverCell >= 0 || closes || back) ? 'pointer' : 'default';
    }

    getStageHitAt(x, y) {
        for (const hit of this.stageHitAreas) {
            if (x >= hit.x && x <= hit.x + hit.w && y >= hit.y && y <= hit.y + hit.h) return hit;
        }
        return null;
    }

    getNodeAt(x, y) {
        if (!this.tree) return null;
        let best = null;
        let bestD = Infinity;
        this.tree.list.forEach((n) => {
            const d = (n.x - x) ** 2 + (n.y - y) ** 2;
            const reach = Math.max(9, n.r + 4);
            if (d <= reach * reach && d < bestD) { best = n; bestD = d; }
        });
        return best;
    }

    getCellAt(x, y) {
        const L = this.hex;
        if (!L) return -1;
        const lx = x - L.x;
        const ly = y - L.y;
        const rowF = (ly - L.r) / (1.5 * L.r);
        let best = -1;
        let bestD = Infinity;
        for (let row = Math.floor(rowF); row <= Math.ceil(rowF); row += 1) {
            if (row < 0 || row >= L.rows) continue;
            const colF = lx / (Math.sqrt(3) * L.r) - 0.5 - (row % 2) * 0.5;
            for (let col = Math.floor(colF); col <= Math.ceil(colF); col += 1) {
                if (col < 0 || col >= L.cols) continue;
                const i = row * L.cols + col;
                if (i >= L.n) continue;
                const c = this.cellCenter(L, i);
                const d = (c.x - lx) ** 2 + (c.y - ly) ** 2;
                if (d < bestD) { bestD = d; best = i; }
            }
        }
        return bestD <= L.r * L.r ? best : -1;
    }

    // ---- scene -----------------------------------------------------------
    drawScene() {
        if (!this.ctx || !this.canvas) return;
        const ctx = this.ctx;
        const w = window.innerWidth;
        const h = window.innerHeight;
        ctx.fillStyle = '#e6e6e6';
        ctx.fillRect(0, 0, w, h);
        this.stageHitAreas = [];
        this.fileHitAreas = [];
        this.stripHitAreas = [];

        const wp = this.telemetry && this.telemetry.writepath;
        if (wp) this.drawWriteStrip(24, 88, w - 24, wp);

        const top = 150;
        const bottom = h - 36;
        const splitX = Math.round(w * 0.48);
        ctx.strokeStyle = 'rgba(196, 196, 188, 0.25)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(splitX + 0.5, top + 6);
        ctx.lineTo(splitX + 0.5, bottom);
        ctx.stroke();

        if (!this.structure) {
            ctx.fillStyle = 'rgba(110,110,106,0.75)';
            ctx.font = '11px "Share Tech Mono", monospace';
            ctx.textAlign = 'center';
            ctx.fillText(this.structureError ? `mount tree unavailable: ${this.structureError}` : 'reading /proc/self/mountinfo …', w / 2, top + 80);
            ctx.textAlign = 'left';
            return;
        }
        const mount = this.selectedMount();
        this.drawMountTree(28, top, splitX - 24, bottom);
        this.drawDiskPanel(splitX + 24, top, w - 28, bottom, mount);
        this.drawHoverTooltip(w, h);
    }

    drawWriteStrip(x0, y0, x1, wp) {
        const ctx = this.ctx;
        const FM = '"Share Tech Mono", monospace';
        const stages = Array.isArray(wp.stages) ? wp.stages : [];
        const H = 44;
        const cy = y0 + H / 2;
        this.drawRoundedRect(x0, y0, x1 - x0, H, 6);
        ctx.fillStyle = 'rgba(230, 230, 230, 0.78)';
        ctx.fill();
        ctx.strokeStyle = 'rgba(136, 136, 130, 0.26)';
        ctx.lineWidth = 0.9;
        ctx.stroke();

        ctx.fillStyle = 'rgba(110, 110, 106, 0.9)';
        ctx.font = `10px ${FM}`;
        ctx.fillText('WRITE PATH', x0 + 14, cy - 2);
        ctx.fillStyle = 'rgba(136, 136, 130, 0.75)';
        ctx.font = `8px ${FM}`;
        ctx.fillText('application → disk', x0 + 14, cy + 10);
        if (!stages.length) return;

        const chipX0 = x0 + 128;
        const chipX1 = x1 - 270;
        const chips = stages.map((s) => {
            ctx.font = `10px ${FM}`;
            const lw = ctx.measureText(s.label).width;
            ctx.font = `9px ${FM}`;
            const value = String(s.value || '');
            const vw = ctx.measureText(value).width;
            return { s, value, lw, w: 26 + lw + (value ? 8 + vw : 0) };
        });
        const total = chips.reduce((a, c) => a + c.w, 0);
        const gap = chips.length > 1 ? Math.max(14, (chipX1 - chipX0 - total) / (chips.length - 1)) : 0;
        let cx = chipX0;
        chips.forEach((c) => { c.x = cx; cx += c.w + gap; });

        for (let i = 0; i < chips.length - 1; i += 1) {
            const ax = chips[i].x + chips[i].w + 3;
            const bx = chips[i + 1].x - 3;
            if (bx <= ax) continue;
            ctx.beginPath();
            ctx.moveTo(ax, cy);
            ctx.lineTo(bx, cy);
            ctx.strokeStyle = 'rgba(163, 163, 157, 0.32)';
            ctx.lineWidth = 1.2;
            ctx.stroke();
        }

        chips.forEach((c) => {
            const s = c.s;
            const isHot = s.id === wp.hot;
            const clickable = !!this.stageOverlayMap[s.id];
            const hovered = this.hoveredStageId === s.id;
            const norm = Math.max(0, Math.min(1, Number(s.norm || 0)));
            this.drawRoundedRect(c.x, cy - 12, c.w, 24, 12);
            ctx.fillStyle = hovered ? '#111111' : '#333333';
            ctx.fill();
            if (isHot) {
                ctx.strokeStyle = '#e2a33e';
                ctx.lineWidth = 1.4;
                ctx.stroke();
            }
            ctx.beginPath();
            ctx.arc(c.x + 12, cy, 2.6 + norm * 2.6, 0, Math.PI * 2);
            ctx.fillStyle = isHot ? '#e2a33e' : 'rgba(200, 204, 212, 0.75)';
            ctx.fill();
            ctx.fillStyle = isHot ? '#e2a33e' : (hovered ? '#ffffff' : '#c8ccd4');
            ctx.font = `10px ${FM}`;
            ctx.fillText(s.label, c.x + 21, cy + 3.5);
            if (c.value) {
                ctx.fillStyle = 'rgba(200, 204, 212, 0.62)';
                ctx.font = `9px ${FM}`;
                ctx.fillText(c.value, c.x + 21 + c.lw + 8, cy + 3.5);
            }
            if (clickable) this.stageHitAreas.push({ x: c.x, y: cy - 12, w: c.w, h: 24, id: s.id });
        });
    }

    // ---- mount tree ("root system") ---------------------------------------
    relPath(base, mp) {
        if (mp === base) return '';
        if (base === '/') return mp.replace(/^\//, '');
        return mp.startsWith(`${base}/`) ? mp.slice(base.length + 1) : mp;
    }

    nodePath(n) {
        return n.fold ? n.prefix : n.mount.mountpoint;
    }

    nodeKind(n) {
        return n.fold ? n.kind : n.mount.kind;
    }

    buildTree() {
        const mounts = (this.structure && this.structure.mounts) || [];
        const nodes = new Map();
        mounts.forEach((m) => nodes.set(m.id, { id: `m${m.id}`, mount: m, kids: [] }));
        const orphans = [];
        nodes.forEach((n) => {
            const p = nodes.get(n.mount.parent);
            if (p && p !== n) p.kids.push(n);
            else orphans.push(n);
        });
        const root = orphans.find((n) => n.mount.mountpoint === '/') || orphans[0];
        if (!root) return null;
        orphans.forEach((n) => { if (n !== root) root.kids.push(n); });

        // Kernel views (proc, sysfs, cgroup, devpts ...) store nothing on a device: every
        // subtree made only of them moves into one hub at the end of the root.
        const pure = (n) => n.mount.kind === 'kernel' && n.kids.every(pure);
        const views = [];
        const pull = (n) => {
            n.kids = n.kids.filter((k) => {
                if (!pure(k)) return true;
                views.push(k);
                return false;
            });
            n.kids.forEach(pull);
        };
        if (!pure(root)) pull(root);

        // Many sibling leaves of one type under one directory (snap images)
        // fold into a hub that a click unfolds.
        const fold = (n) => {
            const base = n.mount.mountpoint;
            const groups = new Map();
            n.kids.forEach((k) => {
                const first = this.relPath(base, k.mount.mountpoint).split('/')[0];
                const key = `${first}|${k.mount.fstype}`;
                if (!groups.has(key)) groups.set(key, []);
                groups.get(key).push(k);
            });
            const kids = [];
            groups.forEach((members, key) => {
                if (members.length < 4 || members.some((k) => k.kids.length)) {
                    kids.push(...members);
                    return;
                }
                const first = key.split('|')[0];
                const hub = {
                    id: `f${n.mount.id}:${key}`,
                    fold: true,
                    prefix: base === '/' ? `/${first}` : `${base}/${first}`,
                    kind: members[0].mount.kind,
                    fstype: members[0].mount.fstype,
                    members,
                    kids: this.expandedFolds.has(`f${n.mount.id}:${key}`) ? members : []
                };
                kids.push(hub);
            });
            n.kids = kids.sort((a, b) => this.nodePath(a).localeCompare(this.nodePath(b)));
            n.kids.forEach((k) => { if (!k.fold) fold(k); });
        };
        fold(root);
        if (views.length) {
            const id = 'kernel-views';
            const count = (n) => 1 + n.kids.reduce((a, k) => a + count(k), 0);
            views.sort((a, b) => a.mount.mountpoint.localeCompare(b.mount.mountpoint));
            root.kids.push({
                id,
                fold: true,
                views: true,
                prefix: '/',
                kind: 'kernel',
                fstype: 'kernel',
                members: views,
                total: views.reduce((a, v) => a + count(v), 0),
                kids: this.expandedFolds.has(id) ? views : []
            });
        }
        return root;
    }

    nodeRadius(n) {
        if (n.fold) return 8;
        const bytes = Number(n.mount.total_bytes || 0);
        if (!bytes || n.mount.kind === 'kernel' || n.mount.kind === 'remote') return 4.5;
        return 4 + 9 * Math.max(0, Math.min(1, (Math.log10(bytes) - 5) / 6));
    }

    layoutTree(root, x0, y0, x1, y1) {
        const leaves = [];
        let maxDepth = 0;
        const walk = (n, depth, parentPath, parent) => {
            n.depth = depth;
            n.parent = parent;
            if (depth === 0) n.label = n.mount.mountpoint;
            else if (n.views) n.label = 'kernel views';
            else if (n.fold) n.label = `${this.relPath(parentPath, n.prefix)}/* ×${n.members.length}`;
            else n.label = this.relPath(parentPath, n.mount.mountpoint) || `[${n.mount.fstype}]`;
            maxDepth = Math.max(maxDepth, depth);
            if (!n.kids.length) leaves.push(n);
            n.kids.forEach((k) => walk(k, depth + 1, this.nodePath(n), n));
            n.leafCount = n.kids.length ? n.kids.reduce((a, k) => a + k.leafCount, 0) : 1;
        };
        walk(root, 0, '/', null);
        const step = (x1 - x0) / Math.max(1, leaves.length);
        // Wide columns: leaf names sit level under the leaf; narrow ones run down sideways.
        const flat = step >= 60;
        const labelSpace = flat ? 40 : 112;
        const levelH = Math.max(40, Math.min(210, (y1 - y0 - labelSpace) / Math.max(1, maxDepth)));
        leaves.forEach((n, i) => { n.x = x0 + step * (i + 0.5); });
        const place = (n) => {
            n.kids.forEach(place);
            if (n.kids.length) n.x = (n.kids[0].x + n.kids[n.kids.length - 1].x) / 2;
            n.y = y0 + n.depth * levelH;
            n.r = this.nodeRadius(n);
        };
        place(root);
        const list = [];
        const collect = (n) => { list.push(n); n.kids.forEach(collect); };
        collect(root);
        const byDepth = new Map();
        list.forEach((n) => {
            if (!byDepth.has(n.depth)) byDepth.set(n.depth, []);
            byDepth.get(n.depth).push(n);
        });
        byDepth.forEach((row) => {
            row.sort((a, b) => a.x - b.x);
            row.forEach((n, i) => { n.roomRight = (i + 1 < row.length ? row[i + 1].x - row[i + 1].r : x1) - n.x - n.r - 10; });
        });
        return { root, list, step, labelSpace, levelH, flat };
    }

    rootControls(a, b) {
        const dy = b.y - a.y;
        return [a, { x: a.x, y: a.y + dy * 0.5 }, { x: b.x, y: b.y - dy * 0.55 }, b];
    }

    bezierAt(p, t) {
        const mt = 1 - t;
        return {
            x: mt * mt * mt * p[0].x + 3 * mt * mt * t * p[1].x + 3 * mt * t * t * p[2].x + t * t * t * p[3].x,
            y: mt * mt * mt * p[0].y + 3 * mt * mt * t * p[1].y + 3 * mt * t * t * p[2].y + t * t * t * p[3].y
        };
    }

    // A root tapers from the parent mount toward the child.
    drawRoot(ctx, a, b, wA, wB, color) {
        const p = this.rootControls(a, b);
        const N = 14;
        let prev = a;
        ctx.strokeStyle = color;
        ctx.lineCap = 'round';
        for (let i = 1; i <= N; i += 1) {
            const t = i / N;
            const q = this.bezierAt(p, t);
            ctx.lineWidth = wA + (wB - wA) * t;
            ctx.beginPath();
            ctx.moveTo(prev.x, prev.y);
            ctx.lineTo(q.x, q.y);
            ctx.stroke();
            prev = q;
        }
        ctx.lineCap = 'butt';
    }

    glyphPath(ctx, kind, x, y, r) {
        ctx.beginPath();
        if (kind === 'memory') {
            ctx.arc(x, y, r, 0, Math.PI * 2);
        } else if (kind === 'kernel') {
            ctx.moveTo(x, y - r);
            ctx.lineTo(x + r, y);
            ctx.lineTo(x, y + r);
            ctx.lineTo(x - r, y);
            ctx.closePath();
        } else {
            this.hexPath(ctx, x, y, r);
        }
    }

    // Same language as the disk map: the glyph is filled to its used share.
    drawGlyph(ctx, kind, x, y, r, frac) {
        const col = (this.kindStyle[kind] || this.kindStyle.kernel).color;
        this.glyphPath(ctx, kind, x, y, r);
        ctx.fillStyle = '#f4f4ec';
        ctx.fill();
        if (frac != null && frac > 0) {
            ctx.save();
            this.glyphPath(ctx, kind, x, y, r);
            ctx.clip();
            const top = y + r - this.levelFor(kind, frac) * 2 * r;
            ctx.fillStyle = this.mix(col, kind === 'image' ? 0.45 : 0.72);
            ctx.fillRect(x - r, top, 2 * r, y + r - top);
            ctx.restore();
        } else if (kind === 'kernel') {
            this.glyphPath(ctx, kind, x, y, r);
            ctx.fillStyle = this.mix(col, 0.3);
            ctx.fill();
        }
        this.glyphPath(ctx, kind, x, y, r);
        ctx.setLineDash(kind === 'image' ? [2, 2] : (kind === 'remote' ? [1, 2.5] : []));
        ctx.strokeStyle = col;
        ctx.lineWidth = 1.2;
        ctx.stroke();
        ctx.setLineDash([]);
        if (kind === 'union') {
            ctx.beginPath();
            this.hexPath(ctx, x, y, r * 0.55);
            ctx.stroke();
        }
    }

    drawKindLegend(x, y) {
        const ctx = this.ctx;
        const present = new Set(((this.structure && this.structure.mounts) || []).map((m) => m.kind));
        ctx.font = '9px "Share Tech Mono", monospace';
        Object.keys(this.kindStyle).filter((k) => present.has(k)).forEach((k) => {
            this.drawGlyph(ctx, k, x + 4.5, y - 3, 4.5, k === 'kernel' ? null : 0.6);
            const name = this.kindStyle[k].name;
            ctx.fillStyle = 'rgba(110, 110, 106, 0.85)';
            ctx.fillText(name, x + 14, y);
            x += 14 + ctx.measureText(name).width + 16;
        });
    }

    drawMountTree(x0, y0, x1, y1) {
        const ctx = this.ctx;
        const FM = '"Share Tech Mono", monospace';
        const s = this.structure;
        ctx.textAlign = 'left';
        ctx.fillStyle = 'rgba(110, 110, 106, 0.92)';
        ctx.font = `11px ${FM}`;
        ctx.fillText('MOUNT TREE', x0, y0 + 12);
        ctx.fillStyle = 'rgba(136, 136, 130, 0.8)';
        ctx.font = `9px ${FM}`;
        ctx.fillText(`${s.mounts.length} mounts · /proc/self/mountinfo`, x0 + 84, y0 + 12);
        this.drawKindLegend(x0, y0 + 30);

        const gy = y0 + 64;
        const key = `${s.timestamp}|${[...this.expandedFolds].sort().join(',')}|${x0},${gy},${x1},${y1}`;
        if (key !== this.treeKey) {
            const root = this.buildTree();
            this.tree = root ? this.layoutTree(root, x0 + 8, gy, x1 - 8, y1) : null;
            this.treeKey = key;
        }
        const T = this.tree;
        if (!T) return;

        const ground = ctx.createLinearGradient(x0, 0, x1, 0);
        ground.addColorStop(0, 'rgba(136, 136, 130, 0)');
        ground.addColorStop(0.5, 'rgba(136, 136, 130, 0.5)');
        ground.addColorStop(1, 'rgba(136, 136, 130, 0)');
        ctx.strokeStyle = ground;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(x0, gy + 0.5);
        ctx.lineTo(x1, gy + 0.5);
        ctx.stroke();

        const sel = T.list.find((n) => !n.fold && n.mount.id === this.selectedMountId) || null;
        const hov = T.list.find((n) => n.id === this.hoverNodeId) || null;
        const lit = new Set();
        [sel, hov].forEach((n) => { for (let p = n; p; p = p.parent) lit.add(p); });

        const edges = T.list.filter((n) => n.parent);
        [false, true].forEach((pass) => edges.forEach((n) => {
            if (lit.has(n) !== pass) return;
            const kind = this.nodeKind(n);
            const wA = 0.8 + 1.15 * Math.sqrt(n.leafCount) + (kind === 'disk' ? 1.2 : 0);
            const wB = Math.max(0.7, wA * 0.35);
            this.drawRoot(ctx, n.parent, n, wA, wB, this.mix(this.kindStyle[kind].color, pass ? 0.85 : 0.36));
        }));

        T.list.forEach((n) => this.drawTreeNode(ctx, n, n === sel, n === hov, lit.has(n), T));
    }

    haloText(ctx, text, x, y) {
        ctx.strokeStyle = '#e6e6e6';
        ctx.lineWidth = 3;
        ctx.lineJoin = 'round';
        ctx.strokeText(text, x, y);
        ctx.fillText(text, x, y);
    }

    drawTreeNode(ctx, n, selected, hovered, lit, T) {
        const FM = '"Share Tech Mono", monospace';
        const kind = this.nodeKind(n);
        const col = this.kindStyle[kind].color;
        const m = n.mount;
        const frac = n.fold ? 1 : (Number(m.total_bytes) ? Number(m.used_bytes || 0) / Number(m.total_bytes) : null);
        this.drawGlyph(ctx, kind, n.x, n.y, n.r, frac);
        if (n.fold) {
            ctx.fillStyle = '#222222';
            ctx.font = `10px ${FM}`;
            ctx.textAlign = 'center';
            ctx.fillText(this.expandedFolds.has(n.id) ? '−' : '+', n.x, n.y + 3.5);
            ctx.textAlign = 'left';
        }
        if (selected || hovered) {
            ctx.beginPath();
            ctx.arc(n.x, n.y, n.r + (selected ? 5 : 3.5), 0, Math.PI * 2);
            ctx.strokeStyle = selected ? 'rgba(17, 17, 17, 0.95)' : col;
            ctx.lineWidth = selected ? 1.4 : 1;
            ctx.stroke();
        }

        const textCol = lit ? '#111111' : (kind === 'kernel' ? 'rgba(110, 110, 106, 0.85)' : 'rgba(74, 74, 70, 0.92)');
        if (n.depth === 0) {
            ctx.fillStyle = '#111111';
            ctx.font = `14px ${FM}`;
            ctx.fillText('/', n.x + n.r + 8, n.y - 4);
            ctx.fillStyle = 'rgba(110, 110, 106, 0.9)';
            ctx.font = `9px ${FM}`;
            const used = Number(m.used_bytes || 0);
            const total = Number(m.total_bytes || 0);
            const io = this.liveNote(m, false);
            const sub = (total ? `${m.fstype} · ${this.fmtBytes(used)} of ${this.fmtBytes(total)}` : m.fstype) + (io ? ` · ${io}` : '');
            ctx.fillText(sub, n.x + n.r + 22, n.y - 4);
            return;
        }
        const note = n.views ? `×${n.total}` : (n.fold ? '' : this.liveNote(m));
        const noteCol = '#6e6e6a';
        ctx.fillStyle = textCol;
        ctx.font = `10px ${FM}`;
        if (!n.kids.length && T.flat) {
            ctx.textAlign = 'center';
            this.haloText(ctx, this.ellipsize(ctx, n.label, T.step - 8), n.x, n.y + n.r + 14);
            if (note) {
                ctx.fillStyle = noteCol;
                this.haloText(ctx, this.ellipsize(ctx, note, T.step - 8), n.x, n.y + n.r + 27);
            }
            ctx.textAlign = 'left';
        } else if (!n.kids.length) {
            ctx.save();
            ctx.translate(n.x, n.y + n.r + 6);
            ctx.rotate(Math.PI / 2);
            this.haloText(ctx, this.ellipsize(ctx, note ? `${n.label} · ${note}` : n.label, T.labelSpace - 10), 0, 3.5);
            ctx.restore();
        } else if (ctx.measureText(n.label).width <= n.roomRight) {
            this.haloText(ctx, n.label, n.x + n.r + 6, n.y + 3.5);
            const lw = ctx.measureText(n.label).width + 8;
            if (note && lw + ctx.measureText(note).width <= n.roomRight) {
                ctx.fillStyle = noteCol;
                this.haloText(ctx, note, n.x + n.r + 6 + lw, n.y + 3.5);
            }
        } else {
            // No room beside it: run the name up along the incoming root.
            ctx.save();
            ctx.translate(n.x + 12.5, n.y - n.r - 4);
            ctx.rotate(-Math.PI / 2);
            this.haloText(ctx, this.ellipsize(ctx, n.label, T.levelH - n.r - 24), 0, 0);
            ctx.restore();
        }
    }

    // ---- disk map (honeycomb of ext4 block groups) ------------------------
    fitHex(n, w, h) {
        let best = null;
        for (let cols = 1; cols <= n; cols += 1) {
            const rows = Math.ceil(n / cols);
            const r = Math.min(w / (Math.sqrt(3) * (cols + 0.5)), h / (1.5 * rows + 0.5));
            if (!best || r > best.r) best = { cols, rows, r };
        }
        return best;
    }

    cellCenter(L, i) {
        const col = i % L.cols;
        const row = Math.floor(i / L.cols);
        return {
            x: Math.sqrt(3) * L.r * (col + 0.5 + (row % 2) * 0.5),
            y: L.r + 1.5 * L.r * row
        };
    }

    renderHexCache(map, L) {
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        const c = this.hexCache || document.createElement('canvas');
        c.width = Math.ceil(L.w * dpr);
        c.height = Math.ceil(L.h * dpr);
        const g = c.getContext('2d');
        g.setTransform(dpr, 0, 0, dpr, 0, 0);
        g.clearRect(0, 0, L.w, L.h);
        const bpg = map.blocks_per_group;
        const R = L.r * 0.9;
        const sb = new Set(map.superblock_groups || []);
        for (let i = 0; i < L.n; i += 1) {
            const { x, y } = this.cellCenter(L, i);
            const free = map.free[i];
            g.beginPath();
            this.hexPath(g, x, y, R);
            if (free < 0) {
                g.fillStyle = '#d9d9d1';
                g.fill();
                continue;
            }
            const used = 1 - free / bpg;
            g.fillStyle = '#fafaf5';
            g.fill();
            g.save();
            g.clip();
            const top = y + R - this.levelFor('disk', used) * 2 * R;
            g.fillStyle = used > 0.995 ? '#111111' : '#333333';
            g.fillRect(x - R, top, 2 * R, y + R - top);
            if (used > 0.01 && used < 0.995) {
                g.fillStyle = '#111111';
                g.fillRect(x - R, top, 2 * R, Math.max(0.8, R * 0.07));
            }
            // Free space broken into short runs shows as crumbs above the level.
            if (L.r >= 6 && free > 0) {
                const avgRun = free / Math.max(1, map.frags[i]);
                const d = Math.max(0, Math.min(1, (9 - Math.log2(Math.max(1, avgRun))) / 9));
                const dots = Math.round(d * 9 * (free / bpg) + (d > 0.5 ? 1 : 0));
                const span = Math.max(0, top - (y - R * 0.85));
                g.fillStyle = 'rgba(34, 34, 34, 0.6)';
                for (let k = 0; k < dots; k += 1) {
                    const px = x - R * 0.72 + this.hash(i * 31 + k) * R * 1.44;
                    const py = y - R * 0.85 + this.hash(i * 57 + k * 13 + 7) * span;
                    g.fillRect(px, py, 1.4, 1.4);
                }
            }
            g.restore();
            g.beginPath();
            this.hexPath(g, x, y, R);
            g.strokeStyle = 'rgba(136, 136, 130, 0.45)';
            g.lineWidth = 0.8;
            g.stroke();
            if (sb.has(i)) {
                g.beginPath();
                g.arc(x, y - R * 0.58, Math.max(1.2, R * 0.13), 0, Math.PI * 2);
                g.fillStyle = free >= 0 && y + R - this.levelFor('disk', 1 - free / bpg) * 2 * R < y - R * 0.58 ? '#fafaf5' : '#111111';
                g.fill();
            }
        }
        this.hexCache = c;
    }

    drawDiskPanel(x0, y0, x1, y1, mount) {
        const ctx = this.ctx;
        const FM = '"Share Tech Mono", monospace';
        const map = this.mapFor(mount);
        if (!map) {
            this.hex = null;
            this.drawMountCard(x0, y0, x1, y1, mount);
            return;
        }
        const bpg = map.blocks_per_group;
        const bs = map.block_size;
        const n = Math.min(map.group_count, map.free.length);
        let full = 0;
        let empty = 0;
        for (let i = 0; i < n; i += 1) {
            if (map.free[i] === 0) full += 1;
            else if (map.free[i] >= bpg) empty += 1;
        }
        ctx.textAlign = 'left';
        ctx.fillStyle = 'rgba(110, 110, 106, 0.92)';
        ctx.font = `11px ${FM}`;
        ctx.fillText(`DISK MAP · ${map.mountpoint}`, x0, y0 + 12);
        const titleW = ctx.measureText(`DISK MAP · ${map.mountpoint}`).width;
        ctx.fillStyle = 'rgba(136, 136, 130, 0.85)';
        ctx.font = `9px ${FM}`;
        ctx.fillText(`ext4 on ${map.device} · ${n} block groups × ${this.fmtBytes(bpg * bs)} · ${this.fmtBytes(bs)} blocks`, x0 + titleW + 12, y0 + 12);

        const recent = this.changeLog.filter((c) => c.device === map.device);
        const alloc = recent.reduce((a, c) => a + c.alloc, 0);
        const freed = recent.reduce((a, c) => a + c.freed, 0);
        ctx.fillStyle = 'rgba(74, 74, 70, 0.9)';
        ctx.fillText(`${full} groups full · ${empty} empty`, x0, y0 + 30);
        ctx.fillStyle = '#c47d1a';
        ctx.fillText(`▲ ${alloc}`, x0 + 170, y0 + 30);
        ctx.fillStyle = '#222222';
        ctx.fillText(`▼ ${freed}`, x0 + 210, y0 + 30);
        ctx.fillStyle = 'rgba(136, 136, 130, 0.85)';
        ctx.fillText(recent.length ? 'groups took / released blocks in the last minute' : 'watching mb_groups for changes …', x0 + 252, y0 + 30);

        const files = map.files || [];
        const filesH = files.length ? 30 + Math.ceil(files.length / 2) * this.fileRowH : 0;
        const gx0 = x0;
        const gy0 = y0 + 44;
        const gw = x1 - x0;
        const gh = Math.max(60, y1 - gy0 - filesH - 22);
        const layoutKey = `${n}|${gw}|${gh}`;
        if (!this.hex || this.hex.layoutKey !== layoutKey) {
            const fit = this.fitHex(n, gw, gh);
            this.hex = { ...fit, n, layoutKey, w: Math.sqrt(3) * fit.r * (fit.cols + 0.5), h: fit.r * (1.5 * fit.rows + 0.5) };
            this.hexCacheKey = '';
        }
        const L = this.hex;
        L.map = map;
        L.x = Math.round(gx0 + (gw - L.w) / 2);
        L.y = gy0;
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        const cacheKey = `${layoutKey}|${map.device}|${this.structure.timestamp}|${dpr}`;
        if (cacheKey !== this.hexCacheKey) {
            this.renderHexCache(map, L);
            this.hexCacheKey = cacheKey;
        }
        ctx.drawImage(this.hexCache, L.x, L.y, L.w, L.h);

        const now = performance.now();
        this.cellFlash.forEach((f, key) => {
            const age = now - f.t;
            if (age > this.flashMs) { this.cellFlash.delete(key); return; }
            const sep = key.lastIndexOf(':');
            if (key.slice(0, sep) !== map.device) return;
            const g = Number(key.slice(sep + 1));
            if (g >= L.n) return;
            const c = this.cellCenter(L, g);
            const a = 1 - age / this.flashMs;
            ctx.beginPath();
            this.hexPath(ctx, L.x + c.x, L.y + c.y, L.r * 0.9);
            ctx.fillStyle = f.kind === 'alloc' ? `rgba(196, 125, 26, ${(0.55 * a).toFixed(3)})` : `rgba(34, 34, 34, ${(0.5 * a).toFixed(3)})`;
            ctx.fill();
            if (age < 900) {
                const k = age / 900;
                ctx.beginPath();
                this.hexPath(ctx, L.x + c.x, L.y + c.y, L.r * (0.9 + k * 0.9));
                if (f.kind === 'alloc') {
                    ctx.strokeStyle = `rgba(196, 125, 26, ${(1 - k).toFixed(3)})`;
                    ctx.lineWidth = 1.2;
                    ctx.stroke();
                } else {
                    this.haloStroke(ctx, `rgba(34, 34, 34, ${(1 - k).toFixed(3)})`, 1.2, 1 - k);
                }
            }
        });

        const hoverFiles = this.hoverCell >= 0 ? new Set(this.filesInGroup(map, this.hoverCell).map((x) => x.index)) : new Set();
        files.forEach((f, fi) => {
            const hot = this.hoverFile === fi || hoverFiles.has(fi);
            const rr = L.r * (0.8 - 0.14 * (fi % 3));
            ctx.strokeStyle = hot ? this.accent : '#111111';
            ctx.globalAlpha = hot ? 1 : 0.45;
            ctx.lineWidth = hot ? 2 : 1.2;
            const pts = [];
            (f.groups || []).forEach(([g]) => {
                if (g >= L.n) return;
                const c = this.cellCenter(L, g);
                pts.push({ x: L.x + c.x, y: L.y + c.y });
                ctx.beginPath();
                this.hexPath(ctx, L.x + c.x, L.y + c.y, rr);
                if (hot) ctx.stroke();
                else this.haloStroke(ctx, '#111111', 1.2);
            });
            if (hot && pts.length > 1) {
                ctx.setLineDash([3, 3]);
                ctx.lineWidth = 1.2;
                ctx.beginPath();
                pts.forEach((p, i) => (i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y)));
                ctx.stroke();
                ctx.setLineDash([]);
            }
            ctx.globalAlpha = 1;
        });

        if (this.hoverCell >= 0 && this.hoverCell < L.n) {
            const c = this.cellCenter(L, this.hoverCell);
            ctx.beginPath();
            this.hexPath(ctx, L.x + c.x, L.y + c.y, L.r * 0.95);
            this.haloStroke(ctx, '#111111', 1.5);
        }

        const spot = this.stripSpot(map);
        if (spot && spot.extent && spot.extent[2] < L.n && !this.groupView) {
            const c = this.cellCenter(L, spot.extent[2]);
            ctx.beginPath();
            this.hexPath(ctx, L.x + c.x, L.y + c.y, L.r * 1.05);
            this.haloStroke(ctx, '#111111', 2.2);
        }

        if (this.groupView && this.groupView.device !== map.device) this.groupView = null;
        if (this.groupView) this.drawGroupView(ctx, map, L);

        // Axis and key under the honeycomb.
        const ky = L.y + L.h + 14;
        ctx.font = `9px ${FM}`;
        ctx.fillStyle = 'rgba(136, 136, 130, 0.85)';
        ctx.fillText(`block 0 → ${(n * bpg).toLocaleString()}, row by row`, L.x, ky);
        let kx = L.x + L.w;
        ctx.textAlign = 'right';
        [['crumbs = free space in short runs', null], ['superblock copy', 'sb'], ['allocated', '#c47d1a'], ['released', '#222222']]
            .forEach(([label, mark]) => {
                ctx.fillStyle = 'rgba(110, 110, 106, 0.85)';
                ctx.fillText(label, kx, ky);
                kx -= ctx.measureText(label).width + 8;
                if (mark === 'sb') {
                    ctx.beginPath();
                    ctx.arc(kx, ky - 3, 2, 0, Math.PI * 2);
                    ctx.fillStyle = '#111111';
                    ctx.fill();
                } else if (mark) {
                    ctx.beginPath();
                    this.hexPath(ctx, kx, ky - 3, 4.5);
                    ctx.fillStyle = mark;
                    ctx.globalAlpha = 0.7;
                    ctx.fill();
                    ctx.globalAlpha = 1;
                }
                kx -= mark ? 16 : 6;
            });
        ctx.textAlign = 'left';

        if (!files.length) return;
        const fy = ky + 22;
        ctx.fillStyle = 'rgba(110, 110, 106, 0.92)';
        ctx.font = `10px ${FM}`;
        ctx.fillText('FILES ON THIS DISK', L.x, fy);
        ctx.fillStyle = 'rgba(136, 136, 130, 0.8)';
        ctx.font = `9px ${FM}`;
        ctx.fillText('strip = the file from first to last page: lit = in RAM, amber = dirty, ticks = cuts between extents', L.x + 128, fy);
        const colW = Math.floor(L.w / 2);
        files.forEach((f, fi) => {
            const rx = L.x + (fi % 2) * colW;
            const ry = fy + 10 + Math.floor(fi / 2) * this.fileRowH;
            const hot = this.hoverFile === fi || hoverFiles.has(fi);
            const col = hot ? this.accent : this.fileInk;
            ctx.beginPath();
            this.hexPath(ctx, rx + 5, ry + 6, 4.5);
            ctx.strokeStyle = col;
            ctx.lineWidth = hot ? 2 : 1.2;
            ctx.stroke();
            ctx.fillStyle = hot ? '#111111' : '#222222';
            ctx.font = `10px ${FM}`;
            const name = this.ellipsize(ctx, f.writer ? `${f.label} (${f.writer})` : f.label, colW * 0.45);
            ctx.fillText(name, rx + 16, ry + 9.5);
            const nw = ctx.measureText(name).width;
            ctx.fillStyle = 'rgba(110, 110, 106, 0.85)';
            ctx.font = `9px ${FM}`;
            const groups = (f.groups || []).length;
            const meta = `${this.fmtBytes(f.size_bytes)} · ${f.extents} extent${f.extents === 1 ? '' : 's'} · ${groups} group${groups === 1 ? '' : 's'}`;
            ctx.fillText(this.ellipsize(ctx, meta, colW - nw - 34), rx + 24 + nw, ry + 9.5);

            const pc = f.pagecache;
            let note = this.structure.pagecache_live ? 'RAM: not sampled yet' : 'RAM: collector off';
            if (pc && pc.method === 'denied') {
                note = 'RAM: no permission';
            } else if (pc && pc.pages) {
                note = `RAM ${Math.round((100 * pc.cached) / pc.pages)}%`;
                if (pc.dirty) note += ` · ${pc.dirty} dirty`;
                if (pc.writeback) note += ` · ${pc.writeback} writing`;
            } else if (pc) {
                note = 'empty file';
            }
            ctx.font = `9px ${FM}`;
            const noteW = 104;
            const sx = rx + 16;
            const sw = colW - 24 - noteW;
            this.drawPageStrip(ctx, map, f, fi, sx, ry + 16, sw, 7, col, hot);
            ctx.fillStyle = pc && pc.dirty ? '#c47d1a' : 'rgba(110, 110, 106, 0.85)';
            ctx.fillText(this.ellipsize(ctx, note, noteW - 6), sx + sw + 8, ry + 23);
            this.stripHitAreas.push({ x: sx, y: ry + 12, w: sw, h: 16, index: fi });
            this.fileHitAreas.push({ x: rx, y: ry, w: colW - 8, h: this.fileRowH - 4, index: fi, path: f.path });
        });
    }

    // Pages of a file in file order; ticks mark where the next extent starts on disk.
    drawPageStrip(ctx, map, f, fi, x, y, w, h, col, hot) {
        const pc = f.pagecache;
        ctx.fillStyle = '#fafaf5';
        ctx.fillRect(x, y, w, h);
        const cache = pc && typeof pc.cache_map === 'string' ? pc.cache_map : '';
        const dirty = pc && typeof pc.dirty_map === 'string' ? pc.dirty_map : '';
        const n = cache.length;
        for (let i = 0; i < n; i += 1) {
            const a = x + (w * i) / n;
            const bw = Math.max(1, w / n - 0.6);
            const v = parseInt(cache[i], 16) / 15;
            if (v > 0) {
                ctx.fillStyle = this.mix(this.kindStyle.memory.color, 0.22 + 0.68 * v);
                ctx.fillRect(a, y, bw, h);
            }
            if (dirty && parseInt(dirty[i], 16) > 0) {
                ctx.fillStyle = '#c47d1a';
                ctx.fillRect(a, y - 4, bw, 3);
            }
        }
        ctx.strokeStyle = hot ? col : 'rgba(136, 136, 130, 0.45)';
        ctx.lineWidth = 1;
        ctx.strokeRect(x + 0.5, y + 0.5, w - 1, h - 1);
        const pages = this.filePages(map, f);
        const perPage = (map.block_size || 4096) / ((pc && pc.page_size) || 4096);
        ctx.fillStyle = col;
        (f.extent_map || []).forEach(([logical]) => {
            const p = logical * perPage;
            if (p <= 0 || p >= pages) return;
            ctx.fillRect(Math.round(x + (w * p) / pages), y + h + 1, 1, 3);
        });
        const hs = this.hoverStrip;
        if (hs && hs.index === fi) {
            const mx = Math.round(x + w * hs.frac) + 0.5;
            ctx.strokeStyle = '#111111';
            ctx.beginPath();
            ctx.moveTo(mx, y - 5);
            ctx.lineTo(mx, y + h + 5);
            ctx.stroke();
        }
    }

    filePages(map, f) {
        const pc = f.pagecache;
        if (pc && pc.pages) return pc.pages;
        return Math.max(1, Math.ceil(Number(f.size_bytes || 0) / 4096));
    }

    // What sits under the cursor on a file's page strip: the bucket and its extent.
    stripSpot(map) {
        const hs = this.hoverStrip;
        const f = hs && (map.files || [])[hs.index];
        if (!f) return null;
        const pc = f.pagecache;
        const pages = this.filePages(map, f);
        const page = Math.floor(hs.frac * pages);
        const block = Math.floor((page * ((pc && pc.page_size) || 4096)) / (map.block_size || 4096));
        const extents = f.extent_map || [];
        const ei = extents.findIndex(([logical, len]) => block >= logical && block < logical + len);
        const n = pc && pc.cache_map ? pc.cache_map.length : 0;
        const bucket = n ? Math.min(n - 1, Math.floor(hs.frac * n)) : -1;
        return { file: f, index: hs.index, page, pages, extent: ei >= 0 ? extents[ei] : null, extentIndex: ei, bucket, buckets: n };
    }

    // ---- one block group, opened -----------------------------------------
    drawGroupView(ctx, map, L) {
        const gv = this.groupView;
        const now = performance.now();
        const k = gv.closingAt ? 1 - Math.min(1, (now - gv.closingAt) / 260) : Math.min(1, (now - gv.t0) / 380);
        if (gv.closingAt && k <= 0) {
            this.groupView = null;
            return;
        }
        const e = 1 - (1 - k) ** 3;
        const g = gv.group;
        if (g < L.n) {
            const c = this.cellCenter(L, g);
            gv.from = { x: L.x + c.x, y: L.y + c.y, r: L.r * 0.9 };
        }
        ctx.fillStyle = `rgba(230, 230, 230, ${(0.88 * e).toFixed(3)})`;
        ctx.fillRect(L.x - 8, L.y - 8, L.w + 16, L.h + 16);

        const Rb = Math.max(40, Math.min(L.h * 0.47, L.w * 0.3));
        const bx = L.x + Rb * 0.87 + 8;
        const by = L.y + L.h / 2;
        gv.box = { x: bx, y: by, r: Rb };
        const cx = gv.from.x + (bx - gv.from.x) * e;
        const cy = gv.from.y + (by - gv.from.y) * e;
        const R = gv.from.r + (Rb - gv.from.r) * e;
        const bpg = map.blocks_per_group;
        const d = gv.data && gv.data.available ? gv.data : null;
        const free = d ? d.free : map.free[g];

        if (!gv.closingAt && k >= 1 && d) {
            const key = `${d.free}|${d.counters.join(',')}|${Math.round(bx)}|${Math.round(by)}|${Math.round(Rb)}`;
            if (gv.packKey !== key) {
                gv.pack = this.packGroup(d, bpg, bx, by, Rb);
                gv.packKey = key;
                if (!gv.packedAt) gv.packedAt = now;
            }
        }
        const fade = gv.pack && !gv.closingAt ? Math.min(1, (now - gv.packedAt) / 240) : 0;
        if (fade < 1) {
            ctx.globalAlpha = 1 - fade;
            this.drawLiquidHex(ctx, cx, cy, R, free >= 0 ? 1 - free / bpg : 0);
            ctx.globalAlpha = 1;
        }
        if (fade > 0) {
            ctx.save();
            ctx.globalAlpha = fade;
            this.drawLiquidHex(ctx, bx, by, Rb, free >= 0 ? 1 - free / bpg : 0);
            ctx.globalAlpha = 1;
            ctx.beginPath();
            this.hexPath(ctx, bx, by, Rb);
            ctx.clip();
            this.drawPack(ctx, gv.pack, fade);
            ctx.restore();
        }

        const flash = this.cellFlash.get(`${map.device}:${g}`);
        const fa = flash ? Math.max(0, 1 - (now - flash.t) / this.flashMs) : 0;
        ctx.beginPath();
        this.hexPath(ctx, cx, cy, R);
        ctx.strokeStyle = fa > 0
            ? (flash.kind === 'alloc' ? `rgba(196, 125, 26, ${(0.5 + 0.5 * fa).toFixed(3)})` : `rgba(34, 34, 34, ${(0.5 + 0.5 * fa).toFixed(3)})`)
            : 'rgba(34, 34, 34, 0.6)';
        ctx.lineWidth = 1.5;
        ctx.stroke();

        if (k >= 1 && !gv.closingAt) this.drawGroupLegend(ctx, map, gv, bx + Rb * 0.87 + 34, L);
    }

    // Dark lines over the black used fill would vanish, so they get a light rim.
    haloStroke(ctx, color, width, alpha = 1) {
        ctx.save();
        ctx.globalAlpha *= 0.9 * alpha;
        ctx.strokeStyle = '#fafaf5';
        ctx.lineWidth = width + 2.2;
        ctx.stroke();
        ctx.restore();
        ctx.strokeStyle = color;
        ctx.lineWidth = width;
        ctx.stroke();
    }

    drawLiquidHex(ctx, x, y, R, used) {
        ctx.beginPath();
        this.hexPath(ctx, x, y, R);
        ctx.fillStyle = '#fafaf5';
        ctx.fill();
        if (used <= 0) return;
        ctx.save();
        ctx.clip();
        const top = y + R - this.levelFor('disk', used) * 2 * R;
        ctx.fillStyle = '#333333';
        ctx.fillRect(x - R, top, 2 * R, y + R - top);
        ctx.restore();
    }

    // Square units of 2^u blocks inside a pointy-top hexagon, bottom row first.
    hexCells(bx, by, R, s) {
        const half = Math.sqrt(3) / 2;
        const x0 = bx - R * half + s / 2;
        const bottomY = by + R - s / 2;
        const cells = [];
        for (let row = 0; bottomY - row * s > by - R; row += 1) {
            const y = bottomY - row * s;
            const dy = Math.abs(y - by);
            for (let col = 0; x0 + col * s < bx + R * half; col += 1) {
                const x = x0 + col * s;
                const dx = Math.abs(x - bx);
                if (dx <= R * half && dy <= R - dx / Math.sqrt(3)) cells.push({ x, y, row, col });
            }
        }
        return { cells, x0, bottomY };
    }

    // The group's free space as its buddy pieces: used blocks settle at the
    // bottom, free pieces stack above from the largest order to the smallest.
    packGroup(d, bpg, bx, by, Rb) {
        const counters = d.counters || [];
        let u = 0;
        while ((bpg >> u) > 2400) u += 1;
        const units = Math.max(1, bpg >> u);
        const unitBlocks = 2 ** u;
        let s = Math.sqrt((2.598 * Rb * Rb) / units);
        let grid = null;
        for (let tries = 0; tries < 20; tries += 1) {
            grid = this.hexCells(bx, by, Rb, s);
            if (grid.cells.length >= units) break;
            s *= 0.98;
        }
        const cells = grid.cells.slice(0, units);
        const owner = new Array(cells.length).fill(null);
        let i = 0;
        const used = { kind: 'used', start: 0, end: 0 };
        const usedUnits = Math.min(cells.length, Math.round((bpg - d.free) / unitBlocks));
        for (; i < usedUnits; i += 1) owner[i] = used;
        used.end = i;
        let topOrder = -1;
        let index = 0;
        for (let order = counters.length - 1; order >= u; order -= 1) {
            if (counters[order] > 0 && topOrder < 0) topOrder = order;
            for (let c = 0; c < counters[order] && i < cells.length; c += 1) {
                const piece = { kind: 'piece', order, start: i, end: 0, index };
                index += 1;
                for (let j = 0; j < 2 ** (order - u) && i < cells.length; j += 1, i += 1) owner[i] = piece;
                piece.end = i;
            }
        }
        const dust = { kind: 'dust', start: i, end: 0, blocks: 0, count: 0 };
        for (let order = 0; order < Math.min(u, counters.length); order += 1) {
            dust.blocks += counters[order] * 2 ** order;
            dust.count += counters[order];
            if (counters[order] > 0 && topOrder < 0) topOrder = order;
        }
        const dustUnits = dust.blocks ? Math.max(1, Math.round(dust.blocks / unitBlocks)) : 0;
        for (let j = 0; j < dustUnits && i < cells.length; j += 1, i += 1) owner[i] = dust;
        dust.end = i;

        const lookup = new Map();
        cells.forEach((c, ci) => lookup.set(c.row * 4096 + c.col, ci));
        const usedPath = new Path2D();
        const dustPath = new Path2D();
        const edgePath = new Path2D();
        const tints = new Map();
        const seen = new Set();
        const pad = Math.max(0.5, s * 0.06);
        const h = s / 2;
        const edge = (ax, ay, bx2, by2) => {
            const key = `${ax.toFixed(1)},${ay.toFixed(1)},${bx2.toFixed(1)},${by2.toFixed(1)}`;
            if (seen.has(key)) return;
            seen.add(key);
            edgePath.moveTo(ax, ay);
            edgePath.lineTo(bx2, by2);
        };
        cells.forEach((c, ci) => {
            const o = owner[ci];
            if (!o) return;
            if (o.kind === 'used') {
                usedPath.rect(c.x - h, c.y - h, s, s);
            } else if (o.kind === 'dust') {
                const jx = (this.hash(ci) - 0.5) * s * 0.5;
                const jy = (this.hash(ci + 7.3) - 0.5) * s * 0.5;
                dustPath.rect(c.x + jx - 0.8, c.y + jy - 0.8, 1.6, 1.6);
                return;
            } else {
                const tk = `${o.order}:${o.index % 2}`;
                if (!tints.has(tk)) tints.set(tk, { order: o.order, odd: o.index % 2, path: new Path2D() });
                tints.get(tk).path.rect(c.x - h + pad, c.y - h + pad, s - 2 * pad, s - 2 * pad);
            }
            [[1, 0, c.x - h, c.y - h, c.x + h, c.y - h], [-1, 0, c.x - h, c.y + h, c.x + h, c.y + h],
                [0, -1, c.x - h, c.y - h, c.x - h, c.y + h], [0, 1, c.x + h, c.y - h, c.x + h, c.y + h]]
                .forEach(([dr, dc, ax, ay, bx2, by2]) => {
                    const ni = lookup.get((c.row + dr) * 4096 + c.col + dc);
                    if (ni === undefined) return;
                    const no = owner[ni];
                    if (no === o) return;
                    if (o.kind === 'used' && dr !== 1) return;
                    edge(ax, ay, bx2, by2);
                });
        });
        return {
            cells, owner, s, u, unitBlocks, topOrder, x0: grid.x0, bottomY: grid.bottomY, lookup,
            maxOrder: Math.max(u + 1, counters.length - 1), usedPath, dustPath, edgePath, tints: [...tints.values()]
        };
    }

    orderTint(p, order, odd) {
        const t = (order - p.u) / Math.max(1, p.maxOrder - p.u);
        return `rgba(34, 34, 34, ${(0.08 + 0.3 * t + (odd ? 0.05 : 0)).toFixed(3)})`;
    }

    drawPack(ctx, p, alpha) {
        ctx.save();
        ctx.globalAlpha = alpha;
        ctx.fillStyle = '#333333';
        ctx.fill(p.usedPath);
        p.tints.forEach((t) => {
            ctx.fillStyle = this.orderTint(p, t.order, t.odd);
            ctx.fill(t.path);
        });
        ctx.fillStyle = 'rgba(34, 34, 34, 0.8)';
        ctx.fill(p.dustPath);
        ctx.strokeStyle = 'rgba(34, 34, 34, 0.85)';
        ctx.lineWidth = 1;
        ctx.stroke(p.edgePath);
        const o = this.hoverUnit >= 0 ? p.owner[this.hoverUnit] : null;
        if (o) {
            const hp = new Path2D();
            for (let i = o.start; i < o.end; i += 1) {
                const c = p.cells[i];
                hp.rect(c.x - p.s / 2, c.y - p.s / 2, p.s, p.s);
            }
            ctx.fillStyle = o.kind === 'used' ? 'rgba(250, 250, 245, 0.28)' : 'rgba(17, 17, 17, 0.22)';
            ctx.fill(hp);
        }
        ctx.restore();
    }

    getUnitAt(x, y) {
        const gv = this.groupView;
        const p = gv && gv.pack;
        if (!p || !gv.box || !this.inBigHex(gv.box, x, y)) return -1;
        const row = Math.round((p.bottomY - y) / p.s);
        const col = Math.round((x - p.x0) / p.s);
        const i = p.lookup.get(row * 4096 + col);
        return i === undefined || !p.owner[i] ? -1 : i;
    }

    // Text colours for the dark cards (tooltip, group dossier) drawn on the light ground.
    onPaper(color) {
        const hex = /^#([0-9a-f]{6})$/i.exec(color);
        const rgb = hex ? [0, 2, 4].map((i) => parseInt(hex[1].slice(i, i + 2), 16))
            : ((/rgba?\((\d+),\s*(\d+),\s*(\d+)/.exec(color) || []).slice(1).map(Number));
        if (rgb.length !== 3) return this.ink.text;
        const [r, g, b] = rgb;
        if (r - b > 100 && r - g > 30) return r - g > 90 ? this.ink.alarm : this.ink.accent;
        return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255 < 0.35 ? this.ink.text : this.ink.muted;
    }

    drawGroupLegend(ctx, map, gv, lx, L) {
        const FM = '"Share Tech Mono", monospace';
        const x1 = L.x + L.w;
        const w = x1 - lx;
        if (w < 150) return;
        const yMax = L.y + L.h;
        const g = gv.group;
        const bpg = map.blocks_per_group;
        const bs = map.block_size;
        const d = gv.data;
        const ink = this.ink;
        const cardY = L.y - 4;
        this._rr(ctx, lx - 14, cardY, w + 26, gv.legendH || 140, 5);
        ctx.fillStyle = ink.paper;
        ctx.fill();
        let y = L.y + 14;
        const finish = () => { gv.legendH = Math.min(L.h + 8, y - cardY + 14); };
        ctx.textAlign = 'left';
        ctx.font = `12px ${FM}`;
        ctx.fillStyle = ink.text;
        ctx.fillText(`BLOCK GROUP ${g}`, lx, y);
        ctx.font = `10px ${FM}`;
        const back = '× close · esc';
        const bw = ctx.measureText(back).width;
        ctx.fillStyle = ink.muted;
        ctx.fillText(back, x1 - bw, y);
        gv.backHit = { x: x1 - bw - 6, y: y - 12, w: bw + 12, h: 18 };
        const line = (text, color = ink.text, font = `10px ${FM}`) => {
            ctx.font = font;
            this.wrapLines(ctx, text, w).forEach((t) => {
                y += 14;
                if (y > yMax) return;
                ctx.fillStyle = color;
                ctx.fillText(t, lx, y);
            });
        };
        const head = (text) => {
            y += 12;
            line(text, ink.muted);
        };
        y += 4;
        line(`blocks ${(g * bpg).toLocaleString()} – ${((g + 1) * bpg - 1).toLocaleString()} · ${this.fmtBytes(bpg * bs)}`, ink.muted);
        if (!d || !d.available) {
            line(d ? (d.reason || 'group unavailable') : 'reading mb_groups …', d ? ink.alarm : ink.muted);
            finish();
            return;
        }
        line(`used ${(100 * (1 - d.free / bpg)).toFixed(1)}% · free ${this.fmtBytes(d.free * bs)} in ${d.frags} run${d.frags === 1 ? '' : 's'}`);
        if (d.first_free >= 0) line(`first free block: ${d.first_free.toLocaleString()} blocks into the group`, ink.muted);
        if ((map.superblock_groups || []).includes(g)) {
            line(g === 0 ? 'starts with the primary superblock and group descriptors' : 'starts with a superblock + descriptor copy (sparse_super)');
        }

        head('FREE SPACE BY PIECE SIZE');
        const p = gv.pack;
        const totalFree = Math.max(1, d.free);
        const barX = lx + 132;
        const barW = Math.max(30, w - 132 - 44);
        for (let order = d.counters.length - 1; order >= 0; order -= 1) {
            const count = d.counters[order];
            if (!count || y + 14 > yMax) continue;
            y += 14;
            ctx.fillStyle = '#fafaf5';
            ctx.fillRect(lx, y - 8, 9, 9);
            if (p && order >= p.u) {
                ctx.fillStyle = this.orderTint(p, order, 0);
                ctx.fillRect(lx, y - 8, 9, 9);
                ctx.strokeStyle = 'rgba(34, 34, 34, 0.85)';
                ctx.lineWidth = 1;
                ctx.strokeRect(lx + 1.5, y - 6.5, 6, 6);
            } else {
                ctx.fillStyle = 'rgba(34, 34, 34, 0.85)';
                ctx.fillRect(lx + 1.5, y - 6.5, 1.6, 1.6);
                ctx.fillRect(lx + 5.5, y - 4, 1.6, 1.6);
                ctx.fillRect(lx + 3, y - 2, 1.6, 1.6);
            }
            ctx.font = `10px ${FM}`;
            ctx.fillStyle = ink.text;
            ctx.textAlign = 'right';
            ctx.fillText(this.fmtBytes(2 ** order * bs), lx + 74, y);
            ctx.textAlign = 'left';
            ctx.fillStyle = ink.muted;
            ctx.fillText(`× ${count.toLocaleString()}`, lx + 82, y);
            const share = (count * 2 ** order) / totalFree;
            ctx.fillStyle = ink.text;
            ctx.fillRect(barX, y - 6, Math.max(1, barW * share), 5);
            ctx.textAlign = 'right';
            ctx.fillStyle = ink.muted;
            ctx.fillText(`${Math.round(100 * share)}%`, x1, y);
            ctx.textAlign = 'left';
        }
        y += 4;
        line(`1 square = ${this.fmtBytes((p ? p.unitBlocks : 1) * bs)}. Pieces are stacked by size, not drawn where they lie: their positions are in the block bitmap on disk, and mb_groups only counts them.`,
            ink.muted, `9px ${FM}`);

        head('FILES OF THE MAP IN THIS GROUP');
        const here = this.filesInGroup(map, g);
        if (!here.length) line('none', ink.muted);
        here.forEach(({ file, blocks }) => {
            line(`${file.label}: ${this.fmtBytes(blocks * bs)}`);
        });

        head('CHANGES SINCE THIS PAGE OPENED');
        const hist = this.groupHistory.get(`${map.device}:${g}`) || [];
        if (!hist.length) line('none yet · checked every 5 s', ink.muted);
        hist.slice().reverse().slice(0, 6).forEach(({ at, delta }) => {
            const t = new Date(at).toTimeString().slice(0, 8);
            line(`${t}  ${delta < 0 ? 'took' : 'released'} ${this.fmtBytes(Math.abs(delta) * bs)}`, delta < 0 ? ink.accent : ink.text);
        });
        finish();
    }

    mountNote(m) {
        const notes = {
            ext4: 'A second view of an ext4 filesystem (a bind mount); its block groups are on the mount that owns the device.',
            vfat: 'FAT partition (the EFI boot partition). No block groups and no inodes: space is tracked in one File Allocation Table.',
            tmpfs: 'Lives in RAM as shmem pages that can be swapped. No block device behind it; the contents vanish on reboot.',
            devtmpfs: 'RAM-backed /dev that the kernel fills with device nodes as drivers register devices.',
            ramfs: 'Plain page cache in RAM: no size limit and never swapped.',
            hugetlbfs: 'Hands out huge pages to mmap; holds no ordinary files.',
            squashfs: 'A compressed read-only image on a loop device, usually a snap package. Always 100% full by design.',
            overlay: 'Union mount: a writable upper directory over read-only lower layers, as containers use.',
            proc: 'Generated by the kernel on every read: process and kernel state, nothing on disk.',
            sysfs: 'Kernel objects (devices, drivers, modules) exposed as files and generated on read.',
            cgroup2: 'The control-group hierarchy: resource limits and accounting as files.',
            cgroup: 'A cgroup v1 controller hierarchy.',
            debugfs: 'Free-form kernel debug interfaces.',
            tracefs: 'ftrace control files and trace buffers.',
            bpf: 'Pinned eBPF programs and maps that outlive the process that loaded them.',
            devpts: 'Pseudo-terminal slaves (/dev/pts/N), one per open terminal.',
            mqueue: 'POSIX message queues as files.',
            securityfs: 'Security module interfaces (AppArmor, IMA).',
            configfs: 'Kernel objects that userspace creates with mkdir.',
            pstore: 'Crash logs kept across reboots in firmware storage.',
            fusectl: 'Control files for FUSE connections.',
            nsfs: 'A namespace kept alive by a bind mount (snapd holds these).',
            autofs: 'A placeholder that mounts the real filesystem on first access.',
            binfmt_misc: 'Rules that teach the kernel to run foreign binary formats.'
        };
        if (notes[m.fstype]) return notes[m.fstype];
        if (m.kind === 'remote') return 'Network or FUSE filesystem; not probed, because statvfs could block on it.';
        return 'Mounted filesystem without an ext4 block map.';
    }

    wrapLines(ctx, text, maxW) {
        const words = String(text).split(' ');
        const lines = [];
        let line = '';
        words.forEach((word) => {
            const next = line ? `${line} ${word}` : word;
            if (line && ctx.measureText(next).width > maxW) {
                lines.push(line);
                line = word;
            } else {
                line = next;
            }
        });
        if (line) lines.push(line);
        return lines;
    }

    drawMountCard(x0, y0, x1, y1, m) {
        const ctx = this.ctx;
        const FM = '"Share Tech Mono", monospace';
        ctx.textAlign = 'left';
        ctx.fillStyle = 'rgba(110, 110, 106, 0.92)';
        ctx.font = `11px ${FM}`;
        ctx.fillText(m ? `MOUNT · ${m.mountpoint}` : 'MOUNT', x0, y0 + 12);
        if (!m) return;
        const cw = Math.min(460, x1 - x0);
        const cx = x0 + (x1 - x0 - cw) / 2;
        let y = y0 + Math.max(70, (y1 - y0) * 0.22);
        const kind = m.kind;
        const col = (this.kindStyle[kind] || this.kindStyle.kernel).color;
        const total = Number(m.total_bytes || 0);
        const used = Number(m.used_bytes || 0);
        this.drawGlyph(ctx, kind, cx + 30, y + 24, 26, total ? used / total : null);
        ctx.fillStyle = '#222222';
        ctx.font = `18px ${FM}`;
        ctx.fillText(this.ellipsize(ctx, m.mountpoint, cw - 80), cx + 74, y + 18);
        ctx.fillStyle = 'rgba(110, 110, 106, 0.9)';
        ctx.font = `10px ${FM}`;
        ctx.fillText(this.ellipsize(ctx, `${m.fstype} · ${m.source}${m.ro ? ' · read-only' : ''} · ${this.kindStyle[kind].name}`, cw - 80), cx + 74, y + 36);
        if (m.root && m.root !== '/') ctx.fillText(this.ellipsize(ctx, `bind of ${m.root}`, cw - 80), cx + 74, y + 50);
        y += 76;
        ctx.fillStyle = 'rgba(74, 74, 70, 0.92)';
        ctx.font = `11px ${FM}`;
        this.wrapLines(ctx, this.mountNote(m), cw).forEach((line) => {
            ctx.fillText(line, cx, y);
            y += 17;
        });
        const bar = (label, frac, text) => {
            y += 14;
            ctx.fillStyle = 'rgba(110, 110, 106, 0.85)';
            ctx.font = `9px ${FM}`;
            ctx.fillText(label, cx, y);
            ctx.textAlign = 'right';
            ctx.fillText(text, cx + cw, y);
            ctx.textAlign = 'left';
            y += 6;
            this.drawRoundedRect(cx, y, cw, 10, 3);
            ctx.fillStyle = 'rgba(217, 217, 209, 0.85)';
            ctx.fill();
            this.drawRoundedRect(cx, y, Math.max(2, cw * Math.min(1, frac)), 10, 3);
            ctx.fillStyle = this.mix(col, 0.8);
            ctx.fill();
            y += 16;
        };
        if (total) bar('SPACE', used / total, `${this.fmtBytes(used)} of ${this.fmtBytes(total)}`);
        const it = Number(m.inodes_total || 0);
        if (it) bar('INODES', Number(m.inodes_used || 0) / it, `${Number(m.inodes_used || 0).toLocaleString()} of ${it.toLocaleString()}`);
    }

    // ---- tooltip ---------------------------------------------------------
    nodeTooltip(n) {
        const muted = 'rgba(110, 110, 106, 0.9)';
        const hint = 'rgba(196, 125, 26, 0.9)';
        if (n.views) {
            const types = new Set();
            const walk = (k) => { types.add(k.mount.fstype); k.kids.forEach(walk); };
            n.members.forEach(walk);
            return [
                ['kernel views', '#222222'],
                [`${n.total} mounts: ${[...types].join(', ')}`, '#222222'],
                ['Kernel state shown as files and generated on read: nothing here is stored on a disk.', muted],
                [`click to ${this.expandedFolds.has(n.id) ? 'fold' : 'unfold'}`, hint]
            ];
        }
        if (n.fold) {
            const total = n.members.reduce((a, k) => a + Number(k.mount.total_bytes || 0), 0);
            return [
                [`${n.prefix}/*`, '#222222'],
                [`${n.members.length} × ${n.fstype} · ${this.fmtBytes(total)} together`, '#222222'],
                [this.mountNote({ fstype: n.fstype, kind: n.kind }), muted],
                [`click to ${this.expandedFolds.has(n.id) ? 'fold' : 'unfold'}`, hint]
            ];
        }
        const m = n.mount;
        const lines = [
            [m.mountpoint, '#222222'],
            [`${m.fstype} · ${m.source}${m.ro ? ' · read-only' : ''}`, muted]
        ];
        if (m.root && m.root !== '/') lines.push([`bind of ${m.root}`, muted]);
        const total = Number(m.total_bytes || 0);
        if (total) {
            const used = Number(m.used_bytes || 0);
            lines.push([`used ${this.fmtBytes(used)} of ${this.fmtBytes(total)} (${(100 * used / total).toFixed(1)}%)`, '#222222']);
        }
        if (Number(m.inodes_total)) {
            lines.push([`inodes ${Number(m.inodes_used || 0).toLocaleString()} of ${Number(m.inodes_total).toLocaleString()}`, '#222222']);
        }
        if (m.io) {
            lines.push([`device ${m.dev}: read ${this.fmtRate(m.io.read_bps)} · write ${this.fmtRate(m.io.write_bps)}`, '#222222']);
        }
        lines.push([this.mapFor(m) ? 'click to map its block groups' : this.mountNote(m), this.mapFor(m) ? hint : muted]);
        return lines;
    }

    cellTooltip(map, g) {
        const bpg = map.blocks_per_group;
        const bs = map.block_size;
        const free = map.free[g];
        const lines = [
            [`block group ${g}`, '#222222'],
            [`blocks ${(g * bpg).toLocaleString()} – ${((g + 1) * bpg - 1).toLocaleString()}`, 'rgba(110, 110, 106, 0.9)']
        ];
        if (free < 0) {
            lines.push(['buddy bitmap failed to load (I/O error)', '#c0452c']);
        } else {
            const frags = map.frags[g];
            lines.push([`used ${(100 * (1 - free / bpg)).toFixed(1)}% · free ${this.fmtBytes(free * bs)} in ${frags} run${frags === 1 ? '' : 's'}`, '#222222']);
            if (map.max_order[g] >= 0) lines.push([`largest free run ≥ ${this.fmtBytes(2 ** map.max_order[g] * bs)}`, 'rgba(110, 110, 106, 0.9)']);
        }
        if ((map.superblock_groups || []).includes(g)) {
            lines.push([g === 0 ? 'primary superblock + group descriptors' : 'superblock + group descriptor copy (sparse_super)', '#111111']);
        }
        this.filesInGroup(map, g).forEach(({ file, blocks }) => {
            lines.push([`${file.label}: ${this.fmtBytes(blocks * bs)} here`, '#222222']);
        });
        const flash = this.cellFlash.get(`${map.device}:${g}`);
        if (flash) {
            const ago = Math.max(0, Math.round((performance.now() - flash.t) / 1000));
            lines.push([`${ago} s ago: ${flash.kind === 'alloc' ? 'took' : 'released'} ${this.fmtBytes(flash.delta * bs)}`, flash.kind === 'alloc' ? '#c47d1a' : '#222222']);
        }
        if (free >= 0) lines.push(['click to look inside', 'rgba(136, 136, 130, 0.85)']);
        return lines;
    }

    stripTooltip(map, spot) {
        const f = spot.file;
        const pc = f.pagecache;
        const lines = [[`${f.label} · page ${spot.page.toLocaleString()} of ${spot.pages.toLocaleString()}`, '#222222']];
        if (pc && spot.bucket >= 0) {
            const per = spot.pages / spot.buckets;
            const from = Math.floor(spot.bucket * per);
            const to = Math.max(from, Math.ceil((spot.bucket + 1) * per) - 1);
            const v = parseInt(pc.cache_map[spot.bucket], 16);
            const inRam = v >= 15 ? 'all in RAM' : v === 0 ? 'none in RAM' : `about ${Math.round((100 * v) / 15)}% in RAM`;
            lines.push([`pages ${from.toLocaleString()}–${to.toLocaleString()}: ${inRam}`, this.kindStyle.memory.color]);
            if (pc.dirty_map && parseInt(pc.dirty_map[spot.bucket], 16) > 0) {
                lines.push(['dirty pages here: changed in RAM, not yet written to disk', '#c47d1a']);
            } else if (pc.method === 'mincore') {
                lines.push(['this kernel has no cachestat(2): dirty pages unknown', 'rgba(110, 110, 106, 0.9)']);
            }
        } else if (pc && pc.method === 'denied') {
            lines.push(['page cache unknown: the kernel only tells the file\'s owner or a writer', 'rgba(110, 110, 106, 0.9)']);
        } else if (this.structure.pagecache_live) {
            lines.push(['page cache unknown: the collector has not sampled this file yet', 'rgba(110, 110, 106, 0.9)']);
        } else {
            lines.push(['page cache unknown: the root hot-files collector is not running', 'rgba(110, 110, 106, 0.9)']);
        }
        if (spot.extent) {
            const [logical, len, g] = spot.extent;
            const of = (f.extent_map || []).length;
            lines.push([`on disk: extent ${spot.extentIndex + 1} of ${f.extents}${of < f.extents ? ` (first ${of} shown)` : ''}, ${len.toLocaleString()} blocks from file block ${logical.toLocaleString()}, in group ${g}`, '#222222']);
        } else if ((f.extent_map || []).length) {
            lines.push(['on disk: beyond the extents listed here, or a hole', 'rgba(110, 110, 106, 0.9)']);
        }
        return lines;
    }

    unitTooltip(map, gv) {
        const pack = gv.pack;
        const o = pack && pack.owner[this.hoverUnit];
        if (!o) return null;
        const bs = map.block_size;
        const d = gv.data;
        if (o.kind === 'used') {
            const used = map.blocks_per_group - d.free;
            return [
                ['used blocks', '#222222'],
                [`${used.toLocaleString()} blocks · ${(100 * used / map.blocks_per_group).toFixed(1)}% of the group`, '#222222'],
                ['file data, metadata and the group\'s own bitmaps and inode table together', 'rgba(110, 110, 106, 0.9)']
            ];
        }
        if (o.kind === 'dust') {
            return [
                ['crumbs', '#222222'],
                [`${o.count.toLocaleString()} free pieces under ${this.fmtBytes(pack.unitBlocks * bs)} · ${this.fmtBytes(o.blocks * bs)} together`, '#222222'],
                ['too small to draw one by one at this scale', 'rgba(110, 110, 106, 0.9)']
            ];
        }
        const count = d.counters[o.order];
        const lines = [
            [`free piece · ${this.fmtBytes(2 ** o.order * bs)}`, '#222222'],
            [`${(2 ** o.order).toLocaleString()} blocks in one aligned run · ${count} piece${count === 1 ? '' : 's'} of this size here`, '#222222']
        ];
        if (o.order === pack.topOrder) lines.push(['the largest run ext4 can hand out here in one go', 'rgba(110, 110, 106, 0.9)']);
        return lines;
    }

    drawHoverTooltip(w, h) {
        if (!this.mouse) return;
        let lines = null;
        const map = this.hex && this.hex.map;
        const spot = map ? this.stripSpot(map) : null;
        if (this.hoverNodeId && this.tree) {
            const n = this.tree.list.find((x) => x.id === this.hoverNodeId);
            if (n) lines = this.nodeTooltip(n);
        } else if (spot) {
            lines = this.stripTooltip(map, spot);
        } else if (this.hoverUnit >= 0 && this.groupView && map) {
            lines = this.unitTooltip(map, this.groupView);
        } else if (this.hoverCell >= 0 && map) {
            lines = this.cellTooltip(map, this.hoverCell);
        }
        if (!lines) return;
        const ctx = this.ctx;
        const FM = '"Share Tech Mono", monospace';
        const maxW = 340;
        const rows = [];
        lines.forEach(([text, color], i) => {
            ctx.font = i === 0 ? `12px ${FM}` : `10px ${FM}`;
            this.wrapLines(ctx, text, maxW).forEach((t) => rows.push({ t, color, font: ctx.font, lh: i === 0 ? 17 : 14 }));
        });
        let bw = 0;
        rows.forEach((r) => { ctx.font = r.font; bw = Math.max(bw, ctx.measureText(r.t).width); });
        bw += 20;
        const bh = rows.reduce((a, r) => a + r.lh, 0) + 12;
        let x = this.mouse.x + 16;
        let y = this.mouse.y + 14;
        if (x + bw > w - 8) x = this.mouse.x - bw - 12;
        if (y + bh > h - 8) y = h - bh - 8;
        this.drawRoundedRect(x, y, bw, bh, 5);
        ctx.fillStyle = this.ink.paper;
        ctx.fill();
        ctx.strokeStyle = '#e6e6e6';
        ctx.lineWidth = 2;
        ctx.stroke();
        let ty = y + 6;
        rows.forEach((r) => {
            ty += r.lh;
            ctx.font = r.font;
            ctx.fillStyle = this.onPaper(r.color);
            ctx.fillText(r.t, x + 10, ty - 4);
        });
    }

    // ---- Feature overlay (animated) ----------------------------------------
    openFx(mode, arg) {
        if (!this.fxScrim || !this.fxCanvas) return;
        this.fxMode = mode;
        this.fxHitAreas = [];
        this.fxHoverKey = null;
        const W = Math.min(1040, Math.floor(window.innerWidth * 0.86));
        const H = Math.min(624, Math.floor(window.innerHeight * 0.82));
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        this.fxCanvas.width = Math.floor(W * dpr);
        this.fxCanvas.height = Math.floor(H * dpr);
        this.fxCanvas.style.width = `${W}px`;
        this.fxCanvas.style.height = `${H}px`;
        this.fxCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
        this.fxW = W;
        this.fxH = H;
        this.fxScrim.style.display = 'block';
        this.fxOpenTime = Date.now();
        if (this.fxInterval) { clearInterval(this.fxInterval); this.fxInterval = null; }
        if (mode === 'ext4') this.fetchExt4(arg);
        if (mode === 'jbd2') this.fetchJbd2();
        if (mode === 'pathwalk') this.fetchPathWalk(arg);
        if (mode === 'hotfiles') {
            this.fetchHotFiles();
            this.fxInterval = setInterval(() => { if (this.fxMode === 'hotfiles') this.fetchHotFiles(); }, 1300);
        }
        if (this.fxRaf) cancelAnimationFrame(this.fxRaf);
        this.fxAnimate();
    }

    fetchHotFiles() {
        window.fetchJson('/api/hot-files', { cache: 'no-store' }, {
            timeoutMs: 6000, suppressToast: true, context: 'hot-files'
        })
            .then((d) => { this.hotFilesData = d || { writers: [] }; })
            .catch((e) => { this.hotFilesData = { writers: [], error: e.message }; });
    }

    fetchPathWalk(targetPath) {
        this.pathWalkData = null;
        const url = targetPath
            ? `/api/path-walk?path=${encodeURIComponent(targetPath)}`
            : '/api/path-walk';
        window.fetchJson(url, { cache: 'no-store' }, {
            timeoutMs: 6000, suppressToast: true, context: 'path-walk'
        })
            .then((d) => { this.pathWalkData = d || { steps: [] }; })
            .catch((e) => { this.pathWalkData = { steps: [], error: e.message }; });
    }

    fetchExt4(targetPath) {
        this.ext4Data = null;
        const url = targetPath
            ? `/api/ext4-anatomy?path=${encodeURIComponent(targetPath)}`
            : '/api/ext4-anatomy';
        window.fetchJson(url, { cache: 'no-store' }, {
            timeoutMs: 6000, suppressToast: true, context: 'ext4-anatomy'
        })
            .then((d) => { this.ext4Data = d || { available: false, reason: 'empty' }; })
            .catch((e) => { this.ext4Data = { available: false, reason: e.message }; });
    }

    fetchJbd2() {
        this.jbd2Data = null;
        window.fetchJson('/api/ext4-journal', { cache: 'no-store' }, {
            timeoutMs: 6000, suppressToast: true, context: 'ext4-journal'
        })
            .then((d) => { this.jbd2Data = d || { available: false, reason: 'empty' }; })
            .catch((e) => { this.jbd2Data = { available: false, reason: e.message }; });
    }

    closeFx() {
        this.fxMode = null;
        if (this.fxRaf) {
            cancelAnimationFrame(this.fxRaf);
            this.fxRaf = null;
        }
        if (this.fxInterval) {
            clearInterval(this.fxInterval);
            this.fxInterval = null;
        }
        if (this.fxScrim) this.fxScrim.style.display = 'none';
    }

    fxAnimate() {
        if (!this.fxScrim || this.fxScrim.style.display === 'none') return;
        this.fxRaf = requestAnimationFrame(() => this.fxAnimate());
        const ctx = this.fxCtx;
        const W = this.fxW;
        const H = this.fxH;
        ctx.clearRect(0, 0, W, H);
        ctx.fillStyle = 'rgba(244, 244, 236, 0.98)';
        this._rr(ctx, 0, 0, W, H, 10);
        ctx.fill();
        ctx.strokeStyle = 'rgba(74, 74, 70, 0.35)';
        ctx.lineWidth = 1;
        this._rr(ctx, 0.5, 0.5, W - 1, H - 1, 10);
        ctx.stroke();
        if (this.fxMode === 'writeback') this.drawFxWriteback(ctx, W, H);
        else if (this.fxMode === 'ext4') this.drawFxExt4(ctx, W, H);
        else if (this.fxMode === 'jbd2') this.drawFxJbd2(ctx, W, H);
        else if (this.fxMode === 'hotfiles') this.drawFxHotfiles(ctx, W, H);
        else if (this.fxMode === 'pathwalk') this.drawFxPathwalk(ctx, W, H);
    }

    drawFxHotfiles(ctx, W, H) {
        const FM = '"Share Tech Mono", monospace';
        const pad = 26;
        const now = Date.now();
        this.fxHitAreas = [];
        const d = this.hotFilesData;
        const meta = (this.telemetry && this.telemetry.meta) || {};
        ctx.textAlign = 'left';
        ctx.fillStyle = '#222222';
        ctx.font = `18px ${FM}`;
        ctx.fillText('LIVE WRITERS · who is touching the filesystem now', pad, 32);
        if (!d) {
            ctx.fillStyle = 'rgba(110,110,106,0.75)';
            ctx.font = `12px ${FM}`;
            ctx.fillText('sampling /proc/*/io …', pad, 64);
            return;
        }
        ctx.fillStyle = 'rgba(110,110,106,0.72)';
        ctx.font = `10px ${FM}`;
        const scope = d.source === 'collector'
            ? `system-wide (root collector) · ${d.accessible_procs || 0} processes`
            : `same-uid only (user ${d.visible_user || '?'}) · ${d.accessible_procs || 0} readable`;
        ctx.fillText(`${scope}  ·  system write ${(meta.write_mb_s || 0).toFixed(2)} MB/s`, pad, 50);

        const writers = Array.isArray(d.writers) ? d.writers : [];
        const listY = 74;
        const listH = H - listY - 92;
        if (!writers.length) {
            ctx.fillStyle = 'rgba(196,125,26,0.85)';
            ctx.font = `11px ${FM}`;
            ctx.fillText('no active writers visible to this user right now (root/other-uid processes are hidden)', pad, listY + 24);
        } else {
            let maxW = 1;
            writers.forEach((w) => { maxW = Math.max(maxW, w.write_bps + w.disk_write_bps); });
            const rowH = Math.min(46, Math.max(34, listH / writers.length));
            writers.forEach((w, i) => {
                const ry = listY + i * rowH;
                if (ry + rowH > listY + listH) return;
                const total = w.write_bps + w.disk_write_bps;
                const frac = Math.max(0.01, Math.min(1, total / maxW));
                const clickable = Array.isArray(w.files) && w.files.length > 0;
                const hovered = this.fxHoverKey === w.pid;
                if (clickable) {
                    this.fxHitAreas.push({ x: pad, y: ry, w: W - pad * 2, h: rowH, key: w.pid, action: 'pathwalk', path: w.files[0] });
                    if (hovered) {
                        ctx.fillStyle = 'rgba(74,74,70,0.08)';
                        this._rr(ctx, pad - 6, ry + 2, W - pad * 2 + 12, rowH - 4, 5);
                        ctx.fill();
                    }
                }
                // bar
                const barX = pad + 250;
                const barW = W - pad - barX - 8;
                ctx.fillStyle = 'rgba(217,217,209,0.85)';
                this._rr(ctx, barX, ry + 8, barW, rowH - 18, 4);
                ctx.fill();
                ctx.fillStyle = 'rgba(74,74,70,0.8)';
                this._rr(ctx, barX, ry + 8, barW * frac, rowH - 18, 4);
                ctx.fill();
                // labels
                ctx.fillStyle = '#222222';
                ctx.font = `12px ${FM}`;
                ctx.fillText(`${i + 1}. ${w.name}`, pad, ry + 18);
                ctx.fillStyle = 'rgba(110,110,106,0.8)';
                ctx.font = `8px ${FM}`;
                ctx.fillText(`pid ${w.pid} · ${w.user}`, pad, ry + 31);
                // rate on bar
                ctx.fillStyle = '#222222';
                ctx.font = `10px ${FM}`;
                const rateTxt = `${this._fmtRate(w.write_bps)}/s wchar` + (w.disk_write_bps > 1 ? ` · ${this._fmtRate(w.disk_write_bps)}/s disk` : '');
                ctx.fillText(rateTxt, barX + 6, ry + 20);
                // files + walk hint
                if (clickable) {
                    ctx.fillStyle = 'rgba(110,110,106,0.7)';
                    ctx.font = `8px ${FM}`;
                    ctx.fillText(w.files[0].length > 84 ? '…' + w.files[0].slice(-82) : w.files[0], barX + 6, ry + rowH - 4);
                    ctx.fillStyle = hovered ? 'rgba(17,17,17,0.95)' : 'rgba(136,136,130,0.65)';
                    ctx.font = `8px ${FM}`;
                    ctx.textAlign = 'right';
                    ctx.fillText('▸ walk path', W - pad - 4, ry + rowH - 4);
                    ctx.textAlign = 'left';
                }
            });
        }

        const ex = [
            '/proc/<pid>/io exposes per-process I/O: wchar = bytes handed to write()/pwrite() (may land in the page cache), write_bytes = bytes',
            'actually issued to the block device. A process can show high wchar but near-zero disk writes — that is writeback doing its job.',
            'Unprivileged readers see only same-uid processes, so root daemons and nginx are hidden here unless the app runs as root.'
        ];
        ctx.fillStyle = 'rgba(74,74,70,0.9)';
        ctx.font = `9.5px ${FM}`;
        let ey = H - 60;
        ex.forEach((line) => { ctx.fillText(line, pad, ey); ey += 15; });
    }

    _fmtRate(bps) {
        if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(1)} MB`;
        if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB`;
        return `${bps.toFixed(0)} B`;
    }

    drawFxPathwalk(ctx, W, H) {
        const FM = '"Share Tech Mono", monospace';
        const pad = 26;
        const now = Date.now();
        this.fxHitAreas = [];
        const d = this.pathWalkData;
        ctx.textAlign = 'left';
        ctx.fillStyle = '#222222';
        ctx.font = `18px ${FM}`;
        ctx.fillText('PATH RESOLUTION · walking the dentry cache', pad, 32);
        if (!d) {
            ctx.fillStyle = 'rgba(110,110,106,0.75)';
            ctx.font = `12px ${FM}`;
            ctx.fillText('resolving path …', pad, 64);
            return;
        }
        ctx.fillStyle = 'rgba(110,110,106,0.72)';
        ctx.font = `10px ${FM}`;
        ctx.fillText(`${d.path}  ·  ${d.depth} components`, pad, 50);

        const steps = Array.isArray(d.steps) ? d.steps : [];
        const startY = 84;
        const rowGap = Math.min(58, Math.max(40, (H - startY - 96) / Math.max(1, steps.length)));
        const nodeW = 340;
        const typeIcon = { dir: '📁', file: '📄', symlink: '🔗' };

        steps.forEach((s, i) => {
            const revealT = Math.max(0, Math.min(1, (now - this.fxOpenTime - i * 150) / 240));
            if (revealT <= 0) return;
            const indent = pad + 20 + i * 26;
            const y = startY + i * rowGap;
            const nh = 40;
            // connector from previous
            if (i > 0) {
                const pIndent = pad + 20 + (i - 1) * 26;
                ctx.strokeStyle = `rgba(74,74,70,${(0.5 * revealT).toFixed(3)})`;
                ctx.lineWidth = 1.3;
                ctx.beginPath();
                ctx.moveTo(pIndent + 14, y - rowGap + nh);
                ctx.lineTo(pIndent + 14, y + nh / 2);
                ctx.lineTo(indent, y + nh / 2);
                ctx.stroke();
            }
            ctx.save();
            ctx.globalAlpha = revealT;
            const scale = 0.9 + 0.1 * revealT;
            const isLast = i === steps.length - 1;
            const clickable = isLast && s.type === 'file' && !s.error;
            const hovered = clickable && this.fxHoverKey === 'ext4-file';
            const nw = nodeW * scale;
            if (clickable && revealT >= 1) {
                this.fxHitAreas.push({ x: indent, y, w: nw, h: nh, key: 'ext4-file', action: 'ext4', path: d.path });
            }
            const col = s.error ? [192, 69, 44] : (s.type === 'dir' ? [34, 34, 34] : (s.type === 'symlink' ? [74, 74, 70] : [17, 17, 17]));
            ctx.fillStyle = `rgba(${col[0]},${col[1]},${col[2]},${hovered ? 0.20 : 0.10})`;
            this._rr(ctx, indent, y, nw, nh, 6);
            ctx.fill();
            ctx.strokeStyle = `rgba(${col[0]},${col[1]},${col[2]},${isLast ? 0.95 : 0.6})`;
            ctx.lineWidth = isLast ? 1.6 : 1;
            this._rr(ctx, indent, y, nw, nh, 6);
            ctx.stroke();
            ctx.fillStyle = '#222222';
            ctx.font = `13px ${FM}`;
            ctx.fillText(`${typeIcon[s.type] || '·'} ${s.name}`, indent + 12, y + 18);
            ctx.fillStyle = `rgba(${col[0]},${col[1]},${col[2]},0.95)`;
            ctx.font = `9px ${FM}`;
            const detail = s.error ? `ENOENT: ${s.error}` : `inode #${s.inode}  ${s.mode_str || ''}` + (s.size_kb != null ? `  ${s.size_kb} KB` : '') + (s.target ? `  → ${s.target}` : '');
            ctx.fillText(detail, indent + 12, y + 32);
            if (clickable) {
                ctx.fillStyle = hovered ? 'rgba(17,17,17,0.98)' : 'rgba(17,17,17,0.72)';
                ctx.font = `10px ${FM}`;
                ctx.textAlign = 'right';
                ctx.fillText('▸ inode & extents', indent + nw - 12, y + 24);
                ctx.textAlign = 'left';
            }
            ctx.restore();
        });

        // ---- dcache stats panel (right) ----
        const dc = d.dentry_state || {};
        const px = W - 300;
        const pyy = 84;
        ctx.fillStyle = 'rgba(250,250,245,0.9)';
        this._rr(ctx, px, pyy, 274, 150, 8);
        ctx.fill();
        ctx.strokeStyle = 'rgba(74,74,70,0.45)';
        ctx.lineWidth = 1;
        this._rr(ctx, px, pyy, 274, 150, 8);
        ctx.stroke();
        ctx.fillStyle = '#222222';
        ctx.font = `12px ${FM}`;
        ctx.fillText('DENTRY CACHE (system)', px + 14, pyy + 22);
        const dstat = (label, value, yy, col) => {
            ctx.fillStyle = 'rgba(136,136,130,0.9)';
            ctx.font = `8px ${FM}`;
            ctx.fillText(label, px + 14, yy);
            ctx.fillStyle = col || '#222222';
            ctx.font = `15px ${FM}`;
            ctx.fillText(value, px + 14, yy + 17);
        };
        dstat('TOTAL DENTRIES', `${(dc.nr_dentry || 0).toLocaleString()}`, pyy + 44, '#222222');
        dstat('ACTIVE (in use)', `${(dc.active || 0).toLocaleString()}`, pyy + 84, '#111111');
        dstat('CACHED / UNUSED', `${(dc.nr_unused || 0).toLocaleString()}`, pyy + 124, '#c47d1a');

        const ex = [
            'To open a path the kernel walks it component by component. For each name it looks up a dentry (directory entry) in the dcache — an',
            'in-memory hash keyed by (parent, name). A hit returns the child dentry → inode instantly; a miss triggers a real directory read and',
            'inserts a new dentry. "Negative" dentries even cache non-existent names, so repeated failed lookups stay cheap. Cached-but-unused',
            'dentries are kept on an LRU and reclaimed under memory pressure — which is why a warm path opens far faster than a cold one.'
        ];
        ctx.fillStyle = 'rgba(74,74,70,0.9)';
        ctx.font = `9.5px ${FM}`;
        let ey = H - 62;
        ex.forEach((line) => { ctx.fillText(line, pad, ey); ey += 14; });
    }

    drawFxJbd2(ctx, W, H) {
        const FM = '"Share Tech Mono", monospace';
        const pad = 26;
        const now = Date.now();
        const d = this.jbd2Data;
        ctx.textAlign = 'left';
        ctx.fillStyle = '#222222';
        ctx.font = `18px ${FM}`;
        ctx.fillText('jbd2 · JOURNALING & DURABILITY', pad, 32);
        if (!d) {
            ctx.fillStyle = 'rgba(110,110,106,0.75)';
            ctx.font = `12px ${FM}`;
            ctx.fillText('reading journal state…', pad, 64);
            return;
        }
        if (!d.available) {
            ctx.fillStyle = 'rgba(192,69,44,0.9)';
            ctx.font = `12px ${FM}`;
            ctx.fillText(`unavailable: ${d.reason || 'unknown'}`, pad, 64);
            return;
        }
        const j = d.jbd2 || {};
        ctx.fillStyle = 'rgba(110,110,106,0.72)';
        ctx.font = `10px ${FM}`;
        ctx.fillText(`${d.device}  ·  data=${d.mode}  ·  ${d.jbd2_device || 'jbd2'}`, pad, 50);

        // ---- Transaction lifecycle cycle (left) ----
        const cx = pad + 150;
        const cy = 200;
        const R = 92;
        const phases = [
            { id: 'running', label: 'RUNNING', sub: `${(j.avg_running_ms || 0).toFixed(0)}ms`, col: [34, 34, 34] },
            { id: 'committing', label: 'COMMITTING', sub: `${(j.commit_time_ms || 0).toFixed(2)}ms`, col: [196, 125, 26] },
            { id: 'checkpoint', label: 'CHECKPOINT', sub: 'flush + free', col: [74, 74, 70] }
        ];
        const trav = (now * 0.00018) % 1;
        const curPhase = Math.min(2, Math.floor(trav * 3));
        ctx.fillStyle = 'rgba(110,110,106,0.7)';
        ctx.font = `10px ${FM}`;
        ctx.textAlign = 'center';
        ctx.fillText('TRANSACTION LIFECYCLE', cx, cy - R - 24);
        ctx.textAlign = 'left';
        // ring
        ctx.beginPath();
        ctx.arc(cx, cy, R, 0, Math.PI * 2);
        ctx.strokeStyle = 'rgba(163,163,157,0.35)';
        ctx.lineWidth = 1;
        ctx.stroke();
        phases.forEach((p, i) => {
            const a = -Math.PI / 2 + i * (Math.PI * 2 / 3);
            const nx = cx + Math.cos(a) * R;
            const ny = cy + Math.sin(a) * R;
            const active = i === curPhase;
            const pulse = active ? (0.6 + 0.4 * (0.5 + 0.5 * Math.sin(now * 0.006))) : 0.4;
            ctx.beginPath();
            ctx.arc(nx, ny, active ? 26 : 22, 0, Math.PI * 2);
            ctx.fillStyle = `rgba(${p.col[0]},${p.col[1]},${p.col[2]},${(0.12 + (active ? 0.18 : 0)).toFixed(3)})`;
            ctx.fill();
            ctx.strokeStyle = `rgba(${p.col[0]},${p.col[1]},${p.col[2]},${pulse.toFixed(3)})`;
            ctx.lineWidth = active ? 2 : 1.1;
            ctx.stroke();
            ctx.fillStyle = `rgb(${p.col[0]},${p.col[1]},${p.col[2]})`;
            ctx.font = `9px ${FM}`;
            ctx.textAlign = 'center';
            ctx.fillText(p.label, nx, ny - 2);
            ctx.fillStyle = 'rgba(74,74,70,0.85)';
            ctx.font = `8px ${FM}`;
            ctx.fillText(p.sub, nx, ny + 10);
            ctx.textAlign = 'left';
        });

        // ---- Metrics column (right of cycle) ----
        const sx = cx + R + 60;
        let sy = 96;
        const stat = (label, value, col) => {
            ctx.fillStyle = 'rgba(136,136,130,0.9)';
            ctx.font = `8px ${FM}`;
            ctx.fillText(label, sx, sy);
            ctx.fillStyle = col || '#222222';
            ctx.font = `14px ${FM}`;
            ctx.fillText(value, sx, sy + 16);
            sy += 32;
        };
        stat('JOURNAL MODE', `data=${d.mode}`, d.mode === 'journal' ? '#111111' : (d.mode === 'writeback' ? '#c47d1a' : '#222222'));
        stat('TRANSACTIONS COMMITTED', `${(j.transactions || 0).toLocaleString()}`, '#222222');
        stat('AVG COMMIT TIME', `${(j.commit_time_ms || 0).toFixed(2)} ms`, '#c47d1a');
        stat('AVG RUNNING WINDOW', `${(j.avg_running_ms || 0).toFixed(0)} ms`, '#222222');
        stat('BLOCKS / TXN (logged)', `${j.blocks_per_txn || 0} (${j.logged_blocks_per_txn || 0})`, '#222222');
        stat('HANDLES / TXN', `${j.handles_per_txn || 0}  ·  max ${(j.max_blocks_per_txn || 0).toLocaleString()} blk`, '#222222');

        // ---- Durability ladder (bottom) ----
        const lY = 316;
        ctx.fillStyle = 'rgba(110,110,106,0.72)';
        ctx.font = `11px ${FM}`;
        ctx.fillText('DURABILITY LADDER · what survives a power cut at each stage', pad, lY);
        const steps = [
            { t: 'write()', s: 'copied into page cache; syscall returns immediately', durable: false },
            { t: 'dirty page', s: 'in RAM only, not yet on disk', durable: false },
            { t: 'fsync / commit', s: 'jbd2 writes journal + barrier/FUA flush to platter', durable: true },
            { t: 'checkpoint', s: 'data at final location; journal space freed', durable: true }
        ];
        const sw = (W - pad * 2 - (steps.length - 1) * 40) / steps.length;
        const stepY = lY + 18;
        const stepH = 92;
        steps.forEach((st, i) => {
            const stx = pad + i * (sw + 40);
            const col = st.durable ? [17, 17, 17] : [196, 125, 26];
            ctx.fillStyle = `rgba(${col[0]},${col[1]},${col[2]},0.10)`;
            this._rr(ctx, stx, stepY, sw, stepH, 6);
            ctx.fill();
            ctx.strokeStyle = `rgba(${col[0]},${col[1]},${col[2]},0.7)`;
            ctx.lineWidth = 1.1;
            this._rr(ctx, stx, stepY, sw, stepH, 6);
            ctx.stroke();
            ctx.fillStyle = `rgb(${col[0]},${col[1]},${col[2]})`;
            ctx.font = `12px ${FM}`;
            ctx.fillText(st.t, stx + 12, stepY + 24);
            ctx.fillStyle = st.durable ? 'rgba(17,17,17,0.9)' : 'rgba(176,58,34,0.9)';
            ctx.font = `8px ${FM}`;
            ctx.fillText(st.durable ? '✓ DURABLE' : '✗ VOLATILE', stx + 12, stepY + 40);
            ctx.fillStyle = 'rgba(74,74,70,0.85)';
            ctx.font = `8.5px ${FM}`;
            this._wrapText(ctx, st.s, stx + 12, stepY + 58, sw - 20, 12);
            // arrow + flowing marker to next
            if (i < steps.length - 1) {
                const ax0 = stx + sw;
                const ax1 = stx + sw + 40;
                const ay = stepY + stepH / 2;
                ctx.strokeStyle = 'rgba(110,110,106,0.5)';
                ctx.lineWidth = 1.2;
                ctx.beginPath();
                ctx.moveTo(ax0 + 3, ay);
                ctx.lineTo(ax1 - 6, ay);
                ctx.stroke();
                ctx.beginPath();
                ctx.moveTo(ax1 - 6, ay - 4);
                ctx.lineTo(ax1 - 1, ay);
                ctx.lineTo(ax1 - 6, ay + 4);
                ctx.stroke();
            }
        });
        // durability boundary marker between step 2 and 3
        const boundaryX = pad + 2 * (sw + 40) - 20;
        ctx.strokeStyle = 'rgba(17,17,17,0.5)';
        ctx.setLineDash([4, 4]);
        ctx.beginPath();
        ctx.moveTo(boundaryX, stepY - 4);
        ctx.lineTo(boundaryX, stepY + stepH + 16);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = 'rgba(17,17,17,0.85)';
        ctx.font = `8px ${FM}`;
        ctx.textAlign = 'center';
        ctx.fillText('crash-safe boundary', boundaryX, stepY + stepH + 14);
        ctx.textAlign = 'left';

        // ---- Explainer ----
        const ex = [
            `In data=${d.mode} mode, jbd2 batches many operations into one transaction, then commits it atomically to the journal with a barrier/FUA`,
            'flush before touching the real filesystem. If power is lost mid-write, on reboot the journal is replayed: committed transactions are',
            'redone, incomplete ones discarded — so metadata (and in data=journal, file data too) never ends up half-written. fsync() forces the',
            "current transaction to commit now, which is why it's the durability guarantee databases rely on."
        ];
        ctx.fillStyle = 'rgba(74,74,70,0.9)';
        ctx.font = `9.5px ${FM}`;
        let ey = H - 62;
        ex.forEach((line) => { ctx.fillText(line, pad, ey); ey += 14; });
    }

    _wrapText(ctx, text, x, y, maxW, lh) {
        const words = String(text).split(' ');
        let line = '';
        let yy = y;
        words.forEach((wd) => {
            const test = line ? line + ' ' + wd : wd;
            if (ctx.measureText(test).width > maxW && line) {
                ctx.fillText(line, x, yy);
                line = wd;
                yy += lh;
            } else {
                line = test;
            }
        });
        if (line) ctx.fillText(line, x, yy);
    }

    drawFxExt4(ctx, W, H) {
        const FM = '"Share Tech Mono", monospace';
        const pad = 26;
        const now = Date.now();
        const d = this.ext4Data;
        ctx.textAlign = 'left';
        ctx.fillStyle = '#222222';
        ctx.font = `18px ${FM}`;
        ctx.fillText('ext4 · FILE ANATOMY', pad, 32);

        if (!d) {
            ctx.fillStyle = 'rgba(110,110,106,0.75)';
            ctx.font = `12px ${FM}`;
            ctx.fillText('resolving inode…', pad, 64);
            return;
        }
        if (!d.available) {
            ctx.fillStyle = 'rgba(192,69,44,0.9)';
            ctx.font = `12px ${FM}`;
            ctx.fillText(`unavailable: ${d.reason || 'unknown'}`, pad, 64);
            return;
        }

        ctx.fillStyle = 'rgba(110,110,106,0.72)';
        ctx.font = `10px ${FM}`;
        ctx.fillText(`${d.path}   ·   ${d.fstype}`, pad, 50);

        // ---- INODE card (left) ----
        const cardX = pad;
        const cardY = 72;
        const cardW = 262;
        const cardH = H - 72 - 168;
        ctx.fillStyle = 'rgba(250,250,245,0.92)';
        this._rr(ctx, cardX, cardY, cardW, cardH, 8);
        ctx.fill();
        ctx.strokeStyle = 'rgba(74,74,70,0.55)';
        ctx.lineWidth = 1.2;
        this._rr(ctx, cardX, cardY, cardW, cardH, 8);
        ctx.stroke();
        ctx.fillStyle = '#222222';
        ctx.font = `13px ${FM}`;
        ctx.fillText(`INODE #${d.inode}`, cardX + 14, cardY + 24);
        ctx.fillStyle = 'rgba(110,110,106,0.6)';
        ctx.font = `8px ${FM}`;
        ctx.fillText('the on-disk metadata object', cardX + 14, cardY + 38);
        const irow = (label, value, yy, col) => {
            ctx.fillStyle = 'rgba(136,136,130,0.9)';
            ctx.font = `8.5px ${FM}`;
            ctx.fillText(label, cardX + 14, yy);
            ctx.fillStyle = col || '#222222';
            ctx.font = `11px ${FM}`;
            ctx.fillText(value, cardX + 120, yy);
        };
        let iy = cardY + 62;
        const step = Math.max(20, Math.min(26, (cardH - 70) / 9));
        irow('mode', `${d.mode_str}`, iy, '#222222'); iy += step;
        irow('perm', `${d.mode_octal}`, iy); iy += step;
        irow('owner', `${d.uid}:${d.gid}`, iy); iy += step;
        irow('links', `${d.nlink}`, iy); iy += step;
        irow('size', `${d.size_kb} KB`, iy, '#222222'); iy += step;
        irow('512-blocks', `${d.blocks_512}`, iy); iy += step;
        irow('fs blocks', `${d.fs_blocks} × ${d.block_size}B`, iy, '#c47d1a'); iy += step;
        irow('mtime', `${(d.mtime || '').replace('T', ' ')}`, iy); iy += step;
        irow('ctime', `${(d.ctime || '').replace('T', ' ')}`, iy);

        // ---- EXTENT TREE (center/right) ----
        const exX = cardX + cardW + 40;
        const exW = W - pad - exX;
        const exY = cardY;
        ctx.fillStyle = '#c47d1a';
        ctx.font = `13px ${FM}`;
        ctx.fillText(`EXTENT TREE · ${d.extent_count} extent${d.extent_count === 1 ? '' : 's'}${d.fragmented ? ' (fragmented)' : ' (contiguous)'}`, exX, exY + 16);
        ctx.fillStyle = 'rgba(110,110,106,0.6)';
        ctx.font = `8.5px ${FM}`;
        ctx.fillText('inode → extent header → [ logical block range ] maps to [ physical block range ]', exX, exY + 30);

        const extents = Array.isArray(d.extents) ? d.extents : [];
        // Animated connector from inode card to the extent list.
        const linkY = exY + 52;
        ctx.strokeStyle = 'rgba(74,74,70,0.5)';
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(cardX + cardW, cardY + 40);
        ctx.bezierCurveTo(cardX + cardW + 20, cardY + 40, exX - 20, linkY, exX, linkY);
        ctx.stroke();

        if (!extents.length) {
            ctx.fillStyle = 'rgba(196,125,26,0.85)';
            ctx.font = `10px ${FM}`;
            ctx.fillText(d.filefrag_available ? 'no extents reported' : 'filefrag not available on host — extent map hidden', exX, linkY + 26);
        }

        const rowH = 30;
        const maxRows = Math.max(1, Math.floor((H - 172 - linkY) / rowH));
        const shown = extents.slice(0, maxRows);
        const extentRowY = [];
        shown.forEach((e, i) => {
            const ry = linkY + 14 + i * rowH;
            extentRowY.push({ y: ry + rowH / 2, e });
            const hot = ((now * 0.001) % shown.length | 0) === i;
            ctx.fillStyle = hot ? 'rgba(243,227,196,0.95)' : 'rgba(250,250,245,0.9)';
            this._rr(ctx, exX, ry, exW, rowH - 6, 5);
            ctx.fill();
            ctx.strokeStyle = hot ? 'rgba(196,125,26,0.9)' : 'rgba(163,163,157,0.4)';
            ctx.lineWidth = hot ? 1.4 : 0.8;
            this._rr(ctx, exX, ry, exW, rowH - 6, 5);
            ctx.stroke();
            ctx.fillStyle = 'rgba(136,136,130,0.9)';
            ctx.font = `8px ${FM}`;
            ctx.fillText(`#${i}`, exX + 8, ry + 15);
            ctx.fillStyle = '#222222';
            ctx.font = `10px ${FM}`;
            ctx.fillText(`logical ${e.logical}‥${e.logical + e.length - 1}`, exX + 34, ry + 16);
            ctx.fillStyle = 'rgba(110,110,106,0.7)';
            ctx.fillText('→', exX + exW * 0.44, ry + 16);
            ctx.fillStyle = '#c47d1a';
            ctx.fillText(`physical ${e.physical}‥${e.physical + e.length - 1}`, exX + exW * 0.49, ry + 16);
            ctx.fillStyle = 'rgba(110,110,106,0.75)';
            ctx.font = `8.5px ${FM}`;
            ctx.textAlign = 'right';
            ctx.fillText(`${e.length} blk${e.flags ? ' · ' + e.flags : ''}`, exX + exW - 10, ry + 15);
            ctx.textAlign = 'left';
        });
        if (extents.length > maxRows) {
            ctx.fillStyle = 'rgba(110,110,106,0.6)';
            ctx.font = `8.5px ${FM}`;
            ctx.fillText(`+ ${extents.length - maxRows} more extents`, exX, linkY + 14 + maxRows * rowH + 4);
        }

        // ---- DEVICE TRACK (bottom) ----
        const devTotal = Number(d.device_total_blocks || 0);
        const tX = pad;
        const tW = W - pad * 2;
        const tY = H - 150;
        const tH = 30;
        ctx.fillStyle = 'rgba(110,110,106,0.72)';
        ctx.font = `10px ${FM}`;
        ctx.fillText(`BLOCK DEVICE  ·  ${devTotal.toLocaleString()} blocks × ${d.block_size}B`, tX, tY - 8);
        ctx.fillStyle = 'rgba(250,250,245,0.95)';
        this._rr(ctx, tX, tY, tW, tH, 5);
        ctx.fill();
        ctx.strokeStyle = 'rgba(163,163,157,0.4)';
        ctx.lineWidth = 0.8;
        this._rr(ctx, tX, tY, tW, tH, 5);
        ctx.stroke();
        if (devTotal > 0) {
            extents.forEach((e, i) => {
                const startFrac = e.physical / devTotal;
                const wFrac = Math.max(0.003, e.length / devTotal);
                const sxp = tX + tW * startFrac;
                const swp = Math.max(4, tW * wFrac);
                ctx.fillStyle = 'rgba(196,125,26,0.95)';
                this._rr(ctx, sxp, tY + 3, swp, tH - 6, 2);
                ctx.fill();
                // connector from extent row to its device position
                const rowInfo = extentRowY[i];
                if (rowInfo) {
                    ctx.strokeStyle = 'rgba(196,125,26,0.28)';
                    ctx.lineWidth = 0.8;
                    ctx.beginPath();
                    ctx.moveTo(exX + 20, rowInfo.y);
                    ctx.bezierCurveTo(sxp, rowInfo.y + 30, sxp, tY - 20, sxp + swp / 2, tY);
                    ctx.stroke();
                }
            });
            // position callout
            const span = d.device_span || {};
            ctx.fillStyle = 'rgba(110,110,106,0.7)';
            ctx.font = `8px ${FM}`;
            ctx.fillText('0', tX, tY + tH + 12);
            ctx.textAlign = 'right';
            ctx.fillText(`${devTotal.toLocaleString()}`, tX + tW, tY + tH + 12);
            ctx.textAlign = 'center';
            const cxp = tX + tW * ((Number(span.min || 0)) / devTotal);
            ctx.fillStyle = 'rgba(196,125,26,0.9)';
            ctx.fillText(`file lives near block ${Number(span.min || 0).toLocaleString()}`, Math.min(tX + tW - 90, Math.max(tX + 90, cxp)), tY + tH + 12);
            ctx.textAlign = 'left';
        }

        // ---- Explainer ----
        const ex = [
            'ext4 stores each file as an inode (fixed metadata: permissions, owner, size, timestamps, block count) plus an extent tree that maps',
            'contiguous logical block ranges to physical ranges on the device. Extents replaced the old indirect block-pointer scheme, so a large',
            'contiguous file needs just one extent — fewer seeks, less metadata. Many extents = fragmentation. Bytes live in data blocks; the name',
            'lives in the parent directory, which is just another file whose data maps filenames → inode numbers.'
        ];
        ctx.fillStyle = 'rgba(74,74,70,0.9)';
        ctx.font = `9.5px ${FM}`;
        let ey = H - 74;
        ex.forEach((line) => { ctx.fillText(line, pad, ey); ey += 15; });
    }

    drawFxWriteback(ctx, W, H) {
        const FM = '"Share Tech Mono", monospace';
        const wb = (this.telemetry && this.telemetry.writeback) || {};
        const sched = (this.telemetry && this.telemetry.io_scheduler) || null;
        const pad = 26;
        const now = Date.now();
        const pulse = 0.5 + 0.5 * Math.sin(now * 0.005);

        const dirty = Number(wb.dirty_mb || 0);
        const wbMb = Number(wb.writeback_mb || 0);
        const bgT = Number(wb.bg_thresh_mb || 0);
        const hardT = Number(wb.thresh_mb || 1);

        // Header.
        ctx.textAlign = 'left';
        ctx.fillStyle = '#222222';
        ctx.font = `18px ${FM}`;
        ctx.fillText('WRITEBACK · DIRTY PAGE THROTTLING', pad, 32);
        ctx.fillStyle = 'rgba(110,110,106,0.72)';
        ctx.font = `10px ${FM}`;
        ctx.fillText('balance_dirty_pages(): the kernel slows writers as dirty pages approach vm.dirty_ratio', pad, 50);

        // State pill (top-right).
        const state = wb.throttling
            ? { t: 'THROTTLING WRITERS', c: [192, 69, 44] }
            : (wb.bg_flushing ? { t: 'BACKGROUND FLUSHING', c: [196, 125, 26] } : { t: 'IDLE', c: [74, 74, 70] });
        ctx.font = `11px ${FM}`;
        const pw = ctx.measureText(state.t).width + 26;
        const px = W - pad - pw;
        const glow = state.t === 'IDLE' ? 0.5 : (0.4 + 0.35 * pulse);
        ctx.fillStyle = `rgba(${state.c[0]},${state.c[1]},${state.c[2]},${(0.14 + glow * 0.14).toFixed(3)})`;
        this._rr(ctx, px, 16, pw, 24, 12);
        ctx.fill();
        ctx.strokeStyle = `rgba(${state.c[0]},${state.c[1]},${state.c[2]},${glow.toFixed(3)})`;
        ctx.lineWidth = 1.2;
        this._rr(ctx, px, 16, pw, 24, 12);
        ctx.stroke();
        ctx.fillStyle = `rgb(${state.c[0]},${state.c[1]},${state.c[2]})`;
        ctx.fillText(state.t, px + 13, 32);

        // ---- Pressure bar: 0 → hard limit, with bg + throttle markers ----
        const barX = pad;
        const barY = 74;
        const barW = W - pad * 2;
        const barH = 30;
        ctx.fillStyle = 'rgba(217,217,209,0.9)';
        this._rr(ctx, barX, barY, barW, barH, 6);
        ctx.fill();
        // zone shading: idle (0..bg) / flush (bg..hard) / throttle (>hard is off-scale)
        const bgX = barX + barW * Math.min(1, bgT / hardT);
        ctx.fillStyle = 'rgba(196,125,26,0.10)';
        this._rr(ctx, bgX, barY, (barX + barW) - bgX, barH, 6);
        ctx.fill();
        // current fill
        const fillFrac = Math.max(0.004, Math.min(1, dirty / hardT));
        const fillCol = wb.throttling ? '232,96,104' : (wb.bg_flushing ? '230,193,90' : '118,220,255');
        ctx.fillStyle = `rgba(${fillCol},0.85)`;
        this._rr(ctx, barX, barY, barW * fillFrac, barH, 6);
        ctx.fill();
        // markers
        const marker = (mx, label, col) => {
            ctx.strokeStyle = col;
            ctx.lineWidth = 1.4;
            ctx.beginPath();
            ctx.moveTo(mx, barY - 4);
            ctx.lineTo(mx, barY + barH + 4);
            ctx.stroke();
            ctx.fillStyle = col;
            ctx.font = `8.5px ${FM}`;
            ctx.textAlign = 'center';
            ctx.fillText(label, mx, barY + barH + 15);
            ctx.textAlign = 'left';
        };
        marker(bgX, `bg flush ${bgT.toFixed(0)}MB`, 'rgba(196,125,26,0.9)');
        marker(barX + barW - 1, `throttle ${hardT.toFixed(0)}MB`, 'rgba(192,69,44,0.9)');
        ctx.fillStyle = '#222222';
        ctx.font = `10px ${FM}`;
        ctx.fillText(`dirty ${dirty.toFixed(1)} MB  (${Number(wb.pct_of_thresh || 0).toFixed(1)}% of limit)`, barX + 6, barY - 6);

        // ---- Rolling history curve ----
        const gX = pad;
        const gY = 138;
        const gW = W - pad * 2 - 244;
        const gH = H - gY - 96;
        ctx.strokeStyle = 'rgba(163,163,157,0.35)';
        ctx.lineWidth = 1;
        this._rr(ctx, gX, gY, gW, gH, 6);
        ctx.stroke();
        ctx.fillStyle = 'rgba(110,110,106,0.7)';
        ctx.font = `9px ${FM}`;
        ctx.fillText('DIRTY / WRITEBACK  (MB, live)', gX + 6, gY - 6);

        const hist = this.wbHistory || [];
        let maxV = 0.5;
        hist.forEach((s) => { maxV = Math.max(maxV, s.dirty, s.wb); });
        maxV *= 1.25;
        const n = hist.length;
        const plot = (getV, color, fill) => {
            if (n < 2) return;
            ctx.beginPath();
            hist.forEach((s, i) => {
                const xx = gX + gW * (i / (n - 1));
                const yy = gY + gH - gH * Math.min(1, getV(s) / maxV);
                if (i === 0) ctx.moveTo(xx, yy);
                else ctx.lineTo(xx, yy);
            });
            ctx.strokeStyle = color;
            ctx.lineWidth = 1.6;
            ctx.stroke();
            if (fill) {
                ctx.lineTo(gX + gW, gY + gH);
                ctx.lineTo(gX, gY + gH);
                ctx.closePath();
                ctx.fillStyle = fill;
                ctx.fill();
            }
        };
        plot((s) => s.dirty, 'rgba(74,74,70,0.95)', 'rgba(74,74,70,0.10)');
        plot((s) => s.wb, 'rgba(196,125,26,0.9)', null);
        // y-axis labels
        ctx.fillStyle = 'rgba(110,110,106,0.6)';
        ctx.font = `8px ${FM}`;
        ctx.fillText(`${maxV.toFixed(1)}`, gX + 4, gY + 10);
        ctx.fillText('0', gX + 4, gY + gH - 3);
        // legend
        ctx.fillStyle = 'rgba(74,74,70,0.95)';
        ctx.fillText('■ dirty', gX + gW - 96, gY + 10);
        ctx.fillStyle = 'rgba(196,125,26,0.9)';
        ctx.fillText('■ writeback', gX + gW - 96, gY + 22);

        // ---- Right stats column ----
        const sx = gX + gW + 22;
        const sw = W - pad - sx;
        let sy = gY + 4;
        const stat = (label, value, col) => {
            ctx.fillStyle = 'rgba(136,136,130,0.9)';
            ctx.font = `8px ${FM}`;
            ctx.fillText(label, sx, sy);
            ctx.fillStyle = col || '#222222';
            ctx.font = `14px ${FM}`;
            ctx.fillText(value, sx, sy + 16);
            sy += 34;
        };
        stat('DIRTY PAGES', `${dirty.toFixed(1)} MB`, '#222222');
        stat('IN WRITEBACK', `${wbMb.toFixed(1)} MB`, '#c47d1a');
        stat('% OF HARD LIMIT', `${Number(wb.pct_of_thresh || 0).toFixed(1)}%`, wb.throttling ? '#c0452c' : '#222222');
        stat('BG FLUSH THRESHOLD', `${bgT.toFixed(0)} MB`, '#c47d1a');
        stat('THROTTLE LIMIT', `${hardT.toFixed(0)} MB`, '#c0452c');
        stat('vm.dirty_ratio', `${wb.dirty_ratio || 0}% / bg ${wb.dirty_background_ratio || 0}%`, '#222222');
        stat('DIRTYABLE MEM', `${Number(wb.dirtyable_mb || 0).toFixed(0)} MB`, '#222222');
        if (sched) stat('I/O SCHEDULER', `${sched.scheduler} · ${sched.device}`, '#222222');

        // ---- Explainer ----
        const ex = [
            'The page cache absorbs writes instantly; dirty pages are flushed to disk later. Two thresholds govern this control loop:',
            'at vm.dirty_background_ratio the kernel wakes flusher threads (async, invisible); at vm.dirty_ratio it forces the writing',
            'process itself to block in balance_dirty_pages() until pages drain — a built-in feedback brake so RAM cannot fill with dirty data.',
            'Thresholds here are computed over dirtyable memory (≈ available + dirty), so they track the real kernel budget closely.'
        ];
        ctx.fillStyle = 'rgba(74,74,70,0.9)';
        ctx.font = `10px ${FM}`;
        let ey = H - 74;
        ex.forEach((line) => { ctx.fillText(line, pad, ey); ey += 16; });
    }

    animate() {
        if (!this.isActive) return;
        this.animationId = requestAnimationFrame(() => this.animate());
        this.drawScene();
    }

    activate() {
        if (!this.container) {
            const ok = this.init();
            if (ok === false) return;
        }
        this.isActive = true;
        this.container.style.display = 'block';
        this.container.style.visibility = 'visible';
        this.container.style.pointerEvents = 'auto';
        this.onResize();

        this.fetchTelemetry();
        if (this.telemetryInterval) clearInterval(this.telemetryInterval);
        this.telemetryInterval = setInterval(() => {
            if (this.isActive) this.fetchTelemetry();
        }, 1200);

        this.fetchStructure();
        if (this.structureInterval) clearInterval(this.structureInterval);
        this.structureInterval = setInterval(() => {
            if (this.isActive) this.fetchStructure();
        }, 5000);

        this.animate();
    }

    deactivate() {
        this.isActive = false;
        if (this.animationId) {
            cancelAnimationFrame(this.animationId);
            this.animationId = null;
        }
        if (this.telemetryInterval) {
            clearInterval(this.telemetryInterval);
            this.telemetryInterval = null;
        }
        if (this.structureInterval) {
            clearInterval(this.structureInterval);
            this.structureInterval = null;
        }
        this.prevFree.clear();
        this.cellFlash.clear();
        this.groupHistory.clear();
        this.groupView = null;
        this.changeLog = [];
        this.clearHover();
        this.closeFx();
        if (this.container) {
            this.container.style.display = 'none';
            this.container.style.visibility = 'hidden';
            this.container.style.pointerEvents = 'none';
        }
    }

    layoutFeatureRow() {
        if (!this.featureRow) return;
        // Right end of the write-path strip (canvas y 88..132).
        this.featureRow.style.left = 'auto';
        this.featureRow.style.right = '36px';
        this.featureRow.style.transform = 'none';
        this.featureRow.style.top = '98px';
    }

    onResize() {
        if (!this.canvas) return;
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        this.canvas.width = Math.floor(window.innerWidth * dpr);
        this.canvas.height = Math.floor(window.innerHeight * dpr);
        this.canvas.style.width = `${window.innerWidth}px`;
        this.canvas.style.height = `${window.innerHeight}px`;
        if (this.ctx) {
            this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        }
        this.hexCacheKey = '';
        this.layoutFeatureRow();
    }
}

window.FilesystemMapVisualization = FilesystemMapVisualization;
debugLog('🗂️ filesystem-map.js: FilesystemMapVisualization exported to window');
