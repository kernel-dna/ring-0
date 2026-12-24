// Processes Subsystem Visualization
// Version: 42 — TASK_STRUCT (default) and LIFE on the light page; WIREFRAME the canvas mode

debugLog('🧠 processes-belt.js v42: Script loading...');

class ProcessesSubsystemVisualization {
    constructor() {
        this.container = null;
        this.canvas = null;
        this.ctx = null;
        this.exitButton = null;
        this.isActive = false;
        this.animationId = null;
        this.telemetryInterval = null;
        this.telemetry = null;
        this.tick = 0;
        this.nodeLayout = new Map();
        this.layoutMode = 'task';
        this.metro = null;
        this.taskMap = null;
        this.cloneLab = null;
        this.modeButtons = new Map();
        this.edgeFilter = 'all';
        this.filterButtons = new Map();
        this.overlayNodes = [];
        this.hoveredNodePid = null;
        this.selectedNodePid = null;
        this.nodeHitAreas = [];
        this.filterPanel = null;
        this.mouseMoveHandler = null;
        this.clickHandler = null;
    }

    init(containerId = 'processes-belt-container') {
        this.container = document.createElement('div');
        this.container.id = containerId;
        this.container.style.cssText = `
            position: fixed;
            inset: 0;
            width: 100%;
            height: 100%;
            background: radial-gradient(circle at 50% 40%, #121821 0%, #0a0d12 70%);
            z-index: 9999;
            overflow: hidden;
        `;
        document.body.appendChild(this.container);

        this.canvas = document.createElement('canvas');
        this.canvas.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;';
        this.container.appendChild(this.canvas);
        this.ctx = this.canvas.getContext('2d');
        this.mouseMoveHandler = (event) => this.onMouseMove(event);
        this.clickHandler = (event) => this.onCanvasClick(event);
        this.canvas.addEventListener('mousemove', this.mouseMoveHandler);
        this.canvas.addEventListener('click', this.clickHandler);
        this.onResize();
        window.addEventListener('resize', () => this.onResize());
        if (typeof window.ProcessMetro === 'function') this.metro = new window.ProcessMetro(this.container);
        if (typeof window.TaskStructMap === 'function') {
            this.taskMap = new window.TaskStructMap(this.container, {
                openClone: window.CloneLab ? (pid, tid) => this.openClone(pid, tid) : null,
            });
        }
        if (typeof window.CloneLab === 'function') {
            this.cloneLab = new window.CloneLab(this.container, {
                taskTarget: () => (this.taskMap && this.taskMap.data ? { pid: this.taskMap.pid, tid: this.taskMap.tid } : null),
                openTask: this.taskMap ? (pid, tid) => this.openTask(pid, tid) : null,
            });
        }

        this.exitButton = document.createElement('button');
        this.exitButton.textContent = 'BACK TO MAIN';
        this.exitButton.style.cssText = `
            position:absolute;top:18px;right:18px;padding:8px 14px;z-index:10021;
            background: rgba(7, 10, 16, 0.92); border:1px solid rgba(178,190,212,0.45);
            color:#d5dce8; font-family:'Share Tech Mono', monospace; font-size:12px; cursor:pointer;
            box-shadow: 0 0 14px rgba(150,175,220,0.25);
        `;
        this.exitButton.onclick = () => window.location.assign('/');
        this.container.appendChild(this.exitButton);
        this.overlayNodes.push(this.exitButton);

        this.createEdgeFilterToggle();
        this.createModeToggle();
        return true;
    }

    createModeToggle() {
        const panel = document.createElement('div');
        panel.style.cssText = `
            position:absolute;top:18px;left:18px;display:flex;gap:8px;z-index:1001;
        `;
        const modes = [
            ...(this.taskMap ? [{ key: 'task', label: 'TASK_STRUCT' }] : []),
            ...(this.cloneLab ? [{ key: 'clone', label: 'CLONE()' }] : []),
            ...(this.metro ? [{ key: 'life', label: 'LIFE' }] : []),
            { key: 'wireframe', label: 'WIREFRAME PROC' }
        ];
        modes.forEach((m) => {
            const btn = document.createElement('button');
            btn.textContent = m.label;
            btn.style.cssText = `
                padding:8px 10px;background:rgba(8,12,18,0.86);
                border:1px solid rgba(150,164,188,0.35);color:#bcc8db;
                font-family:'Share Tech Mono', monospace;font-size:10px;cursor:pointer;
            `;
            btn.onclick = () => this.setLayoutMode(m.key);
            panel.appendChild(btn);
            this.modeButtons.set(m.key, btn);
            this.overlayNodes.push(btn);
        });
        this.container.appendChild(panel);
        this.overlayNodes.push(panel);
        this.setLayoutMode(this.layoutMode);
    }

    setLayoutMode(modeKey) {
        const light = Object.keys(this.lightLayers()).filter((k) => this.lightLayers()[k]);
        this.layoutMode = [...light, 'wireframe'].includes(modeKey) ? modeKey : (light[0] || 'wireframe');
        this.modeButtons.forEach((btn, key) => {
            const active = key === this.layoutMode;
            btn.style.background = active ? 'rgba(32, 52, 81, 0.92)' : 'rgba(8,12,18,0.86)';
            btn.style.borderColor = active ? 'rgba(124, 178, 255, 0.9)' : 'rgba(150,164,188,0.35)';
            btn.style.color = active ? '#d9ecff' : '#bcc8db';
            btn.style.boxShadow = 'none';
        });
        if (this.exitButton) {
            this.exitButton.style.background = 'rgba(7, 10, 16, 0.92)';
            this.exitButton.style.borderColor = 'rgba(178,190,212,0.45)';
            this.exitButton.style.color = '#d5dce8';
            this.exitButton.style.boxShadow = '0 0 14px rgba(150,175,220,0.25)';
        }
        if (this.filterPanel) this.filterPanel.style.display = this.layoutMode === 'wireframe' ? 'flex' : 'none';
        if (this.layoutMode === 'wireframe' && this.isActive && !this.telemetry) this.fetchTelemetry();
        this.applyLightMode();
    }

    // TASK_STRUCT (TaskStructMap), CLONE() (CloneLab) and LIFE (ProcessMetro) are drawn on the
    // light page; WIREFRAME keeps the canvas and its dark HUD.
    lightLayers() {
        return { task: this.taskMap, clone: this.cloneLab, life: this.metro };
    }

    openTask(pid, tid) {
        this.taskMap.open(pid, tid);
        this.setLayoutMode('task');
    }

    openClone(pid, tid) {
        this.cloneLab.open(pid, tid);
        this.setLayoutMode('clone');
    }

    isLightMode() {
        return !!this.lightLayers()[this.layoutMode];
    }

    applyLightMode() {
        const light = this.isLightMode();
        Object.entries(this.lightLayers()).forEach(([key, layer]) => {
            if (!layer) return;
            if (key === this.layoutMode) layer.show();
            else layer.hide();
        });
        if (this.canvas) this.canvas.style.display = light ? 'none' : 'block';
        if (!light) return;
        const pill = (btn, active) => {
            btn.style.background = active ? '#111111' : '#333333';
            btn.style.borderColor = active ? '#111111' : '#333333';
            btn.style.color = active ? '#ffffff' : '#c8ccd4';
            btn.style.boxShadow = 'none';
        };
        this.modeButtons.forEach((btn, key) => pill(btn, key === this.layoutMode));
        if (this.exitButton) pill(this.exitButton, false);
    }

    onCanvasClick(event) {
        if (!this.canvas) return;
        const rect = this.canvas.getBoundingClientRect();
        const x = event.clientX - rect.left;
        const y = event.clientY - rect.top;
        for (const hit of this.nodeHitAreas) {
            const dx = x - hit.x;
            const dy = y - hit.y;
            if (Math.hypot(dx, dy) <= hit.r + 3) {
                const pid = Number(hit.pid || 0);
                if (pid <= 0) return;
                this.selectedNodePid = this.selectedNodePid === pid ? null : pid;
                return;
            }
        }
    }

    createEdgeFilterToggle() {
        const panel = document.createElement('div');
        panel.style.cssText = `
            position:absolute;top:70px;right:34px;display:flex;flex-wrap:wrap;justify-content:flex-end;max-width:min(520px,60vw);gap:6px;z-index:1001;
        `;
        this.filterPanel = panel;
        const filters = [
            { key: 'all', label: 'ALL' },
            { key: 'syscalls', label: 'SYSCALLS' },
            { key: 'ipc', label: 'IPC' },
            { key: 'network', label: 'NETWORK' },
            { key: 'file_access', label: 'FILE' }
        ];
        filters.forEach((f) => {
            const btn = document.createElement('button');
            btn.textContent = f.label;
            btn.style.cssText = `
                padding:5px 8px;background:rgba(8,12,18,0.86);
                border:1px solid rgba(150,164,188,0.35);color:#bcc8db;
                font-family:'Share Tech Mono', monospace;font-size:9px;cursor:pointer;
            `;
            btn.onclick = () => this.setEdgeFilter(f.key);
            panel.appendChild(btn);
            this.filterButtons.set(f.key, btn);
            this.overlayNodes.push(btn);
        });
        this.container.appendChild(panel);
        this.overlayNodes.push(panel);
        this.setEdgeFilter(this.edgeFilter);
    }

    setEdgeFilter(filterKey) {
        const valid = new Set(['all', 'syscalls', 'ipc', 'network', 'file_access']);
        this.edgeFilter = valid.has(filterKey) ? filterKey : 'all';
        this.filterButtons.forEach((btn, key) => {
            const active = key === this.edgeFilter;
            btn.style.background = active ? 'rgba(32, 52, 81, 0.92)' : 'rgba(8,12,18,0.86)';
            btn.style.borderColor = active ? 'rgba(124,178,255,0.9)' : 'rgba(150,164,188,0.35)';
            btn.style.color = active ? '#d9ecff' : '#bcc8db';
        });
    }

    onMouseMove(event) {
        if (!this.canvas) return;
        const rect = this.canvas.getBoundingClientRect();
        const x = event.clientX - rect.left;
        const y = event.clientY - rect.top;
        let hovered = null;
        for (const n of this.nodeHitAreas) {
            const dx = x - n.x;
            const dy = y - n.y;
            if (Math.sqrt(dx * dx + dy * dy) <= n.r + 3) {
                hovered = Number(n.pid || 0);
                break;
            }
        }
        this.hoveredNodePid = hovered;
        this.canvas.style.cursor = hovered ? 'pointer' : 'default';
    }

    fetchTelemetry() {
        return fetch('/api/processes-realtime', { cache: 'no-store' })
            .then((res) => res.json())
            .then((data) => {
                if (!data || data.error) throw new Error(data?.error || 'No data');
                this.telemetry = data;
            })
            .catch(() => {
                this.telemetry = {
                    neural_graph: { nodes: [], edges: [] },
                    meta: { mode: 'fallback', seccomp_filter_percent: 0 }
                };
            });
    }

    drawPanel(x, y, w, h, title, opts = {}) {
        const alpha = typeof opts.alpha === 'number' ? opts.alpha : 0.88;
        const showTitle = opts.showTitle !== false;
        const r = Math.max(0, Math.min(8, w / 2, h / 2));
        this.ctx.beginPath();
        this.ctx.moveTo(x + r, y);
        this.ctx.lineTo(x + w - r, y);
        this.ctx.quadraticCurveTo(x + w, y, x + w, y + r);
        this.ctx.lineTo(x + w, y + h - r);
        this.ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
        this.ctx.lineTo(x + r, y + h);
        this.ctx.quadraticCurveTo(x, y + h, x, y + h - r);
        this.ctx.lineTo(x, y + r);
        this.ctx.quadraticCurveTo(x, y, x + r, y);
        this.ctx.closePath();
        this.ctx.fillStyle = `rgba(5, 9, 16, ${alpha})`;
        this.ctx.fill();
        this.ctx.strokeStyle = 'rgba(140, 168, 210, 0.38)';
        this.ctx.lineWidth = 1;
        this.ctx.stroke();
        if (showTitle && title) {
            this.ctx.fillStyle = '#e8f0fc';
            this.ctx.font = '12px "Share Tech Mono", monospace';
            this.ctx.fillText(title, x + 12, y + 20);
        }
    }

    drawKernelHeader() {
        const w = window.innerWidth;
        this.ctx.textAlign = 'center';
        this.ctx.fillStyle = 'rgba(232, 240, 252, 0.92)';
        this.ctx.font = '12px "Share Tech Mono", monospace';
        this.ctx.fillText('linux kernel · process management subsystem', w * 0.5, 26);
        this.ctx.fillStyle = 'rgba(155, 200, 232, 0.78)';
        this.ctx.font = '8px "Share Tech Mono", monospace';
        this.ctx.fillText('SCANNING NODE', w * 0.5, 16);
        this.ctx.textAlign = 'start';
    }

    quadraticControlForEdge(x1, y1, x2, y2, salt) {
        const mx = (x1 + x2) * 0.5;
        const my = (y1 + y2) * 0.5;
        const dx = x2 - x1;
        const dy = y2 - y1;
        const len = Math.max(1e-6, Math.hypot(dx, dy));
        const nx = -dy / len;
        const ny = dx / len;
        const u = this.stableUnit(salt);
        const sign = u >= 0.5 ? 1 : -1;
        const wobble = (u - 0.5) * 0.55;
        const mag = Math.min(130, len * 0.4) * (0.55 + Math.abs(u - 0.5) * 0.9);
        return {
            cx: mx + nx * mag * (sign + wobble),
            cy: my + ny * mag * (sign + wobble)
        };
    }

    quadBezierPoint(x0, y0, cx, cy, x1, y1, t) {
        const omt = 1 - t;
        return {
            x: omt * omt * x0 + 2 * omt * t * cx + t * t * x1,
            y: omt * omt * y0 + 2 * omt * t * cy + t * t * y1
        };
    }

    quadBezierTangent(x0, y0, cx, cy, x1, y1, t) {
        const omt = 1 - t;
        const tx = 2 * omt * (cx - x0) + 2 * t * (x1 - cx);
        const ty = 2 * omt * (cy - y0) + 2 * t * (y1 - cy);
        const l = Math.hypot(tx, ty) || 1;
        return { tx: tx / l, ty: ty / l };
    }

    drawCurvedStroke(x1, y1, x2, y2, color, width, salt, withArrow, controlOverride) {
        const { cx, cy } = controlOverride || this.quadraticControlForEdge(x1, y1, x2, y2, salt);
        this.ctx.beginPath();
        this.ctx.moveTo(x1, y1);
        this.ctx.quadraticCurveTo(cx, cy, x2, y2);
        this.ctx.strokeStyle = color;
        this.ctx.lineWidth = width;
        this.ctx.stroke();
        if (withArrow) {
            const tip = this.quadBezierPoint(x1, y1, cx, cy, x2, y2, 0.995);
            const tan = this.quadBezierTangent(x1, y1, cx, cy, x2, y2, 0.98);
            const ux = tan.tx;
            const uy = tan.ty;
            const back = 7;
            const ex = tip.x - ux * back;
            const ey = tip.y - uy * back;
            this.ctx.beginPath();
            this.ctx.moveTo(tip.x, tip.y);
            this.ctx.lineTo(ex - uy * 3 - ux * 4, ey + ux * 3 - uy * 4);
            this.ctx.lineTo(ex + uy * 3 - ux * 4, ey - ux * 3 - uy * 4);
            this.ctx.closePath();
            this.ctx.fillStyle = color;
            this.ctx.fill();
        }
    }

    edgeColor(type) {
        if (type === 'syscalls') return 'rgba(136,201,255,0.4)';
        if (type === 'ipc') return 'rgba(126,242,210,0.38)';
        if (type === 'network') return 'rgba(181,240,255,0.42)';
        if (type === 'file_access') return 'rgba(255,184,168,0.4)';
        return 'rgba(170,214,244,0.34)';
    }

    stableUnit(n) {
        const u = ((Number(n) * 1103515245 + 12345) >>> 0) % 10001;
        return u / 10000;
    }

    drawNeuralGraph(x, y, w, h) {
        this.drawPanel(x, y, w, 36, 'process graph · syscalls / ipc / net / vfs', { alpha: 0.9 });
        const innerY = y + 42;
        const innerH = h - 50;
        const graph = this.telemetry?.neural_graph || {};
        const nodes = Array.isArray(graph.nodes) ? graph.nodes.slice(0, 24) : [];
        const rawEdges = Array.isArray(graph.edges) ? graph.edges.slice(0, 180) : [];
        const edges = rawEdges.filter((e) => this.edgeFilter === 'all' || String(e.type || '') === this.edgeFilter);
        if (!nodes.length) {
            this.ctx.fillStyle = 'rgba(196,207,224,0.72)';
            this.ctx.font = '12px "Share Tech Mono", monospace';
            this.ctx.fillText('NO PROCESS GRAPH DATA', x + 20, innerY + 28);
            return;
        }
        this.drawWireframeProcGraph(nodes, edges, x, innerY, w, innerH);
    }

    projectWireframePoint(px, py, pz, originX, originY, scale) {
        return {
            x: originX + (px - py) * scale,
            y: originY + (px + py) * scale * 0.44 - pz * scale
        };
    }

    drawWireframeCube(cx, cy, cz, size, originX, originY, scale, color, alpha, lineWidth) {
        const h = size * 0.5;
        const vertices = [
            [-h, -h, -h], [h, -h, -h], [h, h, -h], [-h, h, -h],
            [-h, -h, h], [h, -h, h], [h, h, h], [-h, h, h]
        ].map(([vx, vy, vz]) => this.projectWireframePoint(cx + vx, cy + vy, cz + vz, originX, originY, scale));
        const edges = [
            [0, 1], [1, 2], [2, 3], [3, 0],
            [4, 5], [5, 6], [6, 7], [7, 4],
            [0, 4], [1, 5], [2, 6], [3, 7]
        ];
        this.ctx.globalAlpha = alpha;
        this.ctx.strokeStyle = color;
        this.ctx.lineWidth = lineWidth;
        edges.forEach(([a, b]) => {
            this.ctx.beginPath();
            this.ctx.moveTo(vertices[a].x, vertices[a].y);
            this.ctx.lineTo(vertices[b].x, vertices[b].y);
            this.ctx.stroke();
        });
        this.ctx.globalAlpha = 1;
        return vertices.reduce(
            (box, point) => ({
                minX: Math.min(box.minX, point.x),
                minY: Math.min(box.minY, point.y),
                maxX: Math.max(box.maxX, point.x),
                maxY: Math.max(box.maxY, point.y)
            }),
            { minX: Infinity, minY: Infinity, maxX: -Infinity, maxY: -Infinity }
        );
    }

    drawProcfsCoveragePanel(x, y, w, h) {
        const procfs = this.telemetry?.procfs_map || {};
        const sources = Array.isArray(procfs.sources) ? procfs.sources : [];
        this.drawPanel(x, y, w, h, '', { alpha: 0.66, showTitle: false });
        this.ctx.fillStyle = 'rgba(210, 230, 245, 0.94)';
        this.ctx.font = '9px "Share Tech Mono", monospace';
        this.ctx.fillText('PROCFS COVERAGE', x + 12, y + 18);
        this.ctx.fillStyle = 'rgba(140, 170, 196, 0.86)';
        this.ctx.font = '8px "Share Tech Mono", monospace';
        this.ctx.fillText(`/proc dirs ${Number(procfs.pid_dirs || 0)} · sampled ${Number(procfs.sampled_pids || 0)}`, x + 12, y + 34);

        const groupColor = (group) => {
            if (group === 'process') return 'rgba(170, 212, 245, 0.82)';
            if (group === 'network') return 'rgba(126, 232, 255, 0.82)';
            if (group === 'memory') return 'rgba(126, 242, 210, 0.82)';
            if (group === 'security') return 'rgba(255, 210, 128, 0.82)';
            return 'rgba(180, 190, 210, 0.72)';
        };
        sources.slice(0, 8).forEach((src, idx) => {
            const yy = y + 52 + idx * 15;
            const active = src.active !== false;
            this.ctx.strokeStyle = active ? groupColor(String(src.group || '')) : 'rgba(90, 105, 122, 0.36)';
            this.ctx.strokeRect(x + 12.5, yy - 8.5, 8, 8);
            this.ctx.fillStyle = active ? groupColor(String(src.group || '')) : 'rgba(90, 105, 122, 0.36)';
            this.ctx.fillRect(x + 15, yy - 6, 3, 3);
            this.ctx.fillStyle = active ? 'rgba(190, 216, 238, 0.86)' : 'rgba(120, 140, 158, 0.62)';
            this.ctx.fillText(`${String(src.path || '').replace('/proc/', '')}`.slice(0, 26), x + 28, yy);
            this.ctx.fillStyle = 'rgba(132, 158, 184, 0.78)';
            this.ctx.fillText(String(src.samples || 0), x + w - 32, yy);
        });
        this.ctx.fillStyle = 'rgba(120, 150, 176, 0.68)';
        this.ctx.font = '7px "Share Tech Mono", monospace';
        this.ctx.fillText('sampled atlas · not recursive full procfs mirror', x + 12, y + h - 10);
    }

    drawWireframeProcGraph(nodes, edges, x, y, w, h) {
        this.nodeHitAreas = [];
        const originX = x + w * 0.5;
        const originY = y + h * 0.43;
        const scale = Math.max(20, Math.min(34, w / 42));
        const visibleNodes = nodes.slice(0, 24);
        const cols = 7;
        const pos = new Map();
        const ghostCubes = [];
        const bg = this.ctx.createRadialGradient(x + w * 0.5, y + h * 0.42, 0, x + w * 0.5, y + h * 0.42, Math.max(w, h) * 0.66);
        bg.addColorStop(0, 'rgba(20, 28, 38, 0.96)');
        bg.addColorStop(0.6, 'rgba(7, 12, 18, 0.96)');
        bg.addColorStop(1, 'rgba(2, 5, 10, 0.98)');
        this.ctx.fillStyle = bg;
        this.ctx.fillRect(x + 2, y, w - 4, h);
        this.ctx.strokeStyle = 'rgba(120, 165, 205, 0.18)';
        this.ctx.strokeRect(x + 2.5, y + 0.5, w - 5, h - 1);
        this.drawPanel(x + 12, y + 12, Math.min(370, w * 0.34), 76, '', { alpha: 0.72, showTitle: false });
        this.ctx.fillStyle = 'rgba(230, 240, 252, 0.92)';
        this.ctx.font = '12px "Share Tech Mono", monospace';
        this.ctx.fillText('WIREFRAME PROC ARCHITECTURE', x + 26, y + 34);
        this.ctx.fillStyle = 'rgba(154, 190, 220, 0.86)';
        this.ctx.font = '9px "Share Tech Mono", monospace';
        this.ctx.fillText('processes as transparent cubes · links: syscalls / ipc / net / vfs', x + 26, y + 52);
        this.ctx.fillText(`nodes ${visibleNodes.length} · edges ${edges.length} · hover/click cube to pin`, x + 26, y + 68);

        // Isometric construction guide lines.
        this.ctx.globalAlpha = 0.28;
        this.ctx.strokeStyle = 'rgba(118, 184, 224, 0.16)';
        this.ctx.lineWidth = 1;
        for (let i = -10; i <= 10; i += 1) {
            const a = this.projectWireframePoint(i, -6, -0.4, originX, originY, scale);
            const b = this.projectWireframePoint(i, 10, -0.4, originX, originY, scale);
            const c = this.projectWireframePoint(-6, i, -0.4, originX, originY, scale);
            const d = this.projectWireframePoint(10, i, -0.4, originX, originY, scale);
            this.ctx.beginPath();
            this.ctx.moveTo(a.x, a.y);
            this.ctx.lineTo(b.x, b.y);
            this.ctx.moveTo(c.x, c.y);
            this.ctx.lineTo(d.x, d.y);
            this.ctx.stroke();
        }
        this.ctx.globalAlpha = 1;

        const procfsSources = Array.isArray(this.telemetry?.procfs_map?.sources) ? this.telemetry.procfs_map.sources : [];
        procfsSources.slice(0, 10).forEach((src, idx) => {
            const group = String(src.group || 'procfs');
            const layer = group === 'process' ? -0.65 : (group === 'network' ? 0.25 : (group === 'memory' ? 0.9 : 1.45));
            const gx = -4.6 + (idx % 5) * 1.18 + (idx % 2) * 0.28;
            const gy = 3.1 + Math.floor(idx / 5) * 1.12;
            const gz = 0.15 + layer + Math.min(1.2, Number(src.samples || 0) / 12);
            ghostCubes.push({
                x: gx,
                y: gy,
                z: gz,
                size: 0.42 + Math.min(0.38, Number(src.samples || 0) / 50),
                group,
                label: String(src.path || '').replace('/proc/', ''),
            });
        });
        ghostCubes.forEach((cube, idx) => {
            const color = cube.group === 'network' ? 'rgba(126, 232, 255, 0.34)'
                : (cube.group === 'memory' ? 'rgba(126, 242, 210, 0.32)'
                    : (cube.group === 'security' ? 'rgba(255, 210, 128, 0.32)' : 'rgba(170, 212, 245, 0.28)'));
            this.drawWireframeCube(cube.x, cube.y, cube.z, cube.size, originX, originY, scale, color, 0.34, 0.75);
            if (idx < 4) {
                const p = this.projectWireframePoint(cube.x, cube.y, cube.z + cube.size * 0.5, originX, originY, scale);
                this.ctx.fillStyle = 'rgba(132, 158, 184, 0.58)';
                this.ctx.font = '7px "Share Tech Mono", monospace';
                this.ctx.fillText(cube.label.slice(0, 18), p.x + 5, p.y - 3);
            }
        });
        [
            { x: -5.2, y: -3.8, z: 0.2, size: 1.9 },
            { x: 4.8, y: -2.9, z: 0.6, size: 2.2 },
            { x: 5.6, y: 4.1, z: 0.1, size: 1.8 },
            { x: -3.8, y: 5.2, z: 0.4, size: 1.5 },
        ].forEach((cube) => {
            this.drawWireframeCube(cube.x, cube.y, cube.z, cube.size, originX, originY, scale, 'rgba(135, 170, 200, 0.16)', 0.22, 0.7);
        });

        visibleNodes.forEach((node, idx) => {
            const pid = Number(node.pid || 0);
            const col = idx % cols;
            const row = Math.floor(idx / cols);
            const pressure = Math.max(0, Math.min(100, Number(node.syscall_pressure || 0)));
            const fd = Number(node.fd_count || 0);
            const conns = Number(node.connections || 0);
            const px = (col - (cols - 1) / 2) * 1.32 + (row % 2) * 0.46;
            const py = row * 1.16 - 2.35;
            const pz = 0.25 + Math.min(2.4, pressure / 44 + fd / 90 + conns / 7);
            const size = 0.62 + Math.min(0.7, pressure / 170 + fd / 190);
            const screen = this.projectWireframePoint(px, py, pz, originX, originY, scale);
            pos.set(pid, { x: px, y: py, z: pz, screenX: screen.x, screenY: screen.y, size, node, idx });
        });

        edges.slice(0, 120).forEach((edge, idx) => {
            const s = pos.get(Number(edge.source || 0));
            const t = pos.get(Number(edge.target || 0));
            if (!s || !t) return;
            const sp = this.projectWireframePoint(s.x, s.y, s.z, originX, originY, scale);
            const tp = this.projectWireframePoint(t.x, t.y, t.z, originX, originY, scale);
            const color = this.edgeColor(String(edge.type || ''));
            this.ctx.globalAlpha = 0.18 + Math.min(0.32, Number(edge.weight || 0) * 0.22);
            this.drawCurvedStroke(sp.x, sp.y, tp.x, tp.y, color, 0.6, idx * 13, false);
            this.ctx.globalAlpha = 1;
        });

        const sorted = Array.from(pos.values()).sort((a, b) => (a.x + a.y + a.z) - (b.x + b.y + b.z));
        sorted.forEach((item) => {
            const node = item.node;
            const pid = Number(node.pid || 0);
            const pressure = Math.max(0, Math.min(100, Number(node.syscall_pressure || 0)));
            const active = pid === this.selectedNodePid || pid === this.hoveredNodePid;
            const color = pressure >= 70 ? 'rgba(255, 142, 128, 0.72)' : 'rgba(170, 212, 245, 0.5)';
            const accent = pressure >= 70 ? 'rgba(255, 120, 110, 0.88)' : (active ? 'rgba(255, 230, 148, 0.92)' : 'rgba(120, 190, 230, 0.42)');
            const box = this.drawWireframeCube(item.x, item.y, item.z, item.size, originX, originY, scale, color, active ? 0.96 : 0.58, active ? 1.6 : 0.95);
            if (active || pressure >= 70) {
                this.drawWireframeCube(item.x, item.y, item.z, item.size * 1.08, originX, originY, scale, accent, active ? 0.9 : 0.56, 1.15);
            }
            const cx = (box.minX + box.maxX) * 0.5;
            const cy = (box.minY + box.maxY) * 0.5;
            this.nodeHitAreas.push({ x: cx, y: cy, r: Math.max(16, (box.maxX - box.minX + box.maxY - box.minY) * 0.18), pid });
            if (active) {
                this.ctx.fillStyle = 'rgba(5, 10, 16, 0.84)';
                this.ctx.fillRect(box.maxX + 8, box.minY - 4, 174, 42);
                this.ctx.strokeStyle = 'rgba(150, 204, 240, 0.48)';
                this.ctx.strokeRect(box.maxX + 8.5, box.minY - 3.5, 173, 41);
                this.ctx.fillStyle = 'rgba(220, 236, 250, 0.94)';
                this.ctx.font = '9px "Share Tech Mono", monospace';
                this.ctx.fillText(`${String(node.name || 'proc').slice(0, 16)}:${pid}`, box.maxX + 16, box.minY + 11);
                this.ctx.fillText(`pressure ${pressure.toFixed(0)} · fd ${Number(node.fd_count || 0)} · net ${Number(node.connections || 0)}`, box.maxX + 16, box.minY + 27);
            }
        });

        this.drawPanel(x + w - 238, y + h - 116, 218, 78, '', { alpha: 0.66, showTitle: false });
        this.ctx.fillStyle = 'rgba(210, 230, 245, 0.9)';
        this.ctx.font = '9px "Share Tech Mono", monospace';
        this.ctx.fillText('WIRE LEGEND', x + w - 224, y + h - 96);
        [
            ['cube size', 'pressure + fd'],
            ['height', 'semantic activity'],
            ['links', 'syscalls/ipc/net/vfs']
        ].forEach((row, idx) => {
            this.ctx.fillStyle = 'rgba(140, 170, 196, 0.86)';
            this.ctx.fillText(`${row[0]}: ${row[1]}`, x + w - 224, y + h - 78 + idx * 15);
        });
        this.drawProcfsCoveragePanel(x + 18, y + h - 178, 268, 142);
    }

    drawTopStats(x, y, w, h) {
        this.drawPanel(x, y, w, h, 'runtime snapshot');
        const meta = this.telemetry?.meta || {};
        const graph = this.telemetry?.neural_graph || {};
        const n = Array.isArray(graph.nodes) ? graph.nodes.length : 0;
        const e = Array.isArray(graph.edges) ? graph.edges.length : 0;
        this.ctx.fillStyle = '#d8e5f7';
        this.ctx.font = '11px "Share Tech Mono", monospace';
        this.ctx.fillText(`tasks ${n}`, x + 16, y + 50);
        this.ctx.fillText(`relations ${e}`, x + 118, y + 50);
        this.ctx.fillText(`seccomp filter ${Number(meta.seccomp_filter_percent || 0).toFixed(1)}%`, x + 238, y + 50);
        this.ctx.fillStyle = '#a7b6cb';
        this.ctx.fillText('vertices: processes · edges: syscalls · ipc · sockets · vfs', x + 16, y + 72);
    }

    drawHudChrome(x, y, w, h) {
        const cx = x + w * 0.5;
        const cy = y + h * 0.5;
        this.ctx.strokeStyle = 'rgba(150, 222, 255, 0.2)';
        this.ctx.lineWidth = 1;
        this.ctx.strokeRect(x + 0.5, y + 0.5, w - 1, h - 1);

        // Side bracket arcs inspired by tactical HUD layouts.
        const arcR = Math.min(w, h) * 0.34;
        this.ctx.beginPath();
        this.ctx.arc(cx - w * 0.22, cy, arcR, -0.7, 0.7);
        this.ctx.arc(cx + w * 0.22, cy, arcR, Math.PI - 0.7, Math.PI + 0.7);
        this.ctx.strokeStyle = 'rgba(140, 220, 255, 0.24)';
        this.ctx.stroke();

        // Thin horizontal targeting bars.
        this.ctx.strokeStyle = 'rgba(150, 226, 255, 0.22)';
        this.ctx.beginPath();
        this.ctx.moveTo(x + 26, cy);
        this.ctx.lineTo(cx - 80, cy);
        this.ctx.moveTo(cx + 80, cy);
        this.ctx.lineTo(x + w - 26, cy);
        this.ctx.stroke();

        // Small center reticle.
        this.ctx.beginPath();
        this.ctx.arc(cx, cy, 18, 0, Math.PI * 2);
        this.ctx.strokeStyle = 'rgba(178, 236, 255, 0.42)';
        this.ctx.stroke();
        this.ctx.beginPath();
        this.ctx.arc(cx, cy, 7, 0, Math.PI * 2);
        this.ctx.strokeStyle = 'rgba(208, 247, 255, 0.9)';
        this.ctx.stroke();
    }

    drawScene() {
        if (!this.ctx || !this.canvas) return;
        const w = window.innerWidth;
        const h = window.innerHeight;
        this.ctx.clearRect(0, 0, w, h);
        this.tick += 1;

        const gap = 16;
        const top = 58;
        const statsH = 98;
        const graphY = top + statsH + gap;
        const graphH = Math.max(260, h - graphY - 36);

        const bg = this.ctx.createRadialGradient(w * 0.5, h * 0.38, 0, w * 0.5, h * 0.38, Math.max(w, h) * 0.78);
        bg.addColorStop(0, '#0e1722');
        bg.addColorStop(0.55, '#060b13');
        bg.addColorStop(1, '#02050b');
        this.ctx.fillStyle = bg;
        this.ctx.fillRect(0, 0, w, h);

        // Global subtle matrix grid.
        this.ctx.strokeStyle = 'rgba(120, 188, 235, 0.08)';
        this.ctx.lineWidth = 1;
        for (let gx = 0; gx < w; gx += 36) {
            this.ctx.beginPath();
            this.ctx.moveTo(gx + 0.5, 0);
            this.ctx.lineTo(gx + 0.5, h);
            this.ctx.stroke();
        }
        for (let gy = 0; gy < h; gy += 36) {
            this.ctx.beginPath();
            this.ctx.moveTo(0, gy + 0.5);
            this.ctx.lineTo(w, gy + 0.5);
            this.ctx.stroke();
        }

        this.drawHudChrome(gap, graphY, w - gap * 2, graphH);

        this.drawKernelHeader();
        this.drawTopStats(gap, top, w - gap * 2, statsH);
        this.drawNeuralGraph(gap, graphY, w - gap * 2, graphH);
    }

    animate() {
        if (!this.isActive) return;
        this.animationId = requestAnimationFrame(() => this.animate());
        if (!this.isLightMode()) this.drawScene();
    }

    activate() {
        this.isActive = true;
        if (this.layoutMode === 'wireframe') this.fetchTelemetry();
        this.telemetryInterval = setInterval(() => {
            if (this.isActive && this.layoutMode === 'wireframe') this.fetchTelemetry();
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
    }
}

window.ProcessesSubsystemVisualization = ProcessesSubsystemVisualization;
debugLog('🧠 processes-belt.js: ProcessesSubsystemVisualization exported to window');
