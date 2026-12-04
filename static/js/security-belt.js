// Security Subsystem Visualization (Stage 4: Kernel Security Core)
// Version: 22 — host hardening (patch, ssh, mounts, firewall) beside the kernel groups

debugLog('🛡️ security-belt.js v22: Script loading...');

const CAP_BIT_COUNT = 41;
// Same bits as dangerous_caps in kernel_ai/services/crypto/security_pipeline.py.
const DANGEROUS_CAP_BITS = {
    12: 'NET_ADMIN',
    16: 'SYS_MODULE',
    17: 'SYS_RAWIO',
    19: 'SYS_PTRACE',
    21: 'SYS_ADMIN',
    39: 'BPF'
};

const ATTACK_SURFACE_NORM = {
    'open-listen-ports': 60,
    'setuid-binaries': 80,
    'loaded-kernel-modules': 200,
    'ptrace-capable-processes': 12,
    'root-processes': 200,
    'suspicious-processes': 12
};
const ATTACK_SURFACE_TAG = {
    'open-listen-ports': 'PORTS',
    'setuid-binaries': 'SETUID',
    'loaded-kernel-modules': 'MODS',
    'ptrace-capable-processes': 'PTRACE',
    'root-processes': 'ROOT',
    'suspicious-processes': 'SUSP'
};
// Stage 8's threshold in deploy/ebpf/sensor_broker.py: a call this surprising is unusual for its unit.
const STAGE8_THRESHOLD_BITS = 6;
const STREAM_WINDOW_MS = 20000;
const STREAM_EVENTS_MAX = 4000;
const FINGERPRINT_REFRESH_MS = 5000;
// States of kernel_ai/services/kernel_hardening.py; "na" is drawn as an empty cell.
const HARDENING_COLOR = { bad: '#D0A060', weak: 'rgba(184, 160, 112, 0.62)', good: '#8a9a8a' };
const HARDENING_RANK = { bad: 0, weak: 1, good: 2, na: 3 };
const CONFINED_MODES = new Set(['enforce', 'complain', 'kill']);

class SecuritySubsystemVisualization {
    constructor() {
        this.container = null;
        this.canvas = null;
        this.ctx = null;
        this.isActive = false;
        this.animationId = null;
        this.telemetryInterval = null;
        this.exitButton = null;
        this.overlayNodes = [];
        this.resizeHandler = null;
        this.telemetry = null;
        this.tick = 0;
        this.verdictFilter = 'all';
        this.filterButtons = new Map();
        this.clearProcessButton = null;
        this.selectedProcessFilter = null;
        this.hoveredProcessPid = null;
        this.hoveredUnit = null;
        this.trustNodeHitAreas = [];
        this.capabilityRowHitAreas = [];
        this.ringHitAreas = [];
        this.spokeHitAreas = [];
        this.hoveredSpoke = null;
        this.hoveredSector = null;
        this.focusedRingKey = null;
        this.hoveredRingKey = null;
        this.ringFocusPinned = false;
        this.panelRects = {};
        this.panelSpotlight = null;
        this.canvasClickHandler = null;
        this.canvasMouseMoveHandler = null;
        this.canvasDoubleClickHandler = null;
        this.showSecurityCorePanel = false;
        this.corePanelToggleButton = null;
        this.ringDerivedVerdictFilter = null;
        this.focusStatusNode = null;
        this.unpinButton = null;
        this.trustGraphMode = 'topology';
        this.trustModeButton = null;
        this.trustPoolFrozenOrder = [];
        this.trustForensicsFreezeUntil = 0;
        this.trustForensicsFreezeWindowMs = 8000;
        this.selectedIncidentTrail = [];
        this.incidentTrailWindowMs = 22000;
        this.incidentTrailMaxPoints = 36;
        this.telemetryPollMs = 1300;
        this.pressureHistory = [];
        this.pressureHistoryMax = 120;
        this.streamEvents = [];
        this.streamSeq = 0;
        this.streamRateSamples = [];
        this.streamRate = 0;
        this.streamRoles = {};
        this.streamStatus = 'loading';
        this.hardeningHitAreas = [];
        this.hoveredHardening = null;
        this.fingerprint = null;
        this.fingerprintPending = false;
    }

    init(containerId = 'security-belt-container') {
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
                background: radial-gradient(circle at 50% 40%, #121821 0%, #0a0d12 70%);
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
        this.canvasDoubleClickHandler = (event) => this.onCanvasDoubleClick(event);
        this.canvas.addEventListener('click', this.canvasClickHandler);
        this.canvas.addEventListener('mousemove', this.canvasMouseMoveHandler);
        this.canvas.addEventListener('dblclick', this.canvasDoubleClickHandler);

        this.createOverlayUI();
        this.addExitButton();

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
            color: #d4dbe8;
            font-family: 'Share Tech Mono', monospace;
            font-size: 24px;
            letter-spacing: 1px;
            z-index: 1001;
            text-shadow: 0 0 8px rgba(180, 210, 255, 0.25);
        `;
        title.textContent = 'KERNEL SECURITY SUBSYSTEM';
        this.container.appendChild(title);
        this.overlayNodes.push(title);

        const legend = document.createElement('div');
        legend.style.cssText = `
            position: absolute;
            top: 54px;
            left: 50%;
            transform: translateX(-50%);
            color: #a7b6cb;
            font-family: 'Share Tech Mono', monospace;
            font-size: 11px;
            z-index: 1001;
        `;
        legend.textContent = 'security current_ · orbits hold the frame';
        this.container.appendChild(legend);
        this.overlayNodes.push(legend);

        const focusStatus = document.createElement('div');
        focusStatus.style.cssText = `
            position: absolute;
            top: 92px;
            left: 24px;
            color: rgba(170, 188, 214, 0.88);
            font-family: 'Share Tech Mono', monospace;
            font-size: 10px;
            letter-spacing: 0.3px;
            z-index: 1001;
        `;
        focusStatus.textContent = 'FOCUS: NONE';
        this.container.appendChild(focusStatus);
        this.overlayNodes.push(focusStatus);
        this.focusStatusNode = focusStatus;

        const unpinBtn = document.createElement('button');
        unpinBtn.textContent = 'UNPIN';
        unpinBtn.style.cssText = `
            position: absolute;
            top: 88px;
            left: 218px;
            padding: 3px 8px;
            background: rgba(8, 12, 18, 0.56);
            border: 1px solid rgba(150, 164, 188, 0.22);
            color: rgba(188, 200, 219, 0.55);
            font-family: 'Share Tech Mono', monospace;
            font-size: 9px;
            letter-spacing: 0.25px;
            cursor: not-allowed;
            z-index: 1001;
        `;
        unpinBtn.onclick = () => {
            if (!this.ringFocusPinned) return;
            this.ringFocusPinned = false;
            this.focusedRingKey = null;
            this.applyRingFocusVerdictFilter();
            this.updateFocusStatusUi();
        };
        this.container.appendChild(unpinBtn);
        this.overlayNodes.push(unpinBtn);
        this.unpinButton = unpinBtn;

        const filterPanel = document.createElement('div');
        filterPanel.style.cssText = `
            position: absolute;
            top: 72px;
            right: 22px;
            display: flex;
            gap: 6px;
            z-index: 1001;
        `;
        const filters = [
            { key: 'all', label: 'ALL' },
            { key: 'allow', label: 'ALLOW' },
            { key: 'audit', label: 'UNUSUAL' },
            { key: 'deny', label: 'DENIED' }
        ];
        filters.forEach((item) => {
            const btn = document.createElement('button');
            btn.textContent = item.label;
            btn.style.cssText = `
                padding: 4px 8px;
                background: rgba(8, 12, 18, 0.86);
                border: 1px solid rgba(150, 164, 188, 0.35);
                color: #bcc8db;
                font-family: 'Share Tech Mono', monospace;
                font-size: 9px;
                letter-spacing: 0.3px;
                cursor: pointer;
            `;
            btn.onclick = () => this.setVerdictFilter(item.key);
            filterPanel.appendChild(btn);
            this.filterButtons.set(item.key, btn);
            this.overlayNodes.push(btn);
        });
        this.container.appendChild(filterPanel);
        this.overlayNodes.push(filterPanel);

        const clearBtn = document.createElement('button');
        clearBtn.textContent = 'CLEAR PROCESS';
        clearBtn.style.cssText = `
            padding: 4px 8px;
            background: rgba(8, 12, 18, 0.56);
            border: 1px solid rgba(150, 164, 188, 0.22);
            color: rgba(188, 200, 219, 0.55);
            font-family: 'Share Tech Mono', monospace;
            font-size: 9px;
            letter-spacing: 0.3px;
            cursor: not-allowed;
        `;
        clearBtn.onclick = () => {
            if (!this.selectedProcessFilter) return;
            this.selectedProcessFilter = null;
            this.selectedIncidentTrail = [];
            this.updateClearProcessButtonState();
        };
        filterPanel.appendChild(clearBtn);
        this.clearProcessButton = clearBtn;
        this.overlayNodes.push(clearBtn);

        const coreToggleBtn = document.createElement('button');
        coreToggleBtn.textContent = 'CORE PANEL: OFF';
        coreToggleBtn.style.cssText = `
            padding: 4px 8px;
            background: rgba(8, 12, 18, 0.56);
            border: 1px solid rgba(150, 164, 188, 0.22);
            color: rgba(188, 200, 219, 0.8);
            font-family: 'Share Tech Mono', monospace;
            font-size: 9px;
            letter-spacing: 0.3px;
            cursor: pointer;
        `;
        coreToggleBtn.onclick = () => {
            this.showSecurityCorePanel = !this.showSecurityCorePanel;
            this.updateCorePanelToggleButtonState();
        };
        filterPanel.appendChild(coreToggleBtn);
        this.corePanelToggleButton = coreToggleBtn;
        this.overlayNodes.push(coreToggleBtn);

        const trustModeBtn = document.createElement('button');
        trustModeBtn.textContent = 'TRUST MODE: TOPOLOGY';
        trustModeBtn.style.cssText = `
            padding: 4px 8px;
            background: rgba(8, 12, 18, 0.56);
            border: 1px solid rgba(150, 164, 188, 0.22);
            color: rgba(188, 200, 219, 0.8);
            font-family: 'Share Tech Mono', monospace;
            font-size: 9px;
            letter-spacing: 0.3px;
            cursor: pointer;
        `;
        trustModeBtn.onclick = () => this.toggleTrustGraphMode();
        filterPanel.appendChild(trustModeBtn);
        this.trustModeButton = trustModeBtn;
        this.overlayNodes.push(trustModeBtn);

        this.setVerdictFilter(this.verdictFilter);
        this.updateClearProcessButtonState();
        this.updateCorePanelToggleButtonState();
        this.updateTrustGraphModeButtonState();
        this.updateFocusStatusUi();
    }

    updateCorePanelToggleButtonState() {
        if (!this.corePanelToggleButton) return;
        const on = this.showSecurityCorePanel;
        this.corePanelToggleButton.textContent = on ? 'CORE PANEL: ON' : 'CORE PANEL: OFF';
        this.corePanelToggleButton.style.background = on ? 'rgba(32, 52, 81, 0.92)' : 'rgba(8, 12, 18, 0.56)';
        this.corePanelToggleButton.style.borderColor = on ? 'rgba(124, 178, 255, 0.9)' : 'rgba(150, 164, 188, 0.22)';
        this.corePanelToggleButton.style.color = on ? '#d9ecff' : 'rgba(188, 200, 219, 0.8)';
    }

    toggleTrustGraphMode() {
        const order = ['topology', 'risk', 'forensics'];
        const currentIdx = order.indexOf(this.trustGraphMode);
        const nextIdx = currentIdx >= 0 ? ((currentIdx + 1) % order.length) : 0;
        this.trustGraphMode = order[nextIdx];
        this.updateTrustGraphModeButtonState();
    }

    updateTrustGraphModeButtonState() {
        if (!this.trustModeButton) return;
        const labels = {
            topology: 'TOPOLOGY',
            risk: 'RISK HEAT',
            forensics: 'FORENSICS'
        };
        const modeLabel = labels[this.trustGraphMode] || 'TOPOLOGY';
        const isRisk = this.trustGraphMode === 'risk';
        const isForensics = this.trustGraphMode === 'forensics';
        this.trustModeButton.textContent = `TRUST MODE: ${modeLabel}`;
        this.trustModeButton.style.background = isRisk
            ? 'rgba(70, 35, 32, 0.92)'
            : (isForensics ? 'rgba(28, 45, 64, 0.92)' : 'rgba(8, 12, 18, 0.56)');
        this.trustModeButton.style.borderColor = isRisk
            ? 'rgba(208, 160, 96, 0.7)'
            : (isForensics ? 'rgba(88, 182, 216, 0.7)' : 'rgba(150, 164, 188, 0.22)');
        this.trustModeButton.style.color = isRisk
            ? '#D0A060'
            : (isForensics ? '#58b6d8' : 'rgba(188, 200, 219, 0.8)');
    }

    findSelectedTrustRow(rows) {
        if (!this.selectedProcessFilter || !Array.isArray(rows) || !rows.length) return null;
        const selectedPid = Number(this.selectedProcessFilter.pid || 0);
        const selectedName = this.normalizeName(this.selectedProcessFilter.name || '');
        return rows.find((row) => {
            const rowPid = Number(row?.pid || 0);
            const rowName = this.normalizeName(row?.name || '');
            return rowPid === selectedPid || (selectedName && rowName === selectedName);
        }) || null;
    }

    updateSelectedIncidentTrail(rows) {
        if (!this.selectedProcessFilter) {
            this.selectedIncidentTrail = [];
            return;
        }
        const selectedRow = this.findSelectedTrustRow(rows);
        if (!selectedRow) return;
        const now = Date.now();
        const risk = Number(selectedRow.risk_score || 0);
        const trust = String(selectedRow.trust || 'trusted');
        const prev = this.selectedIncidentTrail[this.selectedIncidentTrail.length - 1];
        if (!prev || Math.abs(Number(prev.risk || 0) - risk) >= 0.5 || prev.trust !== trust || (now - Number(prev.ts || 0)) >= 1300) {
            this.selectedIncidentTrail.push({ ts: now, risk, trust });
        } else {
            prev.ts = now;
            prev.risk = risk;
            prev.trust = trust;
        }
        const cutoff = now - this.incidentTrailWindowMs;
        this.selectedIncidentTrail = this.selectedIncidentTrail
            .filter((item) => Number(item.ts || 0) >= cutoff)
            .slice(-this.incidentTrailMaxPoints);
    }

    drawIncidentTrail(x, y, w, h) {
        if (!this.selectedProcessFilter || this.selectedIncidentTrail.length < 2) return;
        const trail = this.selectedIncidentTrail;
        const now = Date.now();
        const chartX = x + 12;
        const chartY = y + h - 58;
        const chartW = Math.max(110, w - 24);
        const chartH = 46;

        this.ctx.fillStyle = 'rgba(9, 13, 19, 0.56)';
        this.ctx.fillRect(chartX, chartY, chartW, chartH);
        this.ctx.fillStyle = 'rgba(88, 182, 216, 0.82)';
        this.ctx.fillRect(chartX, chartY, 3, chartH);
        this.ctx.strokeStyle = 'rgba(107, 112, 118, 0.3)';
        this.ctx.lineWidth = 0.8;
        this.ctx.strokeRect(chartX + 0.5, chartY + 0.5, chartW - 1, chartH - 1);

        this.ctx.beginPath();
        trail.forEach((entry, idx) => {
            const age = Math.max(0, now - Number(entry.ts || now));
            const progress = 1 - Math.min(1, age / this.incidentTrailWindowMs);
            const px = chartX + 8 + progress * (chartW - 16);
            const py = chartY + chartH - 8 - (Math.max(0, Math.min(100, Number(entry.risk || 0))) / 100) * (chartH - 14);
            if (idx === 0) this.ctx.moveTo(px, py);
            else this.ctx.lineTo(px, py);
        });
        this.ctx.strokeStyle = '#58b6d8';
        this.ctx.lineWidth = 1.2;
        this.ctx.stroke();

        const latest = trail[trail.length - 1];
        const latestAge = Math.max(0, now - Number(latest.ts || now));
        const latestProgress = 1 - Math.min(1, latestAge / this.incidentTrailWindowMs);
        const latestX = chartX + 8 + latestProgress * (chartW - 16);
        const latestY = chartY + chartH - 8 - (Math.max(0, Math.min(100, Number(latest.risk || 0))) / 100) * (chartH - 14);
        this.ctx.beginPath();
        this.ctx.arc(latestX, latestY, 2.6, 0, Math.PI * 2);
        this.ctx.fillStyle = '#58b6d8';
        this.ctx.fill();

        this.ctx.fillStyle = '#8a9098';
        this.ctx.font = '8px "Share Tech Mono", monospace';
        this.ctx.fillText(
            `${this.selectedProcessFilter.name}:${this.selectedProcessFilter.pid} trail ${Math.min(this.incidentTrailWindowMs / 1000, (now - Number(trail[0].ts || now)) / 1000).toFixed(1)}s`,
            chartX + 8,
            chartY + 12
        );
        this.ctx.textAlign = 'right';
        this.ctx.fillText(`risk ${Number(latest.risk || 0).toFixed(1)} ${String(latest.trust || '').toUpperCase()}`, chartX + chartW - 8, chartY + 12);
        this.ctx.textAlign = 'left';
    }

    updateFocusStatusUi() {
        const ringTone = {
            policy: '#c8ccd4',
            sandbox: '#8a9a8a',
            threat: '#D0A060'
        };
        if (this.focusStatusNode) {
            if (!this.focusedRingKey) {
                this.focusStatusNode.textContent = 'FOCUS: NONE';
                this.focusStatusNode.style.color = 'rgba(170, 188, 214, 0.88)';
            } else {
                const ringLabel = String(this.focusedRingKey).toUpperCase();
                this.focusStatusNode.textContent = this.ringFocusPinned
                    ? `FOCUS: ${ringLabel} (PINNED)`
                    : `FOCUS: ${ringLabel}`;
                this.focusStatusNode.style.color = ringTone[this.focusedRingKey] || 'rgba(170, 188, 214, 0.88)';
            }
        }
        if (this.unpinButton) {
            const active = Boolean(this.ringFocusPinned && this.focusedRingKey);
            this.unpinButton.style.background = active ? 'rgba(32, 52, 81, 0.92)' : 'rgba(8, 12, 18, 0.56)';
            this.unpinButton.style.borderColor = active ? 'rgba(124, 178, 255, 0.9)' : 'rgba(150, 164, 188, 0.22)';
            this.unpinButton.style.color = active ? '#d9ecff' : 'rgba(188, 200, 219, 0.55)';
            this.unpinButton.style.cursor = active ? 'pointer' : 'not-allowed';
        }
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
            background: rgba(7, 10, 16, 0.92);
            border: 1px solid rgba(178, 190, 212, 0.45);
            color: #d5dce8;
            font-family: 'Share Tech Mono', monospace;
            font-size: 12px;
            cursor: pointer;
            z-index: 1001;
            box-shadow: 0 0 14px rgba(150, 175, 220, 0.25);
            transition: all 0.25s ease;
        `;
        btn.onmouseenter = () => {
            btn.style.background = 'rgba(19, 25, 37, 0.95)';
            btn.style.color = '#fff';
        };
        btn.onmouseleave = () => {
            btn.style.background = 'rgba(7, 10, 16, 0.92)';
            btn.style.color = '#d5dce8';
        };
        btn.onclick = () => {
            const path = String(window.location.pathname || '').replace(/\/+$/, '') || '/';
            if (path === '/security' || path === '/linux-security-subsystem') {
                window.history.replaceState({}, '', '/');
            }
            if (window.kernelContextMenu) {
                window.kernelContextMenu.deactivateViews();
            } else {
                this.deactivate();
            }
        };
        this.container.appendChild(btn);
        this.exitButton = btn;
    }

    setVerdictFilter(filterKey) {
        this.verdictFilter = ['all', 'allow', 'audit', 'deny'].includes(filterKey) ? filterKey : 'all';
        this.filterButtons.forEach((btn, key) => {
            const active = key === this.verdictFilter;
            btn.style.background = active ? 'rgba(32, 52, 81, 0.92)' : 'rgba(8, 12, 18, 0.86)';
            btn.style.borderColor = active ? 'rgba(124, 178, 255, 0.9)' : 'rgba(150, 164, 188, 0.35)';
            btn.style.color = active ? '#d9ecff' : '#bcc8db';
        });
    }

    updateClearProcessButtonState() {
        if (!this.clearProcessButton) return;
        const active = Boolean(this.selectedProcessFilter);
        this.clearProcessButton.style.background = active ? 'rgba(32, 52, 81, 0.92)' : 'rgba(8, 12, 18, 0.56)';
        this.clearProcessButton.style.borderColor = active ? 'rgba(124, 178, 255, 0.9)' : 'rgba(150, 164, 188, 0.22)';
        this.clearProcessButton.style.color = active ? '#d9ecff' : 'rgba(188, 200, 219, 0.55)';
        this.clearProcessButton.style.cursor = active ? 'pointer' : 'not-allowed';
    }

    fetchTelemetry() {
        return window.fetchJson('/api/security-realtime', { cache: 'no-store' }, {
            timeoutMs: 6000,
            suppressToast: true,
            context: 'security-realtime'
        })
            .then((data) => {
                if (!data || data.error) {
                    throw new Error(data?.error || 'No security data');
                }
                this.telemetry = data;
                const trustRows = Array.isArray(data?.trust_graph) ? data.trust_graph : [];
                this.updateSelectedIncidentTrail(trustRows);
                const scores = this.computeSecurityScores(data);
                this.pressureHistory.push({
                    ts: Date.now(),
                    threat: scores.threatPressure,
                    sandbox: scores.sandboxStrength,
                    policy: scores.policyScore
                });
                if (this.pressureHistory.length > this.pressureHistoryMax) {
                    this.pressureHistory.splice(0, this.pressureHistory.length - this.pressureHistoryMax);
                }
            })
            .catch(() => {
                this.telemetry = {
                    pipeline: { lanes: [] },
                    trust_graph: [],
                    attack_surface: [],
                    meta: { decisions_per_sec: 0, mode: 'fallback' }
                };
            });
    }

    fetchSecurityStream() {
        const url = `/api/kernel-events?stream=security&limit=200&since_seq=${this.streamSeq}`;
        return window.fetchJson(url, { cache: 'no-store' }, {
            timeoutMs: 6000,
            suppressToast: true,
            context: 'security-stream'
        })
            .then((data) => {
                if (!data || data.available === false) {
                    this.streamStatus = String(data?.reason || 'unavailable');
                    return;
                }
                const now = Date.now();
                const seq = Number(data.seq || 0);
                if (seq < this.streamSeq) {
                    // the broker restarted and counts from zero again
                    this.streamEvents = [];
                    this.streamRateSamples = [];
                    this.streamSeq = 0;
                }
                const fresh = (Array.isArray(data.events) ? data.events : [])
                    .filter((event) => Number(event?.seq || 0) > this.streamSeq);
                fresh.forEach((event) => this.streamEvents.push({ ...event, at: now }));
                this.streamSeq = seq;
                Object.assign(this.streamRoles, data.roles || {});
                this.streamStatus = null;

                const cutoff = now - STREAM_WINDOW_MS;
                const firstKept = this.streamEvents.findIndex((event) => event.at >= cutoff);
                this.streamEvents = firstKept < 0 ? [] : this.streamEvents.slice(firstKept).slice(-STREAM_EVENTS_MAX);

                this.streamRateSamples.push({ ts: now, seq });
                this.streamRateSamples = this.streamRateSamples.filter((s) => s.ts >= now - 10000);
                const first = this.streamRateSamples[0];
                const dt = (now - first.ts) / 1000;
                if (dt > 0.5) this.streamRate = Math.max(0, (seq - first.seq) / dt);
            })
            .catch(() => {
                this.streamStatus = 'unreachable';
            });
    }

    // Stage 8's fingerprint of the picked process (/api/process/<pid>/fingerprint).
    fetchFingerprint(force = false) {
        const pid = Number(this.selectedProcessFilter?.pid || 0);
        if (!pid) {
            this.fingerprint = null;
            return Promise.resolve();
        }
        const fresh = this.fingerprint && this.fingerprint.pid === pid
            && Date.now() - this.fingerprint.at < FINGERPRINT_REFRESH_MS;
        if (this.fingerprintPending || (fresh && !force)) return Promise.resolve();
        this.fingerprintPending = true;
        return window.fetchJson(`/api/process/${pid}/fingerprint`, { cache: 'no-store' }, {
            timeoutMs: 6000,
            suppressToast: true,
            context: 'security-fingerprint'
        })
            .then((data) => {
                if (Number(this.selectedProcessFilter?.pid || 0) !== pid) return;
                this.fingerprint = { pid, at: Date.now(), data: data || { available: false, reason: 'empty' } };
            })
            .catch(() => {
                if (Number(this.selectedProcessFilter?.pid || 0) !== pid) return;
                this.fingerprint = { pid, at: Date.now(), data: { available: false, reason: 'unreachable' } };
            })
            .finally(() => {
                this.fingerprintPending = false;
            });
    }

    streamVerdict(event) {
        if (event?.denied) return 'deny';
        if (event?.novel || Number(event?.bits || 0) >= STAGE8_THRESHOLD_BITS) return 'audit';
        return 'allow';
    }

    streamVerdictLabel(verdict, denied, novel = false) {
        if (verdict === 'deny') return String(denied || 'DENIED');
        if (verdict === 'audit') return novel ? 'NOVEL' : 'UNUSUAL';
        return 'ALLOW';
    }

    // The window's calls by unit: how many, how many refused or unusual, which calls.
    streamUnits() {
        const byUnit = new Map();
        this.streamEvents.forEach((event) => {
            const unit = String(event.unit || '-');
            if (!byUnit.has(unit)) {
                byUnit.set(unit, { unit, n: 0, denied: 0, unusual: 0, maxBits: 0, calls: new Map(), errno: null, mutation: null });
            }
            const row = byUnit.get(unit);
            const verdict = this.streamVerdict(event);
            row.n += 1;
            if (verdict === 'deny') {
                row.denied += 1;
                row.errno = event.denied;
            } else if (verdict === 'audit') {
                row.unusual += 1;
            }
            if (event.novel && Array.isArray(event.ngram)) row.mutation = event;
            row.maxBits = Math.max(row.maxBits, Number(event.bits || 0));
            const call = String(event.syscall || '?');
            row.calls.set(call, (row.calls.get(call) || 0) + 1);
        });
        return [...byUnit.values()].map((row) => ({
            ...row,
            verdict: row.denied ? 'deny' : (row.unusual ? 'audit' : 'allow'),
            observer: Boolean(this.streamRoles[row.unit])
        }));
    }

    unitProcesses() {
        const core = this.telemetry?.security_core || {};
        const rows = [
            ...(Array.isArray(core.capabilities_processes) ? core.capabilities_processes : []),
            ...(Array.isArray(this.telemetry?.security_tools?.capabilities_drift) ? this.telemetry.security_tools.capabilities_drift : []),
            ...(Array.isArray(this.telemetry?.trust_graph) ? this.telemetry.trust_graph : [])
        ];
        const byPid = new Map();
        rows.forEach((row) => {
            const pid = Number(row?.pid || 0);
            if (pid && !byPid.has(pid)) byPid.set(pid, { pid, name: row?.name || 'unknown', unit: row?.unit || null });
        });
        return [...byPid.values()];
    }

    unitForPid(pid) {
        const hit = this.unitProcesses().find((row) => row.pid === Number(pid || 0));
        return hit ? hit.unit : null;
    }

    isSelectedUnit(unit) {
        return Boolean(this.selectedProcessFilter?.unit) && this.selectedProcessFilter.unit === unit;
    }

    // A hit names a pid (matrix, pool, capability rows) or only a unit (stream beads and rows).
    selectFromHit(hit) {
        let pid = Number(hit.pid || 0);
        let name = hit.name || 'unknown';
        let unit = hit.unit || (pid ? this.unitForPid(pid) : null);
        if (!pid && unit) {
            // a unit with several processes stays a unit: the stream cannot say which one called
            const procs = this.unitProcesses().filter((row) => row.unit === unit);
            if (procs.length === 1) {
                pid = procs[0].pid;
                name = procs[0].name;
            } else {
                name = unit;
            }
        }
        const current = this.selectedProcessFilter;
        const same = current && (pid ? Number(current.pid || 0) === pid : (!current.pid && current.unit === unit));
        this.selectedProcessFilter = same ? null : { pid, name: this.normalizeName(name), unit };
        this.selectedIncidentTrail = [];
        this.fingerprint = null;
        this.fetchFingerprint(true);
        this.updateClearProcessButtonState();
    }

    normalizeName(name) {
        return String(name || '').trim().toLowerCase();
    }

    onCanvasClick(event) {
        if (!this.canvas) return;
        const rect = this.canvas.getBoundingClientRect();
        const x = event.clientX - rect.left;
        const y = event.clientY - rect.top;
        const spokeHit = this.getSpokeHitAt(x, y);
        const ringHit = spokeHit ? null : this.getRingHitAt(x, y);
        if (ringHit) {
            this.focusedRingKey = this.focusedRingKey === ringHit.key ? null : ringHit.key;
            this.ringFocusPinned = false;
            this.applyRingFocusVerdictFilter();
            this.updateFocusStatusUi();
            return;
        }
        let matched = spokeHit;
        for (const node of matched ? [] : this.trustNodeHitAreas) {
            const dx = x - node.x;
            const dy = y - node.y;
            const dist = Math.sqrt(dx * dx + dy * dy);
            if (dist <= node.r + 4) {
                matched = node;
                break;
            }
        }
        if (!matched) {
            for (const row of this.capabilityRowHitAreas) {
                if (x >= row.x && x <= row.x + row.w && y >= row.y && y <= row.y + row.h) {
                    matched = row;
                    break;
                }
            }
        }
        if (!matched) return;
        this.selectFromHit(matched);
    }

    onCanvasDoubleClick(event) {
        if (!this.canvas) return;
        const rect = this.canvas.getBoundingClientRect();
        const x = event.clientX - rect.left;
        const y = event.clientY - rect.top;
        const ringHit = this.getRingHitAt(x, y);
        if (!ringHit) return;
        this.focusedRingKey = ringHit.key;
        this.ringFocusPinned = true;
        this.applyRingFocusVerdictFilter();
        this.updateFocusStatusUi();
        this.triggerPanelFocusFromRing(ringHit.key);
    }

    applyRingFocusVerdictFilter() {
        if (!this.focusedRingKey) {
            this.ringDerivedVerdictFilter = null;
            this.ringFocusPinned = false;
            this.updateFocusStatusUi();
            return;
        }
        const map = {
            policy: 'audit',
            sandbox: 'allow',
            threat: 'deny'
        };
        this.ringDerivedVerdictFilter = map[this.focusedRingKey] || null;
        this.updateFocusStatusUi();
    }

    triggerPanelFocusFromRing(ringKey) {
        const map = {
            policy: 'table',
            sandbox: 'caps',
            threat: 'pool'
        };
        const panelKey = map[ringKey] || 'table';
        this.panelSpotlight = {
            panelKey,
            startedAt: performance.now(),
            durationMs: 2100
        };
    }

    getRingHitAt(x, y) {
        for (const ring of this.ringHitAreas) {
            const dx = x - ring.cx;
            const dy = y - ring.cy;
            const radiusNorm = Math.sqrt((dx * dx) / (ring.rx * ring.rx) + (dy * dy) / (ring.ry * ring.ry));
            if (radiusNorm >= ring.hitMin && radiusNorm <= ring.hitMax) {
                return ring;
            }
        }
        return null;
    }

    onCanvasMouseMove(event) {
        if (!this.canvas) return;
        const rect = this.canvas.getBoundingClientRect();
        const x = event.clientX - rect.left;
        const y = event.clientY - rect.top;
        this.hoveredHardening = this.hardeningHitAreas.find(
            (cell) => x >= cell.x && x < cell.x + cell.w && y >= cell.y && y < cell.y + cell.h
        ) || null;
        const spokeHit = this.getSpokeHitAt(x, y);
        const ringHit = spokeHit ? null : this.getRingHitAt(x, y);
        this.hoveredSpoke = spokeHit;
        this.hoveredRingKey = ringHit ? ringHit.key : null;
        this.hoveredSector = ringHit ? this.getRingSectorAt(ringHit, x, y) : null;
        let hovered = spokeHit ? Number(spokeHit.pid || 0) : null;
        let hoveredUnit = spokeHit ? spokeHit.unit : null;
        for (const node of this.trustNodeHitAreas) {
            const dx = x - node.x;
            const dy = y - node.y;
            const dist = Math.sqrt(dx * dx + dy * dy);
            if (dist <= node.r + 4) {
                hovered = Number(node.pid || 0);
                break;
            }
        }
        if (!hovered) {
            for (const row of this.capabilityRowHitAreas) {
                if (x >= row.x && x <= row.x + row.w && y >= row.y && y <= row.y + row.h) {
                    hovered = Number(row.pid || 0);
                    hoveredUnit = row.unit || null;
                    break;
                }
            }
        }
        this.hoveredProcessPid = hovered;
        this.hoveredUnit = hoveredUnit;
        this.canvas.style.cursor = (hovered || hoveredUnit || ringHit) ? 'pointer' : 'default';
    }

    drawRoundedRect(x, y, w, h, r) {
        const ctx = this.ctx;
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

    _blockSeed(key) {
        let h = 2166136261;
        const s = String(key);
        for (let i = 0; i < s.length; i++) {
            h = Math.imul(h ^ s.charCodeAt(i), 16777619);
        }
        return h >>> 0;
    }

    drawColorBlock(bx, by, bw, bh, fill, seed) {
        const ctx = this.ctx;
        ctx.fillStyle = fill;
        ctx.fillRect(bx, by, bw, bh);
        const specks = Math.min(28, Math.max(4, Math.floor((bw * bh) / 10)));
        for (let i = 0; i < specks; i++) {
            const s = (seed + i * 1103515245) >>> 0;
            const px = bx + (s % Math.max(1, bw));
            const py = by + ((s >>> 8) % Math.max(1, bh));
            ctx.fillStyle = `rgba(214, 218, 224, ${(0.05 + (s & 15) / 180).toFixed(3)})`;
            ctx.fillRect(px, py, 1 + (s & 1), 1);
        }
        ctx.strokeStyle = 'rgba(107, 112, 118, 0.4)';
        ctx.lineWidth = 0.6;
        ctx.strokeRect(bx + 0.5, by + 0.5, bw - 1, bh - 1);
    }

    isPanelInFocusedRing(panelKey) {
        if (!this.focusedRingKey) return true;
        const map = {
            policy: new Set(['table', 'current', 'gauges', 'core']),
            sandbox: new Set(['caps', 'gauges', 'table', 'core']),
            threat: new Set(['pool', 'table', 'current', 'core'])
        };
        const set = map[this.focusedRingKey];
        if (!set) return true;
        return set.has(panelKey);
    }

    drawPanel(x, y, w, h, title, panelKey = 'generic') {
        const ctx = this.ctx;
        const active = this.isPanelInFocusedRing(panelKey);
        ctx.fillStyle = active ? 'rgba(8, 11, 16, 0.62)' : 'rgba(8, 11, 16, 0.36)';
        ctx.fillRect(x, y, w, h);
        ctx.font = '10px "Share Tech Mono", monospace';
        const tabW = Math.ceil(ctx.measureText(title).width) + 14;
        ctx.fillStyle = active ? 'rgba(88, 182, 216, 0.82)' : 'rgba(107, 112, 118, 0.4)';
        ctx.fillRect(x, y, tabW, 15);
        ctx.fillStyle = active ? '#0a0d12' : 'rgba(200, 204, 212, 0.6)';
        ctx.fillText(title, x + 7, y + 11);
        ctx.strokeStyle = active ? 'rgba(88, 182, 216, 0.35)' : 'rgba(107, 112, 118, 0.22)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(x + tabW, y + 0.5);
        ctx.lineTo(x + w - 0.5, y + 0.5);
        ctx.lineTo(x + w - 0.5, y + 8);
        ctx.moveTo(x + 0.5, y + h - 8);
        ctx.lineTo(x + 0.5, y + h - 0.5);
        ctx.lineTo(x + 8, y + h - 0.5);
        ctx.stroke();
    }

    drawPanelMeta(x, y, w, text, color = '#6B7076') {
        const ctx = this.ctx;
        ctx.font = '8px "Share Tech Mono", monospace';
        ctx.textAlign = 'right';
        ctx.fillStyle = color;
        ctx.fillText(text, x + w - 8, y + 11);
        ctx.textAlign = 'left';
    }

    verdictColor(verdict) {
        if (verdict === 'deny') return '#D0A060';
        if (verdict === 'audit') return '#B8A070';
        if (verdict === 'allow') return '#8a9a8a';
        return '#58b6d8';
    }

    trustColor(trust) {
        if (trust === 'blocked') return '#D0A060';
        if (trust === 'suspicious') return '#B8A070';
        if (trust === 'observe') return '#58b6d8';
        return '#8a9a8a';
    }

    capBits(hex) {
        const s = String(hex || '').replace(/^0x/i, '').padStart(16, '0');
        const lo = parseInt(s.slice(-8), 16) || 0;
        const hi = parseInt(s.slice(-16, -8), 16) || 0;
        const bits = [];
        for (let b = 0; b < CAP_BIT_COUNT; b++) {
            bits.push(b < 32 ? ((lo >>> b) & 1) === 1 : ((hi >>> (b - 32)) & 1) === 1);
        }
        return bits;
    }

    isSelectedPid(pid) {
        const selected = this.selectedProcessFilter;
        if (!selected) return false;
        if (selected.pid) return Number(selected.pid) === Number(pid || 0);
        return Boolean(selected.unit) && this.unitForPid(pid) === selected.unit;
    }

    drawCapabilityMatrix(x, y, w, h, telemetry) {
        this.drawPanel(x, y, w, h, 'capabilities matrix_', 'caps');
        const ctx = this.ctx;
        const coreRows = Array.isArray(telemetry?.security_core?.capabilities_processes)
            ? telemetry.security_core.capabilities_processes
            : [];
        const driftRows = Array.isArray(telemetry?.security_tools?.capabilities_drift)
            ? telemetry.security_tools.capabilities_drift
            : [];
        const byPid = new Map();
        const confinement = (row) => ({
            apparmor: row?.apparmor || null,
            nnp: row?.no_new_privs === true,
            filters: Number.isInteger(row?.seccomp_filters) ? row.seccomp_filters : null,
            userns: row?.userns === true
        });
        coreRows.forEach((row) => {
            const pid = Number(row?.pid || 0);
            if (pid > 0) {
                byPid.set(pid, { pid, name: String(row?.name || 'proc'), hex: row?.cap_eff_hex, prm: row?.cap_prm_hex, ...confinement(row) });
            }
        });
        driftRows.forEach((row) => {
            const pid = Number(row?.pid || 0);
            if (pid > 0 && !byPid.has(pid)) {
                byPid.set(pid, { pid, name: String(row?.name || 'proc'), hex: row?.cap_eff, prm: row?.cap_prm, ...confinement(row) });
            }
        });
        const dangerBits = Object.keys(DANGEROUS_CAP_BITS).map(Number);
        const procs = [...byPid.values()].map((proc) => {
            const bits = this.capBits(proc.hex);
            const permitted = this.capBits(proc.prm || proc.hex);
            const latent = permitted.map((on, b) => on && !bits[b]);
            return {
                ...proc,
                bits,
                latent,
                held: bits.filter(Boolean).length,
                latentCount: latent.filter(Boolean).length,
                danger: dangerBits.filter((b) => bits[b]).length
            };
        });
        procs.sort((a, b) => b.danger - a.danger || b.held - a.held || a.pid - b.pid);

        // What confines each process besides its capabilities, one band row each.
        const band = [
            ['apparmor', (p) => (p.apparmor === 'complain' ? 'rgba(184, 160, 112, 0.8)' : (CONFINED_MODES.has(p.apparmor) ? '#58b6d8' : null))],
            ['no_new_privs', (p) => (p.nnp ? '#58b6d8' : null)],
            ['seccomp', (p) => (p.filters ? '#58b6d8' : null)],
            ['userns', (p) => (p.userns ? '#58b6d8' : null)]
        ];
        const bandRowH = 8;
        const bandH = 5 + band.length * bandRowH;

        const labelW = 60;
        const gridX = x + 12;
        const gridY = y + 40;
        const footerH = 46;
        const cols = procs.slice(0, Math.max(1, Math.floor((w - 24 - labelW) / 9)));
        const colW = Math.floor((w - 24 - labelW) / Math.max(1, cols.length));
        const rowH = Math.max(4, Math.min(10, Math.floor((h - (gridY - y) - footerH - bandH) / CAP_BIT_COUNT)));
        const cellW = Math.max(3, colW - 2);
        const cellH = Math.max(2, rowH - 2);
        const bandTop = gridY + CAP_BIT_COUNT * rowH + 5;
        const colH = CAP_BIT_COUNT * rowH + 16 + bandH;
        this.drawPanelMeta(x, y, w, `${cols.length} proc × ${CAP_BIT_COUNT} bits`);

        if (!cols.length) {
            ctx.fillStyle = '#6B7076';
            ctx.font = '9px "Share Tech Mono", monospace';
            ctx.fillText('no capability data', gridX, gridY + 12);
            return;
        }

        let focusProc = null;
        cols.forEach((proc, c) => {
            const colX = gridX + c * colW;
            const selected = this.isSelectedPid(proc.pid);
            const hovered = Number(this.hoveredProcessPid || 0) === proc.pid;
            if (selected || (hovered && !focusProc)) focusProc = proc;
            this.drawColorBlock(colX, gridY - 12, cellW, 6, proc.danger > 0 ? '#D0A060' : '#3a3f45', this._blockSeed(`capcol:${proc.pid}`));
            for (let b = 0; b < CAP_BIT_COUNT; b++) {
                const cellY = gridY + b * rowH;
                if (proc.bits[b] && DANGEROUS_CAP_BITS[b]) {
                    this.drawColorBlock(colX, cellY, cellW, cellH, '#D0A060', this._blockSeed(`cap:${proc.pid}:${b}`));
                } else if (proc.bits[b]) {
                    ctx.fillStyle = 'rgba(88, 182, 216, 0.34)';
                    ctx.fillRect(colX, cellY, cellW, cellH);
                    if (this._rand01(proc.pid * 61 + b) < 0.3) {
                        ctx.fillStyle = 'rgba(200, 204, 212, 0.28)';
                        ctx.fillRect(colX + Math.floor(this._rand01(proc.pid + b * 7) * cellW), cellY, 1, 1);
                    }
                } else {
                    ctx.fillStyle = 'rgba(107, 112, 118, 0.1)';
                    ctx.fillRect(colX, cellY, cellW, cellH);
                    if (proc.latent[b]) {
                        ctx.strokeStyle = DANGEROUS_CAP_BITS[b] ? 'rgba(208, 160, 96, 0.9)' : 'rgba(88, 182, 216, 0.6)';
                        ctx.lineWidth = 0.8;
                        ctx.strokeRect(colX + 0.5, cellY + 0.5, cellW - 1, cellH - 1);
                    }
                }
            }
            band.forEach(([, colorOf], i) => {
                const color = colorOf(proc);
                const cellY = bandTop + i * bandRowH;
                if (color) {
                    this.drawColorBlock(colX, cellY, cellW, bandRowH - 2, color, this._blockSeed(`band:${proc.pid}:${i}`));
                } else {
                    ctx.fillStyle = 'rgba(107, 112, 118, 0.1)';
                    ctx.fillRect(colX, cellY, cellW, bandRowH - 2);
                }
            });
            if (selected || hovered) {
                ctx.strokeStyle = selected ? '#58b6d8' : 'rgba(88, 182, 216, 0.55)';
                ctx.lineWidth = selected ? 1.2 : 0.9;
                ctx.strokeRect(colX - 1.5, gridY - 14.5, cellW + 3, colH);
            }
            this.capabilityRowHitAreas.push({
                x: colX - 1,
                y: gridY - 14,
                w: colW,
                h: colH,
                pid: proc.pid,
                name: proc.name
            });
        });

        const labelX = gridX + cols.length * colW + 4;
        const labels = [];
        dangerBits.sort((a, b) => a - b).forEach((b) => {
            const ly = gridY + b * rowH + cellH;
            const last = labels[labels.length - 1];
            if (last && ly - last.y < 8) last.text += `/${DANGEROUS_CAP_BITS[b]}`;
            else labels.push({ y: ly, text: DANGEROUS_CAP_BITS[b] });
        });
        ctx.font = '7px "Share Tech Mono", monospace';
        ctx.fillStyle = 'rgba(208, 160, 96, 0.9)';
        labels.forEach((label) => ctx.fillText(label.text, labelX, label.y));
        ctx.fillStyle = '#6B7076';
        ctx.fillText('bit 0', labelX, gridY + cellH);
        band.forEach(([label], i) => ctx.fillText(label, labelX, bandTop + i * bandRowH + bandRowH - 2));

        const footY = bandTop + bandH + 8;
        ctx.font = '9px "Share Tech Mono", monospace';
        if (focusProc) {
            ctx.fillStyle = '#c8ccd4';
            ctx.fillText(`${focusProc.name.slice(0, 18)}:${focusProc.pid}`, gridX, footY);
            ctx.fillStyle = focusProc.danger > 0 ? '#D0A060' : '#8a9098';
            ctx.font = '8px "Share Tech Mono", monospace';
            ctx.fillText(
                `held ${focusProc.held}/${CAP_BIT_COUNT} · dangerous ${focusProc.danger}/${dangerBits.length} · +${focusProc.latentCount} permitted`,
                gridX,
                footY + 12
            );
            ctx.fillStyle = CONFINED_MODES.has(focusProc.apparmor) || focusProc.nnp || focusProc.filters ? '#58b6d8' : '#8a9098';
            ctx.fillText(
                `apparmor ${focusProc.apparmor || 'n/a'} · ${focusProc.nnp ? 'nnp' : 'no nnp'} · seccomp ${focusProc.filters ?? '?'}${focusProc.userns ? ' · userns' : ''}`,
                gridX,
                footY + 24
            );
        } else {
            ctx.font = '8px "Share Tech Mono", monospace';
            const legend = [
                ['#D0A060', 'dangerous', true],
                ['rgba(88, 182, 216, 0.6)', 'held', true],
                ['rgba(88, 182, 216, 0.8)', 'permitted only', false]
            ];
            let lx = gridX;
            legend.forEach(([color, text, filled]) => {
                if (filled) {
                    ctx.fillStyle = color;
                    ctx.fillRect(lx, footY - 6, 6, 6);
                } else {
                    ctx.strokeStyle = color;
                    ctx.lineWidth = 0.8;
                    ctx.strokeRect(lx + 0.5, footY - 5.5, 5, 5);
                }
                ctx.fillStyle = '#8a9098';
                ctx.fillText(text, lx + 9, footY);
                lx += 16 + ctx.measureText(text).width;
            });
            ctx.fillStyle = '#6B7076';
            ctx.fillText('column = process · row = cap bit', gridX, footY + 12);
            ctx.fillText('band: cyan where the process is confined', gridX, footY + 24);
        }
    }

    drawSegmentDonut(cx, cy, r, parts, centerText, centerLabel) {
        const ctx = this.ctx;
        const TAU = Math.PI * 2;
        const SEGS = 28;
        const total = parts.reduce((acc, part) => acc + part.n, 0);
        const colors = [];
        if (total > 0) {
            const shares = parts.map((part) => (part.n / total) * SEGS);
            const counts = shares.map((share, i) => (parts[i].n > 0 ? Math.max(1, Math.floor(share)) : 0));
            let left = SEGS - counts.reduce((acc, n) => acc + n, 0);
            const order = shares.map((share, i) => [share - Math.floor(share), i]).sort((a, b) => b[0] - a[0]);
            for (let k = 0; left > 0 && k < order.length * 2; k++) {
                const i = order[k % order.length][1];
                if (parts[i].n > 0) {
                    counts[i] += 1;
                    left -= 1;
                }
            }
            while (left < 0) {
                const i = counts.indexOf(Math.max(...counts));
                counts[i] -= 1;
                left += 1;
            }
            counts.forEach((n, i) => {
                for (let k = 0; k < n; k++) colors.push(parts[i].color);
            });
        }
        const step = TAU / SEGS;
        ctx.lineWidth = 6;
        for (let i = 0; i < SEGS; i++) {
            const a0 = -Math.PI / 2 + i * step + 0.03;
            ctx.strokeStyle = colors[i] || 'rgba(107, 112, 118, 0.22)';
            ctx.globalAlpha = colors[i] ? 0.88 : 1;
            ctx.beginPath();
            ctx.arc(cx, cy, r, a0, a0 + step - 0.06);
            ctx.stroke();
        }
        ctx.globalAlpha = 1;
        ctx.lineWidth = 0.8;
        ctx.strokeStyle = 'rgba(107, 112, 118, 0.45)';
        ctx.setLineDash([1, 3]);
        ctx.beginPath();
        ctx.arc(cx, cy, r - 9, 0, TAU);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.strokeStyle = 'rgba(107, 112, 118, 0.25)';
        ctx.beginPath();
        ctx.arc(cx, cy, r + 7, 0, TAU);
        ctx.stroke();

        ctx.textAlign = 'center';
        ctx.fillStyle = '#c8ccd4';
        ctx.font = '13px "Share Tech Mono", monospace';
        ctx.fillText(centerText, cx, cy + 3);
        ctx.fillStyle = '#6B7076';
        ctx.font = '8px "Share Tech Mono", monospace';
        ctx.fillText(centerLabel, cx, cy + 14);

        ctx.font = '8px "Share Tech Mono", monospace';
        const legend = parts.map((part) => `${part.tag}${part.n}`);
        const widths = legend.map((text) => ctx.measureText(text).width);
        const legendW = widths.reduce((acc, n) => acc + n, 0) + (legend.length - 1) * 6;
        let lx = cx - legendW / 2;
        ctx.textAlign = 'left';
        legend.forEach((text, i) => {
            ctx.fillStyle = parts[i].n > 0 ? parts[i].color : '#6B7076';
            ctx.fillText(text, lx, cy + r + 20);
            lx += widths[i] + 6;
        });
    }

    drawSecurityGauges(x, y, w, h, telemetry) {
        this.drawPanel(x, y, w, h, 'trust · verdicts_', 'gauges');
        const meta = telemetry?.meta || {};
        const verdicts = { allow: 0, audit: 0, deny: 0 };
        this.streamEvents.forEach((event) => { verdicts[this.streamVerdict(event)] += 1; });
        const countVerdict = (v) => verdicts[v];
        const streamTotal = this.streamEvents.length;
        const trustParts = [
            { n: Number(meta.trusted || 0), color: this.trustColor('trusted'), tag: 'T' },
            { n: Number(meta.observe || 0), color: this.trustColor('observe'), tag: 'O' },
            { n: Number(meta.suspicious || 0), color: this.trustColor('suspicious'), tag: 'S' },
            { n: Number(meta.blocked || 0), color: this.trustColor('blocked'), tag: 'B' }
        ];
        const verdictParts = [
            { n: countVerdict('allow'), color: this.verdictColor('allow'), tag: 'allow ' },
            { n: countVerdict('audit'), color: this.verdictColor('audit'), tag: 'odd ' },
            { n: countVerdict('deny'), color: this.verdictColor('deny'), tag: 'deny ' }
        ];
        const r = Math.max(20, Math.min(Math.floor(w / 4) - 14, Math.floor((h - 76) / 2)));
        const cy = y + 22 + Math.floor((h - 22 - 22) / 2);
        const trustTotal = trustParts.reduce((acc, part) => acc + part.n, 0);
        this.drawSegmentDonut(x + Math.floor(w / 4), cy, r, trustParts, String(trustTotal), 'processes');
        const streamLabel = streamTotal >= 10000 ? `${(streamTotal / 1000).toFixed(0)}k` : (streamTotal >= 1000 ? `${(streamTotal / 1000).toFixed(1)}k` : String(streamTotal));
        this.drawSegmentDonut(x + Math.floor((w * 3) / 4), cy, r, verdictParts, streamLabel, `calls ${STREAM_WINDOW_MS / 1000}s`);
    }

    drawTrustPool(x, y, w, h, telemetry) {
        this.drawPanel(x, y, w, h, 'v-pool: trust_', 'pool');
        const ctx = this.ctx;
        const mode = this.trustGraphMode || 'topology';
        const now = performance.now();
        let rows = Array.isArray(telemetry?.trust_graph) ? telemetry.trust_graph.slice(0, 12) : [];
        if (mode === 'risk') {
            rows = rows.slice().sort((a, b) => Number(b?.risk_score || 0) - Number(a?.risk_score || 0));
        } else if (mode === 'forensics') {
            const pids = rows.map((row) => Number(row?.pid || 0));
            const frozen = this.trustPoolFrozenOrder;
            const samePids = frozen.length === pids.length && pids.every((pid) => frozen.includes(pid));
            if (now >= this.trustForensicsFreezeUntil || !samePids) {
                this.trustPoolFrozenOrder = pids.slice().sort((a, b) => a - b);
                this.trustForensicsFreezeUntil = now + this.trustForensicsFreezeWindowMs;
            }
            const order = new Map(this.trustPoolFrozenOrder.map((pid, i) => [pid, i]));
            rows = rows.slice().sort((a, b) => order.get(Number(a?.pid || 0)) - order.get(Number(b?.pid || 0)));
        }
        const modeText = mode === 'forensics'
            ? `forensics · freeze ${(Math.max(0, this.trustForensicsFreezeUntil - now) / 1000).toFixed(1)}s`
            : (mode === 'risk' ? 'risk heat' : 'topology');
        this.drawPanelMeta(x, y, w, modeText, mode === 'risk' ? '#D0A060' : (mode === 'forensics' ? '#58b6d8' : '#6B7076'));

        if (!rows.length) {
            ctx.fillStyle = '#6B7076';
            ctx.font = '9px "Share Tech Mono", monospace';
            ctx.fillText('no trust graph data', x + 12, y + 40);
            return;
        }
        const riskBandColor = (risk) => (risk >= 70 ? '#D0A060' : (risk >= 45 ? '#B8A070' : '#8a9a8a'));
        const top = y + 24;
        const rowH = Math.max(10, Math.min(20, Math.floor((y + h - 8 - top) / rows.length)));
        const labelW = Math.min(118, Math.floor(w * 0.42));
        const barX = x + 12 + labelW;
        const barMaxW = Math.max(30, w - 24 - labelW - 24);
        rows.forEach((row, i) => {
            const yy = top + i * rowH;
            const pid = Number(row?.pid || 0);
            const risk = Math.max(0, Math.min(100, Number(row?.risk_score || 0)));
            const trust = String(row?.trust || 'trusted');
            const color = mode === 'risk' ? riskBandColor(risk) : this.trustColor(trust);
            const selected = this.isSelectedPid(pid);
            const hovered = Number(this.hoveredProcessPid || 0) === pid;
            ctx.font = '8px "Share Tech Mono", monospace';
            ctx.fillStyle = selected ? '#58b6d8' : (hovered ? '#c8ccd4' : '#8a9098');
            ctx.fillText(`${String(row?.name || 'proc').slice(0, 12)}:${pid}`, x + 12, yy + rowH - 6);
            const barW = Math.max(6, Math.round((barMaxW * risk) / 100));
            this.drawColorBlock(barX, yy + 2, barW, Math.max(4, rowH - 5), color, this._blockSeed(`pool:${pid}`));
            ctx.fillStyle = risk >= 45 ? color : '#6B7076';
            ctx.fillText(String(risk.toFixed(0)), barX + barW + 4, yy + rowH - 6);
            if (selected || hovered) {
                ctx.strokeStyle = selected ? '#58b6d8' : 'rgba(88, 182, 216, 0.5)';
                ctx.lineWidth = selected ? 1.2 : 0.8;
                ctx.strokeRect(x + 6.5, yy + 0.5, w - 13, rowH - 1);
            }
            this.capabilityRowHitAreas.push({ x: x + 6, y: yy, w: w - 12, h: rowH, pid, name: row?.name || 'unknown' });
        });
    }

    drawSecurityCurrent(x, y, w, h) {
        this.drawPanel(x, y, w, h, 'security current_', 'current');
        const ctx = this.ctx;
        const hist = this.pressureHistory;
        const trailH = this.selectedProcessFilter?.pid ? 86 : 62;
        const chartX = x + 12;
        const chartY = y + 26;
        const chartW = w - 24 - 52;
        const chartH = Math.max(40, h - 26 - trailH - 14);
        const spanSec = hist.length > 1 ? Math.round((hist[hist.length - 1].ts - hist[0].ts) / 1000) : 0;
        this.drawPanelMeta(x, y, w, `${hist.length} polls · last ${spanSec}s`);

        ctx.strokeStyle = 'rgba(107, 112, 118, 0.2)';
        ctx.lineWidth = 0.8;
        ctx.strokeRect(chartX + 0.5, chartY + 0.5, chartW, chartH);
        const valueY = (v) => chartY + chartH - Math.max(0, Math.min(1, v)) * chartH;
        ctx.setLineDash([2, 4]);
        [[0.46, 'degraded'], [0.72, 'attack']].forEach(([v, label]) => {
            ctx.strokeStyle = 'rgba(208, 160, 96, 0.35)';
            ctx.beginPath();
            ctx.moveTo(chartX, valueY(v) + 0.5);
            ctx.lineTo(chartX + chartW, valueY(v) + 0.5);
            ctx.stroke();
            ctx.fillStyle = 'rgba(208, 160, 96, 0.6)';
            ctx.font = '7px "Share Tech Mono", monospace';
            ctx.fillText(`threat ${label}`, chartX + 4, valueY(v) - 3);
        });
        ctx.setLineDash([]);

        if (hist.length < 2) {
            ctx.fillStyle = '#6B7076';
            ctx.font = '9px "Share Tech Mono", monospace';
            ctx.fillText('collecting · one sample per poll', chartX + 8, chartY + chartH / 2);
        } else {
            const stepX = chartW / Math.max(1, hist.length - 1);
            const series = [
                { key: 'policy', label: 'policy', color: 'rgba(200, 204, 212, 0.7)' },
                { key: 'sandbox', label: 'sandbox', color: '#58b6d8' },
                { key: 'threat', label: 'threat', color: '#D0A060' }
            ];
            const tags = [];
            series.forEach((s) => {
                ctx.strokeStyle = s.color;
                ctx.lineWidth = s.key === 'threat' ? 1.3 : 1;
                ctx.beginPath();
                hist.forEach((sample, i) => {
                    const px = chartX + chartW - (hist.length - 1 - i) * stepX;
                    const py = valueY(sample[s.key]);
                    if (i === 0) ctx.moveTo(px, py);
                    else ctx.lineTo(px, py);
                });
                ctx.stroke();
                const latest = hist[hist.length - 1][s.key];
                tags.push({ y: valueY(latest), text: `${s.label} ${(latest * 100).toFixed(0)}`, color: s.color });
            });
            tags.sort((a, b) => a.y - b.y);
            for (let i = 1; i < tags.length; i++) {
                if (tags[i].y - tags[i - 1].y < 10) tags[i].y = tags[i - 1].y + 10;
            }
            ctx.font = '8px "Share Tech Mono", monospace';
            tags.forEach((tag) => {
                ctx.fillStyle = tag.color;
                ctx.fillText(tag.text, chartX + chartW + 5, tag.y + 3);
            });
        }

        this.drawFingerprintLines(x + 14, y + h - 84, w - 28);
        if (this.selectedProcessFilter && this.selectedIncidentTrail.length >= 2) {
            this.drawIncidentTrail(x, y, w, h);
        } else {
            ctx.fillStyle = '#6B7076';
            ctx.font = '8px "Share Tech Mono", monospace';
            ctx.fillText(
                this.selectedProcessFilter
                    ? (this.selectedProcessFilter.pid
                        ? `tracing ${this.selectedProcessFilter.name}:${this.selectedProcessFilter.pid} …`
                        : `${this.selectedProcessFilter.name} is a unit: pick one of its processes to trace its risk`)
                    : 'pick a process to trace its risk here',
                x + 14,
                y + h - 30
            );
        }
    }

    // Stage 8 on the picked process: its window's score against the threshold, how alike
    // its steps are to its unit's, and the step furthest from its unit's training.
    drawFingerprintLines(x, y, w) {
        const pid = Number(this.selectedProcessFilter?.pid || 0);
        if (!pid) return;
        const ctx = this.ctx;
        ctx.font = '8px "Share Tech Mono", monospace';
        const fit = (text) => {
            if (ctx.measureText(text).width <= w) return text;
            let s = text;
            while (s.length > 8 && ctx.measureText(`${s}…`).width > w) s = s.slice(0, -1);
            return `${s}…`;
        };
        const fp = this.fingerprint && this.fingerprint.pid === pid ? this.fingerprint.data : null;
        if (!fp) {
            ctx.fillStyle = '#6B7076';
            ctx.fillText('stage 8 fingerprint …', x, y);
            return;
        }
        if (!fp.available) {
            const reason = {
                'no-calls': 'no calls from this process in the window yet',
                'no-broker': 'the names broker writes no fingerprints',
                stale: 'fingerprints are stale',
                session: 'session processes are not fingerprinted'
            }[fp.reason] || String(fp.reason || 'unavailable');
            ctx.fillStyle = '#6B7076';
            ctx.fillText(fit(`stage 8: ${reason}`), x, y);
            return;
        }
        const pct = (v) => `${Math.round(Number(v) * 100)}%`;
        const score = Number(fp.score);
        const threshold = Number(fp.threshold || STAGE8_THRESHOLD_BITS);
        const unusual = Number.isFinite(score) && score >= threshold;
        const first = [`stage 8 · ${fp.calls} calls · score ${Number.isFinite(score) ? score.toFixed(1) : 'n/a'}/${threshold}`];
        if (fp.similarity !== null && fp.similarity !== undefined) first.push(`like unit ${pct(fp.similarity)}`);
        if (fp.unseen !== null && fp.unseen !== undefined) first.push(`unseen ${pct(fp.unseen)}`);
        const second = [];
        const steps = Array.isArray(fp.steps) ? fp.steps : [];
        const step = steps.reduce((best, s) => (!best || Math.abs(s.process - s.unit) > Math.abs(best.process - best.unit) ? s : best), null);
        if (step) second.push(`${step.from}→${step.to} ${pct(step.process)} now, ${pct(step.unit)} in training`);
        const near = Array.isArray(fp.nearest) && fp.nearest.length ? fp.nearest[0] : null;
        if (near) second.push(`nearest ${near.unit} ${pct(near.similarity)}`);
        if (fp.drift !== null && fp.drift !== undefined) second.push(`unit drift ${pct(fp.drift)}`);
        ctx.fillStyle = unusual ? '#B8A070' : '#8a9098';
        ctx.fillText(fit(first.join(' · ')), x, y);
        if (second.length) {
            ctx.fillStyle = '#6B7076';
            ctx.fillText(fit(second.join(' · ')), x, y + 11);
        }
    }

    drawDecisionTable(x, y, w, h, telemetry) {
        this.drawPanel(x, y, w, h, 'security calls + capabilities_', 'table');
        const ctx = this.ctx;
        const capRows = Array.isArray(telemetry?.security_tools?.capabilities_drift)
            ? telemetry.security_tools.capabilities_drift
            : [];
        const effectiveVerdictFilter = this.ringDerivedVerdictFilter || this.verdictFilter;
        const selected = this.selectedProcessFilter;
        const byCall = new Map();
        this.streamEvents.forEach((event) => {
            const unit = String(event.unit || '-');
            const syscall = String(event.syscall || '?');
            const verdict = this.streamVerdict(event);
            const key = `${unit}|${syscall}|${verdict}`;
            if (!byCall.has(key)) byCall.set(key, { unit, syscall, verdict, denied: event.denied, n: 0, bits: 0, last: 0, novel: false });
            const row = byCall.get(key);
            row.n += 1;
            row.novel = row.novel || Boolean(event.novel);
            row.bits = Math.max(row.bits, Number(event.bits || 0));
            row.last = Math.max(row.last, Number(event.seq || 0));
        });
        const allRows = [...byCall.values()];
        const rank = { deny: 2, audit: 1, allow: 0 };
        const laneRows = allRows
            .filter((row) => (effectiveVerdictFilter === 'all' || row.verdict === effectiveVerdictFilter)
                && (!selected?.unit || row.unit === selected.unit))
            .sort((a, b) => rank[b.verdict] - rank[a.verdict] || b.n - a.n || b.last - a.last);
        this.drawPanelMeta(
            x,
            y,
            w,
            this.focusedRingKey
                ? `focus ${this.focusedRingKey} · ${this.streamVerdictLabel(effectiveVerdictFilter)}`
                : `last ${STREAM_WINDOW_MS / 1000}s · filter ${effectiveVerdictFilter === 'all' ? 'ALL' : this.streamVerdictLabel(effectiveVerdictFilter)} · ${laneRows.length}/${allRows.length}`,
            this.focusedRingKey ? '#58b6d8' : '#6B7076'
        );

        ctx.fillStyle = 'rgba(208, 160, 96, 0.75)';
        ctx.fillRect(x + 12, y + 21, w - 24, 2);
        ctx.fillStyle = 'rgba(208, 160, 96, 0.4)';
        ctx.fillRect(x + 12, y + 25, Math.floor((w - 24) * 0.62), 1);

        const compact = w < 420;
        const colProc = x + 28;
        const colHook = x + 28 + Math.floor(w * (compact ? 0.38 : 0.32));
        const colVerdict = x + w - (compact ? 74 : 92);
        const colRisk = x + w - 34;
        ctx.font = '8px "Share Tech Mono", monospace';
        ctx.fillStyle = '#6B7076';
        ctx.fillText('unit', colProc, y + 40);
        ctx.fillText('syscall', colHook, y + 40);
        ctx.fillText('verdict', colVerdict, y + 40);
        ctx.fillText('bits', colRisk, y + 40);

        const rowH = 15;
        const rowsTop = y + 50;
        const maxRows = Math.max(3, Math.floor((y + h - 8 - rowsTop) / rowH));
        const capBudget = Math.min(capRows.length, Math.max(2, Math.floor(maxRows * 0.35)));
        const laneCount = Math.min(laneRows.length, Math.max(2, maxRows - 1 - capBudget));
        const capCount = Math.max(0, Math.min(capRows.length, maxRows - Math.max(1, laneCount) - 1));
        const hookW = colVerdict - colHook - 8;
        const fit = (text, px) => {
            const s = String(text || '-');
            const maxChars = Math.max(4, Math.floor(px / 4.9));
            return s.length > maxChars ? `${s.slice(0, maxChars - 1)}…` : s;
        };

        let yy = rowsTop;
        if (!laneRows.length) {
            ctx.fillStyle = '#8a9098';
            ctx.font = '9px "Share Tech Mono", monospace';
            const kind = effectiveVerdictFilter === 'all' ? '' : `${this.streamVerdictLabel(effectiveVerdictFilter).toLowerCase()} `;
            let empty;
            if (this.streamStatus) empty = `security stream ${this.streamStatus}`;
            else if (selected?.unit) empty = `no ${kind}calls from ${selected.unit} in ${STREAM_WINDOW_MS / 1000}s`;
            else if (selected) empty = `${selected.name || 'process'}: no unit known`;
            else empty = `no ${kind}calls in ${STREAM_WINDOW_MS / 1000}s`;
            ctx.fillText(fit(empty, w - 40), colProc, yy + 9);
            yy += rowH;
        }
        laneRows.slice(0, laneCount).forEach((lane) => {
            const color = this.verdictColor(lane.verdict);
            const hit = this.isSelectedUnit(lane.unit);
            const hovered = this.hoveredUnit === lane.unit;
            const observer = Boolean(this.streamRoles[lane.unit]);
            this.drawColorBlock(x + 12, yy + 2, 8, 8, color, this._blockSeed(`${lane.unit}:${lane.syscall}`));
            if (hovered && !hit) {
                ctx.strokeStyle = 'rgba(88, 182, 216, 0.5)';
                ctx.lineWidth = 0.8;
                ctx.strokeRect(x + 24.5, yy + 0.5, w - 36, rowH - 2);
            }
            ctx.font = '9px "Share Tech Mono", monospace';
            ctx.fillStyle = hit ? '#58b6d8' : (observer ? '#6B7076' : '#c8ccd4');
            ctx.fillText(fit(lane.unit, colHook - colProc - 8), colProc, yy + 9);
            ctx.fillStyle = '#8a9098';
            ctx.fillText(fit(`${lane.syscall} ×${lane.n}`, hookW), colHook, yy + 9);
            ctx.fillStyle = color;
            ctx.fillText(this.streamVerdictLabel(lane.verdict, lane.denied, lane.novel), colVerdict, yy + 9);
            ctx.fillStyle = lane.bits >= STAGE8_THRESHOLD_BITS ? '#B8A070' : '#6B7076';
            ctx.fillText(lane.bits.toFixed(1), colRisk, yy + 9);
            this.capabilityRowHitAreas.push({ x: x + 24, y: yy, w: w - 36, h: rowH - 1, pid: 0, unit: lane.unit, name: lane.unit });
            yy += rowH;
        });

        if (capCount > 0) {
            ctx.fillStyle = 'rgba(208, 160, 96, 0.55)';
            ctx.fillRect(x + 12, yy + 7, w - 24 - 100, 1);
            ctx.fillStyle = '#6B7076';
            ctx.font = '8px "Share Tech Mono", monospace';
            ctx.fillText('capabilities drift', x + w - 94, yy + 10);
            yy += rowH;
            capRows.slice(0, capCount).forEach((row) => {
                const pid = Number(row?.pid || 0);
                const risk = Number(row?.risk_score || 0);
                const color = risk >= 70 ? '#D0A060' : (risk >= 45 ? '#B8A070' : '#8a9a8a');
                const isSelected = this.isSelectedPid(pid);
                const isHovered = Number(this.hoveredProcessPid || 0) === pid;
                const danger = (Array.isArray(row?.dangerous) ? row.dangerous : []).map((cap) => String(cap).replace(/^CAP_/, ''));
                this.drawColorBlock(x + 12, yy + 2, 8, 8, color, this._blockSeed(`cap:${pid}`));
                if (isSelected || isHovered) {
                    ctx.strokeStyle = isSelected ? '#58b6d8' : 'rgba(88, 182, 216, 0.5)';
                    ctx.lineWidth = isSelected ? 1.2 : 0.8;
                    ctx.strokeRect(x + 24.5, yy + 0.5, w - 36, rowH - 2);
                }
                ctx.font = '9px "Share Tech Mono", monospace';
                ctx.fillStyle = isSelected ? '#58b6d8' : '#c8ccd4';
                ctx.fillText(fit(`${row?.name || 'proc'}:${pid}`, colHook - colProc - 8), colProc, yy + 9);
                ctx.fillStyle = 'rgba(208, 160, 96, 0.85)';
                ctx.fillText(fit(danger.join(' '), colRisk - colHook - 8), colHook, yy + 9);
                ctx.fillStyle = color;
                ctx.fillText(String(risk), colRisk, yy + 9);
                this.capabilityRowHitAreas.push({ x: x + 24, y: yy, w: w - 36, h: rowH - 1, pid, name: row?.name || 'unknown' });
                yy += rowH;
            });
        }
    }

    computeSecurityScores(telemetry) {
        const clamp01 = (n) => Math.max(0, Math.min(1, Number(n) || 0));
        const meta = telemetry?.meta || {};
        const core = telemetry?.security_core || {};
        const seccompCov = telemetry?.security_tools?.seccomp_coverage || {};
        const attackRows = Array.isArray(telemetry?.attack_surface) ? telemetry.attack_surface : [];
        const capRows = Array.isArray(telemetry?.security_tools?.capabilities_drift) ? telemetry.security_tools.capabilities_drift : [];
        const lsmEngines = Array.isArray(core.lsm_engines) ? core.lsm_engines : [];

        const decisionsPerSec = Number(meta.decisions_per_sec || 0);
        const events = Math.max(1, Number(meta.events || 0));
        const blocked = Number(meta.blocked || 0);
        const suspicious = Number(meta.suspicious || 0);
        const enforcingCount = lsmEngines.filter((item) => String(item.status || '').toLowerCase() === 'enforcing').length;
        const lsmCount = Math.max(1, lsmEngines.length);
        const seccompCoverage = Number(seccompCov.coverage_percent || 0);
        const unsandboxedCount = Array.isArray(seccompCov.high_risk_unsandboxed) ? seccompCov.high_risk_unsandboxed.length : 0;
        const dangerousCapsCount = capRows.reduce((acc, row) => acc + Number(row?.dangerous_count || 0), 0);
        const avgAttackRisk = attackRows.length > 0
            ? attackRows.reduce((acc, row) => acc + Number(row?.risk_score || 0), 0) / attackRows.length
            : 0;

        const policyScore = clamp01((decisionsPerSec / 2400) * 0.55 + (enforcingCount / lsmCount) * 0.45);
        const sandboxStrength = clamp01((seccompCoverage / 100) * 0.72 + (1 - clamp01((unsandboxedCount + dangerousCapsCount * 0.3) / 18)) * 0.28);
        const threatPressure = clamp01(((blocked + suspicious * 0.55) / events) * 1.9 + (avgAttackRisk / 100) * 0.65 + (unsandboxedCount / 12) * 0.4);

        const verdict = threatPressure >= 0.72
            ? 'UNDER ATTACK'
            : (sandboxStrength < 0.42 || threatPressure >= 0.46 ? 'DEGRADED' : 'SAFE');
        const verdictColor = verdict === 'UNDER ATTACK' ? '#D0A060' : (verdict === 'DEGRADED' ? '#B8A070' : '#8a9a8a');
        return { policyScore, sandboxStrength, threatPressure, verdict, verdictColor, lsmCount, blocked, suspicious, seccompCov };
    }

    drawGhostShellSecurityRings(x, y, w, h, telemetry) {
        const ctx = this.ctx;
        const cx = x + Math.floor(w * 0.5);
        const cy = y + Math.floor(h * 0.49);
        const baseRx = Math.max(120, Math.floor(w * 0.25));
        const baseRy = Math.max(42, Math.floor(h * 0.2));
        const t = this.tick * 0.013;
        const {
            policyScore,
            sandboxStrength,
            threatPressure,
            verdict,
            verdictColor,
            lsmCount,
            blocked,
            suspicious,
            seccompCov
        } = this.computeSecurityScores(telemetry);

        const TAU = Math.PI * 2;
        const lsmStatusRows = Array.isArray(telemetry?.security_tools?.lsm_status) ? telemetry.security_tools.lsm_status : [];
        const lsmOn = lsmStatusRows.filter((row) => ['enforcing', 'present'].includes(String(row?.status || '').toLowerCase())).length;
        const seccompFiltered = Number(seccompCov.filter || 0) + Number(seccompCov.strict || 0);
        const seccompTotal = seccompFiltered + Number(seccompCov.none || 0) + Number(seccompCov.unknown || 0);
        const confined = telemetry?.security_core?.confinement || {};
        const aaConfined = [...CONFINED_MODES].reduce((sum, mode) => sum + Number(confined[mode] || 0), 0);

        ctx.save();
        ctx.beginPath();
        ctx.rect(x, y, w, h);
        ctx.clip();
        const rot = -0.08;
        const rings = [
            {
                key: 'policy',
                label: 'POLICY',
                score: policyScore,
                stroke: '#c8ccd4',
                speed: 0.22,
                rx: baseRx * 0.88,
                ry: baseRy * 0.9,
                metric: confined.processes
                    ? `lsm ${lsmOn}/${lsmStatusRows.length || lsmCount} · apparmor ${aaConfined}/${confined.processes}`
                    : `lsm on ${lsmOn}/${lsmStatusRows.length || lsmCount}`
            },
            {
                key: 'sandbox',
                label: 'SANDBOX',
                score: sandboxStrength,
                stroke: '#58b6d8',
                speed: -0.18,
                rx: baseRx * 1.16,
                ry: baseRy * 1.3,
                metric: `seccomp ${seccompFiltered}/${seccompTotal} proc`
            },
            {
                key: 'threat',
                label: 'THREAT',
                score: threatPressure,
                stroke: '#D0A060',
                speed: 0.14,
                rx: baseRx * 1.42,
                ry: baseRy * 1.62,
                metric: `block ${blocked}  susp ${suspicious}`
            }
        ];
        const ringByKey = Object.fromEntries(rings.map((ring) => [ring.key, ring]));
        const outer = ringByKey.threat;

        for (let i = 0; i < 150; i++) {
            const r1 = this._rand01(i * 31 + 5);
            const r2 = this._rand01(i * 31 + 11);
            const r3 = this._rand01(i * 31 + 17);
            const a = r1 * TAU + t * 0.04 * (r3 - 0.5);
            const p = this.ellipsePoint(cx, cy, outer.rx, outer.ry, rot, a, 0.22 + r2 * 0.98);
            const al = (0.06 + r3 * 0.18) * (0.55 + 0.45 * (0.5 + 0.5 * Math.sin(a)));
            if (i % 9 === 0) {
                ctx.globalAlpha = Math.min(1, al * 1.6);
                ctx.strokeStyle = '#58b6d8';
                ctx.lineWidth = 0.7;
                ctx.beginPath();
                ctx.arc(p.x, p.y, 0.9 + r3 * 1.3, 0, TAU);
                ctx.stroke();
            } else {
                ctx.globalAlpha = al;
                ctx.fillStyle = '#c8ccd4';
                ctx.fillRect(p.x, p.y, 1, 1);
            }
        }

        this.ringHitAreas = [];
        rings.forEach((ring, idx) => {
            const isFocused = this.focusedRingKey === ring.key;
            const isHovered = this.hoveredRingKey === ring.key;
            const dimmed = Boolean(this.focusedRingKey) && !isFocused;
            const emphasis = isFocused ? 1.15 : (isHovered ? 1.07 : 1);
            const alphaMul = dimmed ? 0.35 : 1;
            const sectors = this.buildRingSectors(ring.key, telemetry);
            const flow = t * ring.speed * 0.25;

            ctx.globalAlpha = (0.18 + ring.score * 0.2) * alphaMul;
            ctx.strokeStyle = isFocused ? '#58b6d8' : ring.stroke;
            ctx.lineWidth = 0.8;
            ctx.setLineDash([1, 3]);
            ctx.beginPath();
            ctx.ellipse(cx, cy, ring.rx, ring.ry, rot, 0, TAU);
            ctx.stroke();
            ctx.setLineDash([]);

            sectors.forEach((sector, sIdx) => {
                const hoveredSector = Boolean(this.hoveredSector)
                    && this.hoveredSector.ringKey === ring.key
                    && this.hoveredSector.index === sIdx;
                const gap = Math.min(0.035, (sector.a1 - sector.a0) * 0.2);
                const usable = sector.a1 - sector.a0 - gap * 2;
                ctx.strokeStyle = sector.color;
                ctx.fillStyle = sector.color;
                ctx.lineWidth = 1;
                for (let k = 0; k < sector.count; k++) {
                    const seed = idx * 100003 + sIdx * 1009 + k;
                    const r1 = this._rand01(seed);
                    const r2 = this._rand01(seed + 7);
                    const r3 = this._rand01(seed + 13);
                    const r4 = this._rand01(seed + 19);
                    const u = ((((k + r1 * 0.6) / sector.count + flow) % 1) + 1) % 1;
                    const theta = sector.a0 + gap + u * usable;
                    const fade = Math.min(1, (Math.min(u, 1 - u) * sector.count) / 1.2);
                    const depth = 0.5 + 0.5 * Math.sin(theta);
                    const p = this.ellipsePoint(cx, cy, ring.rx, ring.ry, rot, theta, 1 + (r2 - 0.5) * 0.09);
                    const radius = (1 + r3 * r3 * 3.6) * sector.size * (0.55 + 0.45 * depth) * emphasis;
                    ctx.globalAlpha = Math.min(1, (0.42 + 0.58 * depth) * fade * alphaMul * (hoveredSector ? 1.4 : 1));
                    ctx.beginPath();
                    ctx.arc(p.x, p.y, radius, 0, TAU);
                    ctx.stroke();
                    if (r4 < sector.core) {
                        ctx.beginPath();
                        ctx.arc(p.x, p.y, radius * 0.42, 0, TAU);
                        ctx.fill();
                    }
                }
                const mid = (sector.a0 + sector.a1) / 2;
                if (ring.key === 'threat' || hoveredSector) {
                    const tagAlpha = (hoveredSector ? 1 : 0.8) * alphaMul;
                    this.drawRingTag(cx, cy, ring, rot, mid, sector.tag, sector.value, sector.color, tagAlpha);
                }
            });

            const lx = Math.min(x + w - 120, cx + outer.rx + 20);
            const ly = cy - 30 + idx * 24;
            ctx.globalAlpha = dimmed ? 0.55 : 1;
            ctx.fillStyle = isFocused || isHovered ? '#58b6d8' : ring.stroke;
            ctx.font = '9px "Share Tech Mono", monospace';
            ctx.fillText(`${ring.label} · ${(ring.score * 100).toFixed(0)}`, lx, ly);
            ctx.fillStyle = '#6B7076';
            ctx.font = '8px "Share Tech Mono", monospace';
            ctx.fillText(ring.metric, lx, ly + 11);

            this.ringHitAreas.push({
                key: ring.key,
                cx,
                cy,
                rx: ring.rx,
                ry: ring.ry,
                rot,
                sectors: sectors.map((sector) => ({ a0: sector.a0, a1: sector.a1 })),
                hitMin: 0.84,
                hitMax: 1.18
            });
        });

        const hoveredBead = this.drawDecisionSpokes(cx, cy, ringByKey, rot, telemetry);

        ctx.globalAlpha = 1;
        ctx.textAlign = 'center';
        ctx.fillStyle = '#6B7076';
        ctx.font = '8px "Share Tech Mono", monospace';
        ctx.fillText('VERDICT', cx, cy - 16);
        ctx.fillStyle = verdictColor;
        ctx.font = '15px "Share Tech Mono", monospace';
        ctx.fillText(verdict, cx, cy + 3);
        ctx.fillStyle = '#8a9098';
        ctx.font = '8px "Share Tech Mono", monospace';
        ctx.fillText(
            `threat ${(threatPressure * 100).toFixed(0)}%  sandbox ${(sandboxStrength * 100).toFixed(0)}%  policy ${(policyScore * 100).toFixed(0)}%`,
            cx,
            cy + 18
        );
        ctx.fillStyle = 'rgba(136, 142, 150, 0.72)';
        ctx.fillText(
            `a bead is one unit's security calls in ${STREAM_WINDOW_MS / 1000}s · click a ring to focus · click a bead to pick its process`,
            cx,
            y + h - 10
        );
        ctx.textAlign = 'left';
        if (hoveredBead) this.drawBeadTooltip(hoveredBead, cx);

        ctx.restore();
    }

    _rand01(n) {
        let h = Math.imul((n | 0) ^ 0x9e3779b9, 0x85ebca6b);
        h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
        h ^= h >>> 16;
        return (h >>> 0) / 4294967296;
    }

    ellipsePoint(cx, cy, rx, ry, rot, theta, scale = 1) {
        const ox = Math.cos(theta) * rx * scale;
        const oy = Math.sin(theta) * ry * scale;
        return {
            x: cx + ox * Math.cos(rot) - oy * Math.sin(rot),
            y: cy + ox * Math.sin(rot) + oy * Math.cos(rot)
        };
    }

    buildRingSectors(ringKey, telemetry) {
        const TAU = Math.PI * 2;
        const start = -Math.PI / 2;
        if (ringKey === 'policy') {
            const rows = Array.isArray(telemetry?.security_tools?.lsm_status) ? telemetry.security_tools.lsm_status : [];
            const styles = {
                enforcing: { color: '#c8ccd4', density: 1, size: 1.35, core: 0.35 },
                present: { color: '#c8ccd4', density: 0.8, size: 1.15, core: 0.2 },
                relaxed: { color: '#B8A070', density: 0.7, size: 1.1, core: 0.15 },
                unknown: { color: '#6B7076', density: 0.42, size: 0.85, core: 0 },
                disabled: { color: '#6B7076', density: 0.32, size: 0.8, core: 0 },
                absent: { color: '#6B7076', density: 0.18, size: 0.7, core: 0 }
            };
            const span = TAU / Math.max(1, rows.length);
            const front = Math.PI / 2 - span / 2;
            return rows.map((row, i) => {
                const status = String(row?.status || 'unknown').toLowerCase();
                const style = styles[status] || styles.unknown;
                return {
                    a0: front + i * span,
                    a1: front + (i + 1) * span,
                    count: Math.max(3, Math.round(40 * style.density)),
                    color: style.color,
                    size: style.size,
                    core: style.core,
                    tag: String(row?.name || 'lsm'),
                    value: status
                };
            });
        }
        if (ringKey === 'sandbox') {
            const cov = telemetry?.security_tools?.seccomp_coverage || {};
            const modes = [
                { key: 'strict', color: '#58b6d8', size: 1.35, core: 0.6 },
                { key: 'filter', color: '#58b6d8', size: 1.25, core: 0.3 },
                { key: 'none', color: '#6B7076', size: 0.8, core: 0 },
                { key: 'unknown', color: '#6B7076', size: 0.65, core: 0 }
            ]
                .map((mode) => ({ ...mode, n: Math.max(0, Number(cov[mode.key] || 0)) }))
                .filter((mode) => mode.n > 0);
            const total = modes.reduce((acc, mode) => acc + mode.n, 0);
            if (total === 0) return [];
            const scale = Math.min(1, 220 / total);
            const litShare = (Number(cov.strict || 0) + Number(cov.filter || 0)) / total;
            let a = Math.PI / 2 - (TAU * litShare) / 2;
            return modes.map((mode) => {
                const span = TAU * (mode.n / total);
                const sector = {
                    a0: a,
                    a1: a + span,
                    count: Math.max(1, Math.round(mode.n * scale)),
                    color: mode.color,
                    size: mode.size,
                    core: mode.core,
                    tag: `seccomp ${mode.key}`,
                    value: `${mode.n} proc`
                };
                a += span;
                return sector;
            });
        }
        const rows = Array.isArray(telemetry?.attack_surface) ? telemetry.attack_surface : [];
        const styles = {
            high: { color: '#D0A060', size: 1.35, core: 0.4 },
            medium: { color: '#B8A070', size: 1.15, core: 0.2 },
            low: { color: '#6B7076', size: 0.9, core: 0 }
        };
        const span = TAU / Math.max(1, rows.length);
        return rows.map((row, i) => {
            const name = String(row?.name || '');
            const value = Number(row?.value || 0);
            const fill = Math.min(1, value / (ATTACK_SURFACE_NORM[name] || 100));
            const style = styles[String(row?.severity || 'low').toLowerCase()] || styles.low;
            return {
                a0: start - span / 2 + i * span,
                a1: start + span / 2 + i * span,
                count: 8 + Math.round(46 * fill),
                color: style.color,
                size: style.size,
                core: style.core,
                tag: ATTACK_SURFACE_TAG[name] || name.slice(0, 6).toUpperCase(),
                value: String(value)
            };
        });
    }

    drawRingTag(cx, cy, ring, rot, theta, tag, value, color, alpha) {
        const ctx = this.ctx;
        const p = this.ellipsePoint(cx, cy, ring.rx, ring.ry, rot, theta, 1.1);
        const right = Math.cos(theta) >= -0.05;
        const ty = p.y + (Math.sin(theta) < 0 ? -4 : 10);
        ctx.globalAlpha = alpha;
        ctx.font = '8px "Share Tech Mono", monospace';
        const tagW = ctx.measureText(tag).width;
        const valueW = ctx.measureText(value).width;
        const left = right ? p.x : p.x - tagW - valueW - 4;
        ctx.fillStyle = color;
        ctx.fillText(tag, left, ty);
        ctx.fillStyle = '#c8ccd4';
        ctx.fillText(value, left + tagW + 4, ty);
    }

    drawDecisionSpokes(cx, cy, ringByKey, rot, telemetry) {
        const ctx = this.ctx;
        const TAU = Math.PI * 2;
        const ringForVerdict = { audit: 'policy', allow: 'sandbox', deny: 'threat' };
        const effectiveVerdictFilter = this.ringDerivedVerdictFilter || this.verdictFilter;
        const processes = this.unitProcesses();
        const items = this.streamUnits()
            .map((lane) => ({ lane, a: this._rand01(this._blockSeed(`unit:${lane.unit}`)) * TAU }))
            .sort((p, q) => p.a - q.a);
        const minGap = Math.min(0.28, (TAU / Math.max(1, items.length)) * 0.6);
        for (let i = 1; i < items.length; i++) {
            if (items[i].a - items[i - 1].a < minGap) items[i].a = items[i - 1].a + minGap;
        }

        this.spokeHitAreas = [];
        let hoveredItem = null;
        items.forEach(({ lane, a }) => {
            const verdict = lane.verdict;
            const targetKey = ringForVerdict[verdict] || 'policy';
            const target = ringByKey[targetKey];
            const startPt = this.ellipsePoint(cx, cy, ringByKey.policy.rx, ringByKey.policy.ry, rot, a, 0.5);
            const endPt = this.ellipsePoint(cx, cy, target.rx, target.ry, rot, a, 1);
            const owners = processes.filter((row) => row.unit === lane.unit);
            const selected = this.isSelectedUnit(lane.unit);
            const hovered = Boolean(this.hoveredSpoke) && this.hoveredSpoke.unit === lane.unit;
            const verdictMatch = effectiveVerdictFilter === 'all' || effectiveVerdictFilter === verdict;
            const ringMatch = !this.focusedRingKey || this.focusedRingKey === targetKey;
            const depth = 0.5 + 0.5 * Math.sin(a);
            const alpha = (0.45 + 0.4 * depth) * (verdictMatch ? 1 : 0.25) * (ringMatch ? 1 : 0.35) * (lane.observer ? 0.55 : 1);
            const color = selected ? '#58b6d8' : (lane.observer && verdict === 'allow' ? '#6B7076' : this.verdictColor(verdict));

            const dx = endPt.x - startPt.x;
            const dy = endPt.y - startPt.y;
            const steps = Math.max(2, Math.floor(Math.hypot(dx, dy) / 6));
            ctx.globalAlpha = alpha * 0.8;
            ctx.fillStyle = color;
            for (let s = 1; s < steps; s++) {
                const f = s / steps;
                ctx.fillRect(startPt.x + dx * f - 0.8, startPt.y + dy * f - 0.8, 1.6, 1.6);
            }

            const r = Math.min(9, 2.6 + Math.log2(1 + lane.n) * 0.75);
            ctx.globalAlpha = Math.min(1, alpha * (hovered || selected ? 1.3 : 1));
            ctx.strokeStyle = color;
            ctx.lineWidth = 1.4;
            ctx.beginPath();
            ctx.arc(endPt.x, endPt.y, r, 0, TAU);
            ctx.stroke();
            if (selected) {
                ctx.beginPath();
                ctx.arc(endPt.x, endPt.y, r * 0.55, 0, TAU);
                ctx.fill();
            }
            if (selected || hovered) {
                ctx.globalAlpha = alpha * 0.5;
                ctx.lineWidth = 0.8;
                ctx.beginPath();
                ctx.arc(endPt.x, endPt.y, r + 3.5, 0, TAU);
                ctx.stroke();
            }
            if (hovered) hoveredItem = { lane, endPt, r, owners };

            this.spokeHitAreas.push({
                x: endPt.x,
                y: endPt.y,
                r: r + 3,
                pid: 0,
                unit: lane.unit,
                name: lane.unit
            });
        });

        if (!items.length) {
            ctx.globalAlpha = 0.85;
            ctx.fillStyle = '#6B7076';
            ctx.font = '8px "Share Tech Mono", monospace';
            ctx.textAlign = 'center';
            ctx.fillText(
                this.streamStatus ? `security stream ${this.streamStatus}` : `no security calls in ${STREAM_WINDOW_MS / 1000}s`,
                cx,
                cy + ringByKey.policy.ry * 0.5 + 24
            );
            ctx.textAlign = 'left';
        }
        ctx.globalAlpha = 1;
        return hoveredItem;
    }

    // Drawn after the verdict in the middle, which it would otherwise sit under.
    drawBeadTooltip(hoveredItem, cx) {
        const ctx = this.ctx;
        const { lane, endPt, r, owners } = hoveredItem;
        const top = [...lane.calls.entries()].sort((p, q) => q[1] - p[1]).slice(0, 3)
            .map(([call, n]) => `${call}×${n}`).join(' ');
        const verdictText = lane.denied
            ? `${lane.denied} refused (${lane.errno})`
            : (lane.unusual ? `${lane.unusual} unusual` : 'all usual');
        const owner = owners.length === 1
            ? ` · ${owners[0].name}:${owners[0].pid}`
            : (owners.length ? ` · ${owners.length} listed processes` : '');
        const text = `${lane.unit}${lane.observer ? ' (observer)' : ''}${owner} · ${lane.n} calls/${STREAM_WINDOW_MS / 1000}s · ${top} · ${verdictText} · max ${lane.maxBits.toFixed(1)} bits`;
        const lines = [text];
        const m = lane.mutation;
        if (m) {
            const cause = m.cause && m.cause.kind !== 'none'
                ? ` · after ${m.cause.kind}${m.cause.unit ? ` ${m.cause.unit}` : ''}${Number.isInteger(m.cause.ago) ? ` ${m.cause.ago}s before` : ''}`
                : '';
            const seen = Number.isInteger(m.seen) ? (m.seen ? ` · ${m.seen}× in training` : ' · never in training') : '';
            lines.push(`new path ${m.ngram.join('→')}${seen}${m.kin ? ` · a habit of ${m.kin}` : ''}${cause}`);
        }
        ctx.font = '8px "Share Tech Mono", monospace';
        const tw = Math.max(...lines.map((line) => ctx.measureText(line).width));
        const tx = Math.max(cx - 400, Math.min(endPt.x + r + 6, cx + 400 - tw));
        const ty = endPt.y - r - 6 - (lines.length - 1) * 11;
        ctx.globalAlpha = 0.92;
        ctx.fillStyle = 'rgba(10, 13, 18, 0.9)';
        ctx.fillRect(tx - 3, ty - 9, tw + 6, 1 + lines.length * 11);
        lines.forEach((line, i) => {
            ctx.fillStyle = i ? '#B8A070' : '#c8ccd4';
            ctx.fillText(line, tx, ty + i * 11);
        });
        ctx.globalAlpha = 1;
    }

    // How the running kernel and the host around it are locked down: one cell per knob,
    // worst first in each group; kernel groups on the first line, host groups on the second.
    drawKernelHardening(x, y, telemetry) {
        this.hardeningHitAreas = [];
        const hard = telemetry?.security_tools?.kernel_hardening;
        const host = telemetry?.security_tools?.host_hardening;
        if (!hard && !host) return;
        const ctx = this.ctx;
        const groups = [
            ['integrity', hard?.integrity, 0],
            ['sysctl', hard?.sysctl, 0],
            ['cpu', hard?.cpu, 0],
            ['kconfig', hard?.kconfig?.available === false ? [] : hard?.kconfig?.options, 0],
            ['patch', host?.patch, 1],
            ['ssh', host?.ssh, 1],
            ['mounts', host?.mounts, 1],
            ['firewall', host?.firewall, 1]
        ];
        const cell = 7;
        const pitch = 9;
        const rows = 2;
        const lineH = 46;
        let gx = x + 14;
        let line = 0;
        let right = gx;
        let hoveredTop = y + 22;
        ctx.font = '8px "Share Tech Mono", monospace';
        groups.forEach(([group, items, row]) => {
            if (row !== line) {
                right = Math.max(right, gx);
                gx = x + 14;
                line = row;
            }
            const labelY = y + 16 + row * lineH;
            const top = labelY + 6;
            const list = (Array.isArray(items) ? items : [])
                .slice()
                .sort((a, b) => (HARDENING_RANK[a.state] ?? 3) - (HARDENING_RANK[b.state] ?? 3));
            const known = list.filter((item) => item.state !== 'na');
            const good = known.filter((item) => item.state === 'good').length;
            const bad = known.filter((item) => item.state === 'bad').length;
            const cols = Math.max(1, Math.ceil(list.length / rows));
            const label = list.length ? `${group} ${good}/${known.length}` : `${group} n/a`;
            ctx.fillStyle = bad ? 'rgba(208, 160, 96, 0.9)' : '#6B7076';
            ctx.fillText(label, gx, labelY);
            list.forEach((item, i) => {
                const bx = gx + (i % cols) * pitch;
                const by = top + Math.floor(i / cols) * pitch;
                const color = HARDENING_COLOR[item.state];
                if (color) {
                    this.drawColorBlock(bx, by, cell, cell, color, this._blockSeed(`hard:${group}:${item.name}`));
                } else {
                    ctx.strokeStyle = 'rgba(107, 112, 118, 0.45)';
                    ctx.lineWidth = 0.8;
                    ctx.strokeRect(bx + 0.5, by + 0.5, cell - 1, cell - 1);
                }
                if (this.hoveredHardening && this.hoveredHardening.group === group && this.hoveredHardening.item.name === item.name) {
                    ctx.strokeStyle = '#58b6d8';
                    ctx.lineWidth = 1;
                    ctx.strokeRect(bx - 1.5, by - 1.5, cell + 3, cell + 3);
                    hoveredTop = top;
                }
                this.hardeningHitAreas.push({ x: bx - 1, y: by - 1, w: pitch, h: pitch, group, item });
            });
            gx += Math.max(cols * pitch, ctx.measureText(label).width + 4) + 16;
        });
        right = Math.max(right, gx);

        const hovered = this.hoveredHardening;
        if (!hovered) return;
        const text = this.describeHardening(hovered.group, hovered.item);
        const tw = ctx.measureText(text).width;
        const tx = Math.max(x + 8, Math.min(hovered.x, right - tw));
        const ty = hoveredTop + rows * pitch + 12;
        ctx.fillStyle = 'rgba(10, 13, 18, 0.92)';
        ctx.fillRect(tx - 3, ty - 9, tw + 6, 12);
        ctx.fillStyle = hovered.item.state === 'bad' ? '#D0A060' : '#c8ccd4';
        ctx.fillText(text, tx, ty);
    }

    describeHardening(group, item) {
        const hostWords = { good: 'ok', weak: 'weak', bad: 'open', na: 'unknown' };
        const state = {
            cpu: { good: '', bad: '', na: '' },
            kconfig: { good: 'built in', weak: 'not built', na: 'no config' },
            patch: hostWords,
            ssh: hostWords,
            mounts: hostWords,
            firewall: hostWords
        }[group] || { good: 'hardened', weak: 'partial', bad: 'open', na: 'n/a' };
        const word = state[item.state] ?? '';
        if (group === 'cpu') return `${item.name}: ${item.value || 'n/a'}`;
        if (group === 'kconfig') return `CONFIG_${item.name}=${item.value} · ${word}`;
        const missing = item.value === null || item.value === undefined;
        const value = missing ? (item.note || item.reason || 'unreadable') : String(item.value);
        const flags = Array.isArray(item.flags) && item.flags.length
            ? ` (${item.flags.map((flag) => `${flag.code} ${flag.name}`).join(', ')})`
            : '';
        const note = item.note && !missing ? ` (${item.note})` : '';
        const want = item.want !== undefined && item.state !== 'good' ? ` · want ${item.want}` : '';
        return `${item.name} = ${value}${flags}${note} · ${word}${want}`;
    }

    getSpokeHitAt(x, y) {
        for (const spoke of this.spokeHitAreas) {
            if (Math.hypot(x - spoke.x, y - spoke.y) <= spoke.r) return spoke;
        }
        return null;
    }

    getRingSectorAt(ring, x, y) {
        const TAU = Math.PI * 2;
        const c = Math.cos(ring.rot || 0);
        const s = Math.sin(ring.rot || 0);
        const dx = x - ring.cx;
        const dy = y - ring.cy;
        const u = dx * c + dy * s;
        const v = -dx * s + dy * c;
        const theta = Math.atan2(v / ring.ry, u / ring.rx);
        const sectors = ring.sectors || [];
        for (let i = 0; i < sectors.length; i++) {
            let th = theta;
            while (th < sectors[i].a0) th += TAU;
            while (th >= sectors[i].a0 + TAU) th -= TAU;
            if (th < sectors[i].a1) return { ringKey: ring.key, index: i };
        }
        return null;
    }

    drawSecurityCore(x, y, w, h, telemetry) {
        this.drawPanel(x, y, w, h, 'KERNEL SECURITY CORE', 'core');
        const core = telemetry?.security_core || {};
        const lsmEngines = Array.isArray(core.lsm_engines) ? core.lsm_engines : [];
        const seccompProcs = Array.isArray(core.seccomp_processes) ? core.seccomp_processes : [];
        const capProcs = Array.isArray(core.capabilities_processes) ? core.capabilities_processes : [];
        const stacking = Boolean(core.stacking_enabled);
        
        // Draw LSM engines section (left side).
        this.ctx.fillStyle = '#9ed4ff';
        this.ctx.font = '10px "Share Tech Mono", monospace';
        this.ctx.fillText('LSM POLICY ENGINES', x + 14, y + 38);
        if (stacking) {
            this.ctx.fillStyle = '#60d69d';
            this.ctx.fillText('STACKING: ON', x + w - 120, y + 38);
        }
        
        lsmEngines.forEach((engine, idx) => {
            const yy = y + 52 + idx * 32;
            const name = String(engine.name || 'LSM');
            const status = String(engine.status || 'unknown');
            const audit = telemetry?.security_tools?.audit_denials;
            const denials = name === 'AppArmor' && audit?.available ? `${audit.apparmor_denied} denied` : '';
            const hooks = Array.isArray(engine.hooks) ? engine.hooks : [];
            
            this.drawRoundedRect(x + 12, yy - 14, Math.floor(w * 0.48), 26, 4);
            this.ctx.fillStyle = status === 'enforcing' ? 'rgba(32, 52, 81, 0.72)' : 'rgba(10, 14, 20, 0.46)';
            this.ctx.fill();
            this.ctx.strokeStyle = status === 'enforcing' ? 'rgba(124, 178, 255, 0.65)' : 'rgba(112, 123, 140, 0.28)';
            this.ctx.lineWidth = 0.9;
            this.ctx.stroke();
            
            this.ctx.fillStyle = status === 'enforcing' ? '#d9ecff' : 'rgba(185, 200, 220, 0.62)';
            this.ctx.font = '10px "Share Tech Mono", monospace';
            this.ctx.fillText(name, x + 16, yy);
            this.ctx.fillStyle = status === 'enforcing' ? '#60d69d' : '#8a9cea';
            this.ctx.fillText(denials, x + Math.floor(w * 0.28), yy);
            this.ctx.fillStyle = 'rgba(185, 200, 220, 0.72)';
            this.ctx.font = '8px "Share Tech Mono", monospace';
            this.ctx.fillText(hooks.slice(0, 2).join(', '), x + 16, yy + 12);
        });
        
        // Draw seccomp section (top right).
        const seccompY = y + 52;
        this.ctx.fillStyle = '#9ed4ff';
        this.ctx.font = '10px "Share Tech Mono", monospace';
        this.ctx.fillText('SECCOMP SANDBOX', x + Math.floor(w * 0.52), seccompY - 14);
        
        seccompProcs.slice(0, 3).forEach((proc, idx) => {
            const yy = seccompY + idx * 32;
            const pid = Number(proc.pid || 0);
            const name = String(proc.name || 'proc').slice(0, 10);
            const mode = String(proc.mode || 'none');
            const allowed = Array.isArray(proc.allowed_syscalls) ? proc.allowed_syscalls : [];
            const blocked = Array.isArray(proc.blocked_syscalls) ? proc.blocked_syscalls : [];
            
            this.drawRoundedRect(x + Math.floor(w * 0.52), yy - 14, Math.floor(w * 0.46), 26, 4);
            this.ctx.fillStyle = mode === 'strict' ? 'rgba(32, 52, 81, 0.72)' : (mode === 'filter' ? 'rgba(22, 34, 52, 0.56)' : 'rgba(10, 14, 20, 0.46)');
            this.ctx.fill();
            this.ctx.strokeStyle = mode === 'strict' ? '#60d69d' : (mode === 'filter' ? '#f4c977' : 'rgba(112, 123, 140, 0.28)');
            this.ctx.lineWidth = 0.9;
            this.ctx.stroke();
            
            this.ctx.fillStyle = '#d8e5f7';
            this.ctx.font = '9px "Share Tech Mono", monospace';
            this.ctx.fillText(`${name}:${pid}`, x + Math.floor(w * 0.54), yy);
            this.ctx.fillStyle = mode === 'strict' ? '#60d69d' : '#f4c977';
            this.ctx.fillText(`${allowed.length} allow`, x + Math.floor(w * 0.54), yy + 12);
            this.ctx.fillStyle = '#eb7e7e';
            this.ctx.fillText(`${blocked.length} block`, x + Math.floor(w * 0.72), yy + 12);
        });
        
        // Draw capabilities section (bottom).
        const capY = y + Math.floor(h * 0.48);
        this.ctx.fillStyle = '#9ed4ff';
        this.ctx.font = '10px "Share Tech Mono", monospace';
        this.ctx.fillText('CAPABILITIES (GRANULAR RIGHTS)', x + 14, capY);
        
        capProcs.slice(0, 4).forEach((proc, idx) => {
            const yy = capY + 18 + idx * 28;
            const pid = Number(proc.pid || 0);
            const name = String(proc.name || 'proc').slice(0, 10);
            const caps = Array.isArray(proc.capabilities) ? proc.capabilities : [];
            const dangerous = Array.isArray(proc.dangerous_caps) ? proc.dangerous_caps : [];
            
            this.drawRoundedRect(x + 12, yy - 12, w - 24, 22, 4);
            this.ctx.fillStyle = dangerous.length > 0 ? 'rgba(32, 52, 81, 0.72)' : 'rgba(10, 14, 20, 0.46)';
            this.ctx.fill();
            this.ctx.strokeStyle = dangerous.length > 0 ? '#eb7e7e' : 'rgba(112, 123, 140, 0.28)';
            this.ctx.lineWidth = 0.9;
            this.ctx.stroke();
            
            this.ctx.fillStyle = '#d8e5f7';
            this.ctx.font = '9px "Share Tech Mono", monospace';
            this.ctx.fillText(`${name}:${pid}`, x + 16, yy + 2);
            
            // Draw capability "keys" as small squares.
            const keySize = 6;
            const keySpacing = 8;
            let keyX = x + Math.floor(w * 0.28);
            caps.slice(0, 12).forEach((cap, capIdx) => {
                const isDangerous = dangerous.includes(cap);
                this.ctx.fillStyle = isDangerous ? '#eb7e7e' : (cap.startsWith('CAP_SYS') ? '#f4c977' : '#60d69d');
                this.ctx.fillRect(keyX + capIdx * keySpacing, yy + 6, keySize, keySize);
                this.ctx.strokeStyle = '#0e1621';
                this.ctx.lineWidth = 0.5;
                this.ctx.strokeRect(keyX + capIdx * keySpacing, yy + 6, keySize, keySize);
            });
            
            if (dangerous.length > 0) {
                this.ctx.fillStyle = '#eb7e7e';
                this.ctx.font = '8px "Share Tech Mono", monospace';
                this.ctx.fillText(`⚠ ${dangerous.slice(0, 2).join(', ')}`, x + Math.floor(w * 0.78), yy + 2);
            }
        });
        
        // Draw enforcement flow arrow (center).
        const flowY = y + Math.floor(h * 0.42);
        const flowX = x + Math.floor(w * 0.5);
        this.ctx.strokeStyle = 'rgba(124, 178, 255, 0.45)';
        this.ctx.lineWidth = 1.2;
        this.ctx.beginPath();
        this.ctx.moveTo(flowX - 40, flowY);
        this.ctx.lineTo(flowX + 40, flowY);
        this.ctx.stroke();
        this.ctx.beginPath();
        this.ctx.moveTo(flowX + 35, flowY - 3);
        this.ctx.lineTo(flowX + 40, flowY);
        this.ctx.lineTo(flowX + 35, flowY + 3);
        this.ctx.stroke();
        this.ctx.fillStyle = 'rgba(180, 196, 220, 0.86)';
        this.ctx.font = '8px "Share Tech Mono", monospace';
        this.ctx.fillText('ENFORCEMENT FLOW', flowX - 38, flowY - 6);
    }

    drawHeaderStats(telemetry) {
        const meta = telemetry?.meta || {};
        this.ctx.fillStyle = 'rgba(179, 203, 232, 0.92)';
        this.ctx.font = '11px "Share Tech Mono", monospace';
        const refused = this.streamEvents.filter((event) => event.denied).length;
        this.ctx.fillText(this.streamStatus ? `security calls/s n/a` : `security calls/s ${this.streamRate.toFixed(1)}`, 26, 114);
        this.ctx.fillText(`refused ${refused}/${STREAM_WINDOW_MS / 1000}s`, 226, 114);
        this.ctx.fillText(`mode ${String(meta.mode || 'n/a')}`, 356, 114);
        this.ctx.fillText(
            `trust T:${meta.trusted || 0} O:${meta.observe || 0} S:${meta.suspicious || 0} B:${meta.blocked || 0}`,
            530,
            114
        );
        const audit = telemetry?.security_tools?.audit_denials;
        if (audit?.available) {
            const hours = Number(audit.covered_s || 0) / 3600;
            const span = hours >= 1 ? `${hours.toFixed(hours >= 10 ? 0 : 1)}h` : `${Math.round(hours * 60)}m`;
            this.ctx.fillText(`audit ${span}: apparmor ${audit.apparmor_denied} · seccomp ${audit.seccomp}`, 700, 114);
        } else {
            this.ctx.fillText(`audit log ${audit?.reason || 'n/a'}`, 700, 114);
        }
        this.ctx.fillText(`seccomp coverage ${Number(meta.seccomp_coverage_percent || 0).toFixed(2)}%`, 960, 114);
        this.ctx.fillStyle = 'rgba(180, 196, 220, 0.86)';
        if (audit?.available) {
            const ops = Object.entries(audit.by_operation || {}).map(([op, n]) => `${op} ${n}`).join(' · ');
            const age = audit.last_age_s;
            const ago = typeof age !== 'number' ? '' : (age >= 3600 ? `${Math.round(age / 3600)}h` : (age >= 60 ? `${Math.round(age / 60)}m` : `${Math.round(age)}s`));
            const parts = [];
            if (ops) parts.push(`apparmor ops: ${ops}`);
            if (ago) parts.push(`last denial ${ago} ago`);
            this.ctx.fillText(parts.length ? parts.join(' · ') : 'no denials in the window', 700, 132);
        }
        const selected = this.selectedProcessFilter;
        if (selected) {
            const who = selected.pid ? `${selected.name}:${selected.pid}` : selected.name;
            this.ctx.fillText(`selected: ${who} · unit ${selected.unit || 'unknown'} (click again to clear)`, 26, 132);
        } else {
            this.ctx.fillText('tip: click a bead, a table row, a matrix column, a pool bar or a capability row to pick a process', 26, 132);
        }
    }

    drawPanelSpotlight() {
        if (!this.panelSpotlight || !this.ctx) return;
        const rect = this.panelRects[this.panelSpotlight.panelKey];
        if (!rect) return;
        const now = performance.now();
        const elapsed = now - Number(this.panelSpotlight.startedAt || now);
        const duration = Math.max(800, Number(this.panelSpotlight.durationMs || 1800));
        if (elapsed >= duration) {
            this.panelSpotlight = null;
            return;
        }

        const t = elapsed / duration;
        const pulse = 0.5 + 0.5 * Math.sin(elapsed * 0.012);
        const alpha = (1 - t) * (0.34 + pulse * 0.24);
        const expand = 4 + pulse * 7;
        const x = rect.x - expand;
        const y = rect.y - expand;
        const w = rect.w + expand * 2;
        const h = rect.h + expand * 2;

        this.ctx.save();
        this.drawRoundedRect(x, y, w, h, 10);
        this.ctx.strokeStyle = `rgba(154, 220, 255, ${alpha.toFixed(3)})`;
        this.ctx.lineWidth = 2.1 + pulse * 1.3;
        this.ctx.stroke();
        this.ctx.restore();
    }

    drawScene() {
        if (!this.ctx || !this.canvas) return;
        const w = window.innerWidth;
        const h = window.innerHeight;
        this.ctx.clearRect(0, 0, w, h);
        this.tick += 1;

        // Match crypto page background treatment.
        const bg = this.ctx.createRadialGradient(
            w * 0.5,
            h * 0.4,
            0,
            w * 0.5,
            h * 0.4,
            Math.max(w, h) * 0.72
        );
        bg.addColorStop(0, '#121821');
        bg.addColorStop(0.7, '#0a0d12');
        bg.addColorStop(1, '#0a0d12');
        this.ctx.fillStyle = bg;
        this.ctx.fillRect(0, 0, w, h);

        // Grid backdrop.
        this.ctx.strokeStyle = 'rgba(108, 120, 139, 0.14)';
        this.ctx.lineWidth = 0.9;
        for (let x = 0; x < w; x += 54) {
            this.ctx.beginPath();
            this.ctx.moveTo(x, 0);
            this.ctx.lineTo(x, h);
            this.ctx.stroke();
        }
        for (let y = 0; y < h; y += 42) {
            this.ctx.beginPath();
            this.ctx.moveTo(0, y);
            this.ctx.lineTo(w, y);
            this.ctx.stroke();
        }

        if (!this.telemetry) return;
        this.drawHeaderStats(this.telemetry);

        // Reference segments (DNA HUD): left strip · hero orbits · bottom bars · bottom table.
        const gap = 12;
        const topY = 148;
        const contentH = h - topY - gap;
        const leftW = Math.max(200, Math.min(248, Math.floor(w * 0.17)));
        const leftX = gap;
        const mainX = leftX + leftW + gap;
        const mainW = w - mainX - gap;

        const heroH = Math.max(280, Math.floor(contentH * 0.58));
        const bottomH = Math.max(160, contentH - heroH - gap);
        const bottomY = topY + heroH + gap;

        const capsH = Math.floor(contentH * 0.66);
        const gaugesY = topY + capsH + gap;
        const gaugesH = contentH - capsH - gap;

        const poolW = Math.floor(mainW * 0.26);
        const currentW = Math.floor(mainW * 0.3);
        const tableW = mainW - poolW - currentW - gap * 2;
        const currentX = mainX + poolW + gap;
        const tableX = currentX + currentW + gap;

        this.panelRects = {
            caps: { x: leftX, y: topY, w: leftW, h: capsH },
            gauges: { x: leftX, y: gaugesY, w: leftW, h: gaugesH },
            core: { x: mainX, y: topY, w: mainW, h: heroH },
            pool: { x: mainX, y: bottomY, w: poolW, h: bottomH },
            current: { x: currentX, y: bottomY, w: currentW, h: bottomH },
            table: { x: tableX, y: bottomY, w: tableW, h: bottomH }
        };

        this.capabilityRowHitAreas = [];
        this.trustNodeHitAreas = [];
        this.drawCapabilityMatrix(leftX, topY, leftW, capsH, this.telemetry);
        this.drawSecurityGauges(leftX, gaugesY, leftW, gaugesH, this.telemetry);
        this.drawGhostShellSecurityRings(mainX, topY, mainW, heroH, this.telemetry);
        this.drawTrustPool(mainX, bottomY, poolW, bottomH, this.telemetry);
        this.drawSecurityCurrent(currentX, bottomY, currentW, bottomH);
        this.drawDecisionTable(tableX, bottomY, tableW, bottomH, this.telemetry);
        if (this.showSecurityCorePanel) {
            this.hardeningHitAreas = [];
            this.drawSecurityCore(mainX, topY, mainW, heroH, this.telemetry);
        } else {
            this.drawKernelHardening(mainX, topY, this.telemetry);
        }
        this.drawPanelSpotlight();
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
        this.fetchSecurityStream();
        if (this.telemetryInterval) clearInterval(this.telemetryInterval);
        this.telemetryInterval = setInterval(() => {
            if (!this.isActive) return;
            this.fetchTelemetry();
            this.fetchSecurityStream();
            this.fetchFingerprint();
        }, this.telemetryPollMs);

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
        if (this.container) {
            this.container.style.display = 'none';
            this.container.style.visibility = 'hidden';
            this.container.style.pointerEvents = 'none';
        }
        if (this.canvas) {
            this.canvas.style.cursor = 'default';
        }
    }

    onResize() {
        if (!this.canvas) return;
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        this.canvas.width = Math.floor(window.innerWidth * dpr);
        this.canvas.height = Math.floor(window.innerHeight * dpr);
        this.canvas.style.width = `${window.innerWidth}px`;
        this.canvas.style.height = `${window.innerHeight}px`;
        if (this.ctx) this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
}

window.SecuritySubsystemVisualization = SecuritySubsystemVisualization;
debugLog('🛡️ security-belt.js: SecuritySubsystemVisualization exported to window');
