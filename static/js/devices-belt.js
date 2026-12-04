// Device Control Surface Visualization
// Version: 28 — bus → device plug → driver socket → class → /dev, real driver-model counters;
// a clicked device opens in depth (its path through the kernel) and why its driver won.

debugLog('🧲 devices-belt.js v28: Script loading...');

const BINDING_Y = {
    strip: 3.16, frameTop: 2.82, dev: 2.4, devTop: 2.64, devBottom: 2.16, userLine: 2.02,
    tabTop: 1.86, tab: 1.68, top: 1.5, edge: 0.5, bottom: -0.5,
    pinBreakTop: -0.68, irq: -0.83, pinBreakBottom: -0.98, rail: -1.15, bus: -1.38, ground: -1.7, frameBottom: -1.92
};
const BINDING_LIFT = 0.22;
const TOOTH_HEIGHTS = [0.08, 0.13, 0.18];
const OPEN_RECESS = 0.24;
// World units at z≈0.15 per half screen height (camera z 13.2, fov 45).
const VIEW_HALF_HEIGHT = 5.4;
const LABEL_COLUMN = 1.25;
const VIRTUAL_WIDTH = 2.3;
const MAX_PITCH = 1.05;
const FOCUS_PIECE = 1.7;
const LABEL_WORLD_PER_PX = 0.33 * 1.72 / 96;
const CLASS_COLOR = { block: 0xb8c7da, net: 0x7fd8ff, input: 0xc9a6ff, tty: 0xbfc8d8, drm: 0xbfc8d8, sound: 0xbfc8d8 };
const CLASS_CATEGORY = { block: 'block', net: 'net', input: 'input', tty: 'char', drm: 'gpu', sound: 'char' };
const CANDIDATE_COLOR = { bound: 0xb8c7da, loaded: 0x8a9a8a, blacklisted: 0xd0a060, 'not loaded': 0x6b7076 };
const STATUS_TEXT = { refused: 'LOADED, NOT BOUND', blacklisted: 'BLACKLISTED', 'not loaded': 'NOT LOADED', 'no driver': 'NO DRIVER' };
const CLASS_OPS = { block: 'blk_mq_ops', net: 'net_device_ops', drm: 'drm_driver', input: 'evdev handler', tty: 'tty_operations', sound: 'snd_pcm_ops' };
const CLASS_NODE = { block: '/dev/', drm: '/dev/dri/', input: '/dev/input/', tty: '/dev/', sound: '/dev/snd/' };

class DevicesBeltVisualization {
    constructor() {
        this.scene = null;
        this.camera = null;
        this.renderer = null;
        this.container = null;
        this.isActive = false;
        this.animationId = null;
        this.exitButton = null;
        this.overlayNodes = [];
        this.resizeHandler = null;
        this.telemetryInterval = null;
        this.telemetryErrorNode = null;
        this.deviceDetailNode = null;
        this.raycaster = null;
        this.mouse = null;
        this.pointerMoveHandler = null;
        this.pointerClickHandler = null;
        this.interactiveDeviceNodes = [];
        this.selectedDeviceKey = null;
        this.deviceLookup = {};

        this.ringGuides = [];
        this.subsystemNodes = [];
        this.deviceNodes = [];
        this.bindingNodes = [];
        this.bindingPickNodes = [];
        this.bindingIrqLabels = {};
        this.bindingSignature = null;
        this.bindingColumns = [];
        this.bindingLayout = null;
        this.bindingMeta = null;
        this.bindingDevices = [];
        this.lastBinding = null;
        this.lastDevices = [];
        this.hoverTarget = null;
        this.focusKey = null;
        this.focusDetail = null;
        this.focusButton = null;

        this.subsystemOrder = ['block', 'net', 'char', 'input', 'usb'];
        this.busOrder = ['pcie', 'usb', 'virtual', 'net'];
        this.busLabels = {
            pcie: 'PCIe BUS',
            usb: 'USB BUS',
            virtual: 'VIRTUAL BUS',
            net: 'NET IFACE'
        };
        this.subsystemColors = {
            block: 0xb8c7da,
            net: 0x7fd8ff,
            char: 0xbfc8d8,
            input: 0xc9a6ff,
            usb: 0x8ff0d2
        };
        this.busColors = {
            pcie: 0xb8c7da,
            usb: 0x8ff0d2,
            virtual: 0xbfc8d8,
            net: 0x7fd8ff
        };
    }

    init(containerId = 'devices-belt-container') {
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
                background: radial-gradient(circle at 48% 42%, #111b1f 0%, #081014 62%, #030608 100%);
                z-index: 9999;
                display: none;
                visibility: hidden;
                pointer-events: none;
                overflow: hidden;
            `;
            document.body.appendChild(this.container);
        }

        let webglSupported = false;
        try {
            const canvas = document.createElement('canvas');
            webglSupported = !!(canvas.getContext('webgl') || canvas.getContext('experimental-webgl'));
        } catch (e) {
            webglSupported = false;
        }
        if (!webglSupported) {
            alert('WebGL is required for Devices view.');
            return false;
        }

        this.scene = new THREE.Scene();
        this.scene.background = new THREE.Color(0x070c10);

        this.camera = new THREE.PerspectiveCamera(45, window.innerWidth / window.innerHeight, 0.1, 1000);
        this.camera.position.set(0, 0.15, 13.2);
        this.camera.lookAt(0, 0, 0);

        this.renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
        this.renderer.setSize(window.innerWidth, window.innerHeight);
        this.renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
        this.container.appendChild(this.renderer.domElement);
        this.raycaster = new THREE.Raycaster();
        this.mouse = new THREE.Vector2();
        this.pointerMoveHandler = (event) => this.onPointerMove(event);
        this.pointerClickHandler = (event) => this.onPointerClick(event);
        this.renderer.domElement.addEventListener('pointermove', this.pointerMoveHandler);
        this.renderer.domElement.addEventListener('click', this.pointerClickHandler);

        // Intentionally no scene lights: flat HUD look (no 3D shading/highlights).

        this.createBaseScene();
        this.createOverlayUI();
        this.addExitButton();

        this.resizeHandler = () => this.onResize();
        window.addEventListener('resize', this.resizeHandler);

        this.keyHandler = (event) => {
            if (event.key !== 'Escape') return;
            if (this.drillScrim && this.drillScrim.style.display === 'block') this.closeDrill();
            else if (this.focusKey) this.exitFocus();
        };
        window.addEventListener('keydown', this.keyHandler);

        return true;
    }

    createBaseScene() {
        const gridMat = new THREE.LineBasicMaterial({ color: 0x54d8e8, transparent: true, opacity: 0.06 });
        for (let x = -8.8; x <= 8.8; x += 0.72) {
            const geo = new THREE.BufferGeometry().setFromPoints([
                new THREE.Vector3(x, -5.4, -0.6),
                new THREE.Vector3(x, 5.4, -0.6)
            ]);
            const line = new THREE.Line(geo, gridMat.clone());
            this.scene.add(line);
            this.ringGuides.push(line);
        }
        for (let y = -5.2; y <= 5.2; y += 0.58) {
            const geo = new THREE.BufferGeometry().setFromPoints([
                new THREE.Vector3(-8.8, y, -0.6),
                new THREE.Vector3(8.8, y, -0.6)
            ]);
            const line = new THREE.Line(geo, gridMat.clone());
            this.scene.add(line);
            this.ringGuides.push(line);
        }

        this.createCoreLabel();
    }

    createCoreLabel() {
        if (this.coreLabel) {
            this.disposeObjects([this.coreLabel]);
            this.ringGuides = this.ringGuides.filter((obj) => obj !== this.coreLabel);
        }
        this.coreLabel = this.createLabelSprite('LINUX DEVICE CONTROL SURFACE', '#bff9ff', 560, 15, 3.45, 0.42, 0.42);
        this.coreLabel.position.set(-3.75, 3.72, 0.002);
        this.scene.add(this.coreLabel);
        this.ringGuides.push(this.coreLabel);
    }

    snapSprites() {
        if (!this.camera || !this.renderer) return;
        this.camera.updateMatrixWorld();
        const W = this.renderer.domElement.width;
        const H = this.renderer.domElement.height;
        const v = new THREE.Vector3();
        this.scene.children.forEach((obj) => {
            const texel = obj.isSprite ? obj.userData.texel : null;
            if (!texel) return;
            if (!texel.anchor) texel.anchor = obj.position.clone();
            obj.position.copy(texel.anchor);
            const ppu = this.pixelsPerUnit(-v.copy(obj.position).applyMatrix4(this.camera.matrixWorldInverse).z);
            obj.scale.set(texel.w / ppu, texel.h / ppu, 1);
            v.copy(obj.position).project(this.camera);
            const left = (v.x + 1) / 2 * W - texel.w / 2;
            const top = (1 - v.y) / 2 * H - texel.h / 2;
            obj.position.x += (Math.round(left) - left) / ppu;
            obj.position.y -= (Math.round(top) - top) / ppu;
        });
    }

    createOverlayUI() {
        const title = document.createElement('div');
        title.style.cssText = `
            position: absolute;
            top: 20px;
            left: 50%;
            transform: translateX(-50%);
            color: #c8ccd4;
            font-family: 'Share Tech Mono', monospace;
            font-size: 24px;
            letter-spacing: 1px;
            white-space: nowrap;
            z-index: 1001;
        `;
        title.textContent = 'DEVICE CONTROL SURFACE (in development)';
        this.container.appendChild(title);
        this.overlayNodes.push(title);

        const subtitle = document.createElement('div');
        subtitle.style.cssText = `
            position: absolute;
            top: 68px;
            left: 50%;
            transform: translateX(-50%);
            color: #9aa2aa;
            font-family: 'Share Tech Mono', monospace;
            font-size: 11px;
            z-index: 1001;
        `;
        subtitle.textContent = 'hardware bus below -> device plug -> driver socket -> class -> /dev above';
        this.container.appendChild(subtitle);
        this.overlayNodes.push(subtitle);

        const legend = document.createElement('div');
        legend.style.cssText = `
            position: absolute;
            bottom: 30px;
            right: 24px;
            color: #c8ccd4;
            font-family: 'Share Tech Mono', monospace;
            font-size: 10px;
            z-index: 1001;
            background: rgba(12, 18, 28, 0.82);
            border: 1px solid rgba(160, 170, 190, 0.25);
            border-radius: 6px;
            padding: 10px 12px;
            max-width: 330px;
            line-height: 1.45;
            pointer-events: none;
        `;
        window.setSafeHtml(legend, `
            <div style="color:#54d8e8; margin-bottom:6px;">HOW TO READ</div>
            teeth: ID fields the device reports (modalias)<br>
            socket: the driver's alias line; notch = pinned ID, wide recess = wildcard<br>
            dashed: other drivers whose alias also fits (grey loaded, amber blacklisted)<br>
            pins: BARs (grey) and IRQ lines (cyan)
        `);
        this.container.appendChild(legend);
        this.overlayNodes.push(legend);

        const detail = document.createElement('div');
        detail.style.cssText = `
            position: absolute;
            left: 24px;
            bottom: 26px;
            width: 360px;
            color: #bff9ff;
            font-family: 'Share Tech Mono', monospace;
            font-size: 10px;
            z-index: 1001;
            background: rgba(3, 9, 12, 0.76);
            border: 1px solid rgba(84, 216, 232, 0.36);
            box-shadow: 0 0 18px rgba(84, 216, 232, 0.08);
            border-radius: 4px;
            padding: 10px 12px;
            line-height: 1.5;
            pointer-events: none;
        `;
        window.setSafeHtml(detail, this.formatDeviceDetail(null));
        this.container.appendChild(detail);
        this.overlayNodes.push(detail);
        this.deviceDetailNode = detail;

        this.createDrillOverlay();

        const err = document.createElement('div');
        err.style.cssText = `
            position: absolute;
            bottom: 8px;
            right: 24px;
            color: #a9aeb5;
            font-family: 'Share Tech Mono', monospace;
            font-size: 10px;
            z-index: 1001;
            opacity: 0.85;
            max-width: 48vw;
            text-align: right;
        `;
        this.container.appendChild(err);
        this.overlayNodes.push(err);
        this.telemetryErrorNode = err;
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
            background: rgba(12, 18, 28, 0.9);
            border: 1px solid rgba(160, 170, 190, 0.35);
            color: #c8ccd4;
            font-family: 'Share Tech Mono', monospace;
            font-size: 12px;
            cursor: pointer;
            z-index: 1001;
            transition: all 0.25s ease;
        `;
        btn.onmouseenter = () => {
            btn.style.background = 'rgba(20, 26, 36, 0.95)';
            btn.style.color = '#fff';
        };
        btn.onmouseleave = () => {
            btn.style.background = 'rgba(12, 18, 28, 0.9)';
            btn.style.color = '#c8ccd4';
        };
        btn.onclick = () => {
            if (window.kernelContextMenu) {
                window.kernelContextMenu.deactivateViews();
            } else {
                // Standalone page (e.g. /linux-devices-subsystem): go home like
                // the other subsystem pages instead of leaving a blank view.
                window.location.assign('/');
            }
        };
        this.container.appendChild(btn);
        this.exitButton = btn;

        if (this.focusButton && this.focusButton.parentNode) {
            this.focusButton.parentNode.removeChild(this.focusButton);
        }
        const back = document.createElement('button');
        back.textContent = '\u2190 ALL DEVICES (Esc)';
        back.style.cssText = btn.style.cssText;
        back.style.right = 'auto';
        back.style.left = '20px';
        back.style.display = this.focusKey ? 'block' : 'none';
        back.onmouseenter = () => { back.style.background = 'rgba(20, 26, 36, 0.95)'; back.style.color = '#fff'; };
        back.onmouseleave = () => { back.style.background = 'rgba(12, 18, 28, 0.9)'; back.style.color = '#c8ccd4'; };
        back.onclick = () => this.exitFocus();
        this.container.appendChild(back);
        this.overlayNodes.push(back);
        this.focusButton = back;
    }

    // Device pixels per world unit for a sprite `depth` units in front of the camera.
    pixelsPerUnit(depth = 13.05) {
        const height = this.renderer ? this.renderer.domElement.height : window.innerHeight;
        const fov = this.camera ? this.camera.fov : 45;
        return height / (2 * Math.tan((fov / 2) * Math.PI / 180) * depth);
    }

    // The texture is drawn at the size it lands on screen (one texel per device pixel,
    // no mipmaps, no glow); snapSprites() then puts each texel on a pixel.
    createLabelSprite(text, color = '#c8ccd4', width = 220, fontSize = 28, scaleX = 1.8, scaleY = 0.52, letterSpacing = 0.3, align = 'center') {
        const sceneTextScale = 1.72;
        const ppu = this.pixelsPerUnit();
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(2, Math.round(scaleX * sceneTextScale * ppu));
        canvas.height = Math.max(2, Math.round(scaleY * sceneTextScale * ppu));
        const sx = canvas.width / width;
        const sy = canvas.height / 96;
        const stretch = Math.abs(sx / sy - 1) < 0.03 ? 1 : sx / sy;
        const ctx = canvas.getContext('2d');
        ctx.setTransform(stretch, 0, 0, 1, 0, 0);
        const px = fontSize * sy;
        ctx.font = `700 ${px.toFixed(2)}px "Share Tech Mono", monospace`;
        ctx.fillStyle = color;
        ctx.strokeStyle = 'rgba(0, 0, 0, 0.92)';
        ctx.lineWidth = Math.max(1, px * 0.16);
        ctx.lineJoin = 'round';
        ctx.textAlign = 'left';
        ctx.textBaseline = 'middle';
        const spacing = letterSpacing * sy;
        const span = canvas.width / stretch;
        const lines = String(text || '').toUpperCase().split('\n');
        const lineHeight = px * 1.25;
        const startY = canvas.height / 2 - ((lines.length - 1) * lineHeight) / 2;
        lines.forEach((line, lineIdx) => {
            const chars = Array.from(line);
            const widths = chars.map((ch) => ctx.measureText(ch).width);
            const total = widths.reduce((acc, w) => acc + w, 0) + spacing * Math.max(0, chars.length - 1);
            let x = align === 'left' ? Math.round(4 * sx / stretch) : Math.round((span - total) / 2);
            const y = Math.round(startY + lineIdx * lineHeight);
            chars.forEach((ch, idx) => {
                ctx.strokeText(ch, x, y);
                ctx.fillText(ch, x, y);
                x += widths[idx] + spacing;
            });
        });

        const texture = new THREE.CanvasTexture(canvas);
        texture.generateMipmaps = false;
        texture.minFilter = THREE.LinearFilter;
        texture.magFilter = THREE.LinearFilter;
        texture.needsUpdate = true;
        const material = new THREE.SpriteMaterial({
            map: texture,
            transparent: true,
            depthWrite: false,
            depthTest: false
        });
        const sprite = new THREE.Sprite(material);
        sprite.userData.texel = { w: canvas.width, h: canvas.height };
        sprite.scale.set(canvas.width / ppu, canvas.height / ppu, 1);
        return sprite;
    }

    circlePoints(radius, segments = 72, center = new THREE.Vector3(0, 0, 0), z = 0) {
        return Array.from({ length: segments }, (_, i) => {
            const a = (i / segments) * Math.PI * 2;
            return new THREE.Vector3(center.x + Math.cos(a) * radius, center.y + Math.sin(a) * radius, z);
        });
    }

    createTopologyNode(label, position, radius, color, options = {}) {
        const fill = new THREE.Mesh(
            new THREE.CircleGeometry(radius, options.segments || 28),
            new THREE.MeshBasicMaterial({
                color: options.fillColor || 0x000000,
                transparent: true,
                opacity: options.fillOpacity ?? 0.93,
                depthWrite: false
            })
        );
        fill.position.copy(position);
        this.scene.add(fill);

        const outline = new THREE.LineLoop(
            new THREE.BufferGeometry().setFromPoints(this.circlePoints(radius, options.segments || 36, position, 0.002)),
            new THREE.LineBasicMaterial({ color, transparent: true, opacity: options.opacity ?? 0.9 })
        );
        this.scene.add(outline);

        const text = this.createLabelSprite(
            label,
            options.labelColor || '#f2f5fa',
            options.labelWidth || 220,
            options.fontSize || 11,
            options.scaleX || 1.2,
            options.scaleY || 0.28,
            0.25
        );
        text.position.set(position.x, position.y + (options.labelOffsetY ?? 0), 0.006);
        this.scene.add(text);

        const target = options.target || this.deviceNodes;
        target.push(fill, outline, text);
        return { fill, outline, label: text };
    }

    createBoxNode(label, position, size, color, options = {}) {
        const geom = new THREE.BoxGeometry(size.x, size.y, size.z || 0.08);
        const fill = new THREE.Mesh(
            geom,
            new THREE.MeshBasicMaterial({
                color: options.fillColor || 0x05080c,
                transparent: true,
                opacity: options.fillOpacity ?? 0.74,
                depthWrite: false
            })
        );
        fill.position.copy(position);
        this.scene.add(fill);

        const edge = new THREE.LineSegments(
            new THREE.EdgesGeometry(geom),
            new THREE.LineBasicMaterial({ color, transparent: true, opacity: options.opacity ?? 0.62 })
        );
        edge.position.copy(position);
        this.scene.add(edge);

        const text = this.createLabelSprite(
            label,
            options.labelColor || '#dbe7f4',
            options.labelWidth || 280,
            options.fontSize || 9,
            options.scaleX || 1.28,
            options.scaleY || 0.24,
            0.24
        );
        text.position.set(position.x, position.y + (options.labelOffsetY ?? 0), position.z + 0.08);
        this.scene.add(text);

        const target = options.target || this.deviceNodes;
        target.push(fill, edge, text);
        return { fill, edge, label: text };
    }

    createStaticLine(points, color = 0x54d8e8, opacity = 0.35, target = this.deviceNodes) {
        const line = new THREE.Line(
            new THREE.BufferGeometry().setFromPoints(points),
            new THREE.LineBasicMaterial({ color, transparent: true, opacity })
        );
        this.scene.add(line);
        target.push(line);
        return line;
    }

    clearDynamicObjects() {
        this.disposeObjects([...this.subsystemNodes, ...this.deviceNodes]);
        this.subsystemNodes = [];
        this.deviceNodes = [];
        this.interactiveDeviceNodes = [];
        this.deviceLookup = {};
    }

    disposeObjects(objects) {
        objects.forEach((obj) => {
            this.scene.remove(obj);
            if (obj.geometry) obj.geometry.dispose();
            if (obj.material) {
                if (Array.isArray(obj.material)) obj.material.forEach((m) => m.dispose());
                else {
                    if (obj.material.map) obj.material.map.dispose();
                    obj.material.dispose();
                }
            }
        });
    }

    normalizeCategory(category) {
        const c = String(category || '').toLowerCase();
        if (this.subsystemOrder.includes(c)) return c;
        if (c === 'misc' || c === 'gpu') return 'char';
        return 'char';
    }

    normalizeBus(bus, category) {
        const b = String(bus || '').toLowerCase();
        if (this.busOrder.includes(b) || this.bindingDevices.some((d) => d.bus === b)) return b;
        const c = this.normalizeCategory(category);
        if (c === 'net') return 'net';
        if (c === 'usb') return 'usb';
        if (c === 'char' || c === 'input') return 'virtual';
        return 'pcie';
    }

    deviceKey(device) {
        return `${this.normalizeCategory(device?.category)}::${String(device?.name || 'unknown')}`;
    }

    escapeHtml(value) {
        return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#39;'
        }[ch]));
    }

    formatDeviceDetail(device) {
        if (!device) {
            return `
                <div style="color:#54d8e8; margin-bottom:6px;">DEVICE SIGNATURE</div>
                hover a plug, a socket or a /dev node<br>
                ${this.focusKey
        ? '<span style="color:#7fd8ff">click</span> the /dev node for its live load · <span style="color:#7fd8ff">Esc</span> back to all devices'
        : '<span style="color:#7fd8ff">click</span> a device to follow it through the kernel'}
            `;
        }
        const category = this.normalizeCategory(device.category);
        const bus = this.normalizeBus(device.bus, device.category);
        const majorMinor = device.major != null && device.minor != null ? `${device.major}:${device.minor}` : 'hotplug';
        const loadPct = Math.round(Number(device.load_norm || 0) * 100);
        const rows = [
            ['device', device.name || 'unknown'],
            ['bus/category', `${bus} / ${category}`],
            ['driver', device.driver || 'n/a'],
            ['major:minor', majorMinor],
            ['irq/sec', Number(device.irq_per_sec || 0).toFixed(2)],
            ['dma/throughput', `${Number(device.throughput_mb_s || 0).toFixed(3)} MB/s`],
            ['process path', device.user_interaction || 'syscall/ioctl'],
            ['sysfs', device.sys_path || '/sys']
        ];
        return `
            <div style="color:#54d8e8; margin-bottom:6px;">DEVICE SIGNATURE :: ${this.escapeHtml(String(device.name || 'unknown').toUpperCase())}</div>
            <div style="color:#dffcff; margin-bottom:6px;">kernel contact: ${this.escapeHtml(bus.toUpperCase())} -> ${this.escapeHtml(category.toUpperCase())} -> ${this.escapeHtml(majorMinor)} | load ${loadPct}%</div>
            ${rows.map(([k, v]) => `<div><span style="color:#7fd8ff">${this.escapeHtml(k)}</span> ${this.escapeHtml(v)}</div>`).join('')}
        `;
    }

    updateDeviceDetail(device) {
        if (!this.deviceDetailNode) return;
        window.setSafeHtml(this.deviceDetailNode, this.formatDeviceDetail(device));
    }

    subsystemLinkFor(device) {
        const sub = String(device.subsystem || '').toLowerCase();
        const cat = this.normalizeCategory(device.category);
        if (sub === 'file-system' || cat === 'block') {
            return { href: '/linux-filesystem-subsystem', label: 'OPEN FILESYSTEM SUBSYSTEM' };
        }
        if (sub === 'network-stack' || cat === 'net') {
            return { href: '/linux-network-subsystem', label: 'OPEN NETWORK SUBSYSTEM' };
        }
        return null;
    }

    createDrillOverlay() {
        const scrim = document.createElement('div');
        scrim.style.cssText = `
            position: absolute;
            inset: 0;
            background: radial-gradient(circle at 50% 42%, rgba(6, 12, 18, 0.68), rgba(2, 5, 9, 0.9));
            z-index: 2000;
            display: none;
        `;
        scrim.addEventListener('click', (event) => { if (event.target === scrim) this.closeDrill(); });

        const panel = document.createElement('div');
        panel.style.cssText = `
            position: absolute;
            left: 50%;
            top: 50%;
            transform: translate(-50%, -50%);
            width: min(720px, 92vw);
            max-height: 84vh;
            overflow: auto;
            background: rgba(6, 11, 17, 0.97);
            border: 1px solid rgba(84, 216, 232, 0.42);
            border-radius: 10px;
            box-shadow: 0 0 44px rgba(84, 216, 232, 0.14);
            padding: 22px 26px 24px;
            font-family: 'Share Tech Mono', monospace;
            color: #cfe8f2;
        `;

        const closeBtn = document.createElement('div');
        closeBtn.textContent = '×';
        closeBtn.style.cssText = `
            position: absolute;
            top: 12px;
            right: 16px;
            color: #7fd8ff;
            font-size: 22px;
            line-height: 1;
            cursor: pointer;
            opacity: 0.8;
        `;
        closeBtn.onmouseenter = () => { closeBtn.style.opacity = '1'; };
        closeBtn.onmouseleave = () => { closeBtn.style.opacity = '0.8'; };
        closeBtn.onclick = () => this.closeDrill();

        const content = document.createElement('div');

        const linkBtn = document.createElement('button');
        linkBtn.style.cssText = `
            margin-top: 16px;
            padding: 8px 14px;
            background: rgba(12, 22, 30, 0.9);
            border: 1px solid rgba(127, 216, 255, 0.5);
            color: #bff0ff;
            font-family: 'Share Tech Mono', monospace;
            font-size: 11px;
            letter-spacing: 0.4px;
            cursor: pointer;
            display: none;
        `;
        linkBtn.onmouseenter = () => { linkBtn.style.background = 'rgba(20, 34, 44, 0.95)'; linkBtn.style.color = '#ffffff'; };
        linkBtn.onmouseleave = () => { linkBtn.style.background = 'rgba(12, 22, 30, 0.9)'; linkBtn.style.color = '#bff0ff'; };
        linkBtn.onclick = () => { if (this.drillLinkHref) window.location.assign(this.drillLinkHref); };

        panel.appendChild(closeBtn);
        panel.appendChild(content);
        panel.appendChild(linkBtn);
        scrim.appendChild(panel);
        this.container.appendChild(scrim);
        this.overlayNodes.push(scrim);

        this.drillScrim = scrim;
        this.drillContent = content;
        this.drillLinkBtn = linkBtn;
        this.drillLinkHref = null;
    }

    drillFlowHtml(device) {
        const cat = this.normalizeCategory(device.category);
        const bus = this.normalizeBus(device.bus, device.category);
        const stages = [
            ['BUS', bus.toUpperCase(), '#8ff0d2'],
            ['DEVICE', String(device.name || '?').toUpperCase(), '#dffcff'],
            ['DRIVER', String(device.driver || 'n/a').toUpperCase(), '#c9a6ff'],
            ['KERNEL', String(device.subsystem || cat || 'core').toUpperCase(), '#7fd8ff'],
            ['USERSPACE', String(device.user_interaction || 'syscall').toUpperCase(), '#b8c7da']
        ];
        const node = (label, value, col) => `
            <div style="display:inline-block; text-align:center; vertical-align:middle;">
                <div style="font-size:8px; color:#6d8398; letter-spacing:1px; margin-bottom:3px;">${this.escapeHtml(label)}</div>
                <div style="border:1px solid ${col}; color:${col}; border-radius:4px; padding:5px 8px; font-size:10px; min-width:64px;">${this.escapeHtml(value)}</div>
            </div>`;
        const arrow = '<span style="color:#4b6377; margin:0 6px; font-size:12px; vertical-align:middle;">&rarr;</span>';
        return `<div style="margin:14px 0 4px; white-space:nowrap; overflow-x:auto;">${stages.map(([l, v, c]) => node(l, v, c)).join(arrow)}</div>`;
    }

    formatDrillContent(device) {
        const category = this.normalizeCategory(device.category);
        const bus = this.normalizeBus(device.bus, device.category);
        const majorMinor = device.major != null && device.minor != null ? `${device.major}:${device.minor}` : 'hotplug (dynamic)';
        const loadPct = Math.round(Number(device.load_norm || 0) * 100);
        const rows = [
            ['bus / category', `${bus} / ${category}`],
            ['driver', device.driver || 'n/a (no bound driver)'],
            ['major:minor', majorMinor],
            ['irq / sec', Number(device.irq_per_sec || 0).toFixed(2)],
            ['irq total', Number(device.irq_total || 0).toLocaleString()],
            ['throughput', `${Number(device.throughput_mb_s || 0).toFixed(3)} MB/s`],
            ['user interaction', device.user_interaction || 'syscall / ioctl'],
            ['sysfs path', device.sys_path || '/sys']
        ];
        if (device.category === 'net' || device.drops != null || device.errors != null) {
            rows.push(['net drops / errors', `${Number(device.drops || 0)} / ${Number(device.errors || 0)}`]);
        }
        const header = `
            <div style="color:#54d8e8; font-size:15px; letter-spacing:1px; margin-bottom:2px;">DEVICE :: ${this.escapeHtml(String(device.name || 'unknown').toUpperCase())}</div>
            <div style="color:#8aa0b4; font-size:10px; margin-bottom:6px;">${this.escapeHtml(bus.toUpperCase())} bus &middot; ${this.escapeHtml(category)} class &middot; load ${loadPct}%</div>`;
        const flow = this.drillFlowHtml(device);
        const flowCaption = '<div style="font-size:9px; color:#6d8398; margin-bottom:10px;">enumeration path: how this device is reached from the bus down to userspace</div>';
        const table = `<div style="font-size:11px; line-height:1.7;">${rows.map(([k, v]) => `
            <div><span style="display:inline-block; width:150px; color:#7fd8ff;">${this.escapeHtml(k)}</span>${this.escapeHtml(v)}</div>`).join('')}</div>`;
        return `${header}${flow}${flowCaption}${table}`;
    }

    openDrill(device) {
        if (!this.drillScrim || !device) return;
        window.setSafeHtml(this.drillContent, this.formatDrillContent(device));
        const link = this.subsystemLinkFor(device);
        if (link) {
            this.drillLinkHref = link.href;
            this.drillLinkBtn.textContent = `${link.label} \u2192`;
            this.drillLinkBtn.style.display = 'inline-block';
        } else {
            this.drillLinkHref = null;
            this.drillLinkBtn.style.display = 'none';
        }
        this.drillScrim.style.display = 'block';
    }

    closeDrill() {
        if (this.drillScrim) this.drillScrim.style.display = 'none';
        this.drillLinkHref = null;
    }

    setPointerFromEvent(event) {
        if (!this.renderer || !this.mouse) return false;
        const rect = this.renderer.domElement.getBoundingClientRect();
        this.mouse.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
        this.mouse.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
        return true;
    }

    pickDevice(event) {
        if (!this.raycaster || !this.camera || !this.interactiveDeviceNodes.length) return null;
        if (!this.setPointerFromEvent(event)) return null;
        this.raycaster.setFromCamera(this.mouse, this.camera);
        const hits = this.raycaster.intersectObjects(this.interactiveDeviceNodes, false);
        return hits.length ? hits[0].object.userData.device : null;
    }

    onPointerMove(event) {
        const binding = this.pickBinding(event);
        if (binding) {
            this.hoverTarget = { binding };
            window.setSafeHtml(this.deviceDetailNode, this.formatBindingDetail(binding));
            this.renderer.domElement.style.cursor = 'crosshair';
            return;
        }
        const device = this.pickDevice(event);
        this.hoverTarget = device ? { key: this.deviceKey(device) } : null;
        this.renderer.domElement.style.cursor = device ? 'crosshair' : 'default';
        this.updateDeviceDetail(device || (this.selectedDeviceKey ? this.deviceLookup[this.selectedDeviceKey] : null) || null);
    }

    onPointerClick(event) {
        const binding = this.pickBinding(event);
        if (binding) {
            if (!this.focusKey) this.enterFocus(binding);
            return;
        }
        const device = this.pickDevice(event);
        if (!device) return;
        this.selectedDeviceKey = this.deviceKey(device);
        this.updateDeviceDetail(device);
        this.openDrill(device);
    }

    refreshDetail() {
        const hover = this.hoverTarget;
        if (hover?.binding) {
            const fresh = this.bindingDevices.find((d) => d.bus === hover.binding.bus && d.id === hover.binding.id);
            if (fresh) {
                hover.binding = fresh;
                window.setSafeHtml(this.deviceDetailNode, this.formatBindingDetail(fresh));
                return;
            }
        }
        const key = hover?.key || this.selectedDeviceKey;
        this.updateDeviceDetail(key ? this.deviceLookup[key] || null : null);
    }

    liveKey(device) {
        return `${this.normalizeCategory(device.category)}::${device.name}`;
    }

    classKey(cls) {
        return `${this.normalizeCategory(CLASS_CATEGORY[cls.class] || cls.class)}::${cls.name}`;
    }

    isVirtualDevice(device) {
        if (device.bus === 'virtual') return true;
        return this.normalizeCategory(device.category) === 'net' && (!device.driver || device.driver === 'n/a');
    }

    buildDeviceScene(devices) {
        this.clearDynamicObjects();
        const layout = this.bindingLayout || this.computeBindingLayout(0);
        const list = Array.isArray(devices) ? devices : [];
        const used = new Set();
        this.bindingColumns.forEach((col) => this.drawDevNode(col, list, used));
        if (this.focusKey && this.bindingColumns.length) {
            const col = this.bindingColumns[0];
            const fresh = this.bindingDevices.find((d) => d.bus === col.device.bus && d.id === col.device.id) || col.device;
            this.drawFocusPath(fresh, this.focusZones(layout));
            this.drawCounterStrip(layout);
            this.refreshDetail();
            return;
        }
        const disks = [...used].filter((key) => key.startsWith('block::'))
            .map((key) => new RegExp(`^${key.slice(7).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}p?\\d+$`));
        const rest = list.filter((d) => {
            if (used.has(this.liveKey(d))) return false;
            return !(this.normalizeCategory(d.category) === 'block' && disks.some((re) => re.test(String(d.name || ''))));
        });
        this.drawVirtualGroup(rest, layout);
        this.drawCounterStrip(layout);
        this.refreshDetail();
    }

    // /dev row: the class device a column exposes, lit by its live load from /api/devices-realtime.
    drawDevNode(col, list, used) {
        const own = col.device.class_devices || [];
        if (!own.length) return;
        own.forEach((cls) => used.add(this.classKey(cls)));
        const main = own.find((cls) => cls.dev) || own[0];
        const live = list.find((d) => this.liveKey(d) === this.classKey(main));
        const [major, minor] = String(main.dev || '').split(':');
        const device = {
            ...(live || {}),
            name: main.name,
            category: live?.category || CLASS_CATEGORY[main.class] || 'char',
            bus: col.device.bus,
            driver: col.device.driver || live?.driver || 'n/a',
            major: live?.major ?? (main.dev ? Number(major) : null),
            minor: live?.minor ?? (main.dev ? Number(minor) : null),
            sys_path: live?.sys_path || `/sys/class/${main.class}/${main.name}`
        };
        const key = this.deviceKey(device);
        this.deviceLookup[key] = device;
        const load = Number(live?.load_norm || 0);
        const selected = this.selectedDeviceKey === key;
        const color = CLASS_COLOR[main.class] || 0xbfc8d8;
        const { fill } = this.flatBox(col.cx, BINDING_Y.dev, col.width, BINDING_Y.devTop - BINDING_Y.devBottom, color, {
            fillColor: 0x0a222c,
            fillOpacity: (selected ? 0.5 : 0.16) + load * 0.34,
            opacity: (selected ? 0.95 : 0.55) + load * 0.35,
            dashed: main.class === 'net'
        });
        fill.userData.device = device;
        this.interactiveDeviceNodes.push(fill);
        const name = this.fitText(main.name, col.width - 0.06, [22, 18]);
        this.textLabel(name.text, selected ? '#ffffff' : '#dffcff', name.font, col.cx, BINDING_Y.dev + 0.08);
        const more = own.length - 1 + Number(col.device.class_more || 0);
        const sub = `${main.class === 'net' ? 'via socket' : (main.dev || 'no node')}${more > 0 ? ` +${more}` : ''}`;
        const subFit = this.fitText(sub, col.width - 0.06, [16, 14]);
        this.textLabel(subFit.text, '#6b9aa4', subFit.font, col.cx, BINDING_Y.dev - 0.13);
    }

    // Class devices with no bus device under them (/sys/devices/virtual): no plug, no contacts.
    drawVirtualGroup(items, layout) {
        const x0 = layout.virtualLeft;
        const x1 = layout.virtualRight;
        const yTop = BINDING_Y.devTop;
        const yBottom = BINDING_Y.bottom;
        this.flatBox((x0 + x1) / 2, (yTop + yBottom) / 2, x1 - x0, yTop - yBottom, 0x6b7076, {
            fillColor: 0x05080c, fillOpacity: 0.22, opacity: 0.5, dashed: true, z: 0.1
        });
        const cellW = (x1 - x0 - 0.3) / 2;
        const cellH = 0.28;
        const pitchY = 0.34;
        const rows = Math.floor((BINDING_Y.dev - (yBottom + 0.7)) / pitchY) + 1;
        const slots = rows * 2;
        const shown = items.length > slots ? items.slice(0, slots - 1) : items;
        shown.forEach((d, i) => {
            const cx = x0 + 0.1 + cellW / 2 + (i % 2) * (cellW + 0.1);
            const cy = BINDING_Y.dev - Math.floor(i / 2) * pitchY;
            const key = this.deviceKey(d);
            this.deviceLookup[key] = d;
            const load = Number(d.load_norm || 0);
            const selected = this.selectedDeviceKey === key;
            const color = CLASS_COLOR[this.normalizeCategory(d.category)] || 0xbfc8d8;
            const { fill } = this.flatBox(cx, cy, cellW, cellH, color, {
                fillColor: 0x0a222c,
                fillOpacity: (selected ? 0.5 : 0.1) + load * 0.34,
                opacity: (selected ? 0.9 : 0.4) + load * 0.4
            });
            fill.userData.device = d;
            this.interactiveDeviceNodes.push(fill);
            const name = this.fitText(String(d.name || '?'), cellW - 0.06, [18, 16, 14], false);
            this.textLabel(name.text, selected ? '#ffffff' : '#c8ccd4', name.font, cx, cy);
        });
        if (items.length > shown.length) {
            const i = shown.length;
            this.textLabel(`+${items.length - shown.length}`, '#6b7076', 18,
                x0 + 0.1 + cellW / 2 + (i % 2) * (cellW + 0.1), BINDING_Y.dev - Math.floor(i / 2) * pitchY);
        }
        const virtual = items.every((d) => this.isVirtualDevice(d));
        this.textLabel(virtual ? 'NO BUS DEVICE' : 'NOT UNDER A SHOWN PLUG', '#9aa2aa', 18, (x0 + x1) / 2, yBottom + 0.4);
        if (virtual) this.textLabel('made by the kernel', '#6b7076', 16, (x0 + x1) / 2, yBottom + 0.2);
    }

    formatRate(rate) {
        return `${rate < 10 ? rate.toFixed(1) : Math.round(rate)}/s`;
    }

    // Counters from the whole driver model (all bus devices, not only the shown columns).
    drawCounterStrip(layout) {
        const meta = this.bindingMeta;
        if (!meta) return;
        const st = meta.statuses || {};
        const lines = {};
        this.bindingDevices.forEach((d) => (d.irqs || []).forEach((irq) => {
            if (typeof irq.per_sec === 'number') lines[irq.line] = irq.per_sec;
        }));
        const rates = Object.values(lines);
        const irqText = rates.length ? this.formatRate(rates.reduce((a, b) => a + b, 0)) : '...';
        const buses = Object.entries(meta.buses || {}).sort((a, b) => b[1] - a[1]).map(([bus, n]) => `${bus} ${n}`).join(' · ');
        const dim = ['#6b7076', 0x3a4a52];
        const items = [
            [`BOUND ${st.bound || 0}`, '#dffcff', 0x54d8e8],
            [`LOADED, NOT BOUND ${st.refused || 0}`, ...(st.refused ? ['#d0a060', 0xd0a060] : dim)],
            [`NO DRIVER ${st['no driver'] || 0}`, ...(st['no driver'] ? ['#c8ccd4', 0x6b7076] : dim)]
        ];
        if (st.blacklisted) items.push([`BLACKLISTED ${st.blacklisted}`, '#d0a060', 0xd0a060]);
        if (st['not loaded']) items.push([`MODULE NOT LOADED ${st['not loaded']}`, '#c8ccd4', 0x6b7076]);
        items.push([`OTHER DRIVERS FIT ${meta.contested || 0}`, ...(meta.contested ? ['#c8ccd4', 0x6b7076] : dim)]);
        items.push([`IRQ ${irqText}`, '#7fd8ff', 0x54d8e8]);
        items.push([`${meta.total || 0} BUS DEVICES · ${buses}`, '#bff9ff', 0x54d8e8]);
        if (meta.shown < meta.total) items.push([`SHOWN ${meta.shown}`, '#9aa2aa', 0x6b7076]);

        const font = 20;
        const h = 0.3;
        let x = layout.frameLeft;
        let y = BINDING_Y.strip;
        items.forEach(([text, color, edge]) => {
            const w = Array.from(text).length * (font * 0.6 + 0.2) * LABEL_WORLD_PER_PX + 0.26;
            if (x + w > layout.frameRight && x > layout.frameLeft) {
                x = layout.frameLeft;
                y += h + 0.08;
            }
            this.flatBox(x + w / 2, y, w, h, edge, { fillColor: 0x05080c, fillOpacity: 0.5, opacity: 0.7 });
            this.textLabel(text, color, font, x + w / 2, y);
            x += w + 0.12;
        });
    }

    flatBox(cx, cy, w, h, color, options = {}) {
        const z = options.z ?? 0.16;
        const target = options.target || this.deviceNodes;
        const fill = new THREE.Mesh(
            new THREE.PlaneGeometry(w, h),
            new THREE.MeshBasicMaterial({
                color: options.fillColor || 0x05080c,
                transparent: true,
                opacity: Math.min(1, options.fillOpacity ?? 0.6),
                depthWrite: false
            })
        );
        fill.position.set(cx, cy, z);
        const pts = [[-1, -1], [1, -1], [1, 1], [-1, 1], [-1, -1]]
            .map(([sx, sy]) => new THREE.Vector3(cx + sx * w / 2, cy + sy * h / 2, z + 0.002));
        const opacity = Math.min(1, options.opacity ?? 0.6);
        const material = options.dashed
            ? new THREE.LineDashedMaterial({ color, transparent: true, opacity, dashSize: 0.05, gapSize: 0.035 })
            : new THREE.LineBasicMaterial({ color, transparent: true, opacity });
        const edge = new THREE.Line(new THREE.BufferGeometry().setFromPoints(pts), material);
        if (options.dashed) edge.computeLineDistances();
        this.scene.add(fill, edge);
        target.push(fill, edge);
        return { fill, edge };
    }

    textLabel(text, color, font, x, y, target = this.deviceNodes, z = 0.2) {
        const chars = Math.max(...String(text).split('\n').map((line) => Array.from(line).length));
        const sprite = this.puzzleLabel(text, color, font, Math.ceil(chars * (font * 0.62 + 0.2)) + 12);
        sprite.position.set(x, y, z);
        this.scene.add(sprite);
        target.push(sprite);
        return sprite;
    }

    // Like textLabel, but the first glyph starts at x0.
    leftLabel(text, color, font, x0, y, target = this.deviceNodes, z = 0.2) {
        const chars = Math.max(...String(text).split('\n').map((line) => Array.from(line).length));
        const width = Math.ceil(chars * (font * 0.62 + 0.2)) + 12;
        const sprite = this.puzzleLabel(text, color, font, width, 'left');
        sprite.position.set(x0 + (width / 2 - 4) * LABEL_WORLD_PER_PX, y, z);
        this.scene.add(sprite);
        target.push(sprite);
        return sprite;
    }

    charsFor(width, font) {
        return Math.max(4, Math.floor(width / ((font * 0.6 + 0.2) * LABEL_WORLD_PER_PX)));
    }

    // Greedy wrap of parts joined by sep; a part longer than a line flows word by word,
    // a single word longer than a line is cut with '…'.
    wrapParts(parts, maxChars, maxLines, sep = ' · ') {
        const len = (t) => Array.from(t).length;
        const cut = (t) => (len(t) > maxChars ? `${Array.from(t).slice(0, maxChars - 1).join('')}…` : t);
        const lines = [];
        let cur = '';
        const put = (piece, joiner) => {
            const next = cur ? `${cur}${joiner}${piece}` : piece;
            if (len(next) <= maxChars) cur = next;
            else {
                lines.push(cur);
                cur = piece;
            }
        };
        parts.filter(Boolean).map(String).forEach((part) => {
            if (len(part) <= maxChars) put(part, sep);
            else part.split(' ').filter(Boolean).forEach((word, i) => put(cut(word), i ? ' ' : sep));
        });
        if (cur) lines.push(cur);
        if (lines.length > maxLines) {
            const kept = lines.slice(0, maxLines);
            kept[maxLines - 1] = cut(`${kept[maxLines - 1]} …`);
            return kept;
        }
        return lines;
    }

    // Per font size, largest first: one line, else two lines split at a separator; truncated last.
    fitText(text, maxWidth, fonts = [24, 20], split = true) {
        const raw = String(text || '');
        const fits = (s, font) => Array.from(s).length * (font * 0.6 + 0.2) * LABEL_WORLD_PER_PX <= maxWidth;
        for (const font of fonts) {
            if (fits(raw, font)) return { text: raw, font };
            if (!split) continue;
            let best = null;
            for (let i = 1; i < raw.length - 1; i += 1) {
                if (!/[_\-\s,.:]/.test(raw[i])) continue;
                const a = /[_\-\s]/.test(raw[i]) ? raw.slice(0, i) : raw.slice(0, i + 1);
                const b = raw.slice(i + 1).trim();
                if (fits(a, font) && fits(b, font) && (!best || Math.max(a.length, b.length) < best.len)) {
                    best = { text: `${a}\n${b}`, len: Math.max(a.length, b.length) };
                }
            }
            if (best) return { text: best.text, font };
        }
        const font = fonts[fonts.length - 1];
        const max = Math.max(1, Math.floor(maxWidth / ((font * 0.6 + 0.2) * LABEL_WORLD_PER_PX)));
        return { text: raw.slice(0, max), font };
    }

    // Labels sized for the screen: the sprite keeps the texture's aspect, so a 22px font
    // lands near 9px at 720p instead of the ~4px the 12px scene labels get.
    puzzleLabel(text, color = '#dffcff', font = 22, width = 200, align = 'center') {
        const scaleY = 0.33;
        return this.createLabelSprite(text, color, width, font, scaleY * width / 96, scaleY, 0.2, align);
    }

    addBindingObject(obj, z) {
        if (z !== undefined) obj.position.z = z;
        this.scene.add(obj);
        this.bindingNodes.push(obj);
        return obj;
    }

    clearBinding() {
        this.disposeObjects(this.bindingNodes);
        this.bindingNodes = [];
        this.bindingPickNodes = [];
        this.bindingIrqLabels = {};
        this.bindingColumns = [];
    }

    toothHeight(value) {
        let h = 0;
        for (const ch of String(value)) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
        return TOOTH_HEIGHTS[h % TOOTH_HEIGHTS.length];
    }

    // Device plug: one tooth per modalias field, its height taken from the field's value.
    plugShape(x0, x1, fields) {
        const { edge, bottom } = BINDING_Y;
        const n = Math.max(1, fields.length);
        const sw = (x1 - x0) / n;
        const s = new THREE.Shape();
        s.moveTo(x0, bottom);
        s.lineTo(x0, edge);
        for (let i = 0; i < n; i += 1) {
            const h = this.toothHeight(fields[i]?.value ?? '');
            const tx0 = x0 + i * sw + sw * 0.22;
            const tx1 = x0 + i * sw + sw * 0.78;
            s.lineTo(tx0, edge);
            s.lineTo(tx0, edge + h);
            s.lineTo(tx1, edge + h);
            s.lineTo(tx1, edge);
        }
        s.lineTo(x1, edge);
        s.lineTo(x1, bottom);
        s.lineTo(x0, bottom);
        return s;
    }

    // Driver socket: a tight notch where its alias pins the field, a wide open recess
    // where the alias has a wildcard; flat on the tooth tips when the table is unknown.
    socketShape(x0, x1, fields, demands, lift) {
        const edge = BINDING_Y.edge + lift;
        const top = BINDING_Y.top + lift;
        const n = Math.max(1, fields.length);
        const sw = (x1 - x0) / n;
        const s = new THREE.Shape();
        if (!Array.isArray(demands)) {
            const seat = edge + Math.max(...TOOTH_HEIGHTS);
            s.moveTo(x0, seat);
            s.lineTo(x1, seat);
        } else {
            s.moveTo(x0, edge);
            for (let i = 0; i < n; i += 1) {
                const sx = x0 + i * sw;
                if (demands[i]) {
                    const h = this.toothHeight(fields[i]?.value ?? '');
                    s.lineTo(sx + sw * 0.22, edge);
                    s.lineTo(sx + sw * 0.22, edge + h);
                    s.lineTo(sx + sw * 0.78, edge + h);
                    s.lineTo(sx + sw * 0.78, edge);
                } else {
                    s.lineTo(sx + sw * 0.06, edge);
                    s.lineTo(sx + sw * 0.06, edge + OPEN_RECESS);
                    s.lineTo(sx + sw * 0.94, edge + OPEN_RECESS);
                    s.lineTo(sx + sw * 0.94, edge);
                }
            }
            s.lineTo(x1, edge);
        }
        s.lineTo(x1, top);
        s.lineTo(x0, top);
        s.closePath();
        return s;
    }

    addShape(shape, fill, edge, z, binding) {
        if (fill) {
            const mesh = this.addBindingObject(new THREE.Mesh(
                new THREE.ShapeGeometry(shape),
                new THREE.MeshBasicMaterial({ color: fill.color, transparent: true, opacity: fill.opacity, depthWrite: false })
            ), z);
            if (binding) {
                mesh.userData.binding = binding;
                this.bindingPickNodes.push(mesh);
            }
        }
        const pts = shape.getPoints();
        pts.push(pts[0].clone());
        const material = edge.dashed
            ? new THREE.LineDashedMaterial({ color: edge.color, transparent: true, opacity: edge.opacity, dashSize: 0.035, gapSize: 0.03 })
            : new THREE.LineBasicMaterial({ color: edge.color, transparent: true, opacity: edge.opacity });
        const line = this.addBindingObject(new THREE.Line(new THREE.BufferGeometry().setFromPoints(pts), material), z + 0.002);
        if (edge.dashed) line.computeLineDistances();
        return line;
    }

    bindingShortName(device) {
        const name = String(device.name || '?');
        if (device.bus === 'hid') return name.split(':').pop();
        if (name.length > 9 && /:\d+$/.test(name)) return name.replace(/:\d+$/, '');
        return name;
    }

    bindingClassText(device) {
        const own = device.class_devices || [];
        if (!own.length) return '';
        const count = own.length + Number(device.class_more || 0);
        return `${own[0].class}${count > 1 ? ` ×${count}` : ''}`;
    }

    bindingIdent(device) {
        const f = {};
        (device.fields || []).forEach((field) => { f[field.key] = field.value; });
        if (f.v && f.d) return `${f.v}:${f.d}`;
        if (f.v && f.p) return `${f.v}:${f.p}`;
        if (device.bus === 'virtio' && f.d) return `id ${f.d}`;
        const fields = device.fields || [];
        if (fields.length > 1) return fields.slice(0, 2).map((field) => `${field.key}${field.value}`).join(' ');
        return '';
    }

    bindingPlatformText() {
        const p = this.bindingMeta?.platform;
        if (!p) return '';
        const vendor = String(p.vendor || '');
        const product = String(p.product || '');
        const board = product.toLowerCase().startsWith(vendor.toLowerCase()) ? product : [vendor, product].filter(Boolean).join(' ');
        return [p.hypervisor ? `${p.hypervisor} guest` : '', board, p.cpus ? `${p.cpus} cpu` : ''].filter(Boolean).join(' · ');
    }

    bindingIrqRate(device) {
        return (device.irqs || []).reduce((acc, irq) => acc + (typeof irq.per_sec === 'number' ? irq.per_sec : 0), 0);
    }

    bindingIrqText(device) {
        const irqs = device.irqs || [];
        if (!irqs.length) return '';
        if (!irqs.some((irq) => typeof irq.per_sec === 'number')) return `#${irqs[0].line}`;
        return this.formatRate(this.bindingIrqRate(device));
    }

    // Columns fill the visible width; the pitch is capped so a short list does not sprawl.
    computeBindingLayout(count) {
        const n = Math.max(1, count);
        const aspect = this.camera ? this.camera.aspect : 1.6;
        const half = Math.min(9.6, VIEW_HALF_HEIGHT * aspect) - 0.3;
        const fixed = LABEL_COLUMN + 0.3 + VIRTUAL_WIDTH + 0.15;
        const pitch = Math.min(MAX_PITCH, (2 * half - fixed) / n);
        const frameLeft = -(fixed + pitch * n) / 2;
        const left = frameLeft + LABEL_COLUMN;
        const right = left + pitch * n;
        const virtualLeft = right + 0.3;
        return {
            frameLeft, left, right, pitch, width: pitch * 0.86,
            virtualLeft, virtualRight: virtualLeft + VIRTUAL_WIDTH, frameRight: virtualLeft + VIRTUAL_WIDTH + 0.15
        };
    }

    bindingSignatureOf(binding) {
        return JSON.stringify([
            this.focusKey,
            this.camera ? this.camera.aspect.toFixed(3) : '',
            this.renderer ? this.renderer.domElement.height : 0,
            binding?.meta?.buses || {},
            binding?.meta?.platform || {},
            (binding?.devices || []).map((d) => [
                d.bus, d.id, d.status, d.driver,
                (d.candidates || []).map((c) => [c.module, c.state, c.demands]),
                (d.class_devices || []).map((c) => c.name), d.class_more,
                (d.fields || []).map((f) => f.value),
                (d.resources || []).map((r) => r.kind), (d.irqs || []).map((i) => i.line)
            ])
        ]);
    }

    buildBindingPuzzle(binding) {
        const devices = Array.isArray(binding?.devices) ? binding.devices : [];
        this.bindingDevices = devices;
        this.bindingMeta = binding?.meta || null;
        if (this.focusKey && !devices.some((d) => `${d.bus}:${d.id}` === this.focusKey)) this.setFocus(null);
        const signature = this.bindingSignatureOf(binding);
        if (signature !== this.bindingSignature) {
            this.bindingSignature = signature;
            this.clearBinding();
            this.drawBindingPuzzle(devices);
        }
        this.updateBindingIrqLabels(devices);
    }

    bindingLine(points, color, opacity) {
        return this.addBindingObject(new THREE.Line(
            new THREE.BufferGeometry().setFromPoints(points),
            new THREE.LineBasicMaterial({ color, transparent: true, opacity })
        ));
    }

    drawBindingPuzzle(devices) {
        const layout = this.computeBindingLayout(devices.length);
        this.bindingLayout = layout;
        this.bindingColumns = [];
        if (!devices.length) return;
        const focus = this.focusKey ? devices.find((d) => `${d.bus}:${d.id}` === this.focusKey) : null;
        if (focus) {
            const zones = this.focusZones(layout);
            this.drawPuzzleFrame(layout, layout.frameRight - 0.15, zones.b0);
            this.drawBusRail(focus.bus, zones.a0, zones.a1, 1);
            this.drawColumn(focus, zones.cx, zones.pieceW, true);
            this.drawFocusMatrix(focus, zones);
            return;
        }
        this.drawPuzzleFrame(layout, layout.right, null);
        const { left, pitch, width } = layout;
        let busStart = 0;
        devices.forEach((device, i) => {
            if (i === devices.length - 1 || devices[i + 1].bus !== device.bus) {
                this.drawBusRail(device.bus, left + pitch * busStart + 0.05, left + pitch * (i + 1) - 0.05, i + 1 - busStart);
                busStart = i + 1;
            }
            this.drawColumn(device, left + pitch * (i + 0.5), width, false);
        });
    }

    // Frame, the two boundary lines, row captions and the platform line. platformX: left
    // edge of the platform text, or null to centre it under the columns.
    drawPuzzleFrame(layout, lineRight, platformX) {
        const Y = BINDING_Y;
        const { frameLeft, frameRight, left } = layout;
        const V = (x, y, z) => new THREE.Vector3(x, y, z);
        const frameGeo = new THREE.PlaneGeometry(frameRight - frameLeft, Y.frameTop - Y.frameBottom);
        const frame = new THREE.Mesh(frameGeo, new THREE.MeshBasicMaterial({ color: 0x041014, transparent: true, opacity: 0.16, depthWrite: false }));
        frame.position.set((frameLeft + frameRight) / 2, (Y.frameTop + Y.frameBottom) / 2, -0.22);
        this.addBindingObject(frame);
        this.bindingLine([V(frameLeft, Y.frameTop, -0.2), V(frameRight, Y.frameTop, -0.2), V(frameRight, Y.frameBottom, -0.2),
            V(frameLeft, Y.frameBottom, -0.2), V(frameLeft, Y.frameTop, -0.2)], 0x54d8e8, 0.28);

        const captionX = frameLeft + LABEL_COLUMN / 2;
        [[Y.userLine, 'USER / KERNEL'], [Y.edge, 'KERNEL / HW']].forEach(([y, text]) => {
            this.bindingLine([V(left - 0.05, y, 0.02), V(lineRight + 0.05, y, 0.02)], 0x54d8e8, 0.2);
            this.textLabel(text, '#4f8f99', 16, captionX, y, this.bindingNodes);
        });
        [['/DEV', Y.dev], ['CLASS', Y.tab], ['DRIVER', (Y.top + Y.edge) / 2 + 0.12], ['DEVICE', (Y.edge + Y.bottom) / 2 - 0.12],
            ['IRQ', Y.irq], ['BUS', Y.rail]].forEach(([text, y]) => {
            this.textLabel(text, '#6b7076', 18, captionX, y, this.bindingNodes);
        });

        const platform = this.bindingPlatformText();
        if (platform) {
            this.textLabel('HW', '#6b7076', 18, captionX, Y.ground, this.bindingNodes);
            if (platformX === null) this.textLabel(platform, '#9aa2aa', 18, (left + lineRight) / 2, Y.ground, this.bindingNodes);
            else this.leftLabel(`under it all: ${platform}`, '#9aa2aa', 18, platformX, Y.ground, this.bindingNodes);
        }
    }

    drawBusRail(bus, gx0, gx1, shown) {
        const Y = BINDING_Y;
        const z = 0.15;
        const V = (x, y) => new THREE.Vector3(x, y, z);
        this.bindingLine([V(gx0, Y.rail + 0.06), V(gx0, Y.rail), V(gx1, Y.rail), V(gx1, Y.rail + 0.06)], 0x54d8e8, 0.6);
        const total = Number(this.bindingMeta?.buses?.[bus] || shown);
        const busText = this.fitText(`${bus}${total > shown ? ` ${shown}/${total}` : ''}`, gx1 - gx0, [18, 16]);
        this.textLabel(busText.text, '#7fd8ff', busText.font, (gx0 + gx1) / 2, Y.bus, this.bindingNodes);
    }

    // One device column: pins, plug, sockets of the fitting drivers, class tab, /dev connector.
    // big: the focused piece, with its teeth named.
    drawColumn(device, cx, width, big) {
        const Y = BINDING_Y;
        const z = 0.15;
        const V = (x, y, zz = z) => new THREE.Vector3(x, y, zz);
        const x0 = cx - width / 2;
        const x1 = cx + width / 2;
        const fields = Array.isArray(device.fields) && device.fields.length ? device.fields : [{ key: 'name', value: device.id }];
        const bound = device.status === 'bound';
        const candidates = device.candidates || [];
        const main = candidates[0];
        const lift = main && !bound ? BINDING_LIFT : 0;
        const nameFonts = big ? [28, 24, 20, 18] : [24, 20, 18, 16];

        const pins = [
            ...(device.resources || []).map((r) => (r.kind === 'mem' ? [0x8a9a8a, 0.8] : [0x6b7076, 0.8])),
            ...(device.irqs || []).map(() => [0x54d8e8, 0.85])
        ].slice(0, 8);
        if (!pins.length) pins.push([0x6b7076, 0.4]);
        pins.forEach(([color, opacity], k) => {
            const px = pins.length === 1 ? cx : x0 + 0.08 + (width - 0.16) * k / (pins.length - 1);
            this.addBindingObject(new THREE.LineSegments(
                new THREE.BufferGeometry().setFromPoints([V(px, Y.bottom), V(px, Y.pinBreakTop), V(px, Y.pinBreakBottom), V(px, Y.rail)]),
                new THREE.LineBasicMaterial({ color, transparent: true, opacity })
            ));
        });

        this.addShape(this.plugShape(x0, x1, fields),
            { color: 0x0a222c, opacity: 0.62 },
            { color: bound ? 0x54d8e8 : 0x6b7076, opacity: bound ? 0.85 : 0.7 },
            z, device);
        if (big) {
            const sw = width / fields.length;
            fields.forEach((f, i) => {
                const key = this.fitText(f.key, sw - 0.02, [16, 14], false);
                this.textLabel(key.text, '#4f8f99', key.font, x0 + sw * (i + 0.5), Y.edge - 0.1, this.bindingNodes);
            });
        }
        const plugName = this.fitText(this.bindingShortName(device), width - 0.06, nameFonts, false);
        this.textLabel(plugName.text, bound ? '#dffcff' : '#9aa2aa', plugName.font, cx, Y.edge - 0.3, this.bindingNodes);
        const kind = this.fitText(String(device.kind || device.bus), width - 0.06, [16, 14]);
        this.textLabel(kind.text, '#6b7076', kind.font, cx, Y.edge - 0.58, this.bindingNodes);
        const ident = this.bindingIdent(device);
        if (ident) {
            const identFit = this.fitText(ident, width - 0.06, [16, 14]);
            this.textLabel(identFit.text, '#4f8f99', identFit.font, cx, Y.bottom + 0.17, this.bindingNodes);
        }

        candidates.slice(1, 3).forEach((cand, k) => {
            const ghost = this.socketShape(x0, x1, fields, cand.demands, lift);
            const line = this.addShape(ghost, null, { color: CANDIDATE_COLOR[cand.state] || 0x6b7076, opacity: 0.75, dashed: true }, z - 0.03);
            line.position.x += 0.06 * (k + 1);
            line.position.y += 0.06 * (k + 1);
        });
        const midSocket = (Y.top + Y.edge) / 2 + lift;
        if (main) {
            const color = bound ? CANDIDATE_COLOR.bound : (CANDIDATE_COLOR[main.state] || 0x6b7076);
            this.addShape(this.socketShape(x0, x1, fields, main.demands, lift),
                { color: 0x101a22, opacity: bound ? 0.88 : 0.55 },
                { color, opacity: bound ? 0.9 : 0.75, dashed: !bound },
                z, device);
            const driver = this.fitText(device.driver || main.module || '', width - 0.06, nameFonts);
            this.textLabel(driver.text, bound ? '#c8ccd4' : '#9aa2aa', driver.font, cx, midSocket + 0.14, this.bindingNodes);
            const plain = (s) => String(s || '').replace(/-/g, '_');
            const sub = !bound ? (STATUS_TEXT[device.status] || device.status)
                : (device.module && plain(device.module) !== plain(device.driver) ? device.module : (device.builtin ? 'built in' : 'module'));
            const subFit = this.fitText(sub, width - 0.06, [16, 14]);
            this.textLabel(subFit.text, device.status === 'blacklisted' ? '#d0a060' : '#6b7076', subFit.font, cx, midSocket - 0.2, this.bindingNodes);
        } else {
            const seat = Y.edge + Math.max(...TOOTH_HEIGHTS);
            const slot = new THREE.Shape();
            slot.moveTo(x0, seat);
            slot.lineTo(x1, seat);
            slot.lineTo(x1, Y.top);
            slot.lineTo(x0, Y.top);
            slot.closePath();
            this.addShape(slot, { color: 0x05080c, opacity: 0.3 }, { color: 0x3a4a52, opacity: 0.8, dashed: true }, z, device);
            const empty = this.fitText(STATUS_TEXT[device.status] || device.status, width - 0.06, [18, 16]);
            this.textLabel(empty.text, '#9aa2aa', empty.font, cx, (seat + Y.top) / 2, this.bindingNodes);
        }

        const classText = this.bindingClassText(device);
        if (classText) {
            const tab = new THREE.Shape();
            tab.moveTo(x0 + 0.04, Y.top + lift);
            tab.lineTo(x0 + 0.04, Y.tabTop);
            tab.lineTo(x1 - 0.04, Y.tabTop);
            tab.lineTo(x1 - 0.04, Y.top + lift);
            this.addShape(tab, { color: 0x0b1820, opacity: 0.7 }, { color: 0x7fd8ff, opacity: 0.6 }, z, device);
            const tabFit = this.fitText(classText, width - 0.1, [20, 16]);
            this.textLabel(tabFit.text, '#bff9ff', tabFit.font, cx, (Y.top + lift + Y.tabTop) / 2, this.bindingNodes);
            this.bindingLine([V(cx, Y.tabTop), V(cx, Y.devBottom)], 0x7fd8ff, 0.5);
        }

        this.bindingColumns.push({ device, cx, x0, x1, width });
        this.bindingIrqLabels[`${device.bus}:${device.id}`] = { x: cx, z, width, sprite: null, text: '' };
    }

    // Focus mode: the piece on the left, the path through the kernel in the middle,
    // the match matrix on the right; all on the overview's rows.
    focusZones(layout) {
        const a0 = layout.left + 0.05;
        const a1 = a0 + FOCUS_PIECE;
        const c1 = layout.frameRight - 0.2;
        const c0 = c1 - Math.min(5.6, (c1 - a1) * 0.44);
        return { a0, a1, cx: (a0 + a1) / 2, pieceW: FOCUS_PIECE, b0: a1 + 0.35, b1: c0 - 0.4, c0, c1 };
    }

    compactValue(value) {
        const v = String(value ?? '');
        return /^[0-9A-Fa-f]{8}$/.test(v) ? v.replace(/^0+(?=.{4})/, '') : v;
    }

    // Columns: the device's modalias fields; rows: every driver whose alias line fits.
    // A filled cell is a field the alias pins to this exact value, '*' a wildcard.
    drawFocusMatrix(device, zones) {
        const Y = BINDING_Y;
        const target = this.bindingNodes;
        const { c0, c1 } = zones;
        const V = (x, y) => new THREE.Vector3(x, y, 0.1);
        const fields = Array.isArray(device.fields) && device.fields.length ? device.fields : [{ key: 'name', value: device.id }];
        const candidates = device.candidates || [];
        const nameW = Math.min(1.9, (c1 - c0) * 0.36);
        const m0 = c0 + nameW;
        const cw = (c1 - m0) / fields.length;
        const cell = (i) => m0 + cw * (i + 0.5);
        const rowY = (k) => Y.edge + 0.3 + k * 0.3;
        const hex = (n) => `#${n.toString(16).padStart(6, '0')}`;

        this.leftLabel('WHY THIS DRIVER', '#54d8e8', 22, c0, Y.dev + 0.1, target);
        const sub = this.wrapParts(['the device\'s modalias fields sit under the line', 'every driver alias that fits sits above it'],
            this.charsFor(c1 - c0, 16), 2, ', ');
        sub.forEach((line, i) => this.leftLabel(line, '#6b7076', 16, c0, Y.dev - 0.12 - i * 0.16, target));

        const shown = candidates.length > 4 ? candidates.slice(0, 3) : candidates;
        const topRow = shown.length ? rowY(shown.length - 1) + 0.12 : Y.edge + 0.1;
        fields.forEach((_, i) => this.bindingLine([V(cell(i), Y.edge - 0.02), V(cell(i), topRow)], 0x54d8e8, 0.1));
        shown.forEach((cand, k) => {
            const y = rowY(k);
            const color = CANDIDATE_COLOR[cand.state] || 0x6b7076;
            const pinned = Array.isArray(cand.demands) ? cand.demands.filter(Boolean).length : null;
            const name = this.fitText(`${cand.module} · ${cand.state}${pinned !== null ? ` · ${pinned}/${fields.length}` : ''}`,
                nameW - 0.08, [18, 16, 14], false);
            this.leftLabel(name.text, cand.state === 'bound' ? '#dffcff' : hex(color), name.font, c0, y, target);
            if (!Array.isArray(cand.demands)) {
                this.flatBox((m0 + c1) / 2, y, c1 - m0 - 0.06, 0.2, 0x6b7076, { fillOpacity: 0.3, opacity: 0.6, dashed: true, target, z: 0.12 });
                this.textLabel('no ID table published', '#9aa2aa', 16, (m0 + c1) / 2, y, target);
                return;
            }
            fields.forEach((_, i) => {
                if (cand.demands[i]) {
                    this.flatBox(cell(i), y, Math.min(cw * 0.62, 0.4), 0.17, color, {
                        fillColor: color, fillOpacity: cand.state === 'bound' ? 0.45 : 0.25, opacity: 0.9, target, z: 0.12
                    });
                } else {
                    this.textLabel('*', '#6b7076', 20, cell(i), y, target);
                }
            });
        });
        if (shown.length < candidates.length) {
            this.leftLabel(`+${candidates.length - shown.length} more drivers fit`, '#6b7076', 16, c0, rowY(shown.length), target);
        }
        if (!candidates.length) {
            this.leftLabel('no driver alias fits this modalias', '#9aa2aa', 18, c0, rowY(0), target);
        }

        this.leftLabel(this.bindingShortName(device), '#dffcff', 18, c0, Y.edge - 0.24, target);
        fields.forEach((f, i) => {
            const key = this.fitText(f.key, cw - 0.04, [18, 16, 14], false);
            this.textLabel(key.text, '#6b9aa4', key.font, cell(i), Y.edge - 0.14, target);
            const value = this.fitText(this.compactValue(f.value), cw - 0.04, [18, 16, 14], false);
            this.textLabel(value.text, '#dffcff', value.font, cell(i), Y.edge - 0.34, target);
        });

        const chars = this.charsFor(c1 - c0, 18);
        const bound = candidates.find((c) => c.state === 'bound');
        const hardWrap = (label, text) => {
            const all = Array.from(`${label} ${text}`);
            const lines = [];
            for (let i = 0; i < all.length && lines.length < 2; i += chars) lines.push(all.slice(i, i + chars).join(''));
            if (all.length > chars * 2) lines[1] = `${lines[1].slice(0, -1)}…`;
            return lines;
        };
        const raw = [
            ...hardWrap('modalias', device.modalias || 'none').map((t) => [t, '#6b9aa4']),
            ...(bound?.pattern ? hardWrap('alias', bound.pattern).map((t) => [t, '#7fd8ff']) : [])
        ];
        let y = Y.edge - 0.6;
        raw.forEach(([line, color]) => {
            this.leftLabel(line, color, 18, c0, y, target);
            y -= 0.19;
        });

        const top = Math.min(Y.irq - 0.03, y - 0.08);
        const room = Math.max(1, Math.min(4, Math.floor((top - Y.frameBottom - 0.1) / 0.19) + 1));
        const verdict = this.wrapParts(this.bindingVerdict(device), chars, room, '. ');
        verdict.forEach((line, i) => this.leftLabel(line, '#c8ccd4', 18, c0, top - i * 0.19, target));
    }

    // What the driver core and udev would do with this device, from the candidate states.
    bindingVerdict(device) {
        const all = device.candidates || [];
        const others = all.filter((c) => c.state !== 'bound');
        const names = (state) => others.filter((c) => c.state === state).map((c) => c.module).join(', ');
        const blocked = others.filter((c) => c.state === 'blacklisted')
            .map((c) => `${c.module} (${c.blacklisted_by || 'modprobe.d'})`).join(', ');
        const out = [];
        if (device.status === 'bound') {
            const main = all.find((c) => c.state === 'bound');
            if (main && !Array.isArray(main.demands)) out.push(`${device.driver} publishes no ID table for this bus: built in, or matched by name`);
            if (names('loaded')) out.push(`also loaded and fitting: ${names('loaded')}; after an unbind a re-probe would offer the device to it`);
            if (names('not loaded')) out.push(`fits but not loaded: ${names('not loaded')}`);
            if (blocked) out.push(`kept out by blacklist: ${blocked}`);
            if (!others.length) out.push(`no other driver's alias fits: after an unbind the device would stay without a driver`);
        } else if (device.status === 'refused') {
            out.push(`${names('loaded') || 'a loaded driver'} is loaded and its alias fits, but its probe() did not keep the device`);
        } else if (device.status === 'not loaded') {
            out.push(`the modules that fit are not loaded: ${names('not loaded')}`);
            out.push('modprobe of the modalias would load them');
        } else if (device.status === 'blacklisted') {
            out.push(`only blacklisted modules fit: ${blocked}`);
        } else {
            out.push('no line in modules.alias or modules.builtin.modinfo matches this modalias');
        }
        return out;
    }

    formatNumber(n) {
        const v = Number(n) || 0;
        return v < 10 && !Number.isInteger(v) ? v.toFixed(1) : String(Math.round(v));
    }

    // The focused device's path, row by row on the overview's bands, from /dev down to the bus.
    focusRows(device, detail) {
        const Y = BINDING_Y;
        const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
        const rate = (bps) => `${this.formatBytes(bps)}/s`;
        const info = detail.class_info;
        const live = detail.live;
        const nodes = (detail.nodes || []).map((n) => (n.class === 'net'
            ? `${n.name}: no /dev node, reached through sockets`
            : `${CLASS_NODE[n.class] || '/dev/'}${n.name} ${n.dev}`));
        if (detail.nodes_more) nodes.push(`+${detail.nodes_more} more`);
        if (!nodes.length) nodes.push('no /dev node of its own');

        let cls = ['no class device: nothing above the driver here'];
        if (info?.class === 'block') {
            const inFlight = Array.isArray(info.in_flight) ? `in flight ${info.in_flight.join(' r / ')} w` : '';
            cls = [[
                'blk-mq', `${info.scheduler || 'no'} scheduler`,
                info.hw_queues ? `${plural(info.hw_queues, 'hw queue')} × ${info.tags || '?'} tags` : '',
                info.capacity !== null && info.capacity !== undefined ? this.formatBytes(info.capacity) : '',
                plural(info.partitions || 0, 'partition'), info.rotational ? 'rotational' : ''
            ], live ? [
                `now ${this.formatNumber(live.read_iops)} r/s ${rate(live.read_bps)}`,
                `${this.formatNumber(live.write_iops)} w/s ${rate(live.write_bps)}`,
                `busy ${this.formatNumber(live.busy_pct)}%`, live.await_ms !== null ? `await ${this.formatNumber(live.await_ms)} ms` : '', inFlight
            ] : ['now: measuring', inFlight]];
        } else if (info?.class === 'net') {
            cls = [[
                'netdev', `${info.rx_queues} rx / ${plural(info.tx_queues, 'tx queue')}`, `mtu ${info.mtu}`, info.operstate,
                info.speed ? `${info.speed} Mb/s` : '', `txqueuelen ${info.tx_queue_len}`
            ], live ? [
                `now rx ${rate(live.rx_bytes)} ${this.formatNumber(live.rx_packets)} pkt/s`,
                `tx ${rate(live.tx_bytes)} ${this.formatNumber(live.tx_packets)} pkt/s`,
                `since boot drops ${info.drops} errors ${info.errors}`
            ] : ['now: measuring', `since boot drops ${info.drops} errors ${info.errors}`]];
        } else if (info?.class === 'drm') {
            cls = [['drm', ...(info.connectors || []).map((c) => `${c.name} ${c.status || ''}`)]];
        } else if (info?.class === 'input') {
            cls = [['input core → evdev', ...(info.inputs || [])]];
        } else if (info?.class === 'sound') {
            cls = [['alsa', info.card ? `card ${info.card}` : '', `${info.playback} playback / ${info.capture} capture`]];
        } else if (info?.class === 'tty') {
            cls = [['tty core', plural(info.ports || 0, 'port')]];
        } else if (info) {
            cls = [[info.class, info.name]];
        }
        if (!Array.isArray(cls[0])) cls = [cls];

        const drv = detail.driver || {};
        const mod = drv.module;
        let driver;
        if (!drv.name) {
            driver = [[STATUS_TEXT[device.status] || 'no driver bound']];
        } else {
            const where = !mod ? '' : mod.builtin ? 'built into the kernel'
                : [`module ${mod.name}`, mod.size ? this.formatBytes(mod.size) : '', mod.refcount !== undefined ? `refcount ${mod.refcount}` : '',
                    mod.used_by?.length ? `used by ${mod.used_by.join(', ')}` : ''].filter(Boolean).join(' · ');
            const ops = CLASS_OPS[info?.class];
            driver = [[drv.name, where], [
                ops ? `class interface ${ops}` : '',
                drv.bound_devices ? `drives ${plural(drv.bound_devices, 'device')} on ${device.bus}` : ''
            ]];
        }

        const resources = (device.resources || []).map((r) => `${r.kind} window ${this.formatBytes(r.size)}${r.prefetch ? ' pf' : ''}`);
        const power = detail.power?.runtime ? `runtime pm ${detail.power.runtime}${detail.power.control ? ` (${detail.power.control})` : ''}` : '';
        const facts = [...(detail.device || []).map(([k, v]) => `${k} ${v}`), ...resources,
            device.dma_bits ? `dma ${device.dma_bits}-bit` : '', power];

        const rates = {};
        (device.irqs || []).forEach((irq) => { rates[irq.line] = irq; });
        const irqs = (detail.irqs || []).map((irq) => {
            const b = rates[irq.line] || {};
            return [`irq ${irq.line}`, b.chip, b.action, typeof b.per_sec === 'number' ? this.formatRate(b.per_sec) : '',
                irq.affinity ? `cpu ${irq.affinity}` : ''].filter(Boolean).join(' ');
        });

        const chain = (detail.topology || []).map((n) => `${n.name}${n.bus ? ` [${n.bus}${n.driver ? ` ${n.driver}` : ''}]` : ''}`);
        return [
            { y0: Y.devBottom, y1: Y.devTop, groups: [nodes], lines: 2 },
            { y0: Y.top + 0.03, y1: Y.userLine - 0.03, groups: cls, lines: 2 },
            { y0: Y.edge + 0.05, y1: Y.top - 0.04, groups: driver, lines: 4 },
            { y0: Y.bottom + 0.04, y1: Y.edge - 0.05, groups: [facts], lines: 4 },
            { y0: Y.pinBreakBottom - 0.08, y1: Y.pinBreakTop + 0.12, groups: [irqs.length ? irqs : ['no IRQ line of its own']], lines: 2 },
            { y0: Y.bus - 0.12, y1: Y.rail + 0.05, groups: [chain.length ? chain : ['outside /sys/devices']], lines: 2, sep: ' → ' }
        ];
    }

    drawFocusPath(device, zones) {
        const detail = this.focusDetail && this.focusDetail.key === this.focusKey ? this.focusDetail : null;
        const { b0, b1 } = zones;
        const font = 22;
        const pitch = 0.21;
        const chars = this.charsFor(b1 - b0 - 0.16, font);
        if (!detail) {
            this.leftLabel('reading /sys ...', '#6b7076', font, b0 + 0.08, BINDING_Y.dev);
            return;
        }
        this.focusRows(device, detail).forEach((row) => {
            this.flatBox((b0 + b1) / 2, (row.y0 + row.y1) / 2, b1 - b0, row.y1 - row.y0, 0x54d8e8, {
                fillColor: 0x05080c, fillOpacity: 0.32, opacity: 0.16, z: 0.1
            });
            const lines = [];
            row.groups.forEach((parts, gi) => {
                const left = row.lines - lines.length - (row.groups.length - gi - 1);
                if (left > 0) lines.push(...this.wrapParts(parts, chars, left, row.sep));
            });
            const top = (row.y0 + row.y1) / 2 + (lines.length - 1) * pitch / 2;
            lines.forEach((line, i) => this.leftLabel(line, i ? '#c8ccd4' : '#dffcff', font, b0 + 0.08, top - i * pitch));
        });
    }

    updateBindingIrqLabels(devices) {
        devices.forEach((device) => {
            const slot = this.bindingIrqLabels[`${device.bus}:${device.id}`];
            if (!slot) return;
            const text = this.bindingIrqText(device);
            if (text === slot.text) return;
            if (slot.sprite) {
                this.disposeObjects([slot.sprite]);
                this.bindingNodes = this.bindingNodes.filter((obj) => obj !== slot.sprite);
                slot.sprite = null;
            }
            slot.text = text;
            if (!text) return;
            const fit = this.fitText(text, slot.width - 0.04, [18, 16]);
            slot.sprite = this.textLabel(fit.text, '#7fd8ff', fit.font, slot.x, BINDING_Y.irq, this.bindingNodes, slot.z);
        });
    }

    formatBytes(n) {
        const units = ['B', 'KiB', 'MiB', 'GiB'];
        let v = Number(n) || 0;
        let u = 0;
        while (v >= 1024 && u < units.length - 1) {
            v /= 1024;
            u += 1;
        }
        return `${Number.isInteger(v) ? v : v.toFixed(1)} ${units[u]}`;
    }

    bindingRows(device) {
        const fields = device.fields || [];
        const candidates = device.candidates || [];
        const bound = candidates.find((c) => c.state === 'bound');
        const rows = [
            ['bus', `${device.bus} · ${device.kind || ''}${device.xen_state ? ` · ${device.xen_state}` : ''}`],
            ['modalias', device.modalias || 'none']
        ];
        if (fields.length > 1) rows.push(['ids', fields.map((f) => `${f.key} ${f.value}`).join(' · ')]);
        if (device.driver) {
            const module = device.module && device.module !== device.driver ? `${device.module}, ` : '';
            rows.push(['driver', `${device.driver} (${module}${device.builtin ? 'built in' : 'module'})`]);
        } else {
            rows.push(['driver', STATUS_TEXT[device.status] || device.status]);
        }
        if (bound && Array.isArray(bound.demands) && fields.length > 1) {
            const pins = fields.filter((_, i) => bound.demands[i]).map((f) => f.key);
            const open = fields.filter((_, i) => !bound.demands[i]).map((f) => f.key);
            rows.push(['socket', `pins ${pins.join(' ') || '-'} · open ${open.join(' ') || '-'}`]);
        } else if (bound && !Array.isArray(bound.demands)) {
            rows.push(['socket', 'ID table not published (built-in or matched by name)']);
        }
        if (candidates.length) {
            rows.push(['fits', candidates.map((c) => `${c.module} ${c.state}`).join(' · ')]);
        }
        (device.irqs || []).forEach((irq) => {
            const rate = typeof irq.per_sec === 'number' ? ` · ${irq.per_sec}/s` : '';
            rows.push(['irq', `${irq.line} ${irq.chip || ''} ${irq.action}${rate}`]);
        });
        const res = (device.resources || []).map((r) => `${r.kind} ${this.formatBytes(r.size)}${r.prefetch ? ' pf' : ''}`);
        if (res.length) rows.push(['resources', res.join(' · ')]);
        if (device.dma_bits) rows.push(['dma mask', `${device.dma_bits}-bit`]);
        (device.class_devices || []).forEach((cls) => {
            const node = cls.class === 'net' ? 'no /dev node, reached by sockets' : `${CLASS_NODE[cls.class] || '/dev/'}${cls.name}`;
            rows.push([`class ${cls.class}`, `${cls.name}${cls.dev ? ` ${cls.dev}` : ''} → ${node} · ${CLASS_OPS[cls.class] || ''}`]);
        });
        if (device.class_more) rows.push(['class', `+${device.class_more} more`]);
        return rows;
    }

    formatBindingDetail(device) {
        const rows = this.bindingRows(device);
        const shown = rows.length > 10 ? rows.slice(0, 9) : rows;
        const rest = rows.length - shown.length;
        return `
            <div style="color:#54d8e8; margin-bottom:6px;">DEVICE ↔ DRIVER :: ${this.escapeHtml(String(device.name || '').toUpperCase())}</div>
            ${shown.map(([k, v]) => `<div><span style="color:#7fd8ff">${this.escapeHtml(k)}</span> ${this.escapeHtml(v)}</div>`).join('')}
            ${rest ? `<div style="color:#6b7076">+${rest} rows${this.focusKey ? '' : ' · click to open'}</div>` : ''}
        `;
    }

    pickBinding(event) {
        if (!this.raycaster || !this.camera || !this.bindingPickNodes.length) return null;
        if (!this.setPointerFromEvent(event)) return null;
        this.raycaster.setFromCamera(this.mouse, this.camera);
        const hits = this.raycaster.intersectObjects(this.bindingPickNodes, false);
        const hit = hits.length ? hits[0].object.userData.binding : null;
        return hit ? (this.bindingDevices.find((d) => d.bus === hit.bus && d.id === hit.id) || hit) : null;
    }

    fetchTelemetry() {
        const focus = this.focusKey;
        const url = focus ? `/api/devices-realtime?focus=${encodeURIComponent(focus)}` : '/api/devices-realtime';
        return fetch(url)
            .then((res) => res.json())
            .then((data) => {
                if (!data || data.error) {
                    throw new Error(data?.error || 'No devices data');
                }
                this.lastBinding = data.binding || null;
                this.lastDevices = data.devices || [];
                if (focus && focus === this.focusKey) this.focusDetail = data.binding?.focus || null;
                this.rebuild();
                if (this.telemetryErrorNode) {
                    this.telemetryErrorNode.textContent = data.binding?.available ? '' : 'driver binding unavailable: /sys/bus not readable';
                }
            })
            .catch((err) => {
                if (this.telemetryErrorNode) {
                    this.telemetryErrorNode.textContent = `devices telemetry fallback: ${err.message}`;
                }
            });
    }

    animate() {
        if (!this.isActive) return;
        this.animationId = requestAnimationFrame(() => this.animate());
        this.camera.position.x = 0;
        this.camera.position.z = 13.2;
        this.camera.lookAt(0, 0, 0);

        this.renderer.render(this.scene, this.camera);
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

        this.fetchTelemetry();
        if (this.telemetryInterval) clearInterval(this.telemetryInterval);
        this.telemetryInterval = setInterval(() => {
            if (this.isActive) this.fetchTelemetry();
        }, 1500);

        this.animate();
    }

    deactivate() {
        this.isActive = false;
        this.closeDrill();
        this.setFocus(null);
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
    }

    onResize() {
        if (!this.camera || !this.renderer) return;
        this.camera.aspect = window.innerWidth / window.innerHeight;
        this.camera.updateProjectionMatrix();
        this.renderer.setSize(window.innerWidth, window.innerHeight);
        this.createCoreLabel();
        this.rebuild();
        this.snapSprites();
    }

    rebuild() {
        if (!this.lastBinding && !this.lastDevices.length) return;
        this.buildBindingPuzzle(this.lastBinding);
        this.buildDeviceScene(this.lastDevices);
        this.snapSprites();
    }

    setFocus(key) {
        this.focusKey = key;
        this.focusDetail = null;
        this.hoverTarget = null;
        if (this.focusButton) this.focusButton.style.display = key ? 'block' : 'none';
    }

    enterFocus(device) {
        this.setFocus(`${device.bus}:${device.id}`);
        this.rebuild();
        this.fetchTelemetry();
    }

    exitFocus() {
        this.setFocus(null);
        this.rebuild();
    }
}

window.DevicesBeltVisualization = DevicesBeltVisualization;
debugLog('🧲 devices-belt.js: DevicesBeltVisualization exported to window');
