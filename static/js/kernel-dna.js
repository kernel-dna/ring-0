// Kernel DNA Visualization - Double Helix Structure
// Represents Linux kernel execution paths as DNA strands
// Version: 42 — feed group badge always-visible + limit 300

debugLog('🧬 kernel-dna.js v39: Script loading...');
debugLog('🧬 kernel-dna.js v39: THREE available:', typeof THREE);
debugLog('🧬 kernel-dna.js v39: Browser:', navigator.userAgent);

class KernelDNAVisualization {
    // phone: the main page on a phone, one life's strand under a few lines saying what it is;
    // no panels, and nothing read for them
    constructor({ phone = false } = {}) {
        this.phone = phone;
        if (phone) {
            this._HELIX = { ...this._HELIX, r: this._PHONE.r };
            this._LIFE_LABEL_X = this._PHONE.labelX;
        }
        this.scene = null;
        this.camera = null;
        this.renderer = null;
        this.helixLeft = null;  // Userspace strand
        this.helixRight = null; // Kernel space strand
        this.nucleotides = [];  // Array of nucleotide objects
        this.genes = [];        // Gene segments
        this.animationId = null;
        this.data = null;
        this.container = null;
        this.isActive = false;
        this.updateInterval = null;
        this.mutationAnimations = []; // Track mutation animations to stop them
        this.isAnimating = false; // Prevent multiple animation loops
        this.timelineMode = false; // Timeline mode: growing helix over time
        this.timelineBranchMode = false; // Multi-process branch timeline mode
        this.timelineData = []; // Process timeline events
        this.timelineBranches = []; // Multi-branch process timelines
        this.selectedPid = null; // Selected process PID for timeline
        this.selectedLife = null; // key of an ended life followed instead, <pid>:<start ticks>
        this.lifeMoment = null;   // {key, t} of a link to a moment, until its recording is found
        this.lifeData = null;     // /api/process-life of the life shown
        this.lifeView = false;    // a life's strand is drawn: the camera stands still before it
        this.timelineWindowS = 30; // Timeline zoom window in seconds
        this.timelineWindowOptions = [5, 30, 120];
        this.timeStart = null; // Start time for timeline
        this.maxTimelineHeight = 30; // Maximum height for timeline helix
        this.raycaster = null;
        this.mouse = new THREE.Vector2();
        this.tooltip = null;
        this.lastFrameTime = null; // For smooth animation
        this.cameraAngle = 0; // For smooth camera rotation
        this.isUpdating = false; // Prevent concurrent updates
        // Each render takes the next number; one that finds a newer number after a fetch is stale
        // and draws nothing. renderDone is the number of the last render that finished.
        this.renderGen = 0;
        this.renderDone = 0;
        this.mouseMoveHandler = null; // Store mouse move handler reference
        this.hoveredNucleotide = null; // Track hovered nucleotide for yellow highlight
        this.exitButton = null; // Store exit button reference
        this._loadingOverlay = null;
        this._uxStylesInjected = false;
        this.pinnedTimelineLabels = [];
        this.pinnedLabelLayer = null;

        // SIEM attack "scars": real Elastic detection alerts rendered as
        // lesions on the helix, plus a live threat feed HUD.
        this.siemScars = [];        // [{group, shard, core, halo, severity, id, phase, focusUntil}]
        this.siemLayer = null;      // THREE.Group child of helixLeft
        this.siemInterval = null;   // polling timer
        this.siemAlerts = [];       // last normalized alert list
        this.siemTimeline = null;   // 15-minute alert counts over the whole window, past the list's limit
        this.siemAvailable = false;
        this.leftHelixCurve = null; // cached curve for placing scars
        this.scarById = {};         // id -> scar record
        this.hoveredScarId = null;
        this._haloTextures = {};     // color -> CanvasTexture cache

        // Sequencer strip: the sensor's security syscall stream, names and units only,
        // read as DNA. One track per busy unit, one base per syscall, peak height from
        // how surprising the call is within its unit; a day of SIEM alerts runs above.
        this.seqFamilies = {
            A: { label: 'access', color: '#D0D3D6', title: 'files and descriptor I/O' },
            C: { label: 'connect', color: '#67C8E0', title: 'sockets and poll/select/epoll waits' },
            G: { label: 'generation', color: '#E8A84A', title: 'processes, threads, memory, futex, sleep' },
            T: { label: 'trust', color: '#A59CF0', title: 'credentials, ptrace, namespaces, modules' }
        };
        this.seqFamilyOf = this._buildSeqFamilyMap();
        this.seqStep = 16;        // px between columns
        this.seqPeriodMs = 250;   // reading speed, one column per period
        this.seqLabelW = 132;     // track names on the left
        this.seqTrackCount = 2;   // busiest units of the body with a track of their own; the rest share one more
        this.seqTracks = [];      // tracked units in row order
        // The units that watch and exercise the machine (kernel_ai/services/organism.py), as the
        // stream names them; they share the last row and stay off the helix
        this.unitRoles = {};
        this.seqRolesKnown = false;
        this.seqInterval = null;
        this.seqCursor = 0;
        this.seqDropped = 0;      // the sensor's count of events it lost, as the last poll read it
        // Ports this page's polls reached the app from, as the API reported them: the stream
        // marks the nginx connect and the app's accept that carried each one as this reader's own
        this.seqMine = [];
        // Ports this page's connections reached nginx from: the stream marks nginx's accept of each
        this.seqConns = [];
        // the app worker that answered the poll each port carried, as a follow's reply named it
        this.youBy = new Map();
        this.seqCount = 0;        // columns read so far; every tenth gets a ruler label
        this.seqColumns = [];     // on screen, oldest first; one column is one time slot across all tracks
        this.seqQueue = [];       // read, waiting to scroll in
        this.seqTally = [];       // per-poll family, name and unit counts of every event read, for the key, rows and peaks
        this.seqGrid = null;      // last render's geometry, for the hover readout
        this.seqReleasedAt = 0;
        this.seqPhase = 1;        // how far the newest column has scrolled in, 0..1
        this.seqHeld = null;      // performance.now() at which the strip was paused, null while it runs
        this.seqBusy = false;     // a poll is in flight
        this.seqSourceText = '';
        this.seqHover = false;
        this.seqPanel = null;
        this.seqScroll = null;
        this.seqRecent = [];      // the stream's last calls, so a clicked unit starts with what it just did
        // Played back from the broker's tape instead of read live: {at, speed, playing, fresh, seq, gaps, minute}
        this.replay = null;
        this.tapeSpan = null;     // {from, to} in epoch seconds: what the tape holds, as the live stream reports it
        this.dnaLink = null;      // a hovered pair or strip column, shown in the other view too
        this.genomeLinkPairs = [];
        this.genomeFragment = null;   // {alert, units, ring, label}: the helix holds an alert's captured calls
        this.fragmentWanted = null;   // the alert whose fragment is being fetched
        this.hoveredSiemGroup = null;

        // The helix reads the same stream: one base pair per sequencer column the body spoke in,
        // its most surprising call, between the ring 3 strand (the caller) and the ring 0 strand.
        // The strands stand still and the pairs climb a step per such column, so the helix
        // moves only while the body does.
        this.genomeSpan = 18;     // pairs on the helix: its 1.68 turns at about ten and a half a turn, as in B-DNA
        this.genomeBases = [];    // the last pairs' bases, kept so a rebuilt scene can redraw them
        this.genomePairs = [];    // on the helix now: {base, left, right, rung}
        this.genomeGroup = null;
        this.genomeHead = 0;      // in pair positions (base.pos), following the newest pair, lightly smoothed
        this.bodyCount = 0;       // columns read so far that the body spoke in: a whole-kernel pair's pos
        this.bodyCol = 0;         // the column the last of them was

        // A clicked track gives the helix to its unit: the unit's calls in order, three calls of
        // one process to a codon, read at the strip's pace. The whole-kernel pairs keep coming in
        // meanwhile, so a second click brings them straight back.
        this.genomeUnit = null;
        this.unitBases = [];      // the unit's pairs on the helix, each with pos and codon
        this.unitLanes = {};      // the broker's lane of a process -> its calls not yet read, its running repeat
        this.unitQueue = [];      // whole codons waiting for the reading pace
        this.unitNext = null;     // the codon being read
        this.unitPos = 0;         // where the reading stands: the last read pair, or past it with nothing to read
        this.unitLast = 0;        // where the last read pair sits
        this.unitPrevPos = 0;
        this.unitReadAt = 0;
        this.unitPhase = 1;

        // The same unit's seccomp karyotype, under SELECT PROCESS while the helix reads it
        this.karyoPanel = null;
        this.karyoUnit = null;
        this.karyoList = null;     // /api/syscall-genome: the units seen and the chromosomes
        this.karyoListAt = 0;
        this.karyoData = null;     // the unit's calls and the filter it runs under
        this.karyoAllowed = null;  // the groups clicked into the filter; null: the ones the unit uses
        this.karyoBlocked = null;  // the calls that filter refuses, cut on the helix
        this.karyoHover = null;
        this.karyoGeom = null;
        this.karyoInterval = null;
        this.karyoBusy = false;
        this.karyoAgain = false;
        this.genesInterval = null; // the unit list, for its mutations, while the panel is closed too

        // The followed process's lineage, under SELECT PROCESS in its timeline
        this.lineagePanel = null;
        this.lineagePid = null;
        this.lineageData = null;   // /api/process/<pid>/lineage?traits=1
        this.lineageHover = null;  // { index, trait } under the pointer
        this.lineageRead = 0;      // a newer read wins over one still loading

        // The followed process's behavioural fingerprint, in the left column in its timeline
        this.fpPanel = null;
        this.fpPid = null;
        this.fpData = null;        // /api/process/<pid>/fingerprint
        this.fpHover = null;       // the row or band under the pointer, read in the note
        this.fpRead = 0;

        // The followed process's unit by kernel subsystem, above the lineage
        this.profilePanel = null;
        this.profileUnit = null;
        this.profileData = null;   // /api/syscall-genome?unit=
        this.anatomyData = null;   // /api/organism?unit=: its ring 0 share and depth
        this.profileHover = null;  // the subsystem under the pointer
        this.profileAt = 0;        // when it was last asked for
        this.profileRead = 0;
        this.profileInterval = null;
        this.dial = null;          // its arms, their deploying and the frame that draws them
        
        // Color palette - New design system
        this.colors = {
            // Background
            bgPrimary: 0x0E1114,
            bgSecondary: 0x13171B,
            bgDeep: 0x0A0C0F,
            // Structure / lines / neutral
            linePrimary: 0xD0D3D6,
            lineSecondary: 0x8A8F95,
            mutedText: 0x6B7076,
            // Yellow accent (signal)
            signalYellow: 0xE6C15A,
            signalDim: 0xB89E4A,
            signalGlow: [230, 193, 90, 0.15] // rgba
        };
        
        // Nucleotide config - all neutral gray, yellow only on hover/active
        this.nucleotideConfig = {
            'A': { type: 'syscall', shape: 'sphere' },
            'T': { type: 'interrupt', shape: 'sphere' },
            'C': { type: 'context_switch', shape: 'sphere' },
            'G': { type: 'lock', shape: 'sphere' }
        };
        
        // Gene colors - neutral gray, yellow only when active/focused
        this.geneColors = {
            'sched': this.colors.lineSecondary,
            'net': this.colors.lineSecondary,
            'fs': this.colors.lineSecondary,
            'mm': this.colors.lineSecondary,
            'drivers': this.colors.lineSecondary,
            'kernel': this.colors.lineSecondary
        };
    }

    init(containerId = 'kernel-dna-container') {
        debugLog('🧬 Initializing Kernel DNA Visualization');
        debugLog('🔍 Container ID:', containerId);
        
        // Create container
        const container = document.getElementById(containerId);
        if (!container) {
            // Create container if it doesn't exist
            debugLog('📦 Creating new container element');
            this.container = document.createElement('div');
            this.container.id = containerId;
            this.container.style.cssText = `
                position: fixed !important;
                top: 0 !important;
                left: 0 !important;
                width: 100% !important;
                height: 100% !important;
                background: #0E1114 !important;
                z-index: 9999 !important;
                display: none;
            `;
            document.body.appendChild(this.container);
            debugLog('✅ Container created and appended to body');
            debugLog('✅ Container element:', this.container);
        } else {
            debugLog('✅ Using existing container');
            this.container = container;
        }
        
        // Scene setup - New palette background
        this.scene = new THREE.Scene();
        this.scene.background = new THREE.Color(this.colors.bgPrimary);
        
        // Camera
        const width = window.innerWidth;
        const height = window.innerHeight;
        this.camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 1000);
        this.camera.position.set(0, 5, 15);
        this.camera.lookAt(0, 0, 0);
        
        // Renderer - High quality settings for smooth graphics
        // Check WebGL support first
        let webglSupported = false;
        try {
            const canvas = document.createElement('canvas');
            const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
            webglSupported = !!gl;
            debugLog('🔍 WebGL support check:', webglSupported ? '✅ Supported' : '❌ Not supported');
        } catch (e) {
            console.error('❌ WebGL check error:', e);
            webglSupported = false;
        }
        
        if (!webglSupported) {
            console.error('❌ WebGL is not supported in this browser');
            console.error('❌ Browser:', navigator.userAgent);
            console.error('❌ Canvas context test failed');
            if (!this.phone) alert('WebGL не поддерживается в этом браузере. Kernel DNA view требует WebGL для работы.\n\nПроверьте:\n1. Включено ли аппаратное ускорение в настройках браузера\n2. Обновлены ли драйверы видеокарты\n3. Поддерживает ли ваша видеокарта WebGL');
            this.container.style.display = 'none';
            return false; // Return false to indicate failure
        }
        
        try {
            this.renderer = new THREE.WebGLRenderer({ 
                antialias: true, 
                alpha: true,
                powerPreference: "high-performance",
                stencil: false,
                depth: true,
                failIfMajorPerformanceCaveat: false // Allow fallback for slower devices
            });
            
            if (!this.renderer) {
                throw new Error('Failed to create WebGLRenderer');
            }
            
            this.renderer.setSize(width, height);
            // Use higher pixel ratio for smoother graphics (max 2 for performance)
            const pixelRatio = Math.min(window.devicePixelRatio, 2);
            this.renderer.setPixelRatio(pixelRatio);
            // Enable shadow maps and other quality features
            this.renderer.shadowMap.enabled = false; // Disabled for performance, but can enable if needed
            if (this.renderer.outputEncoding !== undefined) {
                this.renderer.outputEncoding = THREE.sRGBEncoding;
            }
            
            const canvas = this.renderer.domElement;
            if (!canvas) {
                throw new Error('Renderer canvas is null');
            }
            
            this.container.appendChild(canvas);
            debugLog('✅ WebGL Renderer created and appended');
        } catch (error) {
            console.error('❌ Error creating WebGL renderer:', error);
            console.error('❌ Error details:', {
                message: error.message,
                stack: error.stack,
                THREE: typeof THREE,
                WebGLRenderer: typeof THREE?.WebGLRenderer,
                browser: navigator.userAgent
            });
            if (!this.phone) alert('Ошибка создания WebGL рендерера: ' + error.message + '\nПроверьте консоль для деталей.');
            this.container.style.display = 'none';
            return false; // Return false to indicate failure
        }
        
        // Raycaster for mouse interaction
        this.raycaster = new THREE.Raycaster();
        
        // Create tooltip element - New palette styling
        this.tooltip = document.createElement('div');
        this.tooltip.style.cssText = `
            position: absolute;
            background: #13171B;
            border: 1px solid #8A8F95;
            color: #D0D3D6;
            font-family: 'Share Tech Mono', monospace;
            font-size: 11px;
            padding: 8px 12px;
            max-width: calc(100vw - 16px);
            box-sizing: border-box;
            pointer-events: none;
            z-index: 1002;
            display: none;
            border-radius: 4px;
        `;
        this.container.appendChild(this.tooltip);
        
        // Mouse move handler for tooltips - remove old handler if exists
        if (this.mouseMoveHandler && this.renderer && this.renderer.domElement) {
            this.renderer.domElement.removeEventListener('mousemove', this.mouseMoveHandler);
        }
        this.mouseMoveHandler = (event) => this.onMouseMove(event);
        this.renderer.domElement.addEventListener('mousemove', this.mouseMoveHandler);
        if (this.clickHandler && this.renderer && this.renderer.domElement) {
            this.renderer.domElement.removeEventListener('click', this.clickHandler);
        }
        this.clickHandler = () => {
            const g = this.hoveredSiemGroup;
            const captured = g && g.alerts.find(a => a.fragment != null);
            if (captured) this._readAlertFragment(captured);
        };
        this.renderer.domElement.addEventListener('click', this.clickHandler);
        
        // Minimal lighting (not needed for MeshBasicMaterial, but kept for compatibility)
        const ambientLight = new THREE.AmbientLight(0xffffff, 1.0);
        this.scene.add(ambientLight);
        
        // Add exit button
        if (!this.phone) this.addExitButton();
        else this._phoneFrame();
        
        this.container.classList.add('kernel-dna-ux');
        this._ensureUxStyles();
        
        // Handle window resize
        window.addEventListener('resize', () => this.onWindowResize());
        window.addEventListener('pagehide', () => { if (this.lifeFollow) this._releaseFollow(this.lifeFollow); });
        
        debugLog('✅ Kernel DNA Visualization initialized successfully');
        return true; // Return true to indicate successful initialization
    }

    addExitButton() {
        // Remove existing exit button if it exists
        if (this.exitButton && this.exitButton.parentNode) {
            this.exitButton.parentNode.removeChild(this.exitButton);
        }
        
        const exitBtn = document.createElement('button');
        exitBtn.textContent = 'EXIT VIEW';
        exitBtn.className = 'kernel-dna-exit-button'; // Add class for easier removal
        exitBtn.style.cssText = `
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
            transition: all 0.3s ease;
        `;
        exitBtn.onmouseenter = () => {
            exitBtn.style.background = 'rgba(20, 26, 36, 0.95)';
            exitBtn.style.color = '#ffffff';
        };
        exitBtn.onmouseleave = () => {
            exitBtn.style.background = 'rgba(12, 18, 28, 0.9)';
            exitBtn.style.color = '#c8ccd4';
        };
        exitBtn.onclick = () => {
            // Route exit through global view deactivation so no legacy exit buttons remain.
            if (window.kernelContextMenu && typeof window.kernelContextMenu.deactivateViews === 'function') {
                window.kernelContextMenu.deactivateViews();
            } else {
                // Standalone page (e.g. /kernel-dna): go home like the other
                // subsystem pages instead of leaving a blank view.
                window.location.assign('/');
            }
        };
        this.container.appendChild(exitBtn);
        this.exitButton = exitBtn; // Store reference
    }

    // ends: the world heights where the strand has faded out below and above, or none
    createHelixStrand(isLeft = true, height = null, startY = null, turns = 3, ends = null) {
        const group = new THREE.Group();
        const helixRadius = 2;
        const helixHeight = height !== null ? height : 20;
        const segments = 600; // Increased from 400 for even smoother lines
        const baseY = startY !== null ? startY : -helixHeight / 2;
        const uniforms = this._strandMaterial().uniforms;
        uniforms.bottom.value = ends ? ends[0] : -1e5;
        uniforms.top.value = ends ? ends[1] : 1e5;
        
        // Create smooth helix curve points
        const points = Array.from({ length: segments + 1 }, (_, i) => {
            const t = i / segments;
            const angle = t * Math.PI * 2 * turns;
            const radius = helixRadius;
            const y = baseY + t * helixHeight; // Start from baseY and grow upward
            const x = isLeft ? -radius * Math.cos(angle) : radius * Math.cos(angle);
            const z = radius * Math.sin(angle);
            return new THREE.Vector3(x, y, z);
        });
        
        // Create curve from points
        const curve = new THREE.CatmullRomCurve3(points, false, 'centripetal');
        
        // Simple line geometry - just a smooth curve
        const linePoints = curve.getPoints(segments);
        const geometry = new THREE.BufferGeometry().setFromPoints(linePoints);
        
        const line = new THREE.Line(geometry, this._strandMaterial());
        group.add(line);
        
        return { group, curve };
    }

    // Both strands, and the subsystem ticks on them, share one line material. Its colour is
    // written as given: the renderer encodes only its built-in materials, and a hex handed to
    // those is taken as linear, which lifts #8A8F95 to #C2C5C9 on screen. A line's part behind
    // the helix axis, as the camera sees it, dims toward the background.
    _STRAND_BACK = 0.3;

    _strandMaterial() {
        if (this.strandMaterial) return this.strandMaterial;
        const rgb = hex => new THREE.Vector3(((hex >> 16) & 255) / 255, ((hex >> 8) & 255) / 255, (hex & 255) / 255);
        this.strandMaterial = new THREE.ShaderMaterial({
            uniforms: {
                color: { value: rgb(this.colors.lineSecondary) },
                background: { value: rgb(this.colors.bgPrimary) },
                bearing: { value: new THREE.Vector2(1, 0) },
                back: { value: this._STRAND_BACK },
                bottom: { value: -1e5 },
                top: { value: 1e5 }
            },
            vertexShader: `
                uniform vec2 bearing;
                varying float vFront;
                varying float vY;
                void main() {
                    vec4 world = modelMatrix * vec4(position, 1.0);
                    vFront = dot(normalize(world.xz + vec2(1e-6, 0.0)), bearing);
                    vY = world.y;
                    gl_Position = projectionMatrix * viewMatrix * world;
                }`,
            fragmentShader: `
                uniform vec3 color;
                uniform vec3 background;
                uniform float back;
                uniform float bottom;
                uniform float top;
                varying float vFront;
                varying float vY;
                void main() {
                    float k = mix(back, 1.0, smoothstep(-0.6, 0.6, vFront));
                    k *= smoothstep(bottom, bottom + 0.6, vY) * smoothstep(top, top - 1.2, vY);
                    gl_FragColor = vec4(mix(background, color, k), 1.0);
                }`
        });
        return this.strandMaterial;
    }

    // The strand material's dimming for a point drawn on the strands: 1 facing the camera
    _frontness(x, z) {
        const bearing = this.strandMaterial && this.strandMaterial.uniforms.bearing.value;
        const len = Math.hypot(x, z);
        if (!bearing || !len) return 1;
        const s = Math.max(0, Math.min(1, ((x * bearing.x + z * bearing.y) / len + 0.6) / 1.2));
        return this._STRAND_BACK + (1 - this._STRAND_BACK) * s * s * (3 - 2 * s);
    }

    createNucleotide(nucleotideData, position, isLeft) {
        const config = this.nucleotideConfig[nucleotideData.code];
        if (!config) return null;
        
        // Simple sphere (bead) for all nucleotides - neutral gray, yellow only on hover
        const geometry = new THREE.SphereGeometry(0.1, 12, 12); // Smaller bead, less visible pixels
        
        // Neutral gray material - all nucleotides same color
        const material = new THREE.MeshBasicMaterial({
            color: this.colors.lineSecondary, // Line secondary: #8A8F95 - neutral gray
            side: THREE.DoubleSide
        });
        
        const mesh = new THREE.Mesh(geometry, material);
        mesh.position.copy(position);
        
        // Add yellow ring for hover (will be shown/hidden on hover)
        const ringGeometry = new THREE.RingGeometry(0.12, 0.15, 16);
        const ringMaterial = new THREE.MeshBasicMaterial({
            color: this.colors.signalYellow, // Signal yellow: #E6C15A
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0.8
        });
        const ring = new THREE.Mesh(ringGeometry, ringMaterial);
        ring.rotation.x = Math.PI / 2;
        ring.visible = false; // Hidden by default, shown on hover
        mesh.add(ring);
        
        mesh.userData = {
            type: nucleotideData.type,
            code: nucleotideData.code,
            name: nucleotideData.name,
            count: nucleotideData.count,
            subsystem: nucleotideData.subsystem,
            isNucleotide: true,
            ring: ring // Store ring reference for hover
        };
        
        return mesh;
    }

    createRung(position1, position2, isActive = false) {
        // Simple line between two positions - Line secondary by default, Signal dim when active
        const geometry = new THREE.BufferGeometry().setFromPoints([position1, position2]);
        const material = new THREE.LineBasicMaterial({
            color: isActive ? this.colors.signalDim : this.colors.lineSecondary, // Signal dim when active, Line secondary otherwise
            linewidth: 1
        });
        
        const line = new THREE.Line(geometry, material);
        line.userData.isActive = isActive;
        return line;
    }

    // A subsystem's stretch of the strand has a short tick off the strand at its middle, named at
    // its end. The frame loop dims the name with the strand behind the axis.
    createGeneSegment(geneData, helixCurve) {
        const group = new THREE.Group();
        const mid = typeof geneData.end === 'number' ? (geneData.start + geneData.end) / 2 : geneData.start;
        const at = helixCurve.getPoint(mid);
        const out = new THREE.Vector3(at.x, 0, at.z).normalize();
        group.add(new THREE.Line(
            new THREE.BufferGeometry().setFromPoints([at, at.clone().addScaledVector(out, 0.3)]),
            this._strandMaterial()
        ));

        const text = String(geneData.name || '');
        const canvas = document.createElement('canvas');
        const texture = new THREE.CanvasTexture(canvas);
        const material = new THREE.SpriteMaterial({
            map: texture, transparent: true, depthTest: false, depthWrite: false, opacity: 0
        });
        material.userData.ownMap = true;
        const label = new THREE.Sprite(material);
        label.center.set(0.5, 0.5);
        label.position.copy(at).addScaledVector(out, 0.55);
        const font = '20px "Share Tech Mono", monospace';
        const draw = () => {
            const ctx = canvas.getContext('2d');
            ctx.font = font;
            canvas.width = Math.ceil(8 + ctx.measureText(text).width);
            canvas.height = 28;
            ctx.font = font;
            ctx.textBaseline = 'middle';
            ctx.fillStyle = '#D0D3D6';
            ctx.fillText(text, 4, 15);
            texture.needsUpdate = true;
            label.scale.set(0.2 * canvas.width / canvas.height, 0.2, 1);
        };
        draw();
        if (document.fonts && !document.fonts.check(font)) document.fonts.load(font).then(draw, () => {});
        group.add(label);

        group.userData.geneName = geneData.name;
        group.userData.label = label;
        return group;
    }

    // ---- SIEM attack scars -------------------------------------------------

    _sevRank(sev) {
        return { critical: 4, high: 3, medium: 2, low: 1 }[String(sev || '').toLowerCase()] || 2;
    }

    _haloTexture(colorHex) {
        if (this._haloTextures[colorHex]) return this._haloTextures[colorHex];
        const c = document.createElement('canvas');
        c.width = c.height = 64;
        const ctx = c.getContext('2d');
        const g = ctx.createRadialGradient(32, 32, 0, 32, 32, 32);
        g.addColorStop(0, colorHex);
        g.addColorStop(0.35, colorHex);
        g.addColorStop(1, 'rgba(0,0,0,0)');
        ctx.fillStyle = g;
        ctx.globalAlpha = 0.85;
        ctx.beginPath();
        ctx.arc(32, 32, 32, 0, Math.PI * 2);
        ctx.fill();
        const tex = new THREE.CanvasTexture(c);
        tex.needsUpdate = true;
        this._haloTextures[colorHex] = tex;
        return tex;
    }

    // Crisp, non-glowing dot (hard edge) — line-art look, no bloom.
    _dotTexture(colorHex) {
        const key = 'dot:' + colorHex;
        if (this._haloTextures[key]) return this._haloTextures[key];
        const c = document.createElement('canvas');
        c.width = c.height = 32;
        const ctx = c.getContext('2d');
        ctx.fillStyle = colorHex;
        ctx.beginPath();
        ctx.arc(16, 16, 11, 0, Math.PI * 2);
        ctx.fill();
        const tex = new THREE.CanvasTexture(c);
        tex.needsUpdate = true;
        this._haloTextures[key] = tex;
        return tex;
    }

    _hashStr(s) {
        let h = 2166136261 >>> 0;
        for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
        return h;
    }

    // Ghost-in-the-Shell style attack orbits: each MITRE tactic becomes a tilted,
    // glowing dotted ring encircling the helix at the tactic's height, labelled
    // once beside its ring. Radius/brightness scale with volume & severity.
    _ATTACK_GREEN = 0x39E67A;

    _accentForRank(rank) {
        if (rank >= 4) return { num: 0xFF5A45, hex: '#ff5a45' };   // critical
        if (rank >= 3) return { num: 0xFFCF5A, hex: '#ffcf5a' };   // high
        return { num: this._ATTACK_GREEN, hex: '#39e67a' };        // med/low → green
    }

    // Thin finely-dashed orbit ring (reference look) in the local XY plane.
    // headStrength > 0 bakes a per-vertex brightness gradient: a bright "head"
    // near frac 0 fading into a dim tail, so the spinning ring reads as a
    // travelling comet of light along the orbit.
    _makeOrbitLine(R, colorNum, opacity, headStrength = 0) {
        const seg = 220;
        const pts = [];
        const colors = new Float32Array((seg + 1) * 3);
        const base = new THREE.Color(colorNum);
        for (let i = 0; i <= seg; i++) {
            const a = (i / seg) * Math.PI * 2;
            pts.push(new THREE.Vector3(Math.cos(a) * R, Math.sin(a) * R, 0));
            const frac = i / seg;
            let d = Math.abs(frac);           // distance from the head at frac 0
            d = Math.min(d, 1 - d);           // wrap around the loop -> 0..0.5
            const intensity = Math.pow(Math.max(0, 1 - d * 2), 1.6);
            const mul = (1 - headStrength) + headStrength * (0.18 + 0.82 * intensity);
            colors[i * 3] = base.r * mul;
            colors[i * 3 + 1] = base.g * mul;
            colors[i * 3 + 2] = base.b * mul;
        }
        const geo = new THREE.BufferGeometry().setFromPoints(pts);
        geo.setAttribute('color', new THREE.BufferAttribute(colors, 3));
        const line = new THREE.Line(geo, new THREE.LineDashedMaterial({
            vertexColors: true, transparent: true, opacity,
            dashSize: 0.13, gapSize: 0.11
        }));
        line.computeLineDistances();
        return line;
    }

    _makeLabelSprite(text, colorHex) {
        const canvas = document.createElement('canvas');
        canvas.width = 256; canvas.height = 40;
        const ctx = canvas.getContext('2d');
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.fillStyle = 'rgba(6,14,10,0.62)';
        ctx.fillRect(0, 8, canvas.width, 24);
        ctx.strokeStyle = colorHex; ctx.lineWidth = 1;
        ctx.strokeRect(0.5, 8.5, canvas.width - 1, 23);
        ctx.fillStyle = colorHex;
        ctx.font = 'bold 15px "Share Tech Mono", monospace';
        ctx.shadowColor = colorHex; ctx.shadowBlur = 6;
        ctx.fillText(String(text).slice(0, 26), 8, 26);
        const sprite = new THREE.Sprite(new THREE.SpriteMaterial({
            map: new THREE.CanvasTexture(canvas), transparent: true, depthTest: false, depthWrite: false
        }));
        sprite.scale.set(2.6, 0.4, 1);
        return sprite;
    }

    // The orbit's one label: its tactic, then how many alerts it holds and the
    // technique most of them carry. Drawn at twice its size on screen; the frame
    // loop keeps it at the ring's right edge as the camera sees it.
    _makeOrbitLabel(info, colorHex) {
        const head = String(info.tactic || 'unmapped').toUpperCase();
        const tail = `×${info.count}${info.topTechnique ? ' · ' + info.topTechnique : ''}`;
        const canvas = document.createElement('canvas');
        const texture = new THREE.CanvasTexture(canvas);
        const material = new THREE.SpriteMaterial({
            map: texture, transparent: true, depthTest: false, depthWrite: false, opacity: 0.9
        });
        material.userData.ownMap = true;
        const sprite = new THREE.Sprite(material);
        sprite.center.set(0, 0.5);
        const font = '22px "Share Tech Mono", monospace';
        const draw = () => {
            const ctx = canvas.getContext('2d');
            ctx.font = font;
            canvas.width = Math.ceil(36 + Math.max(ctx.measureText(head).width, ctx.measureText(tail).width));
            canvas.height = 60;
            ctx.font = font;
            ctx.textBaseline = 'middle';
            ctx.fillStyle = colorHex;
            ctx.fillRect(0, 17, 20, 2);
            ctx.fillText(head, 30, 18);
            ctx.fillStyle = '#D0D3D6';
            ctx.fillText(tail, 30, 44);
            texture.needsUpdate = true;
            sprite.scale.set(0.46 * canvas.width / canvas.height, 0.46, 1);
        };
        draw();
        if (document.fonts && !document.fonts.check(font)) document.fonts.load(font).then(draw, () => {});
        return sprite;
    }

    createAttackOrbit(info, index, total) {
        const group = new THREE.Group();
        const rank = info.maxRank;
        const accent = this._accentForRank(rank);

        const h = this._hashStr(String(info.tactic || 'unmapped') + index);
        // concentric bundle: nested radii around a shared centre
        const R = 2.6 + index * 0.62;

        // thin finely-dashed orbit line (no beads) — matches the reference's
        // dashed arcs; severity tints the line colour, and a baked brightness
        // head gives it a comet-like fade that sweeps as the ring spins
        const ring = this._makeOrbitLine(R, accent.num, 0.85, 1);
        group.add(ring);
        const label = this._makeOrbitLabel(info, accent.hex);

        // invisible torus = reliable raycast target for the whole ring
        const hit = new THREE.Mesh(
            new THREE.TorusGeometry(R, 0.4, 6, 48),
            new THREE.MeshBasicMaterial({ transparent: true, opacity: 0, depthWrite: false })
        );
        hit.userData.isSiemRing = true;
        hit.userData.siemGroup = info;
        group.add(hit);

        // concentric bundle: all rings share a centre, packed into a narrow
        // height band; horizontal plane, spin about the vertical axis.
        const n = Math.max(1, total || 1);
        const centreY = 1.0;
        const yPos = centreY + (index - (n - 1) / 2) * 0.5;
        group.position.set(0, yPos, 0);
        group.rotation.x = Math.PI / 2;              // normal → world +Y (horizontal ring)
        group.rotation.z = (h % 360) * Math.PI / 180; // start phase offset

        const spin = (0.14 + ((h % 7) / 7) * 0.16) * ((index % 2) ? 1 : -1);

        return {
            group, ring, label, hit,
            key: info.tactic || 'unmapped',
            rank, R, spin, focusUntil: 0,
            phase: (h % 100) / 100 * Math.PI * 2
        };
    }

    _ensureSiemLayer() {
        if (!this.scene) return null;
        if (this.siemLayer && this.siemLayer.parent === this.scene) return this.siemLayer;
        this.siemLayer = new THREE.Group();
        this.scene.add(this.siemLayer);
        return this.siemLayer;
    }

    _disposeSiemScars() {
        if (this.siemLayer) {
            const dispose = (o) => {
                if (o.geometry) o.geometry.dispose();
                if (o.material) {
                    const mats = Array.isArray(o.material) ? o.material : [o.material];
                    mats.forEach(m => {
                        // an orbit label's canvas is its own; dot textures are cached and shared
                        if (m.map && m.userData.ownMap) m.map.dispose();
                        m.dispose();
                    });
                }
                (o.children || []).forEach(dispose);
            };
            while (this.siemLayer.children.length) {
                const c = this.siemLayer.children[0];
                dispose(c);
                this.siemLayer.remove(c);
            }
        }
        this.siemScars = [];
        this.scarById = {};
    }

    _groupAlertsByTactic(alerts) {
        const groups = {};
        alerts.forEach(a => {
            const key = (a.tactic || 'unmapped');
            if (!groups[key]) {
                groups[key] = {
                    tactic: a.tactic || null, count: 0, posSum: 0,
                    maxRank: 0, sev: { critical: 0, high: 0, medium: 0, low: 0 },
                    techniques: {}, alerts: [], topRule: null
                };
            }
            const g = groups[key];
            g.count++;
            g.posSum += (Number(a.position) || 0.5);
            const rk = this._sevRank(a.severity);
            if (rk > g.maxRank) g.maxRank = rk;
            const sk = String(a.severity || 'medium').toLowerCase();
            if (g.sev[sk] != null) g.sev[sk]++;
            if (a.technique) g.techniques[a.technique] = (g.techniques[a.technique] || 0) + 1;
            if (!g.topRule) g.topRule = a.rule;
            g.alerts.push(a);
        });
        return Object.keys(groups).map(key => {
            const g = groups[key];
            const topTechnique = Object.keys(g.techniques).sort((x, y) => g.techniques[y] - g.techniques[x])[0] || null;
            return {
                tactic: g.tactic, count: g.count, position: g.posSum / g.count,
                maxRank: g.maxRank, sev: g.sev, topTechnique, topRule: g.topRule,
                alerts: g.alerts
            };
        });
    }

    renderSiemScars(payload) {
        const alerts = (payload && Array.isArray(payload.alerts)) ? payload.alerts : this.siemAlerts;
        // a followed process's strand has no orbits; the helix puts them back from siemAlerts
        if (!this.scene || this.timelineMode) return;
        const layer = this._ensureSiemLayer();
        if (!layer) return;
        this._disposeSiemScars();
        if (!alerts || !alerts.length) return;

        const groups = this._groupAlertsByTactic(alerts)
            .sort((a, b) => b.maxRank - a.maxRank || b.count - a.count);

        groups.forEach((info, i) => {
            const rec = this.createAttackOrbit(info, i, groups.length);
            layer.add(rec.group, rec.label);
            this.siemScars.push(rec);
            info.alerts.forEach(a => { if (a.id) this.scarById[a.id] = rec; });
        });

        // Decorative concentric echo-arcs: when there are few real orbits, pad
        // the bundle with faint unlabelled rings so it reads like the reference's
        // gyroscope of orbits (ambient structure, no data / no interaction).
        const decorCount = Math.max(0, 6 - groups.length);
        const outerR = 2.6 + groups.length * 0.62;
        // teal-shifted green so the real (pure-green / severity) orbits pop
        // against the ambient structure
        const decorTint = 0x2f9f86;
        for (let k = 0; k < decorCount; k++) {
            const R = outerR + 0.55 * (k + 1);
            // stagger base brightness for depth: some arcs sit "closer", some fade back
            const baseOpacity = 0.09 + (k % 3) * 0.045;
            const g = new THREE.Group();
            const line = this._makeOrbitLine(R, decorTint, baseOpacity, 0);
            g.add(line);
            g.position.set(0, 1.0 + (k - decorCount / 2) * 0.45, 0);
            // slight per-arc tilt off the horizontal plane -> volumetric gyroscope
            const tilt = 0.12 * Math.sin(k * 1.7);
            g.rotation.x = Math.PI / 2 + tilt;
            g.rotation.y = 0.10 * Math.cos(k * 2.3);
            g.rotation.z = k * 1.13;
            layer.add(g);
            this.siemScars.push({
                group: g, ring: line, hit: null,
                key: 'decor' + k, decor: true, rank: 0, R, baseOpacity,
                spin: (0.07 + k * 0.015) * (k % 2 ? 1 : -1),
                focusUntil: 0, phase: k * 0.9
            });
        }
    }

    _focusScar(id) {
        const rec = this.scarById[id];
        if (!rec) return;
        rec.focusUntil = performance.now() + 2600;
    }

    async loadData() {
        try {
            const response = await fetch('/api/kernel-dna');
            this.data = await response.json();
            debugLog('🧬 Kernel DNA data loaded:', this.data);
            return this.data;
        } catch (error) {
            console.error('❌ Error loading Kernel DNA data:', error);
            return null;
        }
    }

    _ensureUxStyles() {
        if (this._uxStylesInjected || typeof document === 'undefined') return;
        const style = document.createElement('style');
        style.id = 'kernel-dna-ux-styles';
        style.textContent = `
            #kernel-dna-container.kernel-dna-ux {
                transition: opacity 0.42s cubic-bezier(0.22, 1, 0.36, 1),
                    transform 0.42s cubic-bezier(0.22, 1, 0.36, 1);
            }
            #kernel-dna-container .dna-loading-overlay {
                position: absolute;
                inset: 0;
                z-index: 10050;
                display: flex;
                flex-direction: column;
                align-items: center;
                justify-content: center;
                gap: 20px;
                background: rgba(14, 17, 20, 0.92);
                backdrop-filter: blur(6px);
                pointer-events: none;
                transition: opacity 0.32s ease;
            }
            #kernel-dna-container .dna-loading-overlay.dna-loading-out {
                opacity: 0;
            }
            #kernel-dna-container .dna-loading-label {
                font-family: 'Share Tech Mono', monospace;
                font-size: 11px;
                letter-spacing: 0.35px;
                color: rgba(200, 204, 212, 0.75);
            }
            #kernel-dna-container .dna-skeleton-wrap {
                width: min(280px, 70vw);
                display: flex;
                flex-direction: column;
                gap: 10px;
            }
            #kernel-dna-container .dna-skeleton-bar {
                height: 8px;
                border-radius: 4px;
                background: linear-gradient(90deg,
                    rgba(90, 98, 108, 0.25) 0%,
                    rgba(130, 140, 155, 0.45) 50%,
                    rgba(90, 98, 108, 0.25) 100%);
                background-size: 200% 100%;
                animation: kernel-dna-skel 1.1s ease-in-out infinite;
            }
            #kernel-dna-container .dna-skeleton-bar:nth-child(2) { width: 88%; }
            #kernel-dna-container .dna-skeleton-bar:nth-child(3) { width: 72%; }
            @keyframes kernel-dna-skel {
                0% { background-position: 200% 0; }
                100% { background-position: -200% 0; }
            }
        `;
        document.head.appendChild(style);
        this._uxStylesInjected = true;
    }

    _showLoadingOverlay(labelText = 'Loading kernel view') {
        if (!this.container) return;
        this._hideLoadingOverlayImmediate();
        const ov = document.createElement('div');
        ov.className = 'dna-loading-overlay';
        ov.setAttribute('aria-busy', 'true');
        ov.setAttribute('aria-label', labelText);
        window.setSafeHtml(ov, `
            <div class="dna-skeleton-wrap">
                <div class="dna-skeleton-bar"></div>
                <div class="dna-skeleton-bar"></div>
                <div class="dna-skeleton-bar"></div>
            </div>
            <div class="dna-loading-label">${labelText}</div>
        `);
        this.container.appendChild(ov);
        this._loadingOverlay = ov;
    }

    _hideLoadingOverlayImmediate() {
        if (this._loadingOverlay && this._loadingOverlay.parentNode) {
            this._loadingOverlay.parentNode.removeChild(this._loadingOverlay);
        }
        this._loadingOverlay = null;
    }

    _hideLoadingOverlay() {
        return new Promise((resolve) => {
            const ov = this._loadingOverlay;
            if (!ov) {
                resolve();
                return;
            }
            const done = () => {
                this._hideLoadingOverlayImmediate();
                resolve();
            };
            ov.classList.add('dna-loading-out');
            const t = window.setTimeout(done, 340);
            ov.addEventListener('transitionend', () => {
                window.clearTimeout(t);
                done();
            }, { once: true });
        });
    }

    _applyStaggeredReveal(nodes) {
        const valid = nodes.filter(Boolean);
        if (valid.length === 0) return;
        const step = 88;
        const ease = '0.42s cubic-bezier(0.22, 1, 0.36, 1)';
        valid.forEach((el) => {
            el.style.transition = `opacity ${ease}, transform ${ease}`;
            el.style.opacity = '0';
            if (el.classList.contains('dna-title') || el.classList.contains('dna-timeline-subtitle') || el.classList.contains('dna-dev-label')) {
                el.style.transform = 'translate(-50%, 12px)';
            } else {
                el.style.transform = 'translateY(12px)';
            }
        });
        requestAnimationFrame(() => {
            requestAnimationFrame(() => {
                valid.forEach((el, i) => {
                    window.setTimeout(() => {
                        el.style.opacity = '1';
                        if (el.classList.contains('dna-title') || el.classList.contains('dna-timeline-subtitle') || el.classList.contains('dna-dev-label')) {
                            el.style.transform = 'translate(-50%, 0)';
                        } else {
                            el.style.transform = 'translateY(0)';
                        }
                    }, i * step);
                });
            });
        });
    }

    async render() {
        if (!this.isActive) return;
        
        // Check if in timeline mode
        if (this.timelineMode) {
            await this.renderTimeline();
            return;
        }
        const gen = ++this.renderGen;
        try {
            await this._drawKernel(gen);
        } finally {
            if (gen === this.renderGen) this.renderDone = gen;
        }
    }

    async _drawKernel(gen) {
        // Clear previous visualization
        this.clear();
        this._showLoadingOverlay('Loading kernel DNA');
        
        // Load data
        const data = await this.loadData();
        if (gen !== this.renderGen) return;
        if (!data) {
            await this._hideLoadingOverlay();
            return;
        }
        
        // Create helix strands
        const { y0, height, turns } = this._HELIX;
        const leftHelix = this.createHelixStrand(true, height, y0, turns, [y0, y0 + height]);
        const rightHelix = this.createHelixStrand(false, height, y0, turns, [y0, y0 + height]);
        this.helixLeft = leftHelix.group;
        this.helixRight = rightHelix.group;
        this.leftHelixCurve = leftHelix.curve;
        this.siemLayer = null; // recreated lazily; old one was disposed by clear()
        
        this.scene.add(this.helixLeft);
        this.scene.add(this.helixRight);

        // Base pairs come from the security stream (_takeGenomeColumn), not from this data
        this.genomeGroup = new THREE.Group();
        this.scene.add(this.genomeGroup);
        (this.genomeUnit ? this.unitBases : this.genomeBases).forEach(base => this._addGenomePair(base));
        this._tickGenome(0);
        
        // Add gene segments
        if (data.genes) {
            data.genes.forEach(gene => {
                const geneSegment = this.createGeneSegment(gene, leftHelix.curve);
                this.helixLeft.add(geneSegment);
                this.genes.push(geneSegment);
            });
        }
        
        // Mutations come with the stream's pairs (_addGenomeMutation); the rule
        // counters in data.mutations run since boot and are not drawn

        // Re-attach SIEM attack scars from the last poll (helix was rebuilt).
        if (this.siemAlerts && this.siemAlerts.length) {
            this.renderSiemScars({ alerts: this.siemAlerts });
        }
        
        await this._hideLoadingOverlay();
        if (gen !== this.renderGen) return;
        
        // Add labels + SELECT PROCESS (same panel as former DNA Timeline mode)
        await this.addLabels(data);
        
        // Start animation only if not already animating
        if (!this.isAnimating) {
            this.isAnimating = true;
            this.animate();
        }
    }

    // The 5 s update of a timeline is a refresh: the new events go under the panels already up,
    // without the loading overlay, so the process list keeps its scroll and search. A refresh
    // waits for the last render to finish and gives way to a render begun after it.
    async renderTimeline({ refresh = false } = {}) {
        if (refresh && this.renderDone !== this.renderGen) return;
        const gen = refresh ? this.renderGen : ++this.renderGen;
        try {
            await this._drawTimeline(gen, refresh);
        } finally {
            if (gen === this.renderGen) this.renderDone = gen;
        }
    }

    // whether the panels of this timeline mode are up, so that a refresh can leave them be
    _timelinePanelsUp(mode) {
        const info = this.container.querySelector('.dna-timeline-info');
        return !!info && info.dataset.mode === mode && (this.phone || !!this.container.querySelector('.dna-process-selector'));
    }

    async _drawTimeline(gen, refresh) {
        const stale = () => gen !== this.renderGen;
        if (!this.selectedPid && !this.selectedLife) {
            const keep = refresh && this._timelinePanelsUp('branches');
            if (!refresh) this._showLoadingOverlay('Loading process branches');
            try {
                const response = await fetch(`/api/proc-timeline-branches?limit=6&events=10&window_s=${this.timelineWindowS}`);
                const data = await response.json();
                if (stale()) return;
                if (data.error) {
                    console.error('❌ Branch timeline error:', data.error);
                    if (keep) return;
                    this.clear();
                    await this.addTimelineBranchLabels({});
                    return;
                }
                this.timelineBranches = data.branches || [];
                this.clear({ keepPanels: keep });
                this.renderTimelineBranches(this.timelineBranches);
                if (keep) window.setSafeHtml(this.container.querySelector('.dna-timeline-info'), this._branchInfoHtml(data));
                else await this.addTimelineBranchLabels(data);
                if (!this.isAnimating) {
                    this.isAnimating = true;
                    this.animate();
                }
            } finally {
                if (!stale()) await this._hideLoadingOverlay();
            }
            return;
        }
        return this._drawLife(gen, refresh);
    }

    // ---- Process Life Trace: a process from its birth to its end, or to now --------------------

    // The strand is the main view's helix, still before the camera: birth at the bottom, the end
    // or now at the top. A step from a point to the next is 1 + 0.35·ln(1 + its seconds): a long
    // quiet stretch reads longer, yet cannot squeeze a busy second's marks into one.
    _LIFE_STEP = { min: 1, perLog: 0.35 };
    _LIFE_CAMERA = { x: 0, y: 1.6, z: 18, lookY: 0.4 };
    // the two columns of labels stand this far either side of the strand's axis
    _LIFE_LABEL_X = 2.35;
    // A phone's strand is narrower and stands left of centre, so the column of calls right of
    // it has the room; the clock column keeps stampW px and edge px from the screen's edge.
    // Until they are laid out the lines above take infoH px and the legend with the note
    // take noteH; the strand keeps margin px from both.
    _PHONE = { r: 1.4, labelX: 1.75, stampW: 60, edge: 8, gapPx: 14, infoH: 72, noteH: 68, margin: 16 };
    // world units between two labelled points; a nearer point keeps its pair and its hover
    _LIFE_LABEL_GAP = 0.34;
    // the HUD panels a label right of the strand may run into
    _LIFE_LABEL_PANELS = '.dna-process-selector, .dna-timeline-info, .dna-legend, .dna-lineage, .dna-profile, .dna-fingerprint, .dna-drift-indicator, .dna-phone-legend, .dna-phone-note';
    // an open life's strand runs this far past now, fading
    _LIFE_TIP = 0.8;
    // radians a second the helix turns about its axis; a hovered bead holds it still
    _LIFE_SPIN = 0.35;
    _LIFE_FAMILY = {
        exec: 'G', fork: 'G', signal: 'G', sent: 'G', uid: 'T', gid: 'T', caps: 'T',
        reach: 'C', accept: 'C', listen: 'C', unlink: 'A', rename: 'A',
    };
    _LIFE_PEER = { loopback: 'loopback', near: 'near network', outside: 'outside', unix: 'unix socket', netlink: 'netlink', unknown: 'unknown peer' };
    _LIFE_PEER_NOTE = {
        loopback: 'this machine: 127.0.0.0/8 or ::1',
        near: "a private or link-local address: the machine's own network",
        outside: 'a public address; a listen on every address counts here too',
        unix: 'a unix socket on this machine',
        netlink: 'the kernel itself, over netlink',
        unknown: 'the call gave no address',
    };
    _LIFE_CALL_NOTE = {
        ptrace: 'traces another process, or lets itself be traced',
        process_vm_writev: "writes into another process's memory",
        memfd_create: 'makes a file that lives only in memory',
        userfaultfd: 'handles its own page faults',
    };
    _SIGNALS = {
        1: 'HUP', 2: 'INT', 3: 'QUIT', 4: 'ILL', 5: 'TRAP', 6: 'ABRT', 7: 'BUS', 8: 'FPE', 9: 'KILL', 10: 'USR1',
        11: 'SEGV', 12: 'USR2', 13: 'PIPE', 14: 'ALRM', 15: 'TERM', 18: 'CONT', 19: 'STOP', 20: 'TSTP',
        21: 'TTIN', 22: 'TTOU', 24: 'XCPU', 25: 'XFSZ', 31: 'SYS',
    };
    // a stop that systemd or a shell asks for; any other signal, a core dump or the OOM killer
    // ends a life loud
    _CALM_SIGNALS = [1, 2, 13, 15];
    // sent rather than died of: a kill that cannot be refused, and the faults
    _LOUD_SIGNALS = [4, 6, 7, 8, 9, 11, 31];
    _CAPS_ALL = 41;
    // a change of credentials within this of the call it came through is one TRACE line,
    // as the journal's SETTLE_S makes one mark of a burst
    _TRACE_JOIN_S = 0.1;
    // where a sending call takes the target's pid; the others take a pidfd or a thread id
    _TRACE_SEND = {
        kill: (pid, sig) => `(${pid}, ${sig})`,
        tgkill: (pid, sig) => `(${pid}, …, ${sig})`,
        rt_sigqueueinfo: (pid, sig) => `(${pid}, ${sig}, …)`,
        rt_tgsigqueueinfo: (pid, sig) => `(${pid}, …, ${sig}, …)`,
    };

    async _drawLife(gen, refresh) {
        const stale = () => gen !== this.renderGen;
        this.timelineBranchMode = false;
        const keep = refresh && this._timelinePanelsUp('life');
        const shown = keep && this.lifeData && this.lifeData.life;
        // an ended life no longer changes
        if (shown && shown.end) return;
        if (!refresh) this._showLoadingOverlay('Loading life');
        try {
            const query = this.selectedLife ? `key=${encodeURIComponent(this.selectedLife)}` : `pid=${this.selectedPid}`;
            let data;
            try {
                const response = this._learnYou(await fetch(`/api/process-life?${query}`, { cache: 'no-store' }));
                data = await response.json();
                if (!response.ok || !data.life) data = { error: (data && data.error) || `HTTP ${response.status}` };
            } catch (e) {
                data = { error: 'the life journal did not answer' };
            }
            if (stale()) return;
            // a followed process that has just exited is between the snapshot and the journal:
            // its strand stays until its end can be read
            if (data.error && shown) return;
            // with no new mark the strand stays as it turns: only now and the panel move on
            if (shown && data.life && this._lifeSig(data.life) === this.lifeSig) {
                this.lifeData = data;
                this._lifeNow(data);
                this._fillLifeInfo();
                this._syncLineage();
                return;
            }
            this.lifeData = data;
            // a refresh's helix goes on turning from where the last one stood
            const spin = this.lifeGroup ? this.lifeGroup.rotation.y : 0;
            this.clear({ keepPanels: keep });
            if (data.life) this._buildLife(data, spin);
            if (keep) {
                this._fillLifeInfo();
                this._syncLineage();
            } else await this.addLifeLabels();
            if (!this.isAnimating) {
                this.isAnimating = true;
                this.animate();
            }
        } catch (error) {
            console.error('❌ Error rendering life:', error);
        } finally {
            if (!stale()) await this._hideLoadingOverlay();
        }
    }

    // birth, the journal's first sight of a life begun before it, the marks, the end or now;
    // each with its height on the strand, 0..1
    _lifePoints(data) {
        const life = data.life;
        const points = [];
        if (life.born != null) points.push({ kind: 'birth', t: life.born });
        if (!life.born_seen && life.seen_from != null && (life.born == null || life.seen_from > life.born)) {
            points.push({ kind: 'seen', t: life.seen_from });
        }
        (life.marks || []).forEach(m => points.push({ kind: m.k === 'gap' ? 'gap' : 'mark', t: m.t, mark: m }));
        // the kinds of turn it was followed making, by when each was first made; the journal's
        // marks written meanwhile fall among them
        const f = this.lifeFollow;
        if (f && f.key === life.key && f.kinds.length) {
            points.push({ kind: 'follow', t: f.started });
            f.kinds.forEach(live => points.push({ kind: 'live', t: live.first, live }));
            points.sort((a, b) => a.t - b.t);
        }
        const last = points.length ? points[points.length - 1].t : data.now;
        points.push({ kind: life.end ? 'end' : 'now', t: Math.max(life.end ? life.end.t : data.now, last) });
        let u = 0;
        points.forEach((p, i) => {
            const min = i && p.kind === 'live' && points[i - 1].kind === 'live' ? this._FOLD.liveStep : this._LIFE_STEP.min;
            if (i) u += min + this._LIFE_STEP.perLog * Math.log1p(Math.max(0, p.t - points[i - 1].t));
            p.u = u;
        });
        points.forEach(p => { p.at = u ? p.u / u : 0.5; });
        return points;
    }

    _buildLife(data, spin = 0) {
        const life = data.life;
        const { y0, height } = this._HELIX;
        const cam = this._LIFE_CAMERA;
        const uniforms = this._strandMaterial().uniforms;
        uniforms.bearing.value.set(cam.x, cam.z).normalize();
        uniforms.bottom.value = y0 - 0.6;
        // the strand's fade runs 1.2 down from top: an open life's tip fades, an ended one's end does not
        uniforms.top.value = y0 + height + (life.end ? 1.2 : this._LIFE_TIP);
        const group = new THREE.Group();
        const points = this._lifePoints(data);
        const seen = points.find(p => p.kind === 'seen');
        const from = seen ? seen.at : 0;
        const to = life.end ? 1 : 1 + this._LIFE_TIP / height;
        const unseen = new THREE.LineDashedMaterial({
            color: this._linear('#8A8F95'), dashSize: 0.14, gapSize: 0.12, transparent: true, opacity: 0.5
        });
        [true, false].forEach(isLeft => {
            if (from > 0) group.add(this._lifeStrand(isLeft, 0, from, unseen));
            group.add(this._lifeStrand(isLeft, from, to, this._strandMaterial()));
        });
        const parts = {
            dot: new THREE.SphereGeometry(0.05, 10, 10),
            hit: new THREE.SphereGeometry(0.17, 8, 8),
            hitMaterial: new THREE.MeshBasicMaterial({ visible: false }),
            ring: new THREE.RingGeometry(0.12, 0.15, 16),
            ringMaterial: new THREE.MeshBasicMaterial({
                color: this.colors.signalYellow, side: THREE.DoubleSide, transparent: true, opacity: 0.8
            }),
            mutation: new THREE.OctahedronGeometry(0.2, 0),
        };
        const line = (a, b, color, opacity, dashed = false) => {
            const geometry = new THREE.BufferGeometry().setFromPoints([a, b]);
            const material = dashed
                ? new THREE.LineDashedMaterial({ color, dashSize: 0.1, gapSize: 0.08, transparent: true, opacity })
                : new THREE.LineBasicMaterial({ color, transparent: true, opacity });
            const object = new THREE.Line(geometry, material);
            object.userData.base = opacity;
            if (dashed) object.computeLineDistances();
            return object;
        };
        this.lifeMarkers = [];
        points.forEach(p => {
            p.a = this._genomePoint(p.at, true, new THREE.Vector3());
            p.b = this._genomePoint(p.at, false, new THREE.Vector3());
            p.y = p.a.y;
            p.look = this._lifeLook(p, life);
            const color = this._linear(p.look.color);
            if (p.kind === 'gap') {
                group.add(line(new THREE.Vector3(0, p.y - 0.12, 0), new THREE.Vector3(0, p.y + 0.12, 0), color, 0.8, true));
                return;
            }
            if (p.kind === 'end') {
                // the end is a double bar across the strand
                const up = new THREE.Vector3(0, 0.05, 0);
                p.rungs = [line(p.a.clone().add(up), p.b.clone().add(up), color, 0.95),
                    line(p.a.clone().sub(up), p.b.clone().sub(up), color, 0.95)];
            } else if (p.kind === 'live') {
                p.rungs = [this._liveRung(p.a, p.b, p.live)];
                p.live.point = p;
                p.pulse = 0;
            } else {
                p.rungs = [line(p.a, p.b, color, p.kind === 'seen' ? 0.5 : 0.85, !!p.look.dashed)];
            }
            group.add(...p.rungs);
            p.beads = [p.a, p.b].map(at => this._lifeBead(group, at, color, p, parts));
            const m = p.mark;
            if (m && m.k === 'mutation') {
                const marker = new THREE.Mesh(parts.mutation, new THREE.MeshBasicMaterial({
                    color: this._linear(p.look.textColor), wireframe: true, transparent: true, opacity: 0.9
                }));
                marker.position.set(0, p.y, 0);
                marker.rotation.set(0.6, 0.4, 0.3);
                marker.userData = { isNucleotide: true, lifePoint: p };
                group.add(marker);
                this.nucleotides.push(marker);
                this.lifeMarkers.push(marker);
            }
            if ((m && m.k === 'denied') || (p.live && p.live.refused)) {
                // the legend's ⊢ on the left end, as on the main view's silenced pairs
                const tick = new THREE.Vector3(0, 0.13, 0);
                group.add(line(p.a.clone().add(tick), p.a.clone().sub(tick), this._linear('#D0D3D6'), 0.95));
            }
            if (p.live && this._epiText(p.live)) {
                // a mark set on the pair off its right end, as a methyl group is drawn on a base
                const out = new THREE.Vector3(p.b.x, 0, p.b.z).normalize();
                const tip = p.b.clone().addScaledVector(out, 0.26).add(new THREE.Vector3(0, 0.08, 0));
                const epi = this._linear('#E6C15A');
                const head = new THREE.Mesh(parts.dot, new THREE.MeshBasicMaterial({ color: epi, transparent: true }));
                head.position.copy(tip);
                head.scale.setScalar(0.8);
                p.epi = [line(p.b, tip, epi, 0.9), head];
                group.add(...p.epi);
            }
        });
        // the labels stand still in two columns beside the turning helix; a leader runs from
        // a label to the right end of its pair, wherever the turn has taken it. A life laid
        // beside takes the left column's place.
        this._labelLifePoints(points);
        const still = new THREE.Group();
        if (this.lifeTwin && this.lifeTwin.life !== life.key) this.lifeTwin = null;
        const twin = this.lifeTwin;
        const labelled = points.filter(p => p.labelled);
        const ends = new Float32Array(labelled.length * 6);
        const labelX = this._LIFE_LABEL_X;
        labelled.forEach((p, i) => {
            const anchor = new THREE.Object3D();
            anchor.position.set(labelX, p.y, 0);
            still.add(anchor);
            p.leader = i;
            ends.set([0, p.y, 0, labelX - 0.07, p.y, 0], i * 6);
            p.nodes = [this._pinLifeLabel(anchor, p.look.text, p.look.textColor || p.look.color, 'start', p.look.tail), null];
            if (twin) return;
            const stamp = new THREE.Object3D();
            stamp.position.set(-labelX, p.y, 0);
            still.add(stamp);
            p.nodes[1] = this._pinLifeLabel(stamp, p.stamp, '#6B7076', 'end');
        });
        if (twin) this._buildTwin(twin, points, still, parts);
        const leaderGeometry = new THREE.BufferGeometry();
        leaderGeometry.setAttribute('position', new THREE.BufferAttribute(ends, 3));
        const leaders = new THREE.LineSegments(leaderGeometry, new THREE.LineBasicMaterial({
            color: this._linear('#6B7076'), transparent: true, opacity: 0.4
        }));
        leaders.frustumCulled = false;
        still.add(leaders);
        group.rotation.y = spin;
        this.scene.add(group, still);
        this.lifeGroup = group;
        this.lifeSig = this._lifeSig(life);
        this.lifePoints = points;
        this.lifeLeaders = leaders;
        this.lifeView = true;
        this._tickLife(0);
    }

    // The helix turns about its axis and its strands dim behind it, as the main view's do under
    // the orbiting camera; the beads and rungs dim with them.
    _tickLife(dt) {
        const group = this.lifeGroup;
        if (!group) return;
        const hovered = this.hoveredNucleotide && this.hoveredNucleotide.userData.lifePoint ? this.hoveredNucleotide : null;
        const held = this.liveHeld && this.liveHeld.point;
        if (!hovered && !held) group.rotation.y += this._LIFE_SPIN * dt;
        else if (hovered && hovered.userData.ring) hovered.userData.ring.rotation.y = -group.rotation.y;
        this._tickLive(dt, hovered, held, group);
        group.updateMatrixWorld();
        this.lifeMarkers.forEach(marker => { marker.rotation.y += 0.8 * dt; });
        const at = this.lifeAt || (this.lifeAt = [new THREE.Vector3(), new THREE.Vector3()]);
        const ends = this.lifeLeaders.geometry.attributes.position;
        this.lifePoints.forEach(p => {
            if (!p.beads) return;
            // a kind of turn is dim between the times it is made
            const lit = p.live ? 0.35 + 0.65 * p.pulse : 1;
            const yours = p.yours || 0;
            p.beads.forEach((bead, i) => {
                bead.getWorldPosition(at[i]);
                bead.material.opacity = (0.25 + 0.75 * this._frontness(at[i].x, at[i].z)) * (p.live ? 0.5 + 0.5 * Math.max(p.pulse, yours) : 1);
                if (p.live) bead.scale.setScalar(1 + 0.7 * p.pulse + 0.9 * yours);
                if (yours || bead.userData.yours) {
                    const base = bead.userData.base || (bead.userData.base = bead.material.color.clone());
                    bead.material.color.copy(base).lerp(this._yourColor || (this._yourColor = this._linear('#D0D3D6')), yours);
                    bead.userData.yours = yours > 0;
                }
            });
            const front = this._frontness((at[0].x + at[1].x) / 2, (at[0].z + at[1].z) / 2);
            p.rungs.forEach(rung => { rung.material.opacity = rung.userData.base * (0.45 + 0.55 * front) * lit; });
            if (p.epi) p.epi.forEach(part => { part.material.opacity = 0.9 * (0.25 + 0.75 * this._frontness(at[1].x, at[1].z)); });
            if (p.leader != null) {
                const right = at[0].x > at[1].x ? at[0] : at[1];
                ends.setXYZ(p.leader * 2, right.x, right.y, right.z);
            }
        });
        ends.needsUpdate = true;
        if (this.lifeTwin) this._tickTwin(this.lifeTwin, group);
    }

    // The turns played at their pace light their pairs and fade in a quarter second; a pair
    // hovered and its TRACE row, or a row and its pair, are shown together.
    _tickLive(dt, hovered, held, group) {
        const f = this.lifeFollow;
        if (f && f.offset != null) {
            const clock = performance.now() / 1000;
            while (f.flashes.length && f.flashes[0].t + f.offset <= clock) {
                const flash = f.flashes.shift();
                const p = flash.kind.point;
                if (p) p.pulse = 1;
                if (p && flash.yours) p.yours = 1;
            }
        }
        // a turn of the reader's own request lights longer, in the SEQUENCER's colour for it
        this.lifePoints.forEach(p => {
            if (p.live && p.pulse) p.pulse = Math.max(0, p.pulse - dt * 4);
            if (p.yours) p.yours = Math.max(0, p.yours - dt * 1.5);
        });
        if (held !== this.liveRinged) {
            [this.liveRinged, held].forEach((p, on) => (p && p.beads || []).forEach(bead => {
                if (bead.userData.ring) bead.userData.ring.visible = !!on;
            }));
            this.liveRinged = held;
        }
        if (held) held.beads.forEach(bead => { if (bead.userData.ring) bead.userData.ring.rotation.y = -group.rotation.y; });
        const kind = hovered && hovered.userData.lifePoint.live;
        const row = kind ? kind.row : null;
        if (row !== this.liveHot) {
            if (this.liveHot) this.liveHot.classList.remove('hot');
            if (row) {
                row.classList.add('hot');
                row.scrollIntoView({ block: 'nearest' });
            }
            this.liveHot = row;
        }
    }

    // the main view's strand from one height to another, in closed form like its pairs
    _lifeStrand(isLeft, from, to, material) {
        const n = Math.max(2, Math.ceil((to - from) * 400));
        const at = new THREE.Vector3();
        const points = Array.from({ length: n + 1 }, (_, i) => this._genomePoint(from + (to - from) * i / n, isLeft, at).clone());
        const line = new THREE.Line(new THREE.BufferGeometry().setFromPoints(points), material);
        if (material.isLineDashedMaterial) line.computeLineDistances();
        return line;
    }

    _lifeBead(group, at, color, point, parts) {
        const mesh = new THREE.Mesh(parts.dot, new THREE.MeshBasicMaterial({ color, transparent: true }));
        mesh.position.copy(at);
        mesh.add(new THREE.Mesh(parts.hit, parts.hitMaterial));
        const ring = new THREE.Mesh(parts.ring, parts.ringMaterial);
        ring.visible = false;
        mesh.add(ring);
        mesh.userData = { isNucleotide: true, ring, lifePoint: point };
        group.add(mesh);
        this.nucleotides.push(mesh);
        return mesh;
    }

    // Labels go first to birth and the end, then to what changes a process (an exec, a new
    // user, a refusal, a mutation), then to the rest where they fit. A stamp is the clock, or
    // the time since the stamp above when the clock would repeat.
    _labelLifePoints(points) {
        const chosen = [];
        const gap = this.phoneLabelGap || this._LIFE_LABEL_GAP;
        const fits = p => chosen.every(c => Math.abs(c.y - p.y) >= gap);
        const rank = p => (p.kind === 'mark' ? (['exec', 'uid', 'gid', 'caps', 'signal', 'denied', 'mutation'].includes(p.mark.k) ? 1 : 2)
            : p.kind === 'live' ? (p.live.late || p.live.refused || p.live.yours || this._epiText(p.live) ? 1 : 2)
            : (p.kind === 'birth' || p.kind === 'end' || p.kind === 'now' ? 0 : 1));
        [0, 1, 2].forEach(r => points.forEach(p => {
            if (!p.labelled && rank(p) === r && fits(p)) {
                p.labelled = true;
                chosen.push(p);
            }
        }));
        let last = null;
        points.filter(p => p.labelled).forEach(p => {
            const clock = this._lifeClock(p.t, this.phone);
            p.stamp = last && clock === last.clock ? `+${this._lifeSpan(p.t - last.t)}` : clock;
            last = { clock, t: p.t };
        });
    }

    _pinLifeLabel(anchor, text, color, align, tail) {
        const node = document.createElement('div');
        node.className = 'dna-life-label';
        this._lifeText(node, text, tail);
        node.style.color = color;
        this.ensurePinnedLabelLayer().appendChild(node);
        this.pinnedTimelineLabels.push({ object: anchor, node, align });
        return node;
    }

    // short of room the text ends in an ellipsis; the tail, a count, stays whole.
    // A phone keeps the full words here and fits them later, without an ellipsis.
    _lifeText(node, text, tail) {
        const body = document.createElement('span');
        body.textContent = text;
        if (this.phone) node.dataset.full = text;
        node.replaceChildren(body, tail || '');
    }

    // Whole words, the count kept. A name that does not fit is dropped from the end;
    // a fork drops its pid before the verb. The label never ends in an ellipsis.
    _phoneFit(text, tail, maxPx) {
        if (!this._fitCtx) this._fitCtx = document.createElement('canvas').getContext('2d');
        const ctx = this._fitCtx;
        ctx.font = '10px "Share Tech Mono", monospace';
        const width = s => {
            const t = `${s}${tail || ''}`;
            return ctx.measureText(t).width + Math.max(0, t.length - 1) * 0.3;
        };
        if (width(text) <= maxPx) return text;
        if (text.startsWith('followed live')) return width('followed live') <= maxPx ? 'followed live' : 'followed';
        const bare = text.replace(/\s*→\s*pid\s+\S+\s*$/, '').replace(/^yours · /, '');
        if (bare !== text && width(bare) <= maxPx) return bare;
        const words = bare.split(/\s+/).filter(Boolean);
        while (words.length > 1 && width(words.join(' ')) > maxPx) words.pop();
        while (words.length > 1 && /^(→|←|·)$/.test(words[words.length - 1])) words.pop();
        return words.join(' ') || text;
    }

    // where a label right of the strand stops: the first panel across its line, or across the gap
    // between two panels of a column, or the screen's edge
    _labelRoom(panels, left, y) {
        const edge = panels.filter(r => r.top <= y + 24 && r.bottom >= y - 24 && r.left > left)
            .reduce((a, r) => Math.min(a, r.left - 8), window.innerWidth - 10);
        return `${Math.max(edge - left, 48)}px`;
    }

    // what a refresh must redraw the strand for
    _lifeSig(life) {
        const marks = life.marks || [];
        const f = this.lifeFollow;
        return JSON.stringify([life.key, marks.length, marks.length ? marks[marks.length - 1].t : null,
            life.skipped, life.end, (life.children || []).length, f && f.key === life.key ? f.shape : 0]);
    }

    _lifeNow(data) {
        const p = this.lifePoints.find(point => point.kind === 'now');
        if (!p) return;
        p.t = data.now;
        p.look = this._lifeLook(p, data.life);
        if (p.nodes) {
            this._lifeText(p.nodes[0], p.look.text);
            if (p.nodes[1]) this._lifeText(p.nodes[1], this._lifeClock(p.t));
        }
    }

    // the colours are CSS sRGB and the renderer encodes its output
    _linear(hex) {
        return new THREE.Color(hex).convertSRGBToLinear();
    }

    _lifeLook(p, life) {
        const m = p.mark;
        const lived = t => this._lifeSpan(life.born != null ? t - life.born : NaN);
        if (p.kind === 'birth') {
            return { color: '#8A8F95', dashed: !life.born_seen, text: life.born_seen ? 'born' : 'born · before the journal' };
        }
        if (p.kind === 'seen') {
            return { color: '#6B7076', text: life.quiet ? 'journal began · silent since' : 'first seen by the journal' };
        }
        if (p.kind === 'gap') return { color: '#6B7076', text: `· · · ${m.n} marks not kept` };
        if (p.kind === 'follow') {
            const f = this.lifeFollow;
            return { color: '#58b6d8', dashed: true, text: f && f.replay ? 'recorded · every call, replayed' : 'followed live · every call' };
        }
        if (p.kind === 'live') {
            const k = p.live;
            const epi = this._epiText(k);
            return {
                letter: k.letter, color: k.letter ? this.seqFamilies[k.letter].color : '#8A8F95',
                text: `${k.late ? 'new · ' : ''}${k.yours ? 'yours · ' : ''}${epi}${k.refused ? '⊢ ' : ''}${this._kindText(k, true)}`,
                tail: k.other ? '' : `\u00a0×${k.n}`,
                textColor: epi ? '#E6C15A' : k.late || k.refused || k.yours ? '#D0D3D6' : null,
            };
        }
        if (p.kind === 'now') return { color: '#58b6d8', dashed: true, text: this.phone ? 'now' : `now · alive ${lived(p.t)}` };
        if (p.kind === 'end') {
            const e = life.end;
            const loud = e.oom || e.core || (e.signal && !this._CALM_SIGNALS.includes(e.signal));
            const color = e.unseen ? '#6B7076' : loud ? '#E6C15A' : e.signal || e.code ? '#D0D3D6' : '#8A8F95';
            return { color, text: `${this._lifeEndText(e)} · lived ${lived(e.t)}` };
        }
        const letter = m.k === 'call' || m.k === 'denied' || m.k === 'mutation'
            ? (this.seqFamilyOf[m.name] || 'T') : (this._LIFE_FAMILY[m.k] || 'G');
        const look = { letter, color: this.seqFamilies[letter].color };
        const peer = this._LIFE_PEER[m.to] || m.to;
        switch (m.k) {
            case 'exec': look.text = `exec ${m.name || '?'}`; break;
            case 'fork': look.text = `first fork → pid ${String(m.child || '?').split(':')[0]}`; break;
            case 'uid': look.text = `uid → ${m.name || m.to}`; break;
            case 'gid': look.text = `gid → ${m.name || m.to}`; break;
            case 'caps': look.text = this._capsText(m); break;
            case 'signal':
                look.text = `${this._signalName(m.sig)} ← ${m.by || '?'}`;
                if (this._LOUD_SIGNALS.includes(m.sig)) look.textColor = '#E6C15A';
                break;
            case 'sent': look.text = `${this._signalName(m.sig)} → ${m.name || '?'}`; break;
            case 'reach': look.text = `connect → ${peer}`; break;
            case 'accept': look.text = `accept ← ${peer}`; break;
            case 'listen': look.text = `listen · ${peer}`; break;
            case 'unlink': look.text = 'first unlink'; break;
            case 'rename': look.text = 'first rename'; break;
            case 'call': look.text = m.name; break;
            case 'denied':
                look.text = `⊢ ${m.name} · ${m.errno}`;
                look.textColor = '#D0D3D6';
                break;
            case 'mutation': {
                const ngram = Array.isArray(m.ngram) && m.ngram.length ? m.ngram : [m.name];
                look.loud = !this._EXPLAINED.includes(m.cause) && this._isLoud(ngram);
                look.text = `◇ ${ngram.slice(-3).join(' → ')}`;
                look.textColor = look.loud ? '#E6C15A' : '#8A8F95';
                break;
            }
            default: look.text = m.k;
        }
        return look;
    }

    _lifeEndText(end) {
        if (!end) return 'alive';
        if (end.unseen) return 'ended unseen';
        if (end.oom) return 'killed by the OOM killer';
        const by = end.by === 'self' ? ' by itself' : end.by ? ` by ${end.by}` : '';
        if (end.signal) return `killed · ${this._signalName(end.signal)}${by}${end.core ? ' · core dumped' : ''}`;
        return `exit ${end.code ?? '?'}${end.on ? ` · on ${this._signalName(end.on)}${by}` : ''}`;
    }

    _signalName(n) {
        return this._SIGNALS[n] ? `SIG${this._SIGNALS[n]}` : `signal ${n}`;
    }

    _senderNote(by, of) {
        if (by === 'kernel') return 'raised by the kernel: a fault, a terminal, a limit or the OOM killer';
        if (by === 'self') return 'raised in its own context: abort(), raise(), a write to a closed pipe';
        return `sent by ${by || '?'}${of ? ` · pid ${String(of).split(':')[0]}` : ''}`;
    }

    _stepsNote(n) {
        return `${n} changes within a moment, one mark: from where the first began to where the last ended`;
    }

    _capsList(names, n) {
        const shown = names || [];
        return `${shown.map(c => `cap_${c}`).join(', ')}${n > shown.length ? ` and ${n - shown.length} more` : ''}`;
    }

    _capsText(m) {
        if (m.n_gained) {
            const shown = (m.gained || []).slice(0, 2);
            const more = m.n_gained - shown.length;
            return `caps +${shown.join(' +')}${more > 0 ? ` +${more} more` : ''}`;
        }
        if (!m.n_lost) return 'caps · as before';
        if (!m.held) return 'caps · all dropped';
        return `caps −${(m.lost || ['?'])[0]}${m.n_lost > 1 ? ` −${m.n_lost - 1} more` : ''}`;
    }

    // the END column of an ended life in SELECT PROCESS, five characters at most
    _lifeEndShort(end) {
        if (!end || end.unseen) return '?';
        if (end.oom) return 'OOM';
        if (end.signal) return this._SIGNALS[end.signal] || `S${end.signal}`;
        return String(end.code ?? '?');
    }

    _lifeSpan(s) {
        if (!Number.isFinite(s) || s < 0) return '?';
        if (s < 1) return `${Math.round(s * 1000)} ms`;
        if (s < 60) return `${+s.toFixed(1)} s`;
        if (s < 3600) return `${Math.floor(s / 60)} m ${Math.floor(s % 60)} s`;
        if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} m`;
        return `${Math.floor(s / 86400)} d ${Math.floor(s % 86400 / 3600)} h`;
    }

    _lifeAgo(s) {
        if (!Number.isFinite(s) || s < 60) return '<1m';
        if (s < 3600) return `${Math.floor(s / 60)}m`;
        if (s < 86400) return `${Math.floor(s / 3600)}h`;
        return `${Math.floor(s / 86400)}d`;
    }

    // short: another day's time as its date alone, for a column as wide as a clock
    _lifeClock(t, short = false) {
        if (t == null) return '?';
        const at = new Date(t * 1000);
        const clock = at.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
        if (at.toDateString() === new Date().toDateString()) return clock;
        const date = at.toLocaleDateString([], { day: 'numeric', month: 'short' });
        return short ? date : `${date} ${clock}`;
    }

    _html(text) {
        return String(text ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    }

    _liveHint(p, look) {
        const f = this.lifeFollow || {};
        const k = p.live;
        const notes = [];
        let head = f.replay ? 'RECORDED' : 'LIVE';
        let text = look.text;
        let clock = this._lifeClock(p.t);
        if (p.kind === 'follow') {
            notes.push(f.replay ? `every call it made while someone followed it, replayed at ${f.replay.speed}×`
                : 'every call it makes from here on, while this trace is shown');
            notes.push('a turn begins with a wait and runs to the next; the same turn again lights its pair, it is not drawn again');
            notes.push(`${f.calls || 0} calls in ${this._kindsText(f)}${f.untold ? ` · ${f.untold} not told: over the sensor's rate` : ''}`);
            if ((f.quiet || []).length) notes.push(`a kind not made for ${this._FOLD.quietS} s gives its pair to a new one, and has it back if made again`);
        } else {
            const fam = k.letter && this.seqFamilies[k.letter];
            head = `TURN${fam ? ` · ${k.letter} ${fam.label.toUpperCase()}` : ''}`;
            text = this._kindText(k, false);
            clock = `${this._lifeClock(k.first)} → ${this._lifeClock(k.last)}`;
            notes.push(`${k.n} times${k.tids.size > 1 ? ` · in ${k.tids.size} threads` : ''}`);
            if (k.variants > 1) notes.push(`${k.variants} variants: the same calls in another order, or one more or fewer`);
            if (k.waits) notes.push(`waits ${this._usText(k.waitUs / k.waits)} before it, on average`);
            if (k.long) notes.push(`${k.long} times after a wait of ${this._FOLD.longWaitS} s or more`);
            notes.push(`${this._usText(k.busyUs / k.n)} in its own calls`);
            if (k.errs.size) {
                notes.push(`${k.refused ? '⊢ refused' : 'failed'} · ${[...k.errs].map(([err, n]) => `${err.replace('=', ' ')} ×${n}`).join(' · ')}`);
            }
            const c = f.catalog;
            const unit = this._seqUnitLabel(f.unit || '?', true);
            if (k.late) {
                notes.push(c && c.kinds.length
                    ? `new to ${unit}: none of the ${c.kinds.length} kinds it made in ${this._lifeSpan(c.seen)} followed before`
                    : `new · first made ${this._lifeSpan(k.first - f.started)} after following began`);
            }
            if (k.known) notes.push(`known to ${unit} since ${this._lifeClock(k.known.first)}${f.replay ? '' : ` · ${k.known.n} times before`}`);
            const y = k.yourLast;
            if (y) {
                notes.push(`${this._yourText(y)} · ${k.yours} times, the last at ${this._lifeClock(y.at)}; no one else's is marked`);
                if (y.app) notes.push(`${y.app.name || 'the app'} pid ${y.app.pid} answered it: its TRACE row opens that life`);
            }
            const twin = this.lifeTwin;
            if (twin && twin.byA && !k.other) {
                const theirs = twin.byA.get(k) || [];
                notes.push(theirs.length ? `pid ${twin.pid} made it too · ×${theirs.reduce((s, t) => s + t.n, 0)}`
                    : `pid ${twin.pid} did not make it: where the two lives part`);
            }
            const e = k.epi;
            if (e && (e.fails || e.slower || e.past.length)) {
                notes.push('the same calls, another outcome:');
                [e.fails, e.slower].filter(Boolean).forEach(m => notes.push(`${this._epiNote(m)} · since ${this._lifeClock(m.since)}`));
                e.past.forEach(m => notes.push(`was ${this._epiNote(m)} · ${this._lifeClock(m.since)} → ${this._lifeClock(m.until)}`));
            }
            if (k.other) notes.push(`turns past ${this._FOLD.kindsMax} kinds while none was quiet ${this._FOLD.quietS} s, counted together`);
        }
        return `
            <div style="font-weight: bold; color: ${look.textColor || look.color}; margin-bottom: 4px;">${head}</div>
            <div style="margin-bottom: 2px; color: #D0D3D6;">${this._html(text)}</div>
            <div style="color: #8A8F95; font-size: 10px;">${clock}</div>
            ${notes.map(n => `<div style="color: #6B7076; font-size: 10px;">${this._html(n)}</div>`).join('')}
        `;
    }

    _lifeHint(p) {
        const life = this.lifeData && this.lifeData.life;
        if (!life) return '';
        if (p.kind === 'twin') return this._twinHint(p);
        const look = p.look || this._lifeLook(p, life);
        if (p.kind === 'follow' || p.kind === 'live') return this._liveHint(p, look);
        const m = p.mark || {};
        const fam = look.letter && this.seqFamilies[look.letter];
        const head = fam ? `${look.letter} · ${fam.label.toUpperCase()}`
            : { birth: 'BIRTH', seen: 'JOURNAL', gap: 'GAP', now: 'NOW', end: 'END' }[p.kind];
        const after = life.born != null && p.t >= life.born ? ` · ${this._lifeSpan(p.t - life.born)} after birth` : '';
        const count = this._lifeCount(life, m);
        const notes = [];
        const parent = life.parent;
        switch (p.kind === 'mark' ? m.k : p.kind) {
            case 'birth':
                notes.push(life.born_seen
                    ? `${parent ? `forked by ${parent.name || '?'} · pid ${parent.pid}` : 'forked'}${life.via ? ` · ${life.via}` : ''}`
                    : 'started before the journal: its start is read from /proc, its first steps were not seen');
                break;
            case 'seen':
                notes.push(life.quiet ? 'no security-relevant call since the journal began' : 'its marks begin here; the dashed strand below was not watched');
                break;
            case 'gap':
                notes.push(`the first marks of a life and its latest are kept; ${m.n} between them were not`);
                break;
            case 'now':
                notes.push('still running; read again every 5 s');
                break;
            case 'end': {
                const e = life.end;
                if (e.unseen) notes.push('its death was missed; the journal found it gone from /proc');
                else if (e.oom) notes.push('the OOM killer chose it');
                else if (e.signal) notes.push(`signal ${e.signal}${e.core ? ', with a core dump' : ''}`);
                else notes.push(`exit status ${e.code}, as wait() returns it`);
                if (e.on) notes.push(`it wound itself down after ${this._signalName(e.on)}, as asked`);
                if (e.by) notes.push(this._senderNote(e.by, e.of));
                break;
            }
            case 'signal':
                notes.push(this._senderNote(m.by, m.of));
                if (m.via) notes.push(m.by === 'self' ? `raised in ${m.via}` : `by ${m.via}`);
                if (count > 1) notes.push(`${count} times from it in this life, the first marked`);
                break;
            case 'sent':
                notes.push(`sent to ${m.name || '?'} · pid ${String(m.to || '?').split(':')[0]}${m.via ? ` · by ${m.via}` : ''}`);
                if (count > 1) notes.push(`${count} times to it in this life, the first marked`);
                break;
            case 'caps':
                if (m.n_gained) notes.push(`gains ${this._capsList(m.gained, m.n_gained)}`);
                if (m.n_lost) notes.push(`drops ${this._capsList(m.lost, m.n_lost)}`);
                notes.push(`may raise ${m.held} of ${this._CAPS_ALL} capabilities after (its permitted set)`);
                notes.push(m.via === 'execve' ? 'at exec: the file\'s capabilities, or a set-uid root binary'
                    : m.via ? `through ${m.via}` : 'through a call the journal did not name');
                if (m.n > 1) notes.push(this._stepsNote(m.n));
                break;
            case 'exec':
                notes.push('the file it runs, by its base name only');
                if (count > 1) notes.push(`${count} execs in this life`);
                break;
            case 'fork': {
                const n = (life.children || []).length;
                notes.push(`${count || n} forks in this life, the first marked${n >= 32 ? '; 32 children are kept' : ''}`);
                break;
            }
            case 'uid':
            case 'gid':
                notes.push(`its effective ${m.k} becomes ${m.to}${m.name ? ` (${m.name})` : ''}`);
                if (m.via === 'execve') notes.push('at exec: a set-id binary');
                else if (m.via) notes.push(`through ${m.via}`);
                if (m.n > 1) notes.push(this._stepsNote(m.n));
                break;
            case 'reach':
            case 'accept':
            case 'listen':
                notes.push(this._LIFE_PEER_NOTE[m.to] || 'a peer by its class, never its address');
                if (count > 1) notes.push(`${count} times in this life, the first marked`);
                break;
            case 'unlink':
            case 'rename':
                if (count > 1) notes.push(`${count} times in this life, the first marked`);
                break;
            case 'call':
                notes.push(this._LIFE_CALL_NOTE[m.name] || 'a rare call');
                if (count > 1) notes.push(`${count} times in this life, the first marked`);
                break;
            case 'denied':
                notes.push(`the kernel refused it: ${{ EPERM: 'not permitted', EACCES: 'access denied', ENOSYS: 'no such call here' }[m.errno] || m.errno}`);
                if (count > 1) notes.push(`refused ${count} times in this life`);
                break;
            case 'mutation':
                notes.push(`${look.loud ? 'mutation' : 'quiet mutation'} · ${(m.ngram || [m.name]).join(' → ')}`);
                if (Number.isFinite(m.bits)) notes.push(`${m.bits.toFixed(1)} bits of surprise for its unit`);
                notes.push(`why now · ${m.cause || 'none'}`);
                break;
            default:
                break;
        }
        return `
            <div style="font-weight: bold; color: ${look.textColor || look.color}; margin-bottom: 4px;">${head}</div>
            <div style="margin-bottom: 2px; color: #D0D3D6;">${this._html(look.text)}</div>
            <div style="color: #8A8F95; font-size: 10px;">${this._lifeClock(p.t)}${after}</div>
            ${notes.map(n => `<div style="color: #6B7076; font-size: 10px;">${this._html(n)}</div>`).join('')}
        `;
    }

    // how often a mark's kind came in its life; the journal marks only the first
    _lifeCount(life, m) {
        const label = {
            reach: m.to, accept: m.to, listen: m.to, call: m.name, denied: m.name,
            signal: `${m.sig}:${m.by}`, sent: `${m.sig}:${m.name}`,
        }[m.k];
        return m.k ? (life.counts || {})[label ? `${m.k}:${label}` : m.k] : null;
    }

    // The life as strace -f -tt would print it, from what the journal keeps: the first of a
    // kind with how often it came, and never an argument. A change of credentials joins the
    // line of the call it came through.
    _lifeTraceLines(data) {
        const life = data.life;
        const pid = key => String(key || '?').split(':')[0];
        const times = n => (n > 1 ? `×${n}` : null);
        const lines = [];
        const line = (t, fields) => {
            const out = { t, name: '', rest: '', notes: [], ...fields };
            out.notes = out.notes.filter(Boolean);
            lines.push(out);
            return out;
        };
        const parent = life.parent;
        const forker = parent ? `${parent.name || '?'} ${parent.pid}` : null;
        if (life.born != null && life.born_seen) {
            // a life the journal saw born before it named the call
            line(life.born, life.via ? { who: forker, name: life.via, rest: '(…)', ret: String(life.pid) }
                : { notes: [forker ? `forked by ${forker}` : 'forked'] });
        } else if (life.born != null) {
            const seen = life.seen_from != null && life.seen_from > life.born ? `, not watched until ${this._traceClock(life.seen_from)}` : '';
            line(life.born, { notes: [life.quiet ? 'born before the journal, silent since' : `born before the journal${seen}`] });
        }
        const joins = ['exec', 'uid', 'gid', 'caps'];
        let group = null;
        (life.marks || []).forEach(m => {
            const look = this._lifeLook({ kind: 'mark', t: m.t, mark: m }, life);
            const via = m.k === 'exec' ? m.via || 'execve' : m.via;
            const note = {
                uid: `uid → ${m.name || m.to}${m.n > 1 ? `, ${m.n} steps` : ''}`,
                gid: `gid → ${m.name || m.to}${m.n > 1 ? `, ${m.n} steps` : ''}`,
                caps: `${this._capsText(m).replace(' · ', ' ')}${m.n > 1 ? `, ${m.n} steps` : ''}`,
            }[m.k];
            const exec = { name: m.via || 'exec', rest: `("…/${m.name || '?'}", …)`, color: look.color };
            if (joins.includes(m.k) && via && group && group.via === via && m.t - group.t <= this._TRACE_JOIN_S
                && !(m.k === 'exec' && group.exec)) {
                if (m.k === 'exec') {
                    Object.assign(group.line, exec);
                    group.exec = true;
                } else group.line.notes.push(note);
                return;
            }
            const count = times(this._lifeCount(life, m));
            const peer = `(…, {${m.to || '?'}})`;
            let out;
            switch (m.k) {
                case 'exec': out = line(m.t, exec); break;
                case 'uid':
                case 'gid':
                case 'caps':
                    out = line(m.t, via ? { name: via, rest: '(…)', color: look.color, notes: [note] } : { notes: [note] });
                    break;
                case 'fork':
                    out = line(m.t, m.via ? { name: m.via, rest: '(…)', ret: pid(m.child), color: look.color, notes: [count] }
                        : { notes: [`forked ${pid(m.child)}`, count] });
                    break;
                case 'signal': {
                    const from = m.by === 'kernel' ? 'the kernel' : m.by === 'self' ? `itself${m.via ? ` in ${m.via}` : ''}`
                        : `${m.by || '?'}${m.of ? ` ${pid(m.of)}` : ''}${m.via ? ` by ${m.via}` : ''}`;
                    out = line(m.t, { rest: `--- ${this._signalName(m.sig)} {from ${from}} ---`, tone: look.textColor || look.color, notes: [count] });
                    break;
                }
                case 'sent': {
                    const sig = this._signalName(m.sig);
                    const args = this._TRACE_SEND[m.via];
                    out = line(m.t, !m.via ? { notes: [`sent ${sig} to ${m.name || '?'} ${pid(m.to)}`, count] }
                        : { name: m.via, rest: args ? args(pid(m.to), sig) : `(…, ${sig})`, color: look.color,
                            notes: [args ? m.name : `${m.name || '?'} ${pid(m.to)}`, count] });
                    break;
                }
                case 'reach': out = line(m.t, { name: 'connect', rest: peer, color: look.color, notes: [count] }); break;
                case 'accept': out = line(m.t, { name: 'accept', rest: peer, color: look.color, notes: [count] }); break;
                case 'listen': out = line(m.t, { name: 'listen', rest: '(…)', color: look.color, notes: [m.to, count] }); break;
                case 'unlink': out = line(m.t, { name: 'unlinkat', rest: '(…)', color: look.color, notes: [count] }); break;
                case 'rename': out = line(m.t, { name: 'rename', rest: '(…)', color: look.color, notes: [count] }); break;
                case 'call': out = line(m.t, { name: m.name, rest: '(…)', color: look.color, notes: [count] }); break;
                case 'denied':
                    out = line(m.t, { name: m.name, rest: '(…)', ret: `-1 ${m.errno}`, color: look.color, tone: '#D0D3D6', notes: [count] });
                    break;
                case 'mutation': {
                    const ngram = Array.isArray(m.ngram) && m.ngram.length ? m.ngram : [m.name];
                    out = line(m.t, { notes: [`◇ ${ngram.join(' → ')}${Number.isFinite(m.bits) ? ` · ${m.bits.toFixed(1)} bits` : ''}`], noteTone: look.textColor });
                    break;
                }
                case 'gap': out = line(m.t, { notes: [`… ${m.n} marks not kept …`] }); break;
                default: out = line(m.t, { name: m.k, color: look.color });
            }
            group = joins.includes(m.k) && via ? { via, t: m.t, line: out, exec: m.k === 'exec' } : null;
        });
        const e = life.end;
        if (e) {
            const tone = this._lifeLook({ kind: 'end', t: e.t }, life).color;
            const said = e.unseen ? 'gone, its exit not seen'
                : e.oom ? `killed by ${this._signalName(e.signal || 9)} (OOM killer)`
                : e.signal ? `killed by ${this._signalName(e.signal)}${e.core ? ' (core dumped)' : ''}`
                : `exited with ${e.code ?? '?'}`;
            line(e.t, { rest: `+++ ${said} +++`, tone, end: true });
        }
        return lines;
    }

    _traceClock(t) {
        const at = new Date(t * 1000);
        const two = n => String(n).padStart(2, '0');
        return `${two(at.getHours())}:${two(at.getMinutes())}:${two(at.getSeconds())}.${String(at.getMilliseconds()).padStart(3, '0')}`;
    }

    _ensureTraceStyles() {
        if (this._traceStylesInjected || typeof document === 'undefined') return;
        const style = document.createElement('style');
        style.id = 'kernel-dna-trace-styles';
        style.textContent = `
            .dna-life-trace {
                position: absolute; top: 262px; left: 20px; z-index: 1001;
                width: 292px; max-height: 46vh; display: flex; flex-direction: column;
                font-family: 'Share Tech Mono', monospace; color: #c8ccd4;
                background: rgba(12, 18, 28, 0.95);
                border: 1px solid rgba(160, 170, 190, 0.35);
                border-radius: 4px; overflow: hidden;
            }
            .dna-life-trace[hidden] { display: none; }
            /* the trace of one life stands where the feed of the whole machine stood */
            :has(> .dna-life-trace:not([hidden])) > .dna-threat-feed { display: none; }
            .dna-trace-head { display: flex; align-items: baseline; gap: 7px; padding: 11px 13px 4px; }
            .dna-trace-title { font-size: 10px; letter-spacing: 1.2px; opacity: 0.9; flex: 1; }
            .dna-trace-style { font-size: 9px; color: #6B7076; }
            .dna-trace-note { font-size: 9px; color: #6B7076; padding: 0 13px 7px; letter-spacing: 0.4px; }
            .dna-trace-list { overflow-y: auto; min-height: 0; padding: 0 13px 10px; font-size: 10px; line-height: 14px; }
            .dna-trace-list::-webkit-scrollbar { width: 5px; }
            .dna-trace-list::-webkit-scrollbar-thumb { background: rgba(160, 170, 190, 0.3); border-radius: 3px; }
            /* a long line wraps under its own text, not under the clock */
            .dna-trace-line { display: grid; grid-template-columns: max-content 1fr; column-gap: 6px; }
            .dna-trace-line .t, .dna-trace-line .w, .dna-trace-day { color: #6B7076; }
            .dna-trace-line .x { overflow-wrap: anywhere; }
            .dna-trace-line .c { color: #8A8F95; }
            .dna-trace-why { color: #6B7076; }
            .dna-trace-why:empty { display: none; }
            .dna-trace-kind.hot, .dna-trace-kind:hover { background: rgba(88, 182, 216, 0.12); }
            .dna-trace-span, .dna-trace-replay span, .dna-trace-you, .dna-trace-link { cursor: pointer; }
            .dna-trace-you:hover { color: #58b6d8 !important; }
            .dna-trace-span:hover, .dna-trace-replay span:hover, .dna-trace-replay span.on, .dna-trace-twin.on, .dna-trace-link:hover { color: #58b6d8; }
            .dna-trace-replay { display: flex; gap: 10px; }
        `;
        document.head.appendChild(style);
        this._traceStylesInjected = true;
    }

    _fillLifeTrace() {
        const panel = this.container.querySelector('.dna-life-trace');
        if (!panel) return;
        const data = this.lifeData || {};
        const life = data.life;
        panel.hidden = !life;
        if (!life) return;
        const sig = this._lifeSig(life);
        if (panel.dataset.sig === sig) return;
        panel.dataset.sig = sig;
        const list = panel.querySelector('.dna-trace-list');
        if (!list.onscroll) list.onscroll = () => { panel.follow = list.scrollHeight - list.scrollTop - list.clientHeight < 4; };
        const span = (cls, text, color) => {
            const node = document.createElement('span');
            if (cls) node.className = cls;
            node.textContent = text;
            if (color) node.style.color = color;
            return node;
        };
        const nodes = [];
        let day = new Date().toDateString();
        const lines = this._lifeTraceLines(data);
        lines.forEach(l => {
            const at = new Date(l.t * 1000);
            if (at.toDateString() !== day) {
                day = at.toDateString();
                const sep = document.createElement('div');
                sep.className = 'dna-trace-day';
                sep.textContent = `— ${at.toLocaleDateString([], { day: 'numeric', month: 'short' })} —`;
                nodes.push(sep);
            }
            const text = span('x', '');
            if (l.who) text.append(span('w', `[${l.who}] `));
            if (l.name) text.append(span('', l.name, l.color));
            if (l.rest) text.append(span('', l.rest, l.tone));
            if (l.ret) text.append(span('', ` = ${l.ret}`, l.tone));
            if (l.notes.length) text.append(span('c', `${l.name || l.rest ? ' ' : ''}/* ${l.notes.join(' · ')} */`, l.noteTone));
            const row = document.createElement('div');
            row.className = l.end ? 'dna-trace-line dna-trace-end' : 'dna-trace-line';
            row.append(span('t', this._traceClock(l.t)), text);
            nodes.push(row);
        });
        // the recorded follows and the calls followed live stay through a rebuild, before the
        // end once it comes
        ['.dna-trace-recorded', '.dna-trace-live'].forEach(cls => {
            const box = list.querySelector(cls);
            if (!box || box.dataset.key !== life.key) return;
            const end = nodes.findIndex(n => n.classList.contains('dna-trace-end'));
            nodes.splice(end < 0 ? nodes.length : end, 0, box);
        });
        list.replaceChildren(...nodes);
        panel.querySelector('.dna-trace-note').textContent = `${lines.length} lines · first of each kind, ×n · args hidden`;
        this._followTrace(panel);
        this._loadRecorded(panel, life);
    }

    // strace -p: every call a running life makes while its TRACE is shown. The sensor follows
    // a process only while asked, a few at a time, at most per_s calls a second, and never one
    // in a person's session.
    _FOLLOW = { everyMs: 1000, retryMs: 5000, hiddenMs: 2000 };
    _FOLLOW_REASONS = {
        busy: 'the sensor follows as many processes as it may; trying again',
        yours: 'one process a visitor: you follow another; trying again',
        sensor: 'the sensor follows no process here',
        private: "a person's session: not followed",
        folded: "kernel-ai's own apparatus: not followed",
    };
    // The calls fold into turns, as a process's loop goes round: a turn begins with a wait and
    // runs to the next, and the same turn again is one kind, counted. A kind is a pair on the
    // strand's tip that lights each time the process makes it, so the tip grows only when the
    // process does something it had not. A turn of more than turnMax calls without a wait ends
    // there; a turn whose calls are alike, as a set, to a kind's first turn after the same wait
    // is that kind (its variant: the same calls in another order, one more or one fewer). Past
    // kindsMax kinds, the one made longest ago gives its place once it has been quiet quietS: its
    // pair and row go, and come back where they were if it is made again (the quietMax quiet
    // longest are forgotten); with none so quiet, a turn counts with the others. A kind first
    // made warmS after the first reply is new; a wait of longWaitS or more is a long one.
    _FOLD = {
        turnMax: 32, kindsMax: 24, quietS: 60, quietMax: 64, alike: 0.7, warmS: 10, longWaitS: 1, liveStep: 0.6,
        rungParts: 12,
    };
    // refusals, as the journal's ⊢; any other errno is part of the turn's text only
    _REFUSED = ['EPERM', 'EACCES', 'ENOSYS'];
    _WAITS = new Set(`epoll_wait epoll_pwait epoll_pwait2 select pselect6 poll ppoll nanosleep clock_nanosleep
        futex wait4 waitid rt_sigtimedwait rt_sigsuspend pause io_getevents io_pgetevents io_uring_enter
        accept accept4 msgrcv semtimedop`.split(/\s+/));

    _syncFollow() {
        const data = this.lifeData || {};
        const life = data.life;
        const panel = this.container.querySelector('.dna-life-trace');
        const key = this.lifeView && panel && !panel.hidden && life && data.alive && !life.folded ? life.key : null;
        const f = this.lifeFollow;
        // a recording replayed goes on, the life alive or not, while its trace is shown
        if (f && f.replay && life && f.key === life.key && f.panel === panel && !panel.hidden) return;
        if (f && f.key === key && f.panel === panel) return;
        if (f) {
            clearTimeout(f.timer);
            this._releaseFollow(f);
        }
        // a life that has ended keeps the turns it was seen making on its strand
        if (f && !key && life && f.key === life.key && f.panel === panel) {
            f.stopped = true;
            return;
        }
        this.lifeFollow = key ? this._newFollow(life, panel, null) : null;
        // the catalog is read before the first reply, which the server files into it
        const fresh = this.lifeFollow;
        if (fresh) this._loadCatalog(fresh).finally(() => this._pollFollow(fresh));
    }

    _newFollow(life, panel, replay) {
        return {
            key: life.key, panel, pid: life.pid, unit: life.unit, after: 0, timer: null, stopped: false,
            lanes: new Map(), kinds: [], quiet: [], shape: 0, bySig: new Map(), calls: 0, untold: 0, started: null,
            warmUntil: null, flashes: [], offset: null, catalog: null, replay,
        };
    }

    // A recorded follow (life_follow.py keeps what any reader was told, 48 h) replayed on the
    // strand as it was followed: the same folding, its turns lit at their pace, or speed times it.
    _REPLAY_SPEEDS = [1, 10];

    // a replay up to a moment (`until`) runs at speed× and goes on at 1× from it
    _replayFollow(life, span, speed = 1, at = null, until = null) {
        const panel = this.container.querySelector('.dna-life-trace');
        if (!panel || !life || life.key == null) return;
        const f = this.lifeFollow;
        if (f) {
            clearTimeout(f.timer);
            this._releaseFollow(f);
        }
        const box = panel.querySelector('.dna-trace-live');
        if (box) box.remove();
        const from = Math.max(span[0], Math.min(at ?? span[0], span[1]));
        const fresh = this._newFollow(life, panel, {
            from: span[0], to: span[1], at: from, speed, lines: span[2], mark: { t: from, s: from },
            until: until != null && until > from ? until : null,
        });
        this.lifeFollow = fresh;
        this._redrawLife();
        this._loadCatalog(fresh).finally(() => this._pollFollow(fresh));
    }

    // A link to a moment: /kernel-dna#life=<pid:start>&t=<unix s>, taken once as the page opens
    // and then cleared from the address bar: the life's strand, and its recorded follow replayed
    // from t when the recording (48 h) holds it
    _MOMENT = /^#life=(\d+:\d+)(?:&t=(\d+(?:\.\d+)?))?$/;
    // the recording's seconds before the moment, played at speed× so that its kinds of turn
    // are on the strand when the moment comes
    _MOMENT_LEAD = { s: 30, speed: 10 };

    _takeMoment() {
        const m = this._MOMENT.exec(decodeURIComponent(location.hash || ''));
        if (!m) return;
        history.replaceState(null, '', location.pathname + location.search);
        this.timelineMode = true;
        this.selectedLife = m[1];
        this.selectedPid = null;
        this.lifeMoment = m[2] ? { key: m[1], t: Number(m[2]), missed: false } : null;
    }

    // the recorded time whose turns light now: a live follow's lines, or a replay's at its speed
    _followMoment(f) {
        const r = f.replay;
        if (f.offset == null) return r ? r.at : null;
        const s = performance.now() / 1000 - f.offset;
        if (!r) return s;
        const mark = r.mark || { t: r.from, s: r.from };
        return Math.max(r.from, Math.min(r.to, mark.t + (s - mark.s) * r.speed));
    }

    async _copyMoment(f, node) {
        const t = this._followMoment(f);
        if (t == null) return;
        const link = `${location.origin}/kernel-dna#life=${f.key}&t=${t.toFixed(1)}`;
        let told = `copied · ${this._traceClock(t).slice(0, 8)}`;
        try {
            await navigator.clipboard.writeText(link);
        } catch (e) {
            if (location.pathname === '/kernel-dna') history.replaceState(null, '', link);
            told = 'in the address bar';
        }
        node.textContent = told;
        node.title = link;
        setTimeout(() => { node.textContent = '⧉ link'; }, 2500);
    }

    // back from a recording to the life as it is
    _leaveRecorded() {
        const f = this.lifeFollow;
        if (!f || !f.replay) return;
        clearTimeout(f.timer);
        const box = f.panel.querySelector('.dna-trace-live');
        if (box) box.remove();
        this.lifeFollow = null;
        this._redrawLife();
        this._syncFollow();
    }

    // the life's recorded follows, offered for replay in its TRACE: the latest `shown`, but the
    // one being followed now (a span ends gapS before the next begins: SPAN_GAP_S)
    _RECORDED = { shown: 4, gapS: 60 };

    async _loadRecorded(panel, life) {
        const read = async query => {
            try {
                const response = this._learnYou(await fetch(`/api/process-life/recorded?${query}`, { cache: 'no-store' }));
                return response.ok ? await response.json() : null;
            } catch (e) {
                return null;
            }
        };
        const aligned = this.lifeTwin && this.lifeTwin.life === life.key;
        const [found, unit, ours] = await Promise.all([read(`key=${encodeURIComponent(life.key)}`),
            life.unit ? read(`unit=${encodeURIComponent(life.unit)}`) : null, aligned ? this._lifeKinds(life.key) : null]);
        const list = panel.querySelector('.dna-trace-list');
        if (!found || !list || !this.lifeData || !this.lifeData.life || this.lifeData.life.key !== life.key) return;
        let moment = this.lifeMoment;
        if (moment && moment.key !== life.key) moment = this.lifeMoment = null;
        if (moment && !moment.missed) {
            const held = (found.spans || []).find(s => s[0] - 1 <= moment.t && moment.t <= s[1] + 1);
            if (held) {
                this.lifeMoment = null;
                this._replayFollow(this.lifeData.life, held, this._MOMENT_LEAD.speed, moment.t - this._MOMENT_LEAD.s, moment.t);
                return;
            }
            moment.missed = true;
        }
        const f = this.lifeFollow;
        // what this life was recorded making grows while it is followed
        if (ours && this.lifeTwin && this.lifeTwin.life === life.key) {
            this.lifeTwin.ours = (ours.kinds || []).map(k => this._twinKind(k));
            this._twinStats(this.lifeTwin, f && f.key === life.key ? f.kinds.filter(k => !k.other) : []);
        }
        const spans = (found.spans || []).filter(s => !(f && !f.replay && f.key === life.key && f.started != null
            && s[1] >= f.started - this._RECORDED.gapS)).slice(-this._RECORDED.shown);
        // the unit's other lives recorded, to lay one beside this
        const twin = this.lifeTwin && this.lifeTwin.life === life.key ? this.lifeTwin : null;
        const others = ((unit && unit.lives) || []).filter(o => o.key !== life.key && o.kinds).slice(0, this._RECORDED.shown);
        if (twin && !others.some(o => o.key === twin.key)) others.unshift({ key: twin.key, pid: twin.pid, name: twin.name });
        const twins = others.map(o => {
            const row = document.createElement('div');
            row.className = 'dna-trace-day dna-trace-span dna-trace-twin';
            const on = twin && twin.key === o.key;
            const last = (o.spans || []).length ? o.spans[o.spans.length - 1][1] : null;
            row.textContent = on ? this._twinRowText(twin)
                : `≡ align with ${o.name || '?'} · pid ${o.pid}${last ? ` · to ${this._lifeClock(last)}` : ''} · ${o.kinds} kinds`;
            row.onclick = () => (on ? this._unalign() : this._alignWith(o));
            if (on) {
                row.classList.add('on');
                twin.row = row;
            }
            return row;
        });
        const notes = [];
        if (moment) {
            const row = document.createElement('div');
            row.className = 'dna-trace-day';
            row.textContent = `/* the link's moment, ${this._lifeClock(moment.t)}, is not in the recording: a follow is kept 48 h */`;
            notes.push(row);
        }
        let box = list.querySelector('.dna-trace-recorded');
        if (!spans.length && !twins.length && !notes.length) {
            if (box) box.remove();
            return;
        }
        if (!box) {
            box = document.createElement('div');
            box.className = 'dna-trace-recorded';
            list.insertBefore(box, list.querySelector('.dna-trace-live') || list.querySelector('.dna-trace-end'));
        }
        box.dataset.key = life.key;
        const rows = spans.reverse().map(s => {
            const row = document.createElement('div');
            row.className = 'dna-trace-day dna-trace-span';
            row.textContent = `▶ recorded ${this._lifeClock(s[0])} → ${this._lifeClock(s[1]).slice(-8)} · ${s[2]} calls · replay`;
            row.onclick = () => this._replayFollow(this.lifeData.life, s);
            return row;
        });
        box.replaceChildren(...notes, ...rows, ...twins);
    }

    // The kinds of turn the unit was seen making before this follow began, in any of its
    // lives (life_follow.py): one of them is not new, however late it is first made here; one
    // not among them is new to the unit, at once if the unit has been followed long enough.
    async _loadCatalog(f) {
        if (!f.unit) return;
        let found = null;
        try {
            const response = this._learnYou(await fetch(`/api/process-life/kinds?unit=${encodeURIComponent(f.unit)}`, { cache: 'no-store' }));
            if (response.ok) found = await response.json();
        } catch (e) {
            found = null;
        }
        if (!found || this.lifeFollow !== f) return;
        const bySig = new Map((found.kinds || []).map(k => [k.sig, { ...k, set: new Set(k.calls || []) }]));
        f.catalog = { bySig, kinds: [...bySig.values()], seen: found.seen_s || 0, mature: (found.seen_s || 0) >= (found.novel_after_s || Infinity) };
        let changed = false;
        [...f.kinds, ...f.quiet].forEach(kind => {
            if (kind.other) return;
            const was = kind.late;
            this._knownKind(f, kind);
            if (kind.late !== was) changed = true;
        });
        if (changed) {
            f.shape += 1;
            this._redrawLife();
        }
    }

    // a kind's place in the unit's catalog, the same calls or alike to them, and so whether it is new
    _knownKind(f, kind) {
        const c = f.catalog;
        if (!c) return;
        // a recording is told against the kinds made before it began; the catalog has learnt its own since
        const before = k => !f.replay || k.first < f.replay.from;
        let known = c.bySig.get(kind.sig) || null;
        if (known && !before(known)) known = null;
        if (!known) {
            let score = this._FOLD.alike;
            c.kinds.forEach(k => {
                if (k.head !== kind.head || !before(k)) return;
                let shared = 0;
                kind.set.forEach(t => { if (k.set.has(t)) shared += 1; });
                const union = kind.set.size + k.set.size - shared;
                const s = union ? shared / union : 1;
                if (s >= score) {
                    known = k;
                    score = s;
                }
            });
        }
        kind.known = known;
        kind.late = !known && (c.mature || kind.warmLate);
    }

    // a visitor follows one process: the one left is let go at once, not when its lease ends
    _releaseFollow(f) {
        if (f.released || !f.held) return;
        f.released = true;
        fetch(`/api/process-life/follow?key=${encodeURIComponent(f.key)}&release=1`, { cache: 'no-store', keepalive: true }).catch(() => {});
    }

    _yourText(y) {
        if (y.mine === 'connection') return 'took your connection from your browser';
        return y.call === 'connect' ? 'handed your request to the app' : 'took your request from nginx';
    }

    // A reply's own hop and connection (X-You, X-You-Conn), as the SEQUENCER keeps them: the
    // next polls send them back, and the follow marks the turns that carried this reader's
    // requests (process_life._own). Every request of the life view teaches its own, since
    // nginx spreads the page's connections over its workers
    _learnYou(response) {
        const [hop, pid, name] = (response.headers.get('X-You') || '').split(' ');
        const you = Number(hop), conn = Number(response.headers.get('X-You-Conn'));
        if (Number.isInteger(you) && you > 0) {
            if (!this.seqMine.includes(you)) {
                this.seqMine.push(you);
                if (this.seqMine.length > 32) this.seqMine.shift();
            }
            if (Number(pid) > 0) this.youBy.set(you, { pid: Number(pid), name: name || null });
            while (this.youBy.size > 64) this.youBy.delete(this.youBy.keys().next().value);
        }
        if (Number.isInteger(conn) && conn > 0 && !this.seqConns.includes(conn)) {
            this.seqConns.push(conn);
            if (this.seqConns.length > 8) this.seqConns.shift();
        }
        return response;
    }

    async _pollFollow(f) {
        const current = () => this.lifeFollow === f && !f.stopped && f.panel.isConnected && this.lifeView;
        const again = ms => { f.timer = setTimeout(() => this._pollFollow(f), ms); };
        if (!current()) return;
        if (document.hidden) return again(this._FOLLOW.hiddenMs);
        if (f.replay) return this._pollReplay(f, current, again);
        let answer = null;
        const mine = this.seqMine.length ? `&mine=${this.seqMine.join(',')}` : '';
        const conns = this.seqConns.length ? `&conns=${this.seqConns.join(',')}` : '';
        try {
            const response = this._learnYou(await fetch(`/api/process-life/follow?key=${encodeURIComponent(f.key)}&after=${f.after}${mine}${conns}`, { cache: 'no-store' }));
            if (response.ok) answer = await response.json();
        } catch (e) {
            answer = null;
        }
        if (!current()) return;
        if (answer && answer.following) {
            f.held = true;
            f.released = false;
            this._appendFollow(f, answer);
            return again(this._FOLLOW.everyMs);
        }
        const reason = answer ? answer.reason : 'sensor';
        // gone: the life's own refresh brings its end
        if (reason === 'gone') return;
        this._followBox(f).why.textContent = `/* ${this._FOLLOW_REASONS[reason] || 'not followed'} */`;
        if (reason === 'busy' || reason === 'sensor' || reason === 'yours') again(this._FOLLOW.retryMs);
    }

    // a second of the recording each poll, speed seconds at speed×; its end ends the replay
    async _pollReplay(f, current, again) {
        const r = f.replay;
        const seconds = Math.min(r.speed * this._FOLLOW.everyMs / 1000, r.to + 0.001 - r.at, r.until != null ? r.until - r.at : Infinity);
        if (seconds <= 0) {
            f.stopped = true;
            const { box, why } = this._followBox(f);
            this._fillFollowRows(f, box, why);
            return;
        }
        let answer = null;
        try {
            const response = this._learnYou(await fetch(`/api/process-life/recorded?key=${encodeURIComponent(f.key)}&from=${r.at}&seconds=${seconds}`, { cache: 'no-store' }));
            if (response.ok) answer = await response.json();
        } catch (e) {
            answer = null;
        }
        if (!current()) return;
        if (!answer) {
            this._followBox(f).why.textContent = '/* the recording could not be read; trying again */';
            return again(this._FOLLOW.retryMs);
        }
        r.at += seconds;
        this._appendFollow(f, { lines: answer.lines || [], next: f.after + 1, skipped: answer.skipped || 0 });
        if (r.until != null && r.at >= r.until - 0.001) {
            r.mark = { t: r.at, s: this._replayTime(r, r.at) };
            r.speed = 1;
            r.until = null;
            const row = f.panel.querySelector('.dna-trace-replay');
            if (row) row.replaceWith(this._replayControls(f));
        }
        again(this._FOLLOW.everyMs);
    }

    _followBox(f) {
        const list = f.panel.querySelector('.dna-trace-list');
        let box = list.querySelector('.dna-trace-live');
        if (box && box.dataset.key !== f.key) {
            box.remove();
            box = null;
        }
        if (!box) {
            box = document.createElement('div');
            box.className = 'dna-trace-live';
            box.dataset.key = f.key;
            const head = document.createElement('div');
            head.className = 'dna-trace-day dna-trace-livehead';
            const said = document.createElement('span');
            said.textContent = f.replay ? `— recorded from ${this._traceClock(f.replay.at).slice(0, 8)} — `
                : `— live from ${this._traceClock(Date.now() / 1000).slice(0, 8)} · turns of every call — `;
            head.append(said);
            const link = document.createElement('span');
            link.className = 'dna-trace-link';
            link.textContent = '⧉ link';
            link.title = 'a link to the moment whose turns light now';
            link.onclick = event => {
                event.stopPropagation();
                this._copyMoment(f, link);
            };
            head.append(link);
            const why = document.createElement('div');
            why.className = 'dna-trace-why';
            box.append(head);
            if (f.replay) box.append(this._replayControls(f));
            box.append(why);
            const end = list.querySelector('.dna-trace-end');
            list.insertBefore(box, end);
        }
        return { box, why: box.querySelector('.dna-trace-why') };
    }

    // under a replay's head: its speeds, and back to the life as it is
    _replayControls(f) {
        const row = document.createElement('div');
        row.className = 'dna-trace-day dna-trace-replay';
        const chip = (text, on, act) => {
            const node = document.createElement('span');
            node.textContent = text;
            node.className = on ? 'on' : '';
            node.onclick = act;
            return node;
        };
        this._REPLAY_SPEEDS.forEach(speed => row.append(chip(`${speed}×`, f.replay.speed === speed, () => {
            const r = f.replay;
            if (r.speed === speed) return;
            r.mark = { t: r.at, s: this._replayTime(r, r.at) };
            r.speed = speed;
            r.until = null;
            row.replaceWith(this._replayControls(f));
        })));
        row.append(chip(this.lifeData && this.lifeData.alive ? '● live' : '× close', false, () => this._leaveRecorded()));
        return row;
    }

    // when a recorded turn lights at speed×: the times stay continuous as the speed changes
    _replayTime(r, t) {
        const mark = r.mark || { t: r.from, s: r.from };
        return mark.s + (t - mark.t) / r.speed;
    }

    _appendFollow(f, answer) {
        const { box, why } = this._followBox(f);
        why.textContent = '';
        const lines = answer.lines || [];
        // a turn missing calls is no kind: a sensor started again, or calls left out of a reply
        if (answer.next < f.after || (f.after && answer.skipped)) this._dropTurns(f, answer.skipped || 0);
        const shape = f.shape;
        const refused = f.kinds.filter(k => k.refused).length;
        const flashes = f.flashes.length;
        // the first reply may hold calls from before this page asked, for another reader
        if (f.warmUntil == null && lines.length) f.warmUntil = this._returned(lines[lines.length - 1]) + this._FOLD.warmS;
        lines.forEach(l => {
            if (f.started == null) f.started = this._returned(l);
            f.calls += 1;
            if (l.lost) this._dropTurns(f, l.lost);
            this._foldCall(f, l);
        });
        // a turn no call has joined for a whole poll is over
        f.lanes.forEach(lane => {
            if (!lane.fresh) this._closeTurn(f, lane);
            lane.fresh = false;
        });
        f.after = answer.next;
        this._playFrom(f, flashes);
        this._fillFollowRows(f, box, why);
        if (f.shape !== shape || f.kinds.filter(k => k.refused).length !== refused) this._redrawLife();
        else this._relabelLive(f);
        this._followTrace(f.panel);
    }

    // a line's t is when its call began; a turn happens when its wait returns
    _returned(l) {
        return l.resumed ? l.t : l.t + (l.us || 0) / 1e6;
    }

    // calls lost mid-turn: every thread starts again at its next wait
    _dropTurns(f, untold) {
        f.untold += untold;
        f.lanes.forEach(lane => {
            lane.head = null;
            lane.turn = [];
            lane.synced = false;
            lane.unsynced = 0;
        });
    }

    _foldCall(f, l) {
        let lane = f.lanes.get(l.tid);
        if (!lane) f.lanes.set(l.tid, lane = { head: null, turn: [], fresh: false, synced: false, unsynced: 0 });
        lane.fresh = true;
        const wait = this._WAITS.has(l.call);
        // a thread's first calls are the end of a turn begun before them; one that never waits
        // is taken from turnMax calls on
        if (!lane.synced) {
            if (!wait && ++lane.unsynced < this._FOLD.turnMax) return;
            lane.synced = true;
        }
        if (wait) {
            this._closeTurn(f, lane);
            lane.head = l;
            return;
        }
        lane.turn.push(l);
        if (lane.turn.length >= this._FOLD.turnMax) this._closeTurn(f, lane);
    }

    // the kind a turn's calls are alike to: the same wait, and its calls as a set near enough the
    // kind's first turn's (Jaccard)
    _alikeKind(f, head, tokens) {
        const set = new Set(tokens);
        let best = null;
        let score = this._FOLD.alike;
        [...f.kinds, ...f.quiet].forEach(kind => {
            if (kind.other || kind.head !== head) return;
            let shared = 0;
            set.forEach(t => { if (kind.set.has(t)) shared += 1; });
            const union = set.size + kind.set.size - shared;
            const s = union ? shared / union : 1;
            if (s >= score) {
                best = kind;
                score = s;
            }
        });
        return best;
    }

    // One to three calls made over and over within a turn read once, marked repeated, as the
    // main view's tandem repeats do: a turn that reads or writes n times is one kind for any n.
    _foldTokens(tokens) {
        const groups = [];
        for (let i = 0; i < tokens.length;) {
            let best = null;
            for (let k = 1; k <= 3 && i + 2 * k <= tokens.length; k++) {
                let copies = 1;
                while (i + (copies + 1) * k <= tokens.length
                    && tokens.slice(i + copies * k, i + (copies + 1) * k).every((t, j) => t === tokens[i + j])) copies++;
                if (copies >= 2 && (!best || copies * k > best.copies * best.k)) best = { k, copies };
            }
            if (best) {
                groups.push({ unit: tokens.slice(i, i + best.k), rep: true });
                i += best.k * best.copies;
            } else {
                groups.push({ unit: [tokens[i]], rep: false });
                i += 1;
            }
        }
        return groups;
    }

    _closeTurn(f, lane) {
        const { head, turn } = lane;
        lane.head = null;
        lane.turn = [];
        if (!head && !turn.length) return;
        // a turn is its calls; what they returned is the kind's outcome, not another kind
        const tokens = turn.map(l => l.call);
        const groups = this._foldTokens(tokens);
        const headCall = head ? head.call : null;
        const sig = `${headCall || ''}|${groups.map(g => (g.rep ? `(${g.unit.join(' ')})+` : g.unit[0])).join(' ')}`;
        const first = head || turn[0];
        const at = head ? this._returned(head) : turn[0].t;
        let kind = f.bySig.get(sig) || this._alikeKind(f, headCall, tokens);
        const other = (!kind || kind.quiet) && !this._roomFor(f, at);
        if (other) kind = f.bySig.get('…') || null;
        else if (kind && kind.quiet) this._wake(f, kind);
        if (kind && !kind.other && !f.bySig.has(sig)) {
            f.bySig.set(sig, kind);
            kind.variants += 1;
        }
        if (!kind) {
            // the letter of a turn is its own calls' commonest family; the wait's only when alone
            const tally = {};
            (turn.length ? turn : [first]).forEach(l => {
                const letter = this.seqFamilyOf[l.call];
                if (letter) tally[letter] = (tally[letter] || 0) + 1;
            });
            const letter = Object.keys(tally).sort((a, b) => tally[b] - tally[a])[0] || null;
            kind = {
                sig: other ? '…' : sig, other, head: other ? null : headCall, groups: other ? [] : groups,
                set: new Set(tokens), variants: 1, letter: other ? null : letter, first: at, last: at, n: 0,
                waits: 0, waitUs: 0, long: 0, busyUs: 0, errs: new Map(), refused: false, tids: new Set(),
                warmLate: f.warmUntil != null && at > f.warmUntil, late: false, known: null, point: null, row: null,
                epi: { n: 0, share: 0, lus: 0, known: new Set(), recent: [], fails: null, slower: null, past: [] },
            };
            if (!other) {
                kind.late = kind.warmLate;
                this._knownKind(f, kind);
            }
            f.kinds.push(kind);
            f.bySig.set(kind.sig, kind);
            if (!other) f.bySig.set(sig, kind);
            f.shape += 1;
        }
        kind.n += 1;
        kind.last = at;
        const errs = [];
        turn.forEach(l => {
            if (!l.err) return;
            const err = `${l.call}=${l.err}`;
            kind.errs.set(err, (kind.errs.get(err) || 0) + 1);
            errs.push(err);
            if (this._REFUSED.includes(l.err)) kind.refused = true;
        });
        if (head && !head.resumed) {
            kind.waits += 1;
            kind.waitUs += head.us;
            if (head.us >= this._FOLD.longWaitS * 1e6) kind.long += 1;
        }
        const busy = turn.reduce((sum, l) => sum + (l.us || 0), 0);
        kind.busyUs += busy;
        kind.tids.add(first.tid);
        // a turn that carried one of this reader's requests is theirs; no one else's is marked
        const own = [head, ...turn].find(l => l && l.mine);
        if (own && !kind.other) {
            if (!kind.yours) f.shape += 1;
            kind.yours = (kind.yours || 0) + 1;
            kind.yourLast = { at, mine: own.mine, call: own.call, app: own.mine === 'request' && own.call === 'connect' ? this.youBy.get(own.port) || null : null };
        }
        f.flashes.push({ kind, t: f.replay ? this._replayTime(f.replay, at) : at, yours: !!own });
        if (!kind.other && this._epigenetics(kind, at, turn.length ? errs.length / turn.length : 0, busy, errs)) f.shape += 1;
    }

    // Epigenetics: the same calls, another outcome. A kind's turns older than its last `recent`
    // are its norm, while no mark stands: the share of its calls that fail, the errnos they fail
    // with, and its own calls' time a turn (as a log, a turn far off the norm moving it by at most
    // 4 times). Once settle turns are in the norm, the last `recent` failing failsBy more than it,
    // or 3 of them with an errno it never had, mark the kind "fails"; their median time slowerBy
    // times the norm and slowerUs more marks it "slower". The marks lift at failsOff, with no
    // strange errno left, and at slowerOff. True when a mark went on or off.
    _EPI = { settle: 16, recent: 8, rate: 0.05, failsBy: 0.25, failsOff: 0.1, slowerBy: 3, slowerOff: 1.5, slowerUs: 200, past: 4 };

    _epigenetics(kind, at, share, busyUs, errs) {
        const E = this._EPI;
        const e = kind.epi;
        e.recent.push({ share, lus: Math.log1p(busyUs), errs });
        const old = e.recent.length > E.recent ? e.recent.shift() : null;
        if (old && !e.fails && !e.slower) {
            e.n += 1;
            const rate = Math.max(1 / e.n, E.rate);
            e.share += (old.share - e.share) * rate;
            e.lus = e.n === 1 ? old.lus : e.lus + Math.max(-Math.log(4), Math.min(Math.log(4), old.lus - e.lus)) * rate;
            old.errs.forEach(x => e.known.add(x));
        }
        let changed = false;
        if (e.n >= E.settle) {
            const shareNow = e.recent.reduce((sum, r) => sum + r.share, 0) / e.recent.length;
            const times = e.recent.map(r => r.lus).sort((a, b) => a - b);
            const lusNow = (times[(times.length - 1) >> 1] + times[times.length >> 1]) / 2;
            const strange = e.recent.filter(r => r.errs.some(x => !e.known.has(x)));
            const failsOn = shareNow - e.share >= E.failsBy || strange.length >= 3;
            const failsOff = shareNow - e.share < E.failsOff && !strange.length;
            const slowerOn = lusNow - e.lus >= Math.log(E.slowerBy) && Math.expm1(lusNow) - Math.expm1(e.lus) >= E.slowerUs;
            const slowerOff = lusNow - e.lus < Math.log(E.slowerOff);
            // a standing mark tells where the outcome is now; a lifted one, the farthest it went
            const mark = (k, on, off, now) => {
                if (!e[k] && on) {
                    e[k] = { k, since: at, until: null, ...now, peak: now.to };
                    changed = true;
                } else if (e[k] && off) {
                    e.past.push({ ...e[k], until: at, to: e[k].peak });
                    if (e.past.length > E.past) e.past.shift();
                    e[k] = null;
                    changed = true;
                } else if (e[k]) {
                    const errs = now.errs && [...new Set([...e[k].errs, ...now.errs])];
                    Object.assign(e[k], now, { peak: Math.max(e[k].peak, now.to) }, errs ? { errs } : {});
                }
            };
            mark('fails', failsOn, failsOff, {
                from: e.share, to: shareNow, errs: [...new Set(strange.flatMap(r => r.errs.filter(x => !e.known.has(x))))],
            });
            mark('slower', slowerOn, slowerOff, { from: Math.expm1(e.lus), to: Math.expm1(lusNow) });
        }
        return changed;
    }

    // a kind's marks as the strand's label begins: "fails · slower · "
    _epiText(kind) {
        const e = kind.epi;
        return e ? `${e.fails ? 'fails · ' : ''}${e.slower ? 'slower · ' : ''}` : '';
    }

    _epiNote(m) {
        if (m.k === 'slower') return `slower · ${this._usText(m.from)} → ${this._usText(m.to)} a turn in its own calls`;
        const share = s => `${Math.round(s * 100)}%`;
        return `fails · ${share(m.from)} → ${share(m.to)} of its calls${m.errs && m.errs.length ? ` · new ${m.errs.slice(0, 2).join(' ')}` : ''}`;
    }

    // room for one more kind: under kindsMax, or the kind made longest ago let go if it has been
    // quiet quietS
    _roomFor(f, at) {
        const kinds = f.kinds.filter(k => !k.other);
        if (kinds.length < this._FOLD.kindsMax) return true;
        const stale = kinds.reduce((a, k) => (k.last < a.last ? k : a));
        if (at - stale.last < this._FOLD.quietS) return false;
        f.kinds.splice(f.kinds.indexOf(stale), 1);
        if (stale.row) stale.row.remove();
        if (this.liveHeld === stale) this.liveHeld = null;
        Object.assign(stale, { quiet: true, point: null, row: null });
        f.quiet.push(stale);
        if (f.quiet.length > this._FOLD.quietMax) {
            const lost = f.quiet.shift();
            f.bySig.forEach((k, sig) => { if (k === lost) f.bySig.delete(sig); });
        }
        f.shape += 1;
        return true;
    }

    _wake(f, kind) {
        f.quiet.splice(f.quiet.indexOf(kind), 1);
        kind.quiet = false;
        const at = f.kinds.findIndex(k => k.first > kind.first);
        f.kinds.splice(at < 0 ? f.kinds.length : at, 0, kind);
        f.shape += 1;
    }

    _kindsText(f) {
        const quiet = (f.quiet || []).length;
        return `${(f.kinds || []).filter(k => !k.other).length + quiet} kinds of turn${quiet ? ` · ${quiet} quiet, let go` : ''}`;
    }

    // The turns light on the strand at the pace they were made, a poll behind: the clock is
    // set by the first poll and set again if the pace drifts by seconds.
    _playFrom(f, from) {
        const batch = f.flashes.slice(from);
        if (!batch.length) return;
        const clock = performance.now() / 1000;
        const oldest = batch[0].t;
        const newest = batch[batch.length - 1].t;
        if (f.offset == null || oldest + f.offset < clock - 2 || newest + f.offset > clock + 3) {
            f.offset = clock - newest + this._FOLLOW.everyMs / 1000;
        }
        if (f.flashes.length > 4000) f.flashes.splice(0, f.flashes.length - 4000);
    }

    _usText(us) {
        if (!Number.isFinite(us)) return '?';
        if (us < 1000) return `${Math.round(us)} µs`;
        if (us < 1e6) return `${+(us / 1000).toFixed(1)} ms`;
        return this._lifeSpan(us / 1e6);
    }

    _kindNames(kind) {
        return kind.groups.map(g => (g.rep ? (g.unit.length > 1 ? `(${g.unit.join(' ')})+` : `${g.unit[0]}+`) : g.unit[0]));
    }

    // short, for the strand's label: the turn's own calls, its wait only when it is all of it
    _kindText(kind, short) {
        if (kind.other) return `other turns ×${kind.n}`;
        let names = this._kindNames(kind);
        if (short && !this.phone && names.length > 3) names = [names[0], names[1], '…', names[names.length - 1]];
        const body = names.join(' ');
        if (short) return body || kind.head;
        return `${kind.head ? `${kind.head}${body ? ' → ' : ''}` : '… '}${body}`;
    }

    _fillFollowRows(f, box, why) {
        const span = (text, color, cls) => {
            const node = document.createElement('span');
            node.textContent = text;
            if (color) node.style.color = color;
            if (cls) node.className = cls;
            return node;
        };
        const tint = call => {
            const letter = this.seqFamilyOf[call];
            return letter ? this.seqFamilies[letter].color : null;
        };
        f.kinds.forEach((kind, i) => {
            if (!kind.row) {
                kind.row = document.createElement('div');
                kind.row.className = 'dna-trace-line dna-trace-kind';
                kind.row.onmouseenter = () => { this.liveHeld = kind; };
                kind.row.onmouseleave = () => { if (this.liveHeld === kind) this.liveHeld = null; };
                const next = f.kinds.slice(i + 1).find(k => k.row);
                box.insertBefore(kind.row, next ? next.row : why);
            }
            const text = span('', null, 'x');
            if (kind.other) text.append(span('… other turns'));
            else {
                if (kind.head) text.append(span(kind.head, tint(kind.head)), span(kind.groups.length ? ' → ' : '', '#6B7076'));
                else text.append(span('… ', '#6B7076'));
                kind.groups.forEach((g, i) => {
                    if (i) text.append(span(' '));
                    if (g.rep && g.unit.length > 1) text.append(span('(', '#6B7076'));
                    g.unit.forEach((call, j) => {
                        if (j) text.append(span(' '));
                        text.append(span(call, tint(call)));
                    });
                    if (g.rep) text.append(span(g.unit.length > 1 ? ')+' : '+', '#6B7076'));
                });
            }
            text.append(span(` ×${kind.n}`, '#8A8F95'), span(` <${(kind.busyUs / kind.n / 1e6).toFixed(6)}>`, null, 'c'));
            // the errnos it has failed with, the commonest first
            const errs = [...kind.errs].sort((a, b) => b[1] - a[1]);
            if (errs.length) {
                text.append(span(` ${errs.slice(0, 2).map(([err, n]) => `${err}${n < kind.n ? ` ×${n}` : ''}`).join(' ')}${errs.length > 2 ? ' …' : ''}`, '#D0D3D6'));
            }
            if (kind.late) text.append(span(' /* new */', null, 'c'));
            ['fails', 'slower'].forEach(k => {
                if (kind.epi && kind.epi[k]) text.append(span(` /* ${this._epiNote(kind.epi[k])} */`, '#E6C15A', 'c'));
            });
            const y = kind.yourLast;
            if (y) {
                const note = span(` /* ${y.mine === 'connection' ? 'your connection' : 'your request'}${y.app ? ` → ${y.app.name || 'app'} pid ${y.app.pid}` : ''} */`, '#D0D3D6', 'c');
                if (y.app) {
                    note.classList.add('dna-trace-you');
                    note.onclick = e => {
                        e.stopPropagation();
                        this.activateTimelineMode(y.app.pid);
                    };
                }
                text.append(note);
            }
            kind.row.replaceChildren(span(this._traceClock(kind.last), null, 't'), text);
        });
        const head = box.querySelector('.dna-trace-livehead');
        const counts = `${f.calls} calls in ${this._kindsText(f)}${f.untold ? ` · ${f.untold} not told` : ''}`;
        const r = f.replay;
        head.firstChild.textContent = r
            ? `— recorded ${this._traceClock(r.from).slice(0, 8)} → ${this._traceClock(r.to).slice(0, 8)} · `
                + `${f.stopped ? 'replayed' : `at ${this._traceClock(Math.min(r.at, r.to)).slice(0, 8)}`} · ${counts} — `
            : `— live from ${this._traceClock(f.started ?? Date.now() / 1000).slice(0, 8)} · ${counts} — `;
    }

    // a new kind of turn redraws the strand, from where its turn has reached
    _redrawLife() {
        if (!this.lifeView || !this.lifeData || !this.lifeData.life) return;
        const spin = this.lifeGroup ? this.lifeGroup.rotation.y : 0;
        this.clear({ keepPanels: true });
        this._buildLife(this.lifeData, spin);
        this._fillLifeInfo();
        this._syncLineage();
    }

    _relabelLive(f) {
        const life = this.lifeData && this.lifeData.life;
        if (!life) return;
        f.kinds.forEach(kind => {
            const p = kind.point;
            if (!p) return;
            p.look = this._lifeLook(p, life);
            if (p.nodes) this._lifeText(p.nodes[0], p.look.text, p.look.tail);
        });
    }

    // Another life of the unit laid beside this one, as BLAST lays a hit under its query: its
    // kinds of turn, as recorded (life_follow.py), on a thinner strand to the left, each joined
    // level to this life's kind of the same calls or alike. The joins of the longest run made
    // first in the same order in both lives are lit; a kind joined to none is where the two
    // lives part. Of its kinds the joined go first, `max` in all.
    _TWIN = { x: -4.6, r: 1.1, max: 32, pad: 0.03, stack: 0.008 };

    async _alignWith(other) {
        const life = this.lifeData && this.lifeData.life;
        if (!life) return;
        const [found, ours] = await Promise.all([this._lifeKinds(other.key), this._lifeKinds(life.key)]);
        if (!found || !this.lifeData || !this.lifeData.life || this.lifeData.life.key !== life.key) return;
        this.lifeTwin = {
            key: other.key, pid: other.pid, name: found.name || other.name, life: life.key,
            kinds: (found.kinds || []).map(k => this._twinKind(k)), ours: ((ours && ours.kinds) || []).map(k => this._twinKind(k)), row: null,
        };
        this._redrawLife();
        this._refreshRecorded();
    }

    // a life's kinds of turn as the server folded what it was recorded making, all of them:
    // the strand holds kindsMax
    async _lifeKinds(key) {
        try {
            const response = this._learnYou(await fetch(`/api/process-life/kinds?key=${encodeURIComponent(key)}`, { cache: 'no-store' }));
            return response.ok ? await response.json() : null;
        } catch (e) {
            return null;
        }
    }

    _sameKind(a, b) {
        if (a.sig === b.sig) return true;
        if (a.head !== b.head) return false;
        let shared = 0;
        a.set.forEach(t => { if (b.set.has(t)) shared += 1; });
        const union = a.set.size + b.set.size - shared;
        return (union ? shared / union : 1) >= this._FOLD.alike;
    }

    // what the two lives share, counted on all either was recorded making, not only what the
    // strands hold: this life's kinds are the server's and the strand's own
    _twinStats(twin, strand) {
        const ours = [...(twin.ours || [])];
        strand.forEach(k => { if (!ours.some(o => this._sameKind(o, k))) ours.push(k); });
        twin.kinds.forEach(k => { k.here = !!k.partner || ours.some(o => this._sameKind(o, k)); });
        const shared = ours.filter(o => twin.kinds.some(k => this._sameKind(o, k))).length;
        twin.stats = {
            shared, here: ours.length - shared, there: twin.kinds.filter(k => !k.here).length,
            hidden: twin.kinds.length - (twin.points || []).length,
        };
        if (twin.row) twin.row.textContent = this._twinRowText(twin);
    }

    _unalign() {
        this.lifeTwin = null;
        this._redrawLife();
        this._refreshRecorded();
    }

    _refreshRecorded() {
        const panel = this.container.querySelector('.dna-life-trace');
        const life = this.lifeData && this.lifeData.life;
        if (panel && life) this._loadRecorded(panel, life);
    }

    // a kind of the server's fold in the page's shape: its calls in order, out of its signature
    _twinKind(k) {
        const body = String(k.sig || '').split('|').slice(1).join('|');
        const groups = [...body.matchAll(/\(([^)]*)\)\+|(\S+)/g)].map(m => (m[1] != null
            ? { unit: m[1].split(' ').filter(Boolean), rep: true } : { unit: [m[2]], rep: false }));
        const tally = {};
        groups.forEach(g => g.unit.forEach(name => {
            const letter = this.seqFamilyOf[name];
            if (letter) tally[letter] = (tally[letter] || 0) + 1;
        }));
        const letter = Object.keys(tally).sort((a, b) => tally[b] - tally[a])[0] || this.seqFamilyOf[k.head] || null;
        return { sig: k.sig, head: k.head || null, groups, set: new Set(k.calls || []), letter, n: k.n, first: k.first, last: k.last };
    }

    // the other life's kinds joined to this one's on the strand, the ones shown, their heights
    _alignTwin(twin, points) {
        const f = this.lifeFollow && this.lifeFollow.key === twin.life ? this.lifeFollow : null;
        const ours = points.filter(p => p.kind === 'live' && !p.live.other);
        const pointOf = new Map(ours.map(p => [p.live, p]));
        const score = (a, b) => {
            let shared = 0;
            a.forEach(t => { if (b.has(t)) shared += 1; });
            const union = a.size + b.size - shared;
            return union ? shared / union : 1;
        };
        twin.byA = new Map();
        twin.kinds.forEach(k => {
            const same = f && f.bySig.get(k.sig);
            k.partner = same && !same.other ? pointOf.get(same) || null : null;
            k.exact = !!k.partner;
            if (!k.partner) {
                let best = this._FOLD.alike;
                ours.forEach(p => {
                    if (p.live.head !== k.head) return;
                    const s = score(k.set, p.live.set);
                    if (s >= best) {
                        best = s;
                        k.partner = p;
                    }
                });
            }
            k.level = false;
            if (k.partner) twin.byA.set(k.partner.live, [...(twin.byA.get(k.partner.live) || []), k]);
        });
        const byN = (a, b) => b.n - a.n;
        const shown = [...twin.kinds.filter(k => k.partner).sort(byN), ...twin.kinds.filter(k => !k.partner).sort(byN)]
            .slice(0, this._TWIN.max).sort((a, b) => a.first - b.first);
        const n = ours.length;
        const m = shown.length;
        const run = Array.from({ length: m + 1 }, () => new Int16Array(n + 1));
        for (let j = m - 1; j >= 0; j--) {
            for (let i = n - 1; i >= 0; i--) {
                run[j][i] = shown[j].partner === ours[i] ? run[j + 1][i + 1] + 1 : Math.max(run[j + 1][i], run[j][i + 1]);
            }
        }
        for (let j = 0, i = 0; j < m && i < n;) {
            if (shown[j].partner === ours[i]) {
                shown[j].level = true;
                j += 1;
                i += 1;
            } else if (run[j + 1][i] >= run[j][i + 1]) j += 1;
            else i += 1;
        }
        // a joined kind level with its own, those joined to one kind a little apart; the rest in
        // their order up the room left over the stretch this life's kinds take
        const lo = ours.length ? ours[0].at : 0.1;
        const hi = ours.length > 1 ? ours[ours.length - 1].at : 0.95;
        const near = (hi - lo) / Math.max(1, 2 * m);
        const taken = [];
        const stacked = new Map();
        shown.filter(k => k.partner).forEach(k => {
            const i = stacked.get(k.partner) || 0;
            stacked.set(k.partner, i + 1);
            k.at = k.partner.at + this._TWIN.stack * i;
            taken.push(k.at);
        });
        const apart = shown.filter(k => !k.partner);
        const grid = Array.from({ length: 4 * m + 1 }, (_, i) => lo + (hi - lo) * i / (4 * m))
            .filter(t => taken.every(at => Math.abs(at - t) >= near));
        apart.forEach((k, i) => {
            k.at = grid.length ? grid[Math.min(grid.length - 1, Math.round((i + 0.5) * grid.length / apart.length - 0.5))]
                : lo + (hi - lo) * (i + 0.5) / apart.length;
        });
        return shown;
    }

    _buildTwin(twin, points, still, parts) {
        const shown = this._alignTwin(twin, points);
        const { x, r, pad } = this._TWIN;
        const { y0, height, turns } = this._HELIX;
        const strandAt = (t, isLeft) => {
            const a = t * Math.PI * 2 * turns;
            return new THREE.Vector3((isLeft ? -r : r) * Math.cos(a), y0 + t * height, r * Math.sin(a));
        };
        const group = new THREE.Group();
        group.position.x = x;
        const ats = shown.map(k => k.at);
        const lo = shown.length ? Math.max(0, Math.min(...ats) - pad) : 0.45;
        const hi = shown.length ? Math.min(1, Math.max(...ats) + pad) : 0.55;
        const material = new THREE.LineBasicMaterial({ color: this.colors.lineSecondary, transparent: true, opacity: 0.45 });
        [true, false].forEach(isLeft => {
            const n = Math.max(2, Math.ceil((hi - lo) * 400));
            const along = Array.from({ length: n + 1 }, (_, i) => strandAt(lo + (hi - lo) * i / n, isLeft));
            group.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(along), material));
        });
        twin.points = shown.map(k => {
            const q = { kind: 'twin', t: k.first, at: k.at, twin: k, a: strandAt(k.at, true), b: strandAt(k.at, false) };
            q.y = q.a.y;
            const color = this._linear(k.letter ? this.seqFamilies[k.letter].color : '#8A8F95');
            q.rungs = [this._liveRung(q.a, q.b, k)];
            group.add(...q.rungs);
            q.beads = [q.a, q.b].map(at => this._lifeBead(group, at, color, q, parts));
            return q;
        });
        const joined = twin.points.filter(q => q.twin.partner);
        const colors = new Float32Array(joined.length * 6);
        joined.forEach((q, i) => {
            const c = this._linear(q.twin.level ? '#58b6d8' : '#6B7076');
            colors.set([c.r, c.g, c.b, c.r, c.g, c.b], i * 6);
        });
        const geometry = new THREE.BufferGeometry();
        geometry.setAttribute('position', new THREE.BufferAttribute(new Float32Array(joined.length * 6), 3));
        geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));
        const links = new THREE.LineSegments(geometry, new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.6 }));
        links.frustumCulled = false;
        const title = new THREE.Object3D();
        title.position.set(x - r, y0 + hi * height + 0.45, 0);
        still.add(links, title);
        this._pinLifeLabel(title, `${twin.name || '?'} · pid ${twin.pid}`, '#8A8F95', 'start');
        group.rotation.y = this.lifeGroup ? this.lifeGroup.rotation.y : 0;
        this.scene.add(group);
        twin.group = group;
        twin.links = { object: links, joined };
        twin.v = [new THREE.Vector3(), new THREE.Vector3()];
        this._twinStats(twin, points.filter(p => p.kind === 'live' && !p.live.other).map(p => p.live));
    }

    // the other strand turns with this one; a join runs from this life's pair's left end to
    // the other's right end, wherever the turn has taken them
    _tickTwin(twin, group) {
        if (!twin.group || !twin.links) return;
        twin.group.rotation.y = group.rotation.y;
        twin.group.updateMatrixWorld();
        const [a, b] = twin.v;
        twin.points.forEach(q => {
            q.beads.forEach(bead => {
                bead.getWorldPosition(a);
                bead.material.opacity = 0.25 + 0.75 * this._frontness(a.x - this._TWIN.x, a.z);
            });
        });
        const ends = twin.links.object.geometry.attributes.position;
        twin.links.joined.forEach((q, i) => {
            const p = q.twin.partner;
            p.beads[0].getWorldPosition(a);
            p.beads[1].getWorldPosition(b);
            const left = a.x < b.x ? a : b;
            ends.setXYZ(i * 2, left.x, left.y, left.z);
            q.beads[0].getWorldPosition(a);
            q.beads[1].getWorldPosition(b);
            const right = a.x > b.x ? a : b;
            ends.setXYZ(i * 2 + 1, right.x, right.y, right.z);
        });
        ends.needsUpdate = true;
    }

    _twinRowText(twin) {
        const s = twin.stats || {};
        return `≡ aligned with ${twin.name || '?'} · pid ${twin.pid}: ${s.shared ?? 0} kinds shared · ${s.here ?? 0} only here · `
            + `${s.there ?? 0} only there${s.hidden ? ` · ${s.hidden} of its kinds not drawn` : ''} · unalign`;
    }

    _twinHint(q) {
        const twin = this.lifeTwin || {};
        const k = q.twin;
        const fam = k.letter && this.seqFamilies[k.letter];
        const notes = [`${k.n} times in pid ${twin.pid} while it was followed`];
        if (!k.partner) {
            notes.push(k.here ? `made here too, among the turns past the strand's ${this._FOLD.kindsMax} kinds`
                : 'not made here: where the two lives part');
        } else {
            notes.push(`made here too${k.exact ? '' : ', alike'} · ×${k.partner.live.n}`);
            notes.push(k.level ? 'in the same order as here: its join is lit' : 'in another order than here: its join is dim');
        }
        return `
            <div style="font-weight: bold; color: ${fam ? fam.color : '#8A8F95'}; margin-bottom: 4px;">ALIGNED · ${this._html(twin.name || '?')} · pid ${twin.pid}</div>
            <div style="margin-bottom: 2px; color: #D0D3D6;">${this._html(this._kindText(k, false))}</div>
            <div style="color: #8A8F95; font-size: 10px;">${this._lifeClock(k.first)} → ${this._lifeClock(k.last)}</div>
            ${notes.map(n => `<div style="color: #6B7076; font-size: 10px;">${this._html(n)}</div>`).join('')}
        `;
    }

    // a kind's rung is its calls in order, each in its family's colour
    _liveRung(a, b, kind) {
        const names = [kind.head, ...kind.groups.flatMap(g => g.unit.map(t => t.split('!')[0]))].filter(Boolean)
            .slice(0, this._FOLD.rungParts);
        const n = Math.max(1, names.length);
        const positions = new Float32Array(n * 6);
        const colors = new Float32Array(n * 6);
        const at = new THREE.Vector3();
        names.forEach((name, i) => {
            const letter = this.seqFamilyOf[name];
            const color = this._linear(letter ? this.seqFamilies[letter].color : '#6B7076');
            [i / n + 0.08 / n, (i + 1) / n - 0.08 / n].forEach((u, j) => {
                at.copy(a).lerp(b, u);
                positions.set([at.x, at.y, at.z], i * 6 + j * 3);
                colors.set([color.r, color.g, color.b], i * 6 + j * 3);
            });
        });
        const geometry = new THREE.BufferGeometry();
        geometry.setAttribute('position', new THREE.BufferAttribute(positions, 3));
        geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));
        const rung = new THREE.LineSegments(geometry, new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.9 }));
        rung.userData.base = 0.9;
        return rung;
    }

    // a terminal: the latest line stays in sight, as the panel fills or the column squeezes it,
    // unless the reader has scrolled up
    _followTrace(panel) {
        const list = panel.querySelector('.dna-trace-list');
        if (list && panel.follow !== false) list.scrollTop = list.scrollHeight;
    }

    _lifeInfoHtml() {
        const data = this.lifeData || {};
        const life = data.life;
        const box = inner => `<div style="color: #c8ccd4; font-family: 'Share Tech Mono', monospace; font-size: 11px; line-height: 16px; max-width: 290px;">${inner}</div>`;
        if (!life) {
            return box(`<div style="color: #58b6d8; font-size: 12px; margin-bottom: 4px;">LIFE</div>
                <div style="color: #8A8F95;">${this._html(data.error || 'no life to show')}</div>`);
        }
        const counts = life.counts || {};
        const marks = (life.marks || []).filter(m => m.k !== 'gap').length + (life.skipped || 0);
        const children = (life.children || []).length;
        const parent = life.parent;
        const end = life.end;
        const endLook = end ? this._lifeLook({ kind: 'end', t: end.t }, life) : null;
        const journal = data.journal || {};
        return box(`
            <div style="color: #58b6d8; font-size: 12px; margin-bottom: 4px;">LIFE · ${this._html(life.name)}</div>
            <div>pid ${life.pid}${life.unit ? ` · ${this._html(this._seqUnitLabel(life.unit, true))}` : ''}${life.user ? ` · ${this._html(life.user)}` : ''}</div>
            <div style="color: #8A8F95;">born ${this._lifeClock(life.born)}${life.born_seen ? '' : ' · before the journal'}</div>
            ${parent ? `<div style="color: #8A8F95;">of <span class="dna-life-parent" style="color: #58b6d8; cursor: pointer; border-bottom: 1px dotted rgba(88, 182, 216, 0.6);">${this._html(parent.name || '?')} · pid ${parent.pid}</span>${parent.ended ? ' · ended' : ''}</div>` : ''}
            <div style="color: ${end ? endLook.color : '#58b6d8'};">${end ? `ended ${this._lifeClock(end.t)} · ${this._html(this._lifeEndText(end))}` : `alive · ${this._lifeSpan(data.now - life.born)}`}</div>
            <div style="color: #6B7076;">${marks} marks · ${children}${children >= 32 ? '+' : ''} children · ${counts.mutation || 0} mutations</div>
            ${life.folded ? `<div style="color: #6B7076;">kernel-ai's own apparatus: its lives fold into one count a unit</div>` : ''}
            ${life.quiet && !life.folded ? '<div style="color: #6B7076;">silent on the security stream since the journal began</div>' : ''}
            ${journal.running === false ? '<div style="color: #E6C15A;">the life journal is not being written</div>' : ''}
        `);
    }

    _lifeLegendHtml() {
        const letters = ['A', 'C', 'G', 'T'].map(l => `<span style="color: ${this.seqFamilies[l].color};">${l}</span> ${this.seqFamilies[l].label}`).join(' · ');
        return `
            <div style="color: #8A8F95; font-family: 'Share Tech Mono', monospace; font-size: 10px; line-height: 15px; max-width: 290px;">
                <div>${letters}</div>
                <div><span style="color: #E6C15A;">◇</span> mutation · <span style="color: #D0D3D6;">⊢</span> refused · ═ end · ┄ not watched</div>
                <div style="color: #6B7076;">up the strand: order of events, quiet stretches compressed</div>
            </div>
        `;
    }

    // the info may grow or shrink with a refresh: the legend and the feed follow it
    _fillLifeInfo() {
        const info = this.container.querySelector('.dna-timeline-info');
        if (!info) return;
        window.setSafeHtml(info, this.phone ? this._phoneInfoHtml() : this._lifeInfoHtml());
        if (this.phone) this._phoneFrame();
        const link = info.querySelector('.dna-life-parent');
        const parent = this.lifeData && this.lifeData.life && this.lifeData.life.parent;
        if (link && parent) {
            link.onclick = () => {
                if (parent.ended) {
                    this.selectedLife = parent.key;
                    this.selectedPid = null;
                } else {
                    this.selectedPid = parent.pid;
                    this.selectedLife = null;
                }
                this.renderTimeline();
            };
        }
        const legend = this.container.querySelector('.dna-legend');
        if (legend) legend.style.top = `${info.offsetTop + info.offsetHeight + 12}px`;
        this._layoutLeftColumn();
        this._fillLifeTrace();
        this._syncFollow();
    }

    async addLifeLabels() {
        const gen = this.renderGen;
        const oldLabels = this.container.querySelectorAll('.dna-title, .dna-timeline-subtitle, .dna-legend, .dna-dev-label, .dna-timeline-info, .dna-life-trace, .dna-process-selector, .dna-window-selector, .dna-phone-note, .dna-phone-legend, .dna-phone-pick');
        oldLabels.forEach(label => label.remove());
        this._phonePick = null;
        // the main view's strip and karyotype are the units', not one life's
        if (this.seqPanel) this.seqPanel.style.display = 'none';
        this._syncKaryotype();
        if (this.phone) {
            this._addPhoneLabels();
            return;
        }

        const titleDiv = document.createElement('div');
        titleDiv.className = 'dna-title';
        titleDiv.textContent = 'KERNEL DNA';
        titleDiv.style.cssText = `
            position: absolute;
            top: 20px;
            left: 50%;
            transform: translateX(-50%);
            color: #c8ccd4;
            font-family: 'Share Tech Mono', monospace;
            font-size: 24px;
            z-index: 1001;
        `;
        this.container.appendChild(titleDiv);
        const sub = document.createElement('div');
        sub.className = 'dna-timeline-subtitle';
        sub.textContent = 'process life trace';
        sub.style.cssText = `
            position: absolute;
            top: 72px;
            left: 50%;
            transform: translateX(-50%);
            color: rgba(88, 182, 216, 0.85);
            font-family: 'Share Tech Mono', monospace;
            font-size: 11px;
            letter-spacing: 0.4px;
            z-index: 1001;
        `;
        this.container.appendChild(sub);
        const devLabel = this.appendInDevelopmentLabel(52);

        const infoDiv = document.createElement('div');
        infoDiv.className = 'dna-timeline-info';
        infoDiv.dataset.mode = 'life';
        infoDiv.style.cssText = `
            position: absolute;
            top: 20px;
            left: 20px;
            z-index: 1001;
        `;
        this.container.appendChild(infoDiv);
        const legendDiv = document.createElement('div');
        legendDiv.className = 'dna-legend';
        window.setSafeHtml(legendDiv, this._lifeLegendHtml());
        legendDiv.style.cssText = `
            position: absolute;
            top: 160px;
            left: 20px;
            z-index: 1001;
        `;
        this.container.appendChild(legendDiv);
        const traceDiv = this._addTracePanel();
        const driftNew = !this.container.querySelector('.dna-drift-indicator');
        const { driftEl } = this._ensureColumn(legendDiv);
        this._fillLifeInfo();

        await this.addProcessSelector();
        if (gen !== this.renderGen) return;
        this._syncLineage();
        const selectorEl = this.container.querySelector('.dna-process-selector');
        this._applyStaggeredReveal([titleDiv, sub, devLabel, selectorEl, infoDiv, legendDiv, traceDiv, driftNew && driftEl]);
    }

    _addTracePanel() {
        this._ensureTraceStyles();
        const traceDiv = document.createElement('div');
        traceDiv.className = 'dna-life-trace';
        window.setSafeHtml(traceDiv, `
            <div class="dna-trace-head">
                <span class="dna-trace-title">TRACE</span>
                <span class="dna-trace-style">strace-style</span>
            </div>
            <div class="dna-trace-note"></div>
            <div class="dna-trace-list"></div>
        `);
        this.container.appendChild(traceDiv);
        return traceDiv;
    }

    // A phone has the strand and a few lines above it saying what it is. Its TRACE is kept out
    // of sight, not hidden: the follow that feeds it draws the strand's tip, and stops for a
    // hidden one.
    _addPhoneLabels() {
        this._ensureProcStyles();
        const info = document.createElement('div');
        info.className = 'dna-timeline-info';
        info.dataset.mode = 'life';
        info.style.cssText = `
            position: absolute;
            top: calc(12px + env(safe-area-inset-top));
            left: 14px;
            right: 14px;
            z-index: 1001;
            pointer-events: none;
        `;
        info.addEventListener('click', (e) => {
            if (e.target.closest('.dna-phone-who')) this._openPhonePicker();
        });
        this.container.appendChild(info);
        this._addPhonePicker();
        this._addTracePanel().style.display = 'none';
        const legend = document.createElement('div');
        legend.className = 'dna-phone-legend';
        legend.style.cssText = `
            position: absolute;
            bottom: calc(42px + env(safe-area-inset-bottom));
            left: 14px;
            right: 14px;
            z-index: 1001;
            pointer-events: none;
            display: flex;
            gap: 14px;
            color: #8A8F95;
            font-family: 'Share Tech Mono', monospace;
            font-size: 10px;
            line-height: 14px;
            letter-spacing: 0.4px;
        `;
        const mark = (color, name) => `<span style="display:flex;align-items:center;gap:5px;"><i style="width:6px;height:6px;border-radius:50%;background:${color};display:inline-block;"></i>${name}</span>`;
        window.setSafeHtml(legend, mark('#67c8e0', 'network') + mark('#e8a84a', 'process') + mark('#8a8f95', 'call'));
        this.container.appendChild(legend);
        const note = document.createElement('div');
        note.className = 'dna-phone-note';
        note.textContent = 'designed for desktop';
        note.style.cssText = `
            position: absolute;
            bottom: calc(10px + env(safe-area-inset-bottom));
            left: 14px;
            right: 14px;
            z-index: 1001;
            pointer-events: none;
            color: #58b6d8;
            font-family: 'Share Tech Mono', monospace;
            font-size: 11px;
            line-height: 15px;
            padding-top: 8px;
            border-top: 1px solid rgba(160, 170, 190, 0.22);
        `;
        this.container.appendChild(note);
        this._fillLifeInfo();
        this._applyStaggeredReveal([info, legend, note]);
    }

    // the phone header: the strand's name, that it is live, and the one process on it
    _phoneInfoHtml() {
        const data = this.lifeData || {};
        const life = data.life;
        const who = !life ? this._html(data.error || 'no life to show')
            : `<span style="color:#58b6d8">${this._html(life.name)}</span> · ${this._html(life.pid)} · ${life.end
                ? `ended ${this._html(this._lifeClock(life.end.t))}` : this._html(this._lifeSpan(data.now - life.born))}`;
        return `
            <div style="font-family: 'Share Tech Mono', monospace;">
                <div style="display:flex; justify-content:space-between; align-items:baseline; gap:12px;">
                    <span style="font-size:16px; letter-spacing:1.6px; color:#e6e8ea; line-height:20px;">KERNEL DNA</span>
                    <span style="font-size:11px; letter-spacing:1.4px; color:#58b6d8;"><span style="display:inline-block;width:5px;height:5px;border-radius:50%;background:#58b6d8;margin-right:6px;vertical-align:1px;"></span>LIVE</span>
                </div>
                <div style="height:1px; background:rgba(160,170,190,.22); margin:8px 0;"></div>
                <div class="dna-phone-who"><span class="dna-phone-who-text">${who}</span></div>
            </div>
        `;
    }

    // The phone strand opens on one process. The line under the title opens the list;
    // a row switches the strand. There is no whole-kernel view on a phone, so the list
    // has no way back to one.
    _addPhonePicker() {
        if (this.container.querySelector('.dna-phone-pick')) return;
        const pick = document.createElement('div');
        pick.className = 'dna-phone-pick';
        // [hidden] loses to an inline display, so the picker is shown by display alone
        pick.style.cssText = `
            position: absolute;
            inset: 0;
            z-index: 5000;
            background: rgb(14, 17, 20);
            display: none;
            flex-direction: column;
            padding: calc(12px + env(safe-area-inset-top)) 14px calc(12px + env(safe-area-inset-bottom));
            font-family: 'Share Tech Mono', monospace;
        `;
        const head = document.createElement('div');
        head.style.cssText = 'display:flex; justify-content:space-between; align-items:baseline; margin-bottom:10px;';
        const title = document.createElement('span');
        title.textContent = 'SELECT PROCESS';
        title.style.cssText = 'font-size:13px; letter-spacing:1.2px; color:#e6e8ea;';
        const close = document.createElement('button');
        close.type = 'button';
        close.textContent = 'CLOSE';
        close.style.cssText = `
            background: none; border: 0; padding: 0; color: #58b6d8;
            font-family: 'Share Tech Mono', monospace; font-size: 11px; letter-spacing: 1.2px;
        `;
        close.onclick = () => { pick.style.display = 'none'; };
        head.append(title, close);
        const search = document.createElement('input');
        search.type = 'search';
        search.placeholder = 'name or pid';
        search.autocomplete = 'off';
        search.style.cssText = `
            width: 100%; box-sizing: border-box; margin-bottom: 8px;
            background: rgba(5, 8, 12, 0.8); border: 1px solid rgba(160, 170, 190, 0.25);
            border-radius: 3px; color: #c8ccd4; padding: 8px;
            font-family: 'Share Tech Mono', monospace; font-size: 16px;
        `;
        const list = document.createElement('div');
        list.className = 'dna-phone-pick-list';
        list.style.cssText = 'flex: 1; overflow-y: auto; -webkit-overflow-scrolling: touch;';
        pick.append(head, search, list);
        this.container.appendChild(pick);
        this._phonePick = { pick, search, list, processes: [] };
        search.addEventListener('input', () => this._fillPhonePicker(search.value));
    }

    async _openPhonePicker() {
        const state = this._phonePick;
        if (!state) return;
        state.pick.style.display = 'flex';
        state.search.value = '';
        state.list.textContent = '';
        let data = null;
        try {
            const r = await fetch('/api/processes-detailed');
            data = r.ok ? await r.json() : null;
        } catch (e) {
            data = null;
        }
        const processes = ((data && data.processes) || []).filter(p => p.cmdline || p.memory_mb > 0);
        processes.forEach(p => { p.label = this._processLabel(p); });
        processes.sort((a, b) => (b.cpu_percent - a.cpu_percent) || (b.memory_mb - a.memory_mb) || (a.pid - b.pid));
        state.processes = processes;
        this._fillPhonePicker('');
    }

    _fillPhonePicker(term) {
        const state = this._phonePick;
        if (!state) return;
        const q = String(term || '').trim().toLowerCase();
        state.list.textContent = '';
        const rows = state.processes.filter(p => !q || p.label.toLowerCase().includes(q) || String(p.pid).includes(q)).slice(0, 100);
        rows.forEach(proc => {
            const row = document.createElement('button');
            row.type = 'button';
            row.className = 'dna-phone-pick-row' + (this.selectedPid === proc.pid ? ' selected' : '');
            const name = document.createElement('span');
            name.textContent = proc.label;
            const pid = document.createElement('span');
            pid.textContent = proc.pid;
            row.append(name, pid);
            row.onclick = async () => {
                if (this.selectedPid === proc.pid && !this.selectedLife) {
                    state.pick.style.display = 'none';
                    return;
                }
                this.selectedPid = proc.pid;
                this.selectedLife = null;
                this.timelineMode = true;
                this.timeStart = null;
                this.currentTimelineHeight = 0;
                state.pick.style.display = 'none';
                await this.renderTimeline();
            };
            state.list.appendChild(row);
        });
    }

    mapEventToSubsystem(eventType) {
        const subsystemMap = {
            'syscall': 'sched',
            'context switch': 'sched',
            'interrupt': 'kernel',
            'scheduler tick': 'sched',
            'i/o': 'fs',
            'network packet': 'net',
            'lock/unlock': 'kernel',
            'exec': 'sched',
            'fork': 'sched',
            'mmap': 'mm',
            'read': 'fs',
            'write': 'fs',
            'connect': 'net',
            'accept': 'net',
            'exit': 'sched'
        };
        return subsystemMap[eventType] || 'kernel';
    }

    getTimelineNucleotideForEvent(eventType) {
        const eventToNucleotide = {
            'syscall': { code: 'A', type: 'syscall' },
            'context switch': { code: 'C', type: 'context_switch' },
            'interrupt': { code: 'T', type: 'interrupt' },
            'scheduler tick': { code: 'C', type: 'context_switch' },
            'i/o': { code: 'G', type: 'lock' },
            'network packet': { code: 'T', type: 'interrupt' },
            'lock/unlock': { code: 'G', type: 'lock' },
            // Backward compatibility with older timeline event naming.
            'exec': { code: 'A', type: 'syscall' },
            'fork': { code: 'A', type: 'syscall' },
            'mmap': { code: 'A', type: 'syscall' },
            'read': { code: 'A', type: 'syscall' },
            'write': { code: 'A', type: 'syscall' },
            'connect': { code: 'A', type: 'syscall' },
            'accept': { code: 'A', type: 'syscall' },
            'exit': { code: 'C', type: 'context_switch' }
        };
        return eventToNucleotide[eventType] || { code: 'A', type: 'syscall' };
    }

    buildEventTooltipHtml(userData) {
        const subsystem = userData?.subsystem || 'kernel';
        const eventType = userData?.event?.type || userData?.type || 'event';
        const processLabel = userData?.process_name
            ? `${userData.process_name}${userData.pid ? ` (PID: ${userData.pid})` : ''}`
            : '';
        return `
            <div style="font-weight: bold; color: #E6C15A; margin-bottom: 4px;">
                ${String(eventType).toUpperCase()}
            </div>
            <div style="margin-bottom: 2px; color: #D0D3D6;">${userData?.event?.name || userData?.name || 'Event'}</div>
            ${processLabel ? `<div style="color: #8A8F95; font-size: 10px;">Process: ${processLabel}</div>` : ''}
            <div style="color: #6B7076; font-size: 10px;">Subsystem: ${subsystem}</div>
            <div style="color: #8A8F95; font-size: 10px; margin-top: 4px;">
                Time: ${userData?.timestamp ? new Date(userData.timestamp).toLocaleTimeString() : 'n/a'}
            </div>
        `;
    }

    ensurePinnedLabelLayer() {
        if (this.pinnedLabelLayer && this.pinnedLabelLayer.parentNode) return this.pinnedLabelLayer;
        const layer = document.createElement('div');
        layer.className = 'dna-pinned-label-layer';
        layer.style.cssText = `
            position: absolute;
            inset: 0;
            pointer-events: none;
            z-index: 1001;
        `;
        this.container.appendChild(layer);
        this.pinnedLabelLayer = layer;
        return layer;
    }

    clearPinnedTimelineLabels() {
        this.pinnedTimelineLabels.forEach((item) => {
            if (item.node && item.node.parentNode) {
                item.node.parentNode.removeChild(item.node);
            }
        });
        this.pinnedTimelineLabels = [];
    }

    updatePinnedTimelineLabels() {
        if (!this.isActive || !this.camera || !this.renderer || !this.pinnedTimelineLabels.length) return;
        const rect = this.renderer.domElement.getBoundingClientRect();
        // panels come and go on their own, so the room is looked at again each second
        const now = performance.now();
        const look = now - (this._labelRoomAt || 0) > 1000;
        if (look) this._labelRoomAt = now;
        let panels = null;
        this.pinnedTimelineLabels.forEach((entry) => {
            const obj = entry.object;
            const node = entry.node;
            if (!obj || !node) return;
            const worldPos = new THREE.Vector3();
            obj.getWorldPosition(worldPos);
            const screenPos = worldPos.clone().project(this.camera);
            if (screenPos.z < -1 || screenPos.z > 1) {
                node.style.display = 'none';
                return;
            }
            node.style.display = '';
            const x = Math.round((screenPos.x * 0.5 + 0.5) * rect.width);
            const y = Math.round((-screenPos.y * 0.5 + 0.5) * rect.height);
            // a life's labels stand beside their anchor, centred on it
            const place = entry.align
                ? `translate(${x}px, ${y}px) translate(${entry.align === 'end' ? '-100%' : '0'}, -50%)`
                : `translate(${x + 12}px, ${y - 10}px)`;
            const moved = entry.place !== place;
            if (moved) {
                node.style.transform = place;
                entry.place = place;
            }
            if (entry.align === 'start' && (moved || look || this.phone)) {
                panels = panels || [...this.container.querySelectorAll(this._LIFE_LABEL_PANELS)]
                    .map(n => n.getBoundingClientRect()).filter(r => r.width && r.height);
                const room = this._labelRoom(panels, rect.left + x, rect.top + y);
                if (entry.room !== room) {
                    node.style.maxWidth = room;
                    entry.room = room;
                }
                if (this.phone) {
                    const span = node.firstElementChild;
                    const tail = node.childNodes[1] ? node.childNodes[1].textContent : '';
                    const fitted = this._phoneFit(node.dataset.full || (span && span.textContent) || '', tail, parseFloat(room));
                    if (span && span.textContent !== fitted) span.textContent = fitted;
                }
            }
        });
    }

    renderTimelineBranches(branches) {
        if (!Array.isArray(branches) || branches.length === 0) {
            return;
        }
        this.timelineBranchMode = true;
        this.helixLeft = null;
        this.helixRight = null;

        const group = new THREE.Group();
        const branchCount = branches.length;
        const xStart = -7;
        const xEnd = 7;
        const yTop = 4;
        const yBottom = -4;
        const yStep = branchCount > 1 ? (yTop - yBottom) / (branchCount - 1) : 0;

        branches.forEach((branch, idx) => {
            const y = yTop - (idx * yStep);
            const start = new THREE.Vector3(xStart, y, 0);
            const end = new THREE.Vector3(xEnd, y, 0);
            const lineGeom = new THREE.BufferGeometry().setFromPoints([start, end]);
            const lineMat = new THREE.LineBasicMaterial({
                color: this.colors.lineSecondary,
                transparent: true,
                opacity: 0.5
            });
            const branchLine = new THREE.Line(lineGeom, lineMat);
            group.add(branchLine);

            const events = Array.isArray(branch.timeline) ? branch.timeline : [];
            const evCount = Math.max(events.length, 1);
            events.forEach((ev, evIdx) => {
                const rel = Number(ev.relative_s);
                let t = Number.isFinite(rel)
                    ? (rel / Math.max(1, Number(this.timelineWindowS)))
                    : (evCount === 1 ? 0.5 : (evIdx / (evCount - 1)));
                t = Math.max(0, Math.min(1, t));
                const x = xStart + (xEnd - xStart) * t;
                const z = ((evIdx % 2 === 0) ? 1 : -1) * 0.12; // tiny depth jitter for readability
                const nuc = this.getTimelineNucleotideForEvent(ev.type);
                const point = this.createNucleotide(
                    {
                        ...nuc,
                        name: ev.name || ev.type || 'event',
                        count: ev.count || ev.bytes || 0,
                        subsystem: this.mapEventToSubsystem(ev.type || '')
                    },
                    new THREE.Vector3(x, y, z),
                    true
                );
                if (!point) return;
                point.userData.event = ev;
                point.userData.timestamp = ev.timestamp;
                point.userData.pid = branch.pid;
                point.userData.process_name = branch.name;
                this.nucleotides.push(point);
                group.add(point);
            });
        });

        this.scene.add(group);
    }

    _branchInfoHtml(data) {
        const branchCount = Number(data?.meta?.branch_count || (this.timelineBranches || []).length || 0);
        const totalEvents = (this.timelineBranches || []).reduce((acc, row) => acc + Number(row?.event_count || 0), 0);
        return `
            <div style="color: #c8ccd4; font-family: 'Share Tech Mono', monospace; font-size: 11px;">
                <div style="margin-bottom: 5px; color: #58b6d8;">Branches: ${branchCount}</div>
                <div style="margin-bottom: 5px;">Events: ${totalEvents}</div>
                <div style="margin-bottom: 5px;">Window: ${this.timelineWindowS}s</div>
                <div style="margin-top: 10px; font-size: 10px; color: #888;">
                    <div>1 branch = process timeline</div>
                    <div>X axis = relative time within window</div>
                    <div>click process on right to focus helix view</div>
                </div>
            </div>
        `;
    }

    async addTimelineBranchLabels(data) {
        const gen = this.renderGen;
        const oldLabels = this.container.querySelectorAll('.dna-title, .dna-timeline-subtitle, .dna-legend, .dna-dev-label, .dna-timeline-info, .dna-life-trace, .dna-process-selector, .dna-window-selector');
        oldLabels.forEach(label => label.remove());
        if (this.seqPanel) this.seqPanel.style.display = 'none';
        this._syncKaryotype();
        this._syncLineage();

        const titleDiv = document.createElement('div');
        titleDiv.className = 'dna-title';
        titleDiv.textContent = 'KERNEL DNA';
        titleDiv.style.cssText = `
            position: absolute;
            top: 20px;
            left: 50%;
            transform: translateX(-50%);
            color: #c8ccd4;
            font-family: 'Share Tech Mono', monospace;
            font-size: 24px;
            z-index: 1001;
        `;
        this.container.appendChild(titleDiv);

        const sub = document.createElement('div');
        sub.className = 'dna-timeline-subtitle';
        sub.textContent = 'process branches timeline';
        sub.style.cssText = `
            position: absolute;
            top: 72px;
            left: 50%;
            transform: translateX(-50%);
            color: rgba(88, 182, 216, 0.85);
            font-family: 'Share Tech Mono', monospace;
            font-size: 11px;
            letter-spacing: 0.4px;
            z-index: 1001;
        `;
        this.container.appendChild(sub);
        const devLabel = this.appendInDevelopmentLabel(52);

        const infoDiv = document.createElement('div');
        infoDiv.className = 'dna-timeline-info';
        infoDiv.dataset.mode = 'branches';
        window.setSafeHtml(infoDiv, this._branchInfoHtml(data));
        infoDiv.style.cssText = `
            position: absolute;
            top: 20px;
            left: 20px;
            z-index: 1001;
        `;
        this.container.appendChild(infoDiv);

        const legendDiv = document.createElement('div');
        legendDiv.className = 'dna-legend';
        window.setSafeHtml(legendDiv, `
            <div style="color: #c8ccd4; font-family: 'Share Tech Mono', monospace; font-size: 11px; margin-top: 160px; opacity: 0.8;">
                <div style="margin-bottom: 5px;">A = syscall</div>
                <div style="margin-bottom: 5px;">C = context switch / scheduler tick</div>
                <div style="margin-bottom: 5px;">T = interrupt / network packet</div>
                <div style="margin-bottom: 5px;">G = I/O / lock-unlock</div>
            </div>
        `);
        legendDiv.style.cssText = `
            position: absolute;
            top: 20px;
            left: 20px;
            z-index: 1001;
        `;
        this.container.appendChild(legendDiv);

        this.addTimelineWindowSelector([sub, infoDiv]);
        await this.addProcessSelector();
        if (gen !== this.renderGen) return;
        const selectorEl = this.container.querySelector('.dna-process-selector');
        const windowEl = this.container.querySelector('.dna-window-selector');
        this._applyStaggeredReveal([titleDiv, sub, devLabel, infoDiv, legendDiv, windowEl, selectorEl]);
    }

    addTimelineWindowSelector(anchorNodes = []) {
        const existing = this.container.querySelectorAll('.dna-window-selector');
        existing.forEach((node) => node.remove());

        const containerRect = this.container ? this.container.getBoundingClientRect() : { top: 0 };
        let topPx = 124;
        anchorNodes.forEach((node) => {
            if (!node || typeof node.getBoundingClientRect !== 'function') return;
            const rect = node.getBoundingClientRect();
            if (!rect || !Number.isFinite(rect.bottom)) return;
            const candidate = Math.round(rect.bottom - containerRect.top + 10);
            topPx = Math.max(topPx, candidate);
        });

        const panel = document.createElement('div');
        panel.className = 'dna-window-selector';
        panel.style.cssText = `
            position: absolute;
            top: ${topPx}px;
            left: 20px;
            display: flex;
            align-items: center;
            gap: 6px;
            z-index: 1001;
            font-family: 'Share Tech Mono', monospace;
        `;

        const label = document.createElement('span');
        label.textContent = 'window';
        label.style.cssText = `
            color: #9aa2aa;
            font-size: 10px;
            letter-spacing: 0.3px;
            margin-right: 4px;
        `;
        panel.appendChild(label);

        this.timelineWindowOptions.forEach((sec) => {
            const active = Number(sec) === Number(this.timelineWindowS);
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.textContent = `${sec}s`;
            btn.style.cssText = `
                padding: 3px 8px;
                background: ${active ? 'rgba(37, 58, 92, 0.72)' : 'rgba(12, 18, 28, 0.88)'};
                border: 1px solid ${active ? 'rgba(120, 170, 245, 0.72)' : 'rgba(150, 164, 188, 0.35)'};
                color: ${active ? '#e1eeff' : '#bcc8db'};
                border-radius: 3px;
                font-family: 'Share Tech Mono', monospace;
                font-size: 10px;
                cursor: pointer;
            `;
            btn.onclick = async () => {
                if (Number(this.timelineWindowS) === Number(sec)) return;
                this.timelineWindowS = Number(sec);
                await this.renderTimeline();
            };
            panel.appendChild(btn);
        });

        this.container.appendChild(panel);
    }

    // An interpreter's name says little; its script says what runs. Only the script's base name,
    // the module after -m or the bare -c is shown. A value after an option looks like a script,
    // so a word counts as one only with a slash or a script's extension.
    _INTERPRETER = /^(python[\d.]*|node|nodejs|perl|ruby|php[\d.]*|java|bash|sh|dash|zsh|gjs|deno|bun)$/;
    _SCRIPT = /\/|\.(py|js|mjs|cjs|ts|pl|rb|php|sh|jar)$/;

    _processLabel(p) {
        const name = String(p.name || '');
        const argv = String(p.cmdline || '').split(/\s+/).filter(Boolean);
        const exe = (argv[0] || '').split('/').pop();
        if (!this._INTERPRETER.test(exe) && !this._INTERPRETER.test(name)) return name;
        let what = null;
        for (let i = 1; i < argv.length && !what; i++) {
            const a = argv[i];
            if ((a === '-m' && /^python/.test(exe)) || (a === '-jar' && exe === 'java')) what = (argv[i + 1] || '').split('/').pop();
            else if (a === '-c') what = '-c';
            else if (!a.startsWith('-')) {
                if (!this._SCRIPT.test(a)) break;
                what = a.split('/').pop();
            }
        }
        if (!what || what === name) return name;
        // a script run by its shebang is named after it, cut to 15 characters
        if (what.startsWith(name) && !this._INTERPRETER.test(name)) return what;
        return `${name} · ${what}`;
    }

    // SELECT PROCESS as a table: a line a process, numbers right-aligned under their column names;
    // a PID can have seven digits (pid_max 4194304)
    _ensureProcStyles() {
        if (document.getElementById('kernel-dna-proc-styles')) return;
        const style = document.createElement('style');
        style.id = 'kernel-dna-proc-styles';
        style.textContent = `
            .dna-proc-row {
                display: grid; grid-template-columns: minmax(0, 1fr) 7ch 5ch 5ch; column-gap: 8px;
                align-items: center; padding: 3px 6px; font-size: 11px; line-height: 14px;
                font-family: 'Share Tech Mono', monospace;
            }
            .dna-proc-row > span + span { text-align: right; }
            /* the grid's ch are the row's 11px: the column names shrink their text, not their columns */
            .dna-proc-head {
                position: sticky; top: 0; z-index: 1; background: rgb(12, 18, 28); color: #6B7076;
                padding-bottom: 4px; border-bottom: 1px solid rgba(160, 170, 190, 0.2);
            }
            .dna-proc-head > span { font-size: 9px; letter-spacing: 0.8px; }
            .dna-proc-item { cursor: pointer; color: #9aa3ad; border-bottom: 1px solid rgba(160, 170, 190, 0.07); }
            .dna-proc-item:hover { background: rgba(160, 170, 190, 0.08); }
            .dna-proc-item.selected {
                color: #c8ccd4; background: rgba(88, 182, 216, 0.14); box-shadow: inset 2px 0 0 #58b6d8;
            }
            .dna-proc-name { color: #58b6d8; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
            /* ended lives follow the running processes in the same columns */
            .dna-proc-ended-head { position: static; margin-top: 10px; }
            .dna-proc-ended .dna-proc-name { color: #8A8F95; }
            .dna-proc-folded { padding: 6px 6px 2px; font-size: 10px; color: #6B7076; font-family: 'Share Tech Mono', monospace; }
            .dna-life-label {
                position: absolute; left: 0; top: 0; white-space: nowrap; pointer-events: none;
                font-family: 'Share Tech Mono', monospace; font-size: 10px; letter-spacing: 0.3px;
                transform: translate(-9999px, -9999px); display: flex;
            }
            .dna-life-label > span { overflow: hidden; text-overflow: ellipsis; min-width: 0; }
            .dna-phone-pick-row {
                display: flex; justify-content: space-between; gap: 12px; width: 100%;
                background: none; border: 0; border-bottom: 1px solid rgba(160, 170, 190, 0.08);
                padding: 10px 2px; color: #c8ccd4; text-align: left;
                font-family: 'Share Tech Mono', monospace; font-size: 13px;
            }
            .dna-phone-pick-row span:first-child { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #58b6d8; }
            .dna-phone-pick-row span:last-child { color: #8A8F95; }
            .dna-phone-pick-row.selected { background: rgba(88, 182, 216, 0.14); }
            .dna-phone-who {
                display: flex; align-items: center; gap: 8px; box-sizing: border-box;
                margin-top: 0; padding: 8px 10px;
                border: 1px solid rgba(88, 182, 216, 0.45); border-radius: 3px;
                background: rgba(5, 8, 12, 0.8); color: #8A8F95;
                font-size: 11px; line-height: 15px; cursor: pointer; pointer-events: auto;
            }
            .dna-phone-who-text { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
            .dna-phone-who::after {
                content: ''; flex: none; width: 0; height: 0;
                border-left: 4px solid transparent; border-right: 4px solid transparent;
                border-top: 5px solid #58b6d8;
            }
            .dna-phone-who:active { background: rgba(88, 182, 216, 0.14); }
            .dna-process-list::-webkit-scrollbar { width: 5px; }
            .dna-process-list::-webkit-scrollbar-thumb { background: rgba(160, 170, 190, 0.3); border-radius: 3px; }
        `;
        document.head.appendChild(style);
    }

    // The timeline of a process of this name, of those with threads (a server's workers, not
    // its master) the lowest pid; with none running, the whole kernel, or on a phone, which has
    // no whole kernel, any process picked the same way. Every visitor opens on the same one: a
    // process followed for many takes one of the sensor's four slots, not one each, and a
    // worker's thread count changes as it serves.
    async _openProcess(name) {
        let data = null;
        try {
            const r = await fetch('/api/processes-detailed');
            data = r.ok ? await r.json() : null;
        } catch (e) {
            data = null;
        }
        const live = ((data && data.processes) || []).filter(p => p.cmdline || p.memory_mb > 0);
        const named = live.filter(p => this._processLabel(p) === name);
        const proc = (named.length || !this.phone ? named : live)
            .sort((a, b) => ((b.num_threads > 1) - (a.num_threads > 1)) || (a.pid - b.pid))[0];
        if (!proc || !this.isActive || this.timelineMode) return;
        this.timelineMode = true;
        this.selectedPid = proc.pid;
        this.selectedLife = null;
        this.timeStart = null;
        this.currentTimelineHeight = 0;
    }

    async addProcessSelector() {
        const gen = this.renderGen;
        // Create process selector panel
        const selectorDiv = document.createElement('div');
        selectorDiv.className = 'dna-process-selector';
        selectorDiv.style.cssText = `
            position: absolute;
            top: 76px;
            right: 20px;
            width: 262px;
            max-height: 500px;
            background: rgba(12, 18, 28, 0.95);
            border: 1px solid rgba(160, 170, 190, 0.35);
            border-radius: 4px;
            padding: 15px;
            z-index: 1001;
            overflow-y: auto;
            font-family: 'Share Tech Mono', monospace;
        `;

        // Add header + optional clear (back to full kernel DNA view)
        const header = document.createElement('div');
        header.style.cssText = `
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 10px;
            color: #c8ccd4;
            font-size: 12px;
            font-weight: bold;
            margin-bottom: 10px;
            padding-bottom: 8px;
            border-bottom: 1px solid rgba(160, 170, 190, 0.2);
        `;
        const headerTitle = document.createElement('span');
        headerTitle.className = 'dna-proc-title';
        headerTitle.textContent = 'SELECT PROCESS';
        header.appendChild(headerTitle);
        if (this.selectedPid || this.selectedLife) {
            const clearBtn = document.createElement('button');
            clearBtn.type = 'button';
            clearBtn.textContent = 'Show all kernel';
            clearBtn.style.cssText = `
                background: rgba(5, 8, 12, 0.8);
                border: 1px solid rgba(88, 182, 216, 0.45);
                color: #58b6d8;
                font-family: 'Share Tech Mono', monospace;
                font-size: 10px;
                padding: 4px 8px;
                border-radius: 3px;
                cursor: pointer;
            `;
            clearBtn.onclick = async () => {
                this.timelineMode = false;
                this.selectedPid = null;
                this.selectedLife = null;
                this.timeStart = null;
                this.currentTimelineHeight = 0;
                await this.render();
            };
            header.appendChild(clearBtn);
        }
        selectorDiv.appendChild(header);

        // Add search input
        const searchInput = document.createElement('input');
        searchInput.type = 'text';
        searchInput.placeholder = 'Search process or ended life...';
        searchInput.style.cssText = `
            box-sizing: border-box;
            width: 100%;
            padding: 6px 8px;
            margin-bottom: 10px;
            background: rgba(5, 8, 12, 0.8);
            border: 1px solid rgba(160, 170, 190, 0.25);
            border-radius: 3px;
            color: #c8ccd4;
            font-family: 'Share Tech Mono', monospace;
            font-size: 11px;
        `;
        selectorDiv.appendChild(searchInput);

        // The column names head the list and stay while it scrolls. They sit inside it, so a
        // scrollbar narrows them with the rows.
        this._ensureProcStyles();
        const columns = document.createElement('header');
        columns.className = 'dna-proc-row dna-proc-head';
        ['PROCESS', 'PID', 'CPU%', 'MB'].forEach(text => {
            const cell = document.createElement('span');
            cell.textContent = text;
            columns.appendChild(cell);
        });

        // Add process list container
        const processList = document.createElement('div');
        processList.className = 'dna-process-list';
        processList.style.cssText = `
            max-height: 400px;
            overflow-y: auto;
        `;
        selectorDiv.appendChild(processList);

        // Load and display processes, and the lives ended within the journal's keep
        try {
            const endedRead = fetch('/api/process-lives?limit=100', { cache: 'no-store' })
                .then(r => (r.ok ? r.json() : null)).catch(() => null);
            const response = await fetch('/api/processes-detailed');
            const data = await response.json();
            const ended = await endedRead;
            const lives = (ended && Array.isArray(ended.lives)) ? ended.lives : [];
            const keepH = (ended && ended.journal && ended.journal.keep_h) || 48;
            const total = (ended && ended.total) || lives.length;
            const now = (ended && ended.now) || Date.now() / 1000;
            const folded = Object.values((ended && ended.folded) || {})
                .reduce((sum, counts) => sum + Object.values(counts).reduce((a, b) => a + b, 0), 0);
            // a kernel thread has no command line and no memory of its own
            const processes = (data.processes || []).filter(p => p.cmdline || p.memory_mb > 0);
            processes.sort((a, b) => (b.cpu_percent - a.cpu_percent) || (b.memory_mb - a.memory_mb) || (a.pid - b.pid));
            processes.forEach(p => { p.label = this._processLabel(p); });

            // Filter function
            const filterProcesses = (searchTerm) => {
                processList.innerHTML = '';
                processList.appendChild(columns);
                const filtered = processes.filter(p => 
                    p.label.toLowerCase().includes(searchTerm.toLowerCase()) ||
                    p.pid.toString().includes(searchTerm)
                );

                filtered.slice(0, 100).forEach(proc => { // Limit to 100 for performance
                    const procItem = document.createElement('div');
                    procItem.className = 'dna-proc-row dna-proc-item' + (this.selectedPid === proc.pid && !this.selectedLife ? ' selected' : '');
                    procItem.title = proc.label;
                    const cpu = Number(proc.cpu_percent) || 0;
                    [proc.label, proc.pid, cpu >= 10 ? Math.round(cpu) : +cpu.toFixed(1), Math.round(Number(proc.memory_mb) || 0)]
                        .forEach((value, i) => {
                            const cell = document.createElement('span');
                            if (!i) cell.className = 'dna-proc-name';
                            cell.textContent = value;
                            procItem.appendChild(cell);
                        });
                    procItem.onclick = async () => {
                        this.selectedPid = proc.pid;
                        this.selectedLife = null;
                        this.timelineMode = true;
                        this.timeStart = null;
                        this.currentTimelineHeight = 0;
                        await this.renderTimeline();
                    };

                    processList.appendChild(procItem);
                });

                const term = searchTerm.trim().toLowerCase();
                clearTimeout(endedTimer);
                endedAsk++;
                if (!term) {
                    showEnded(lives, term);
                    return;
                }
                // the newest at once, then the journal's whole keep from the server
                showEnded(lives.filter(l => endedMatch(l, term)), term);
                const ask = endedAsk;
                endedTimer = setTimeout(async () => {
                    let found = null;
                    try {
                        const r = await fetch(`/api/process-lives?limit=100&q=${encodeURIComponent(term)}`, { cache: 'no-store' });
                        found = r.ok ? await r.json() : null;
                    } catch (e) {
                        found = null;
                    }
                    if (ask === endedAsk && found && Array.isArray(found.lives)) showEnded(found.lives, term);
                }, 250);
            };

            let endedAsk = 0;
            let endedTimer = null;
            const endedMatch = (l, term) => String(l.name || '').toLowerCase().includes(term)
                || String(l.pid).includes(term) || String(l.unit || '').toLowerCase().includes(term);
            const showEnded = (list, term) => {
                processList.querySelectorAll('.dna-proc-ended-head, .dna-proc-ended, .dna-proc-folded').forEach(n => n.remove());
                const notes = [];
                if (!term && total > list.length) notes.push(`${total - list.length} older · search finds them`);
                if (!term && folded) notes.push(`+ ${folded} lives of kernel-ai's own apparatus, folded`);
                if (!list.length && !notes.length) return;
                const head = document.createElement('header');
                head.className = 'dna-proc-row dna-proc-head dna-proc-ended-head';
                [`ENDED · ${keepH} H`, 'PID', 'END', 'AGO'].forEach(text => {
                    const cell = document.createElement('span');
                    cell.textContent = text;
                    head.appendChild(cell);
                });
                processList.appendChild(head);
                list.slice(0, 100).forEach(life => {
                    const row = document.createElement('div');
                    row.className = 'dna-proc-row dna-proc-item dna-proc-ended' + (this.selectedLife === life.key ? ' selected' : '');
                    row.title = `${life.name} · ${life.unit ? this._seqUnitLabel(life.unit, true) : 'no unit'} · ${this._lifeEndText(life.end)} · ${life.marks} marks`;
                    [life.name, life.pid, this._lifeEndShort(life.end), this._lifeAgo(now - (life.ended || now))].forEach((value, i) => {
                        const cell = document.createElement('span');
                        if (!i) cell.className = 'dna-proc-name';
                        cell.textContent = value;
                        row.appendChild(cell);
                    });
                    row.onclick = async () => {
                        this.selectedLife = life.key;
                        this.selectedPid = null;
                        this.timelineMode = true;
                        this.timeStart = null;
                        this.currentTimelineHeight = 0;
                        await this.renderTimeline();
                    };
                    processList.appendChild(row);
                });
                notes.forEach(text => {
                    const note = document.createElement('div');
                    note.className = 'dna-proc-folded';
                    note.textContent = text;
                    processList.appendChild(note);
                });
            };

            // Initial render
            filterProcesses('');

            // Search functionality
            searchInput.addEventListener('input', (e) => {
                filterProcesses(e.target.value);
            });

        } catch (error) {
            console.error('❌ Error loading processes:', error);
            window.setSafeHtml(processList, `
                <div style="color: #888; font-size: 11px; padding: 10px; text-align: center;">
                    Error loading processes
                </div>
            `);
        }

        // a render begun while the list loaded has cleared the panels and brings its own
        if (gen !== this.renderGen) return;
        this.container.appendChild(selectorDiv);
    }

    activateTimelineMode(pid = null) {
        debugLog('🧬 Activating Kernel DNA Timeline Mode', pid ? `for PID: ${pid}` : '(no PID)');
        this.timelineMode = true;
        this.selectedPid = pid;
        this.selectedLife = null;
        this.timeStart = null; // Reset start time
        this.currentTimelineHeight = 0;
        
        if (!this.isActive) {
            this.activate();
        } else {
            this.renderTimeline();
        }
    }

    async addLabels(data) {
        const gen = this.renderGen;
        // Remove old labels first
        const oldLabels = this.container.querySelectorAll('.dna-title, .dna-legend, .dna-dev-label, .dna-process-selector, .dna-window-selector');
        oldLabels.forEach(label => label.remove());
        
        // Add title
        const titleDiv = document.createElement('div');
        titleDiv.className = 'dna-title';
        titleDiv.textContent = 'KERNEL DNA';
        titleDiv.style.cssText = `
            position: absolute;
            top: 20px;
            left: 50%;
            transform: translateX(-50%);
            color: #c8ccd4;
            font-family: 'Share Tech Mono', monospace;
            font-size: 24px;
            z-index: 1001;
        `;
        this.container.appendChild(titleDiv);
        const devLabel = this.appendInDevelopmentLabel(52);
        
        // Legend: a panel like the others, level with SELECT PROCESS
        const legendDiv = document.createElement('div');
        legendDiv.className = 'dna-legend';
        const severities = [[2, 'low–medium'], [3, 'high'], [4, 'critical']]
            .map(([rank, name]) => `<span style="color: ${this._accentForRank(rank).hex};">● ${name}</span>`).join(' · ');
        window.setSafeHtml(legendDiv, `
            <div style="font-size: 10px; letter-spacing: 1.2px; opacity: 0.9; margin-bottom: 8px;">LEGEND</div>
            <div style="font-size: 11px; opacity: 0.8;">
                <div style="margin-bottom: 5px;">strands · ring 3 (user) and ring 0 (kernel)</div>
                <div class="dna-legend-rung" style="margin-bottom: 5px;">rung · the rarest syscall of each ¼ s</div>
                <div class="dna-legend-codon" style="margin-bottom: 5px; display: none;">codon · three calls of one process; a wider gap: calls skipped, or a pause</div>
                <div class="dna-legend-repeat" style="margin: -3px 0 5px; display: none;">(CA)×n · tandem repeat · the process makes the same one to three calls n times running</div>
                ${Object.entries(this.seqFamilies).map(([letter, f]) =>
                    `<div style="margin-bottom: 2px; color: ${f.color};">─ ${letter} ${f.label}</div>`).join('')}
                <div style="margin-top: 10px; color: #E6C15A;">◇ mutation · a call new to its unit, or a process whose last 64 calls Stage 8 finds unlikely</div>
                <div style="margin-top: 2px;">amber: unexplained, and privileged (uid/gid, exec, another process, a namespace) or a step never seen here · <span style="color: #8A8F95;">grey: the rest · tag: what was going on, ≈ whose habit the step is</span></div>
                <div style="margin-top: 4px; color: #D0D3D6;">⊢ silenced · the kernel refused the call: EPERM, EACCES, ENOSYS</div>
                <div class="dna-legend-genes" style="margin-top: 2px; display: none;"></div>
                <div style="margin-top: 4px;">◯ orbit · SIEM attacks of one tactic</div>
                <div style="margin-top: 2px;">${severities}</div>
            </div>
        `);
        legendDiv.style.cssText = `
            position: absolute;
            top: 76px;
            left: 20px;
            width: ${this._COLUMN.width}px;
            box-sizing: border-box;
            padding: 11px 13px 10px;
            color: #c8ccd4;
            font-family: 'Share Tech Mono', monospace;
            background: rgba(12, 18, 28, 0.95);
            border: 1px solid rgba(160, 170, 190, 0.35);
            border-radius: 4px;
            z-index: 1001;
        `;
        this.container.appendChild(legendDiv);
        this._updateGenomeLegend();
        this._startGenesPolling();
        this._renderGenesLegend();

        const { driftEl, threatEl } = this._ensureColumn(legendDiv);
        const seqEl = this._ensureSequencer();
        seqEl.style.display = '';
        this._layoutLeftColumn();

        await this.addProcessSelector();
        if (gen !== this.renderGen) return;
        this._syncKaryotype();
        this._syncLineage();
        const selectorEl = this.container.querySelector('.dna-process-selector');
        this._applyStaggeredReveal([titleDiv, devLabel, legendDiv, driftEl, threatEl, seqEl, selectorEl]);
    }

    // ML MODEL and the threat feed stay up from one view to the next, and the left column is
    // laid out against them, so a page opened straight on a process makes them too
    _ensureColumn(legendDiv) {
        const driftEl = this._ensureDriftIndicator();
        const threatEl = this._ensureThreatFeed();
        if (this.columnObserver) this.columnObserver.disconnect();
        if (window.ResizeObserver) {
            this.columnObserver = new ResizeObserver(() => {
                this._layoutLeftColumn();
                this._layoutRightColumn();
            });
            [this.container, legendDiv, driftEl, this.karyoPanel, this.lineagePanel, this.fpPanel, this.profilePanel]
                .forEach(el => el && this.columnObserver.observe(el));
        }
        return { driftEl, threatEl };
    }

    // The left column on one grid: panels as wide as SELECT PROCESS (262 + padding
    // + border), a gutter between neighbours as wide as the one before SEQUENCER.
    // A life's TRACE keeps its header and three lines above the fingerprint.
    _COLUMN = { width: 294, gap: 20, minFeed: 120, minFeedUnderFp: 64, minTraceUnderFp: 100, minList: 96 };

    // The threat feed starts a gutter below the legend, whose height follows the
    // helix mode, and ends a gutter above ML MODEL, whose height follows its data,
    // or above the fingerprint that sits on ML MODEL while a process is followed.
    // Offsets, not rects: panels slide in with a transform.
    _layoutLeftColumn() {
        const c = this.container;
        const legend = c && c.querySelector('.dna-legend');
        const feed = c && c.querySelector('.dna-threat-feed');
        const drift = c && c.querySelector('.dna-drift-indicator');
        if (!legend || !feed || !drift) return;
        const trace = c.querySelector('.dna-life-trace');
        const panel = trace && !trace.hidden ? trace : feed;
        const top = legend.offsetTop + legend.offsetHeight + this._COLUMN.gap;
        const border = panel.offsetHeight - panel.clientHeight;
        let bottom = drift.offsetTop;
        let floor = this._COLUMN.minFeed;
        const fp = c.querySelector('.dna-fingerprint');
        if (fp && fp.style.display !== 'none') {
            // a short window drops the fingerprint's gel and note before the feed goes under
            // its header and one row; decided on the full height, so the two never alternate
            if (!fp.classList.contains('compact')) this.fpFullH = fp.offsetHeight;
            floor = panel === trace ? this._COLUMN.minTraceUnderFp : this._COLUMN.minFeedUnderFp;
            const full = drift.offsetTop - 2 * this._COLUMN.gap - this.fpFullH - top - border;
            fp.classList.toggle('compact', full < floor);
            bottom -= this._COLUMN.gap + fp.offsetHeight;
            fp.style.top = `${bottom}px`;
        }
        const room = bottom - this._COLUMN.gap - top - border;
        panel.style.top = `${top}px`;
        panel.style.maxHeight = `${Math.max(floor, room)}px`;
        if (panel === trace) this._followTrace(trace);
    }

    /**
     * Model-freshness indicator: shows whether the ML baseline is "fresh" or has
     * "drifted", current flag-rate vs the expected contamination, feature drift,
     * model artifact age, and a small flag-rate history sparkline. Reads from the
     * read-only /api/ml-drift endpoint that the drift monitor / retrain job feeds.
     */
    _ensureDriftStyles() {
        if (this._driftStylesInjected || typeof document === 'undefined') return;
        const style = document.createElement('style');
        style.id = 'kernel-dna-drift-styles';
        style.textContent = `
            .dna-drift-indicator {
                position: absolute;
                bottom: 26px;
                left: 20px;
                z-index: 1001;
                width: 262px;
                padding: 15px;
                font-family: 'Share Tech Mono', monospace;
                color: #c8ccd4;
                cursor: default;
                background: rgba(12, 18, 28, 0.95);
                border: 1px solid rgba(160, 170, 190, 0.35);
                border-radius: 4px;
                overflow: hidden;
            }
            /* unified with SELECT PROCESS: drop cut-corner ticks + scanline */
            .dna-drift-indicator::before,
            .dna-drift-indicator::after { content: none; }
            .dna-drift-scan { display: none; }
            .dna-drift-head { display:flex; align-items:center; gap:7px; margin-bottom:8px; }
            .dna-drift-led {
                width:7px; height:7px; border-radius:50%;
                background:#9aa3ad;
                animation: dna-drift-led 1.8s ease-in-out infinite;
            }
            @keyframes dna-drift-led { 0%,100%{opacity:0.45;} 50%{opacity:1;} }
            .dna-drift-title {
                font-size:10px; letter-spacing:1.2px; opacity:0.82; flex:1;
                text-shadow: 0 0 8px rgba(103,200,224,0.25);
            }
            .dna-drift-pill {
                font-size:8.5px; letter-spacing:0.6px; padding:2px 7px;
                border:1px solid rgba(120,128,138,0.5); color:#9aa3ad;
                clip-path: polygon(0 0, calc(100% - 5px) 0, 100% 5px, 100% 100%, 5px 100%, 0 calc(100% - 5px));
            }
            .dna-drift-spark { display:block; width:262px; height:30px; overflow:visible; }
            .dna-drift-axis { display:flex; justify-content:space-between; font-size:9px; opacity:0.5; margin:3px 0 8px; }
            .dna-drift-axis:empty { display:none; }
            .dna-drift-metrics { font-size:10px; line-height:1.6; opacity:0.9; }
            .dna-drift-metrics .k { opacity:0.5; }
        `;
        document.head.appendChild(style);
        this._driftStylesInjected = true;
    }

    _ensureDriftIndicator() {
        let panel = this.container.querySelector('.dna-drift-indicator');
        if (panel) return panel;
        this._ensureDriftStyles();

        panel = document.createElement('div');
        panel.className = 'dna-drift-indicator';
        window.setSafeHtml(panel, `
            <div class="dna-drift-scan"></div>
            <div class="dna-drift-head">
                <span class="dna-drift-led"></span>
                <span class="dna-drift-title">ML MODEL</span>
                <span class="dna-drift-pill">…</span>
            </div>
            <div class="dna-drift-axis"></div>
            <div class="dna-drift-metrics">
                <div>flags <span class="dna-drift-flag">–</span> <span class="k">/ exp <span class="dna-drift-exp">–</span></span></div>
                <div>feat drift <span class="dna-drift-feat">–</span></div>
                <div class="k">model <span class="dna-drift-age">–</span></div>
            </div>
        `);
        // setSafeHtml drops <svg>, so the sparkline's <svg> is built as a node
        const spark = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        spark.setAttribute('class', 'dna-drift-spark');
        spark.setAttribute('width', '262');
        spark.setAttribute('height', '30');
        panel.insertBefore(spark, panel.querySelector('.dna-drift-axis'));
        this.container.appendChild(panel);
        this._startDriftPolling();
        return panel;
    }

    _startDriftPolling() {
        if (this.driftInterval) return;
        const poll = async () => {
            if (!this.isActive) return;
            try {
                const resp = await fetch('/api/ml-drift?history=40');
                const payload = await resp.json();
                this._renderDriftIndicator(payload);
            } catch (e) {
                this._renderDriftIndicator({ available: false });
            }
        };
        poll();
        this.driftInterval = setInterval(poll, 15000);
    }

    _fmtAge(sec) {
        if (sec == null || !isFinite(sec)) return 'n/a';
        if (sec < 90) return `${Math.round(sec)}s ago`;
        if (sec < 5400) return `${Math.round(sec / 60)}m ago`;
        if (sec < 172800) return `${Math.round(sec / 3600)}h ago`;
        return `${Math.round(sec / 86400)}d ago`;
    }

    // ---- Live threat feed HUD (Elastic SIEM) -------------------------------

    _ensureThreatStyles() {
        if (this._threatStylesInjected || typeof document === 'undefined') return;
        const style = document.createElement('style');
        style.id = 'kernel-dna-threat-styles';
        style.textContent = `
            .dna-threat-feed {
                position: absolute; top: 262px; left: 20px; z-index: 1001;
                width: 292px; max-height: 46vh; display: flex; flex-direction: column;
                font-family: 'Share Tech Mono', monospace; color: #c8ccd4;
                background: rgba(12, 18, 28, 0.95);
                border: 1px solid rgba(160, 170, 190, 0.35);
                border-radius: 4px; overflow: hidden;
            }
            /* unified with SELECT PROCESS: no cut-corner / tick brackets */
            .dna-threat-feed::before, .dna-threat-feed::after { content: none; }
            .dna-threat-head { display:flex; align-items:center; gap:7px; padding:11px 13px 8px; }
            .dna-threat-led {
                width:7px; height:7px; border-radius:50%; background:#9aa3ad;
                animation: dna-threat-led 1.5s ease-in-out infinite;
            }
            @keyframes dna-threat-led { 0%,100%{opacity:0.45;} 50%{opacity:1;} }
            .dna-threat-title { font-size:10px; letter-spacing:1.2px; opacity:0.9; flex:1; }
            .dna-threat-counts { font-size:9px; opacity:0.85; padding:0 13px 8px; letter-spacing:0.4px; }
            .dna-threat-counts b { color:#D0D3D6; }
            .dna-threat-list { overflow-y:auto; padding:0 8px 10px; }
            .dna-threat-list::-webkit-scrollbar { width:5px; }
            .dna-threat-list::-webkit-scrollbar-thumb { background:rgba(160,170,190,0.3); border-radius:3px; }
            /* --acc: the severity accent of the row's orbit (_accentForRank) */
            .dna-threat-row {
                display:flex; gap:7px; padding:6px 6px; margin:3px 0; cursor:pointer;
                border-left:2px solid transparent; align-items:flex-start;
                transition: background 0.15s, border-color 0.15s;
            }
            .dna-threat-row:hover, .dna-threat-row.active {
                background: rgba(160,170,190,0.08); border-left-color:var(--acc);
            }
            .dna-threat-dot { width:8px; height:8px; border-radius:50%; margin-top:3px; flex:0 0 auto;
                background:var(--acc); }
            .dna-threat-body { flex:1; min-width:0; }
            .dna-threat-rule { font-size:10.5px; line-height:1.25; color:#dbe0e6;
                white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
            .dna-threat-meta { font-size:9px; opacity:0.7; margin-top:2px;
                white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
            .dna-threat-held { color:var(--acc); }
            /* cells of fixed width: an hour sits at one x in every row, whatever the width of its badge */
            .dna-threat-heat { display:grid; grid-template-columns:repeat(25, 6px); gap:1px; height:6px; margin-top:5px; }
            .dna-threat-heat i { background:rgba(160,170,190,0.10); }
            .dna-threat-heat i.on { background:var(--acc); }
            .dna-threat-count {
                flex:0 0 auto; align-self:center; margin-left:4px; padding:0 5px;
                font-size:9px; line-height:15px; border-radius:8px; color:#0c121c;
                font-weight:700; background:var(--acc);
            }
            .dna-threat-caret { flex:0 0 auto; align-self:center; font-size:9px; opacity:0.55;
                transition: transform 0.15s; margin-left:2px; }
            .dna-threat-row.expanded .dna-threat-caret { transform: rotate(90deg); opacity:0.9; }
            .dna-threat-sub { display:none; margin:0 0 4px 17px;
                border-left:1px solid rgba(160,170,190,0.18); padding-left:8px; }
            .dna-threat-subrow {
                display:flex; gap:6px; padding:3px 4px;
                font-size:9px; cursor:pointer; border-radius:2px;
            }
            .dna-threat-subrow:hover { background: rgba(160,170,190,0.08); }
            .dna-threat-subrow .p { flex:1; min-width:0; color:#c3c9d2; white-space:nowrap; overflow:hidden;
                text-overflow:ellipsis; font-family:"Share Tech Mono", monospace; }
            .dna-threat-subrow .t { opacity:0.55; flex:0 0 auto; }
            .dna-threat-subrow.more .p::before { content:'▸ '; opacity:0.55; }
            .dna-threat-subrow.more.open .p::before { content:'▾ '; }
            .dna-threat-alerts { display:none; margin:0 0 3px 10px;
                border-left:1px solid rgba(160,170,190,0.12); padding-left:6px; }
            .dna-threat-empty { font-size:10px; opacity:0.6; padding:12px 14px; }
        `;
        document.head.appendChild(style);
        this._threatStylesInjected = true;
    }

    _ensureThreatFeed() {
        let panel = this.container.querySelector('.dna-threat-feed');
        if (panel) return panel;
        this._ensureThreatStyles();
        panel = document.createElement('div');
        panel.className = 'dna-threat-feed';
        window.setSafeHtml(panel, `
            <div class="dna-threat-head">
                <span class="dna-threat-led"></span>
                <span class="dna-threat-title">LIVE THREAT FEED</span>
            </div>
            <div class="dna-threat-counts">…</div>
            <div class="dna-threat-list"><div class="dna-threat-empty">connecting to SIEM…</div></div>
        `);
        this.container.appendChild(panel);
        this._startSiemPolling();
        return panel;
    }

    _startSiemPolling() {
        if (this.siemInterval) return;
        const poll = async () => {
            if (!this.isActive) return;
            const replay = this.replay;
            try {
                const until = replay ? `&until=${Math.floor(replay.at)}` : '';
                const resp = await fetch(`/api/siem-alerts?hours=24&limit=300${until}`);
                const payload = await resp.json();
                if (this.replay !== replay) return;
                this.siemAlerts = (payload && Array.isArray(payload.alerts)) ? payload.alerts : [];
                this.siemTimeline = (payload && payload.timeline) || null;
                this.siemAvailable = !!(payload && payload.available);
                this._renderThreatFeed(payload);
                this.renderSiemScars(payload);
            } catch (e) {
                if (this.replay === replay) this._renderThreatFeed({ available: false });
            }
        };
        this._pollSiem = poll;
        poll();
        this.siemInterval = setInterval(poll, 20000);
    }

    _relTime(iso) {
        if (!iso) return '';
        const then = Date.parse(iso);
        if (isNaN(then)) return '';
        const sec = Math.max(0, (this._nowMs() - then) / 1000);
        return this._fmtAge(sec);
    }

    _renderThreatFeed(payload) {
        const panel = this.container && this.container.querySelector('.dna-threat-feed');
        if (!panel) return;
        const counts = panel.querySelector('.dna-threat-counts');
        const list = panel.querySelector('.dna-threat-list');
        const led = panel.querySelector('.dna-threat-led');
        if (!list) return;

        if (!payload || payload.available === false) {
            if (led) led.style.background = '';
            if (counts) counts.textContent = 'SIEM offline';
            while (list.firstChild) list.removeChild(list.firstChild);
            const empty = document.createElement('div');
            empty.className = 'dna-threat-empty';
            empty.textContent = 'SIEM unreachable';
            list.appendChild(empty);
            return;
        }

        const bysev = payload.by_severity || {};
        if (counts) {
            const total = payload.total != null ? payload.total : (payload.count || 0);
            window.setSafeHtml(counts,
                `24h: <b>${total}</b> alerts · ${bysev.critical || 0} crit · ${bysev.high || 0} high · ${bysev.medium || 0} med`);
        }

        const alerts = Array.isArray(payload.alerts) ? payload.alerts : [];
        // the LED takes the accent of the worst alert in the window, as its orbit does
        if (led) led.style.background = alerts.length
            ? this._accentForRank(Math.max(...alerts.map(a => this._sevRank(a.severity)))).hex : '';
        while (list.firstChild) list.removeChild(list.firstChild);
        if (!alerts.length) {
            const empty = document.createElement('div');
            empty.className = 'dna-threat-empty';
            empty.textContent = 'no attacks in window';
            list.appendChild(empty);
            return;
        }

        // One row per orbit, the same groups in the same order, so a row and its ring share a
        // colour. A row opens to its source addresses, an address with more alerts to them.
        // The feed is rebuilt on every poll; what was open stays open.
        const open = this.feedOpen || (this.feedOpen = new Set());
        const time = a => Date.parse(a.time || 0) || 0;
        const tactics = this._groupAlertsByTactic(alerts)
            .sort((a, b) => b.maxRank - a.maxRank || b.count - a.count);

        tactics.forEach(t => {
            const key = t.tactic || 'unmapped';
            const items = t.alerts.slice().sort((x, y) => time(y) - time(x));
            const captured = items.find(a => a.fragment != null) || null;
            const ips = this._groupFeedByIp(items);

            const row = document.createElement('div');
            row.className = 'dna-threat-row';
            row.dataset.tactic = key;
            row.style.setProperty('--acc', this._accentForRank(t.maxRank).hex);

            const dot = document.createElement('div');
            dot.className = 'dna-threat-dot';

            const body = document.createElement('div');
            body.className = 'dna-threat-body';
            const title = document.createElement('div');
            title.className = 'dna-threat-rule';
            title.textContent = key.toUpperCase();
            const rules = [...new Set(items.map(a => a.rule || 'web attack'))];
            const what = document.createElement('div');
            what.className = 'dna-threat-meta';
            what.textContent = rules[0] + (rules.length > 1 ? ` +${rules.length - 1} more` : '');
            const meta = document.createElement('div');
            meta.className = 'dna-threat-meta';
            const rel = this._relTime(items[0].time);
            const held = captured ? `<span class="dna-threat-held">◉ ${captured.fragment}</span> · ` : '';
            window.setSafeHtml(meta,
                `${held}${t.topTechnique ? t.topTechnique + ' · ' : ''}${ips.length} IP${ips.length > 1 ? 's' : ''}${rel ? ' · ' + rel : ''}`);
            if (captured) {
                row.title = `${captured.fragment} calls of the attacked unit around the latest of these alerts · click: the helix holds them`;
            }
            body.append(title, what, meta, this._feedHeat(items));

            const badge = document.createElement('span');
            badge.className = 'dna-threat-count';
            badge.textContent = `×${t.count}`;
            const caret = document.createElement('span');
            caret.className = 'dna-threat-caret';
            caret.textContent = '▸';
            row.append(dot, body, badge, caret);
            list.appendChild(row);

            const sub = document.createElement('div');
            sub.className = 'dna-threat-sub';
            ips.forEach(g => {
                const ipKey = `${key}|${g.ip}`;
                const n = g.items.length;
                const ipRow = this._feedSubrow(g.ip, `${n > 1 ? '×' + n + ' · ' : ''}${this._relTime(g.items[0].time)}`,
                    g.maxRank, !!g.captured);
                sub.appendChild(ipRow);
                let more = null;
                if (n > 1) {
                    ipRow.classList.add('more');
                    more = document.createElement('div');
                    more.className = 'dna-threat-alerts';
                    g.items.forEach(a => {
                        const ar = this._feedSubrow(a.url_path || a.url_query || '(no path)', this._relTime(a.time),
                            this._sevRank(a.severity), a.fragment != null);
                        ar.addEventListener('click', ev => {
                            ev.stopPropagation();
                            this._focusScar(a.id);
                            if (a.fragment != null) this._readAlertFragment(a);
                        });
                        ar.addEventListener('mouseenter', () => { this.hoveredScarId = key; });
                        ar.addEventListener('mouseleave', () => { if (this.hoveredScarId === key) this.hoveredScarId = null; });
                        more.appendChild(ar);
                    });
                    sub.appendChild(more);
                    if (open.has(ipKey)) { ipRow.classList.add('open'); more.style.display = 'block'; }
                }
                ipRow.addEventListener('click', ev => {
                    ev.stopPropagation();
                    this._focusScar(g.items[0].id);
                    if (g.captured && !this._holdsOneOf(g.items)) this._readAlertFragment(g.captured);
                    if (!more) return;
                    const now = ipRow.classList.toggle('open');
                    more.style.display = now ? 'block' : 'none';
                    if (now) open.add(ipKey); else open.delete(ipKey);
                });
                ipRow.addEventListener('mouseenter', () => { this.hoveredScarId = key; });
                ipRow.addEventListener('mouseleave', () => { if (this.hoveredScarId === key) this.hoveredScarId = null; });
            });
            list.appendChild(sub);
            if (open.has(key)) { row.classList.add('expanded'); sub.style.display = 'block'; }
            if (this.feedActive === key) row.classList.add('active');

            // a row and an address hold their latest capture and never let go of one of theirs;
            // the alert's own line, the orbit and the strip's mode label do
            row.addEventListener('click', () => {
                this._focusScar(items[0].id);
                if (captured && !this._holdsOneOf(items)) this._readAlertFragment(captured);
                panel.querySelectorAll('.dna-threat-row.active').forEach(r => r.classList.remove('active'));
                row.classList.add('active');
                this.feedActive = key;
                const now = row.classList.toggle('expanded');
                sub.style.display = now ? 'block' : 'none';
                if (now) open.add(key); else open.delete(key);
            });
            row.addEventListener('mouseenter', () => { this.hoveredScarId = key; });
            row.addEventListener('mouseleave', () => { if (this.hoveredScarId === key) this.hoveredScarId = null; });
        });
    }

    // whether the helix is fetching, or else holds, the fragment of one of these alerts
    _holdsOneOf(items) {
        const id = this.fragmentWanted || (this.genomeFragment && this.genomeFragment.alert.id);
        return !!id && items.some(a => a.id === id);
    }

    // A tactic's alerts, newest first, by source address: the busiest address first
    _groupFeedByIp(items) {
        const map = new Map();
        items.forEach(a => {
            const ip = a.source_ip || '—';
            if (!map.has(ip)) map.set(ip, { ip, items: [], maxRank: 0, captured: null });
            const g = map.get(ip);
            g.items.push(a);
            g.maxRank = Math.max(g.maxRank, this._sevRank(a.severity));
            if (!g.captured && a.fragment != null) g.captured = a;
        });
        return [...map.values()].sort((a, b) => b.items.length - a.items.length);
    }

    // A tactic's last 24 hours on the clock, an hour a cell, the current one last: the more alerts,
    // the brighter. An alert outside them (the server's clock is not this one) goes to an end
    // cell, so the cells add up to the badge.
    _feedHeat(items) {
        const strip = document.createElement('div');
        strip.className = 'dna-threat-heat';
        const top = new Date(this._nowMs());
        top.setMinutes(0, 0, 0);
        const start = top.getTime() - 24 * 3600e3;
        const perHour = new Array(25).fill(0);
        items.forEach(a => {
            const t = Date.parse(a.time);
            if (!isNaN(t)) perHour[Math.max(0, Math.min(24, Math.floor((t - start) / 3600e3)))]++;
        });
        perHour.forEach((n, i) => {
            const cell = document.createElement('i');
            const hour = new Date(start + i * 3600e3).getHours();
            cell.title = `${String(hour).padStart(2, '0')}:00 · ${n} alert${n === 1 ? '' : 's'}`;
            if (n) {
                cell.className = 'on';
                cell.style.opacity = n >= 10 ? 1 : n >= 4 ? 0.8 : n >= 2 ? 0.6 : 0.4;
            }
            strip.appendChild(cell);
        });
        return strip;
    }

    // A line of an opened row: a name cut to fit, a dim note, and ◉ when the helix can hold it
    _feedSubrow(name, note, rank, held) {
        const row = document.createElement('div');
        row.className = 'dna-threat-subrow';
        row.style.setProperty('--acc', this._accentForRank(rank).hex);
        const p = document.createElement('span');
        p.className = 'p';
        p.textContent = String(name).slice(0, 42);
        const t = document.createElement('span');
        t.className = 't';
        t.textContent = note || '';
        row.append(p, t);
        if (held) {
            const h = document.createElement('span');
            h.className = 'dna-threat-held';
            h.textContent = '◉';
            row.appendChild(h);
        }
        return row;
    }

    // The retrain job checks drift once a day; a verdict two days old means the checks stopped.
    _DRIFT_STALE_S = 2 * 86400;

    _renderDriftIndicator(payload) {
        const panel = this.container && this.container.querySelector('.dna-drift-indicator');
        if (!panel) return;
        const pill = panel.querySelector('.dna-drift-pill');
        const led = panel.querySelector('.dna-drift-led');
        const setText = (sel, txt) => { const el = panel.querySelector(sel); if (el) el.textContent = txt; };
        const setState = (label, color, border) => {
            pill.textContent = label;
            pill.style.color = color;
            pill.style.borderColor = border;
            if (led) led.style.background = color;
        };

        if (!payload || payload.available === false) {
            setState('OFFLINE', '#6b7076', 'rgba(107,112,118,0.5)');
            setText('.dna-drift-flag', '–'); setText('.dna-drift-exp', '–');
            setText('.dna-drift-feat', '–'); setText('.dna-drift-age', '–');
            this._drawDriftSparkline([], 0.02);
            return;
        }

        const latest = payload.latest;
        const history = Array.isArray(payload.history) ? payload.history : [];
        const exp = latest && latest.expected_rate != null ? latest.expected_rate : 0.02;

        const checkedAgo = latest && latest.ts ? (Date.now() - Date.parse(latest.ts)) / 1000 : NaN;
        if (!latest) {
            setState('WARMING', '#9aa3ad', 'rgba(120,128,138,0.5)');
        } else if (checkedAgo > this._DRIFT_STALE_S) {
            setState('STALE', '#9aa3ad', 'rgba(120,128,138,0.5)');
        } else if (latest.drifted) {
            setState('DRIFTED', '#E0564E', 'rgba(224,86,78,0.6)');
        } else {
            setState('FRESH', '#5BD6A0', 'rgba(91,214,160,0.5)');
        }

        if (latest) {
            const fr = latest.flag_rate != null ? latest.flag_rate : 0;
            const fd = latest.feature_drift != null ? latest.feature_drift : 0;
            setText('.dna-drift-flag', `${(fr * 100).toFixed(1)}%`);
            setText('.dna-drift-exp', `${(exp * 100).toFixed(1)}%`);
            setText('.dna-drift-feat', fd > 99 ? '>99σ' : `${fd.toFixed(2)}σ`);
        }
        setText('.dna-drift-age', this._fmtAge(payload.model_age_sec));
        this._drawDriftSparkline(history, exp);
    }

    _drawDriftSparkline(history, expected) {
        const svg = this.container && this.container.querySelector('.dna-drift-spark');
        if (!svg) return;
        const NS = 'http://www.w3.org/2000/svg';
        while (svg.firstChild) svg.removeChild(svg.firstChild);
        const axis = this.container.querySelector('.dna-drift-axis');
        if (axis) {
            const day = (h) => {
                const d = h && h.ts ? new Date(h.ts) : null;
                return d && !isNaN(d) ? d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) : '';
            };
            const ends = history.length
                ? [day(history[0]), `${history.length} drift checks`, day(history[history.length - 1])] : [];
            axis.replaceChildren(...ends.map(text => Object.assign(document.createElement('span'), { textContent: text })));
        }
        const W = 262, H = 30;
        const vals = history.map(h => Math.max(0, Math.min(1, h && h.flag_rate != null ? h.flag_rate : 0)));
        // Scale so the expected line and the data are both visible.
        const peak = Math.max(0.04, expected * 2, ...vals);
        const y = (v) => H - 2 - (v / peak) * (H - 4);
        const x = (i, n) => n <= 1 ? 0 : (i / (n - 1)) * W;

        // expected (baseline) reference line
        const base = document.createElementNS(NS, 'line');
        base.setAttribute('x1', 0); base.setAttribute('x2', W);
        base.setAttribute('y1', y(expected)); base.setAttribute('y2', y(expected));
        base.setAttribute('stroke', 'rgba(150,160,170,0.35)');
        base.setAttribute('stroke-dasharray', '3 3');
        base.setAttribute('stroke-width', '1');
        svg.appendChild(base);

        if (vals.length >= 2) {
            const pts = vals.map((v, i) => `${x(i, vals.length).toFixed(1)},${y(v).toFixed(1)}`).join(' ');
            const line = document.createElementNS(NS, 'polyline');
            line.setAttribute('points', pts);
            line.setAttribute('fill', 'none');
            line.setAttribute('stroke', '#67C8E0');
            line.setAttribute('stroke-width', '1.4');
            line.setAttribute('stroke-linejoin', 'round');
            svg.appendChild(line);
            // highlight the newest point
            const last = vals[vals.length - 1];
            const dot = document.createElementNS(NS, 'circle');
            dot.setAttribute('cx', W); dot.setAttribute('cy', y(last)); dot.setAttribute('r', '2.4');
            dot.setAttribute('fill', last > expected * 3 ? '#E0564E' : '#67C8E0');
            svg.appendChild(dot);
        }
    }

    // ---- Sequencer: the public eBPF syscall stream read as DNA ---------------

    _buildSeqFamilyMap() {
        const map = {};
        const add = (letter, names) => names.split(/\s+/).forEach(n => { if (n) map[n] = letter; });
        add('A', `read write pread64 pwrite64 readv writev open openat openat2 creat close close_range
            rename renameat renameat2 unlink unlinkat mkdir mkdirat rmdir link linkat symlink symlinkat
            chmod fchmod fchmodat chown fchown fchownat lchown truncate ftruncate fsync fdatasync
            getdents64 stat fstat lstat newfstatat statx lseek sendfile splice dup dup2 dup3 fcntl ioctl`);
        add('C', `socket socketpair connect accept accept4 bind listen sendto recvfrom sendmsg recvmsg
            sendmmsg recvmmsg shutdown getsockopt setsockopt getsockname getpeername
            poll ppoll select pselect6 epoll_wait epoll_pwait epoll_pwait2`);
        add('G', `clone clone3 fork vfork execve execveat exit exit_group wait4 waitid kill tgkill
            futex mmap munmap mremap mprotect madvise brk memfd_create userfaultfd nanosleep clock_nanosleep
            sched_yield rt_sigsuspend rt_sigtimedwait pause`);
        add('T', `setuid setgid setreuid setregid setresuid setresgid setfsuid setfsgid setgroups capset
            ptrace process_vm_readv process_vm_writev prctl seccomp bpf keyctl add_key unshare setns
            mount umount2 chroot pivot_root init_module finit_module delete_module`);
        return map;
    }

    _ensureSequencerStyles() {
        if (this._seqStylesInjected || typeof document === 'undefined') return;
        const style = document.createElement('style');
        style.id = 'kernel-dna-seq-styles';
        style.textContent = `
            .dna-seq {
                position: absolute; left: 334px; right: 20px; bottom: 26px; z-index: 1001;
                height: 150px; box-sizing: border-box; padding: 11px 14px 6px;
                display: flex; flex-direction: column;
                font-family: 'Share Tech Mono', monospace; color: #c8ccd4;
                background: rgba(12, 18, 28, 0.95);
                border: 1px solid rgba(160, 170, 190, 0.35);
                border-radius: 4px; overflow: hidden;
            }
            .dna-seq-head { display:flex; align-items:baseline; gap:16px; white-space:nowrap; }
            .dna-seq-title { font-size:10px; letter-spacing:1.2px; opacity:0.9; }
            .dna-seq-key { display:flex; gap:14px; font-size:9.5px; letter-spacing:0.4px; }
            .dna-seq-key span { cursor:default; }
            .dna-seq-key b { font-weight:normal; opacity:0.55; margin-left:5px; }
            .dna-seq-you i { display:inline-block; width:9px; height:2px; margin-right:5px;
                border:1px solid #D0D3D6; border-top:none; vertical-align:0; }
            .dna-seq-mode { font-size:9.5px; letter-spacing:0.4px; color:#E6C15A; cursor:pointer; }
            .dna-seq-mode:empty { display:none; }
            .dna-seq-time { display:flex; gap:8px; font-size:9.5px; letter-spacing:0.4px; color:#8A8F95; }
            .dna-seq-time span[data-act] { cursor:pointer; }
            .dna-seq-time span[data-act]:hover, .dna-seq-time .on { color:#D0D3D6; }
            .dna-seq-time .clock, .dna-seq-time .held { color:#E6C15A; }
            .dna-seq-time .live { color:#58b6d8; }
            @media (max-width: 1180px) { .dna-seq-time { gap:6px; } .dna-seq-time .wide { display:none; } }
            .dna-replaying .dna-karyo-title::after, .dna-replaying .dna-proc-title::after,
            .dna-replaying .dna-drift-title::after { content:' · now'; color:#8A8F95; font-weight:normal; }
            .dna-seq-src { margin-left:auto; font-size:9px; opacity:0.5; letter-spacing:0.3px;
                overflow:hidden; text-overflow:ellipsis; }
            .dna-seq-plot { flex:1; width:100%; min-height:0; display:block; margin-top:2px; }
            .dna-seq-plot text { font-family:'Share Tech Mono', monospace; }
            /* below 766px the process list on the right (top 80px, up to 500px tall) reaches into the strip */
            @media (max-height: 765px) { .dna-seq { right: 334px; } }
            @media (max-width: 960px) { .dna-seq { display:none; } }
        `;
        document.head.appendChild(style);
        this._seqStylesInjected = true;
    }

    _ensureSequencer() {
        if (this.seqPanel && this.seqPanel.isConnected) return this.seqPanel;
        this._ensureSequencerStyles();
        const panel = document.createElement('div');
        panel.className = 'dna-seq';
        const key = Object.entries(this.seqFamilies).map(([letter, f]) =>
            `<span style="color:${f.color}">${letter} ${f.label}<b>–</b></span>`).join('') +
            '<span class="dna-seq-you" style="color:#D0D3D6; display:none"><i></i>you</span>';
        window.setSafeHtml(panel, `
            <div class="dna-seq-head">
                <span class="dna-seq-title">SEQUENCER</span>
                <span class="dna-seq-time"></span>
                <span class="dna-seq-mode"></span>
                <span class="dna-seq-key">${key}</span>
                <span class="dna-seq-src">connecting…</span>
            </div>
        `);
        // setSafeHtml keeps only plain HTML tags and style/class, so the plot and the hints go in through the DOM
        const plot = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        plot.setAttribute('class', 'dna-seq-plot');
        plot.addEventListener('mousemove', (ev) => this._hoverSequencer(ev));
        plot.addEventListener('mouseleave', () => {
            this.seqHover = false;
            this._setSequencerSource(this.seqSourceText);
            this._setDnaLink(null);
        });
        plot.addEventListener('click', (ev) => this._clickSequencer(ev));
        panel.querySelector('.dna-seq-mode').addEventListener('click', () => this._setGenomeUnit(null));
        panel.querySelector('.dna-seq-time').addEventListener('click', (ev) => {
            const act = ev.target.dataset && ev.target.dataset.act;
            if (act) this._replayAction(act);
        });
        panel.appendChild(plot);
        const spans = panel.querySelectorAll('.dna-seq-key span');
        Object.values(this.seqFamilies).forEach((f, i) => { if (spans[i]) spans[i].title = f.title; });
        panel.querySelector('.dna-seq-you').title =
            'your own connection and polls: nginx\'s accept4 of your connection, the nginx connect and ' +
            'the app accept4 that carried each poll, marked for you alone';
        this.container.appendChild(panel);
        this.seqPanel = panel;
        this._renderReplayControl();
        this._startSequencerPolling();
        return panel;
    }

    _startSequencerPolling() {
        if (this.seqInterval) return;
        const poll = async () => {
            if (this.seqBusy || !this.isActive || !this.seqPanel || this.seqPanel.style.display === 'none') return;
            const replay = this.replay;
            if (replay && !replay.fresh && !replay.playing) return;
            if (!replay && this.seqHeld) return;
            // Overlapping polls come back out of order and read the stream backwards
            this.seqBusy = true;
            try {
                if (replay) {
                    await this._readTapeSlice(replay);
                } else {
                    const since = this.seqCursor ? `&since_seq=${this.seqCursor}` : '';
                    const mine = this.seqMine.length ? `&mine=${this.seqMine.join(',')}` : '';
                    const conns = this.seqConns.length ? `&conns=${this.seqConns.join(',')}` : '';
                    const resp = await fetch(`/api/kernel-events?stream=security&limit=200${since}${mine}${conns}`, { cache: 'no-store' });
                    const payload = await resp.json();
                    if (!this.replay) this._readSequencerEvents(payload);
                }
            } catch (e) {
                if (this.replay === replay) this._setSequencerSource(replay ? 'tape unavailable' : 'security stream unavailable');
            } finally {
                this.seqBusy = false;
            }
        };
        poll();
        this.seqInterval = setInterval(poll, 1000);
    }

    // ---- playing the stream back ----------------------------------------------
    //
    // The broker keeps the public stream a minute a file for 48 h, mutations as judged then
    // (deploy/ebpf/sensor_broker.py, Tape). A second of polling plays `speed` seconds of it
    // through the same reading as live; alerts and genes follow the clock a minute at a time.
    // The karyotype, the lineage, the process list and the model keep no history and stay now.
    _REPLAY = { fill: 40, speeds: [1, 10, 60], limit: 600, lead: 20, rewind: 600 };

    _nowMs() {
        return this.replay ? this.replay.at * 1000 : Date.now();
    }

    _setTapeSpan(span) {
        const had = !!this.tapeSpan;
        this.tapeSpan = span && span.to > span.from ? span : null;
        if (had !== !!this.tapeSpan) this._renderReplayControl();
    }

    _replayAction(act) {
        const replay = this.replay;
        if (act === 'rewind') return this._enterReplay(Date.now() / 1000 - this._REPLAY.rewind);
        if (act === 'hold') return this._holdSequencer(!this.seqHeld);
        if (!replay) return;
        if (act === 'live') return this._leaveReplay();
        if (act === 'play') {
            replay.playing = !replay.playing;
            return this._holdSequencer(!replay.playing);
        }
        if (act[0] === 'x') {
            replay.speed = Number(act.slice(1));
            return this._renderReplayControl();
        }
        this._enterReplay(replay.at + Number(act));
    }

    // The strip fills with the seconds before `at` as the first live poll fills it with the last ones
    _enterReplay(at) {
        const span = this.tapeSpan;
        if (!span) return;
        const target = Math.min(Math.max(at, span.from + this._REPLAY.fill), span.to - 1);
        if (target >= span.to - 2) return this._leaveReplay();
        const was = this.replay;
        this.replay = {
            at: target, speed: was ? was.speed : 1, playing: was ? was.playing : true,
            fresh: true, seq: 0, gaps: 0, minute: Math.floor(target / 60),
        };
        this.container.classList.add('dna-replaying');
        this._restartStream();
    }

    // Paused, the strip and the unit helix stand where they are, and live polling stops; let go,
    // each goes on from the phase it stood at, live from the stream as it is by then
    _holdSequencer(on) {
        const now = performance.now();
        if (on) {
            this.seqHeld = this.seqHeld || now;
        } else if (this.seqHeld) {
            this.seqHeld = null;
            this.seqReleasedAt = now - this.seqPhase * this.seqPeriodMs;
            this.unitReadAt = now - this.unitPhase * this.seqPeriodMs;
        }
        this._renderReplayControl();
    }

    _leaveReplay() {
        if (!this.replay) return;
        this.replay = null;
        this.container.classList.remove('dna-replaying');
        this._restartStream();
    }

    _restartStream() {
        this._releaseFragment();
        this.fragmentWanted = null;
        this.seqColumns = [];
        this.seqQueue = [];
        this.seqTally = [];
        this.seqRecent = [];
        this.seqCursor = 0;
        this.seqDropped = 0;
        this.genomeBases = [];
        this.genomePairs.forEach(p => this._removeGenomePair(p));
        this.genomePairs = [];
        this._resetGenomeUnit(this.genomeUnit);
        this.seqHeld = this.replay && !this.replay.playing ? this.seqHeld || performance.now() : null;
        this._renderReplayControl();
        this._setSequencerSource(this.replay ? 'reading the tape…' : 'connecting…');
        this._renderSequencer();
        if (this._pollSiem) this._pollSiem();
        if (this._pollGenes) this._pollGenes();
    }

    async _readTapeSlice(replay) {
        const { fill, limit } = this._REPLAY;
        const seconds = replay.fresh ? fill : replay.speed;
        const from = replay.fresh ? replay.at - fill : replay.at;
        const resp = await fetch(`/api/kernel-events?stream=security&at=${from.toFixed(3)}&seconds=${seconds}&limit=${limit}`,
            { cache: 'no-store' });
        const payload = await resp.json();
        if (this.replay !== replay) return;
        if (!replay.fresh) replay.at += seconds;
        replay.fresh = false;
        if (payload && payload.span) this.tapeSpan = payload.span;
        if (!payload || !payload.available) {
            this._setSequencerSource(payload && payload.source && payload.source.reason === 'no-tape'
                ? 'no tape recorded' : 'tape unavailable');
            return;
        }
        // minute files restart the numbering, so the strip counts the calls itself; a thinned
        // window counts as a loss, which keeps a tandem repeat from running across it
        if (payload.sampled) replay.gaps += 1;
        const events = (payload.events || []).map(e => ({ ...e, seq: ++replay.seq }));
        this._readSequencerEvents({ available: true, seq: replay.seq, events, source: { dropped: replay.gaps } }, true);
        this._renderReplayClock();
        const minute = Math.floor(replay.at / 60);
        if (minute !== replay.minute) {
            replay.minute = minute;
            if (this._pollSiem) this._pollSiem();
            if (this._pollGenes) this._pollGenes();
        }
        if (this.tapeSpan && replay.at >= this.tapeSpan.to - 1) this._leaveReplay();
    }

    _renderReplayControl() {
        const box = this.seqPanel && this.seqPanel.querySelector('.dna-seq-time');
        if (!box) return;
        const replay = this.replay;
        const span = this.tapeSpan;
        const key = replay ? `${replay.speed}|${replay.playing}` : `live|${!!span}|${!!this.seqHeld}`;
        if (box.dataset.key !== key) {
            box.dataset.key = key;
            box.replaceChildren();
            const add = (text, act, cls, title) => {
                const s = document.createElement('span');
                s.textContent = text;
                if (act) s.dataset.act = act;
                if (cls) s.className = cls;
                if (title) s.title = title;
                box.appendChild(s);
            };
            if (!replay) {
                add(this.seqHeld ? 'PAUSED' : 'LIVE', null, this.seqHeld ? 'held' : 'live');
                if (span) add('◀ replay', 'rewind', '', 'play the stream back, mutations as judged then');
                add(this.seqHeld ? '▶' : '❚❚', 'hold', '',
                    this.seqHeld ? 'go on with the stream as it is now' : 'pause the strip');
            } else {
                add('◀ 1h', '-3600', 'wide');
                add('◀ 5m', '-300');
                add('', null, 'clock');
                add('5m ▶', '300');
                add('1h ▶', '3600', 'wide');
                add(replay.playing ? '❚❚' : '▶', 'play');
                this._REPLAY.speeds.forEach(s => add(`×${s}`, `x${s}`, s === replay.speed ? 'on' : ''));
                add('LIVE', 'live', 'live', 'back to the stream as it goes');
            }
        }
        this._renderReplayClock();
    }

    _renderReplayClock() {
        const clock = this.seqPanel && this.seqPanel.querySelector('.dna-seq-time .clock');
        if (!clock || !this.replay) return;
        clock.textContent = new Date(this.replay.at * 1000).toLocaleString([],
            { weekday: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
        const span = this.tapeSpan;
        clock.title = span ? `tape ${this._clock(span.from * 1000)}–${this._clock(span.to * 1000)}` : '';
    }

    // An alert bin on the strip plays back from shortly before its first attack the tape holds
    _binReplayAt(bin, interval) {
        const span = this.tapeSpan;
        if (!span) return null;
        const times = (this.siemAlerts || [])
            .map(a => Date.parse(a.event_time || a.time))
            .filter(t => t >= bin.t && t < bin.t + interval && t / 1000 >= span.from);
        const at = times.length ? Math.min(...times) / 1000 : bin.t / 1000;
        return at + interval / 1000 >= span.from ? at - this._REPLAY.lead : null;
    }

    _setSequencerSource(text) {
        this.seqSourceText = text;
        const el = this.seqPanel && this.seqPanel.querySelector('.dna-seq-src');
        if (el && !this.seqHover) el.textContent = text;
    }

    // The bases are rebuilt four times a second, too often for a native tooltip,
    // so the header's right side reads out the base or the alert bin under the cursor instead.
    _hoverSequencer(ev) {
        const el = this.seqPanel && this.seqPanel.querySelector('.dna-seq-src');
        const g = this.seqGrid;
        if (!el || !g) return;
        const rect = ev.currentTarget.getBoundingClientRect();
        const x = ev.clientX - rect.left;
        const y = ev.clientY - rect.top;
        const unit = y >= g.trackTop ? g.tracks[Math.floor((y - g.trackTop) / g.rowH)] : null;
        const nervous = y >= g.trackTop && Math.floor((y - g.trackTop) / g.rowH) === g.nervousRow;
        ev.currentTarget.style.cursor = unit ? 'pointer' : '';
        let text = null;
        let link = null;
        if (unit && x < this.seqLabelW) {
            text = unit === this.genomeUnit ? 'click: the helix reads the whole kernel again'
                : `click: the helix reads ${this._seqUnitLabel(unit, true)} alone, codon by codon`;
        } else if (nervous && x < this.seqLabelW) {
            text = `units that watch and exercise the machine, not on the helix: ` +
                (g.nervous.map(u => this._seqUnitLabel(u, true)).join(', ') || 'none in the last polls');
        } else if (y < g.trackTop) {
            const bin = g.bins.find(b => x >= b.x0 - 1.5 && x <= b.x1 + 1.5);
            const clock = t => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
            if (bin) {
                const replayable = this._binReplayAt(bin, g.interval) != null;
                text = `${clock(bin.t)}–${clock(bin.t + g.interval)} · ${bin.count} alert${bin.count === 1 ? '' : 's'}` +
                    (bin.rule ? ` · ${bin.rule}` : '') +
                    (replayable ? ' · click: play it back' : this.tapeSpan ? ' · before the tape' : '');
                if (replayable) ev.currentTarget.style.cursor = 'pointer';
            } else {
                text = this.siemAvailable ? `SIEM · ${g.alerts} alerts in 24 h, 15-minute bins` : 'SIEM unavailable';
            }
        } else if (x >= this.seqLabelW) {
            const step = this.seqStep;
            const k = this.seqPhase;
            const i = Math.round(g.cells.length - 1 - (g.head + step - k * step - x) / step);
            const row = Math.floor((y - g.trackTop) / g.rowH);
            const base = g.cells[i] && g.cells[i][row];
            if (base) text = `${base.hint} · seq ${base.seq}`;
            // the column stays picked while it scrolls on, until the pointer moves again
            if (g.columns[i]) link = { col: g.columns[i], seq: base ? base.seq : null };
        }
        this.seqHover = !!text;
        el.textContent = text || this.seqSourceText;
        this._setDnaLink(link);
    }

    _clickSequencer(ev) {
        const g = this.seqGrid;
        if (!g) return;
        const rect = ev.currentTarget.getBoundingClientRect();
        const x = ev.clientX - rect.left;
        const y = ev.clientY - rect.top;
        if (y < g.trackTop) {
            const bin = g.bins.find(b => x >= b.x0 - 1.5 && x <= b.x1 + 1.5);
            const at = bin ? this._binReplayAt(bin, g.interval) : null;
            if (at != null) this._enterReplay(at);
            return;
        }
        const unit = g.tracks[Math.floor((y - g.trackTop) / g.rowH)];
        if (unit) this._setGenomeUnit(unit);
    }

    // One hover, two views: a pair on the helix frames its column on the strip, a column on the
    // strip rings its pair - or, on a unit's helix, every call of that unit from the column's
    // quarter second
    _setDnaLink(link) {
        const was = this.dnaLink;
        if (was === link || (was && link && was.pair === link.pair && was.col === link.col && was.seq === link.seq)) {
            // the helix hover clears the ring of the bead it leaves, even within the linked pair
            this.genomeLinkPairs.forEach(p => this._ringGenomePair(p, true));
            return;
        }
        this.dnaLink = link;
        this._showGenomeLink();
        this._renderSequencer();
    }

    // a repeat answers every column it ran through
    _pairInColumn(pair, col) {
        if (!this.genomeUnit) return pair.base.col === col.num;
        const rep = pair.base.codon && pair.base.codon.repeat;
        return rep ? rep.lo <= col.hi && col.lo <= rep.hi : pair.base.seq >= col.lo && pair.base.seq <= col.hi;
    }

    _ringGenomePair(pair, on) {
        pair.left.userData.ring.visible = on;
        pair.right.userData.ring.visible = on;
    }

    _showGenomeLink() {
        this.genomeLinkPairs.forEach(p => this._ringGenomePair(p, false));
        const link = this.dnaLink;
        this.genomeLinkPairs = !link ? [] : link.pair ? [link.pair]
            : this.genomePairs.filter(p => this._pairInColumn(p, link.col));
        this.genomeLinkPairs.forEach(p => this._ringGenomePair(p, true));
    }

    _readSequencerEvents(payload, tape = false) {
        if (!payload || !payload.available) {
            this._setSequencerSource('security stream unavailable');
            return;
        }
        if (!tape && 'tape' in payload) this._setTapeSpan(payload.tape);
        if (payload.roles && typeof payload.roles === 'object') {
            Object.assign(this.unitRoles, payload.roles);
            this.seqRolesKnown = true;
        }
        const first = !this.seqCursor;
        // Calls go missing before a poll that brings its limit, which is the newest, and inside
        // one when the sensor drops events in a burst - the two come together
        const seqs = (payload.events || []).map(e => e.seq).filter(Number.isInteger);
        const dropped = Number((payload.source || {}).dropped) || 0;
        const lossy = !first && ((seqs.length > 0 && Math.min(...seqs) > this.seqCursor + 1) || dropped > this.seqDropped);
        this.seqDropped = dropped;
        this.seqCursor = payload.seq || this.seqCursor;
        this._setSequencerSource(tape ? 'tape · mutations as judged then · peak = −log₂ p'
            : 'eBPF · security stream · names, units · peak = −log₂ p');
        // This poll's own hop reaches the stream after the reply, so its port is sent back from the next poll on
        if (Number.isInteger(payload.you) && !this.seqMine.includes(payload.you)) {
            this.seqMine.push(payload.you);
            if (this.seqMine.length > 32) this.seqMine.shift();
        }
        // The server marks the accept of the connection a poll came on; a connection the page
        // used before is sent back, since HTTP/1.1 spreads the polls over several
        if (Number.isInteger(payload.you_conn) && !this.seqConns.includes(payload.you_conn)) {
            this.seqConns.push(payload.you_conn);
            if (this.seqConns.length > 8) this.seqConns.shift();
        }
        if (!tape) this._markOwnConnections(payload.conn_seqs);
        const you = this.seqPanel.querySelector('.dna-seq-you');
        if (you) you.style.display = /\bmine\b/.test((payload.source || {}).fields || '') ? '' : 'none';

        const familyOf = e => this.seqFamilyOf[e.syscall];
        const events = (payload.events || []).filter(familyOf).sort((a, b) => (a.seq || 0) - (b.seq || 0));
        const tally = { fam: { A: 0, C: 0, G: 0, T: 0 }, names: {}, units: {}, total: events.length };
        events.forEach(e => {
            tally.fam[familyOf(e)] += 1;
            tally.names[e.syscall] = (tally.names[e.syscall] || 0) + 1;
            const unit = tally.units[e.unit || ''] || (tally.units[e.unit || ''] = { total: 0, names: {} });
            unit.total += 1;
            unit.names[e.syscall] = (unit.names[e.syscall] || 0) + 1;
        });
        this.seqTally.push(tally);
        if (this.seqTally.length > 15) this.seqTally.shift();
        this._updateSequencerTracks();
        const arrived = performance.now();
        events.forEach(e => this.seqRecent.push({ e, at: arrived, lossy }));
        if (this.seqRecent.length > 2000) this.seqRecent.splice(0, this.seqRecent.length - 2000);
        if (this.genomeUnit) this._feedUnitGenome(events.filter(e => e.unit === this.genomeUnit), arrived, lossy);
        if (!events.length) return;
        // The stream runs faster than four bases a second; the first poll fills the whole strip at once
        const plot = this.seqPanel.querySelector('.dna-seq-plot');
        const capacity = plot && plot.clientWidth
            ? Math.ceil((plot.clientWidth - this.seqLabelW) / this.seqStep) + 1 : 8;
        const slots = first ? capacity : 4;
        // Each column is a slice of the poll's sequence range, so bases one above another happened together
        const lo = events[0].seq || 0;
        const span = Math.max(1, (events[events.length - 1].seq || 0) - lo + 1);
        const columns = Array.from({ length: slots }, (_, k) => ({
            seq: lo + Math.floor((k + 0.5) * span / slots), cells: {},
            lo: lo + Math.floor(k * span / slots), hi: lo + Math.floor((k + 1) * span / slots) - 1
        }));
        const rows = {};
        events.forEach(e => {
            const key = this._seqRowKey(e.unit);
            (rows[key] || (rows[key] = [])).push(e);
        });
        Object.entries(rows).forEach(([key, list]) => {
            const picks = this._sampleSequencerEvents(list, slots);
            let prev = -1;
            picks.forEach((e, j) => {
                const ideal = Math.floor(((e.seq || 0) - lo) / span * slots);
                const k = Math.min(slots - (picks.length - j), Math.max(prev + 1, ideal));
                prev = k;
                columns[k].cells[key] = this._sequencerBase(e);
            });
        });
        columns.forEach(col => {
            if (first) {
                col.num = ++this.seqCount;
                this.seqColumns.push(col);
            } else {
                this.seqQueue.push(col);
            }
        });
        if (first) {
            // the whole first poll, so a body that speaks in few columns still fills the helix
            columns.forEach(col => this._takeGenomeColumn(col));
            this.seqReleasedAt = performance.now();
            this.seqPhase = 0;
            this.genomeHead = this._bodyHead();
            this._tickGenome(0);
            this._renderSequencer();
        }
        if (this.seqQueue.length > 12) this.seqQueue.splice(0, this.seqQueue.length - 12);
    }

    _sequencerBase(e) {
        const letter = this.seqFamilyOf[e.syscall];
        // Stage 8's surprise at the step to this call, from the broker, null at a process's
        // first call; a tape from before the broker judged has only the stream's own count
        const first = e.bits === null;
        const judged = first || typeof e.bits === 'number';
        const bits = first ? 0 : judged ? e.bits : this._seqSurprise(e.syscall, e.unit || '');
        const surprise = first ? 'first call of its process' : `${bits.toFixed(1)} bit`;
        // the broker marks the call at which its process's last 64 calls turn unlikely for
        // Stage 8 (on an older tape: three calls the Stage 4 profile lacked)
        const novel = e.novel === true && Array.isArray(e.ngram);
        const mine = e.mine === 'request' || e.mine === 'connection' ? e.mine : null;
        const cause = novel && e.cause && typeof e.cause.kind === 'string' ? e.cause : null;
        const why = cause ? this._causeText(cause) : '';
        // the kernel refused the call: a silenced gene
        const denied = ['EPERM', 'EACCES', 'ENOSYS'].includes(e.denied) ? e.denied : null;
        return {
            call: letter,
            // a step taken a quarter of the time stands at about half height, one in 256 at full
            height: 0.3 + 0.7 * Math.min(1, bits / 8),
            seq: e.seq || 0,
            name: e.syscall,
            unit: e.unit || '',
            bits,
            surprise,
            judged,
            novel,
            // a mutation something on the machine explains stays quiet, whatever its calls; one
            // nothing explains is loud by its calls or by a step this machine never took
            loud: novel && !(cause && this._EXPLAINED.includes(cause.kind)) && (this._isLoud(e.ngram) || e.seen === 0),
            ngram: novel ? e.ngram : null,
            seen: novel && Number.isInteger(e.seen) ? e.seen : null,
            kin: novel && typeof e.kin === 'string' ? e.kin : null,
            causeKind: cause ? cause.kind : null,
            why,
            denied,
            mine,
            hint: `${this._seqUnitLabel(e.unit, true)} · ${e.syscall} · ${letter} ${this.seqFamilies[letter].label}` +
                ` · ${surprise}` + (denied ? ` · silenced, ${denied}` : '') +
                (novel ? ` · mutation ${e.ngram.join(' → ')}` : '') + (why ? ` · ${why}` : '') +
                (mine ? ` · your ${mine}` : '')
        };
    }

    // What else the broker saw going on when Stage 8 marked a call; the first four explain it
    _EXPLAINED = ['session', 'package', 'timer', 'deploy'];

    _causeText(c) {
        const before = Number.isInteger(c.ago) ? ` ${c.ago < 90 ? `${c.ago} s` : `${Math.round(c.ago / 60)} min`} before` : '';
        const unit = c.unit ? this._seqUnitLabel(c.unit, true) : '';
        switch (c.kind) {
            case 'session': return 'made in a login session';
            case 'package': return `dpkg changed packages${before}`;
            case 'timer': return `${(c.unit || 'a timer').replace(/\.timer$/, ' timer')} fired${before}`;
            case 'deploy': return unit ? `an admin started ${unit}${before}` : `an admin was at work${before}`;
            case 'start': return `systemd started ${unit || 'its unit'}${before}`;
            default: return 'nothing on the machine explains it';
        }
    }

    // The tail of a MUT label: what was going on, and whose habit the step is
    _mutationTag(b) {
        const kinds = { session: 'session', package: 'dpkg', timer: 'timer', deploy: 'deploy', start: 'unit start' };
        const tags = [];
        if (kinds[b.causeKind]) tags.push(kinds[b.causeKind]);
        if (b.kin) tags.push(`≈ ${this._seqUnitLabel(b.kin)}`);
        return tags.join(' · ');
    }

    _kinText(b) {
        if (b.seen === 0) return 'this step was never seen on this machine';
        if (b.kin) return `this step is a habit of ${this._seqUnitLabel(b.kin, true)}`;
        return b.seen ? `this step was seen ${b.seen}× in training, a habit of no unit` : '';
    }

    // nginx accepted a connection before the page knew its port, so an earlier poll brought the
    // accept unmarked: it takes its place in its column unless a mutation or an own call holds it
    _markOwnConnections(seqs) {
        if (!Array.isArray(seqs)) return;
        const columns = this.seqColumns.concat(this.seqQueue);
        seqs.forEach(seq => {
            const raw = Number.isInteger(seq) && this.seqRecent.find(r => r.e.seq === seq);
            const col = raw && !raw.e.mine && columns.find(c => c.lo <= seq && seq <= c.hi);
            if (!col) return;
            raw.e.mine = 'connection';
            const key = this._seqRowKey(raw.e.unit);
            const held = col.cells[key];
            if (held && held.seq !== seq && (held.novel || held.denied || held.mine)) return;
            col.cells[key] = this._sequencerBase(raw.e);
        });
    }

    // A unit keeps its track while it stays among the busiest, so rows do not reshuffle every second
    _updateSequencerTracks() {
        const totals = {};
        this.seqTally.forEach(t => Object.entries(t.units).forEach(([unit, s]) => {
            if (unit && this._unitRole(unit) === 'body') totals[unit] = (totals[unit] || 0) + s.total;
        }));
        const ranked = Object.keys(totals).sort((a, b) => totals[b] - totals[a]);
        const tracks = [];
        for (let i = 0; i < this.seqTrackCount; i++) {
            const unit = this.seqTracks[i];
            const rank = ranked.indexOf(unit);
            tracks.push(unit && rank !== -1 && rank <= this.seqTrackCount ? unit : null);
        }
        const spare = ranked.filter(unit => !tracks.includes(unit));
        for (let i = 0; i < tracks.length; i++) {
            if (!tracks[i] && spare.length) tracks[i] = spare.shift();
        }
        this.seqTracks = tracks.filter(Boolean);
    }

    _NERVOUS = '~nervous';

    _unitRole(unit) {
        return (unit && this.unitRoles[unit]) || 'body';
    }

    _seqRowKey(unit) {
        if (this._unitRole(unit) !== 'body') return this._NERVOUS;
        return this.seqTracks.includes(unit) ? unit : '';
    }

    _seqUnitLabel(unit, long = false) {
        if (unit === this._NERVOUS) return 'nervous system';
        if (!unit) return long ? 'unit unknown' : 'other units';
        if (unit === 'user.slice') return 'user sessions';
        if (unit === 'init.scope') return 'systemd';
        const name = unit.replace(/\.service$/, '').replace(/^kernel-ai-(?=.)/, '');
        return long || name.length <= 19 ? name : `${name.slice(0, 18)}…`;
    }

    // Every family that occurs in a poll keeps at least one base, so a lone setuid is
    // not sampled away between dozens of connects; the rest of the quota follows shares.
    _sampleSequencerEvents(events, quota) {
        if (events.length <= quota) return events;
        if (quota <= 0) return [];
        // Mutations, refused calls and the reader's own calls are never sampled away; the other
        // calls share what is left
        const kept = e => e.novel || e.denied || e.mine === 'request' || e.mine === 'connection';
        if (events.some(kept)) {
            const marked = events.filter(kept).slice(-quota);
            const rest = this._sampleSequencerEvents(events.filter(e => !kept(e)), quota - marked.length);
            return marked.concat(rest).sort((a, b) => (a.seq || 0) - (b.seq || 0));
        }
        const byFamily = {};
        events.forEach(e => {
            const letter = this.seqFamilyOf[e.syscall];
            if (!byFamily[letter]) byFamily[letter] = [];
            byFamily[letter].push(e);
        });
        // With fewer places than families, the rarest families keep theirs
        const letters = Object.keys(byFamily)
            .sort((a, b) => byFamily[a].length - byFamily[b].length).slice(0, quota);
        const pool = letters.reduce((sum, letter) => sum + byFamily[letter].length, 0);
        const alloc = {};
        let left = Math.max(0, quota - letters.length);
        const fractions = letters.map(letter => {
            const exact = left * byFamily[letter].length / pool;
            alloc[letter] = 1 + Math.floor(exact);
            return { letter, frac: exact - Math.floor(exact) };
        });
        letters.forEach(letter => { left -= alloc[letter] - 1; });
        fractions.sort((a, b) => b.frac - a.frac).slice(0, left).forEach(f => { alloc[f.letter] += 1; });
        const picked = [];
        letters.forEach(letter => {
            const list = byFamily[letter];
            const take = Math.min(list.length, alloc[letter]);
            for (let i = 0; i < take; i++) picked.push(list[Math.floor((i + 0.5) * list.length / take)]);
        });
        return picked.sort((a, b) => (a.seq || 0) - (b.seq || 0));
    }

    // Surprise of a syscall within its unit over the last fifteen seconds, in bits. A unit
    // with too few calls to estimate from is measured against the whole stream instead.
    _seqSurprise(name, unit) {
        let all = 0;
        let hits = 0;
        let unitAll = 0;
        let unitHits = 0;
        this.seqTally.forEach(t => {
            all += t.total;
            hits += t.names[name] || 0;
            const u = unit && t.units[unit];
            if (u) {
                unitAll += u.total;
                unitHits += u.names[name] || 0;
            }
        });
        if (unitAll >= 32) return -Math.log2(Math.max(1, unitHits) / unitAll);
        return all ? -Math.log2(Math.max(1, hits) / all) : 0;
    }

    _tickSequencer(now) {
        const panel = this.seqPanel;
        if (!panel || panel.style.display === 'none') return;
        // A slow frame releases every base that came due, so the reading speed holds
        const due = Math.floor((now - this.seqReleasedAt) / this.seqPeriodMs);
        if (this.seqQueue.length && due >= 1) {
            const count = Math.min(due, this.seqQueue.length, 4);
            for (let i = 0; i < count; i++) {
                const col = this.seqQueue.shift();
                col.num = ++this.seqCount;
                this.seqColumns.push(col);
                this._takeGenomeColumn(col);
            }
            this.seqReleasedAt = now;
            this._renderSequencer();
        }
        this.seqPhase = Math.min(1, (now - this.seqReleasedAt) / this.seqPeriodMs);
        if (this.seqScroll) {
            this.seqScroll.setAttribute('transform', `translate(${(-this.seqPhase * this.seqStep).toFixed(2)},0)`);
        }
    }

    // One pair per column of the body: a mutation if it has one, else a call the kernel refused,
    // else its most surprising call. On a tie the call from a quieter unit wins, so the busiest
    // unit does not fill the helix whenever all calls are equally common. A column only the
    // nervous system spoke in gives no pair, and the helix stands.
    _takeGenomeColumn(col) {
        let pick = null;
        const rank = b => (b.novel ? 2 : b.denied ? 1 : 0);
        Object.entries(col.cells).forEach(([key, base]) => {
            if (key === this._NERVOUS) return;
            const quiet = key !== this.seqTracks[0];
            if (!pick || rank(base) > rank(pick.base)
                || (rank(base) === rank(pick.base) && (base.height > pick.base.height
                    || (base.height === pick.base.height && quiet && !pick.quiet)))) {
                pick = { base, quiet };
            }
        });
        if (!pick) return;
        this.bodyCount += 1;
        this.bodyCol = col.num;
        const base = { ...pick.base, col: col.num, pos: this.bodyCount };
        this.genomeBases.push(base);
        while (this.genomeBases[0].pos < this.bodyCount - this.genomeSpan) this.genomeBases.shift();
        if (!this.genomeUnit && !this.genomeFragment) this._addGenomePair(base);
    }

    // the whole-kernel helix climbs with the strip's scroll while the column coming in is one the
    // body spoke in, and stands while the columns are only the nervous system's
    _bodyHead() {
        return this.bodyCount - 1 + (this.bodyCol === this.seqCount ? this.seqPhase : 1);
    }

    // ---- the helix of one unit -------------------------------------------------

    _resetGenomeUnit(unit) {
        this.genomeUnit = unit;
        this.unitBases = [];
        this.unitLanes = {};
        this.unitQueue = [];
        this.unitNext = null;
        this.unitPos = 0;
        this.unitLast = 0;
        this.unitPrevPos = 0;
        this.unitReadAt = 0;
        this.unitPhase = 1;
    }

    // A second click on the same track, or on the header's mode label, gives the helix back to the whole kernel
    _setGenomeUnit(unit) {
        const next = unit && unit !== this.genomeUnit ? unit : null;
        this._releaseFragment();
        this.fragmentWanted = null;
        this._resetGenomeUnit(next);
        this.genomePairs.forEach(p => this._removeGenomePair(p));
        this.genomePairs = [];
        const now = performance.now();
        if (next) {
            // What the unit did in the last seconds fills the helix at once, as the first poll fills the strip
            const codons = [];
            this.seqRecent.forEach(({ e, at, lossy }) => {
                if (e.unit === next) this._laneCall(e, at, codons, lossy);
            });
            // a process gone quiet by now belongs to that history, not to what is read next
            this._closeQuietLanes(now, codons);
            codons.sort((a, b) => a.bases[a.bases.length - 1].seq - b.bases[b.bases.length - 1].seq);
            codons.slice(-Math.floor(this.genomeSpan / 3.6)).forEach((codon, k) => {
                codon.skipped = 0;
                codon.bases.forEach((b, j) => {
                    b.pos = 3.6 * k + j;
                    b.codon = codon;
                    this.unitBases.push(b);
                });
            });
            const last = this.unitBases[this.unitBases.length - 1];
            this.unitPos = this.unitLast = this.unitPrevPos = last ? last.pos : 0;
            this.unitReadAt = now - this.seqPeriodMs;
            this.genomeHead = this.unitPos;
            this.unitBases.forEach(b => this._addGenomePair(b));
        } else {
            this.genomeHead = this._bodyHead();
            this.genomeBases.forEach(b => this._addGenomePair(b));
        }
        this._tickGenome(0);
        this._updateGenomeLegend();
        this._renderSequencer();
        this._syncKaryotype();
    }

    // A tandem repeat is a process making the same one to three calls over and over, as
    // microsatellites repeat a few bases: the helix reads one copy and counts the rest. A lane
    // holds back as many calls as the longest repeat needs to be told apart, so a codon leaves it
    // only once it cannot be the start of one. A mutation never joins a repeat.
    _TANDEM = { maxUnit: 3, minCalls: 6, minCopies: 3 };

    // The repeat the lane's last calls end in, if they make one: the longest, then the shortest unit
    _tandemRun(bases) {
        const { maxUnit, minCalls, minCopies } = this._TANDEM;
        const n = bases.length;
        let best = null;
        for (let k = 1; k <= maxUnit && k <= n; k++) {
            if (bases.slice(n - k).some(b => b.novel)) break;
            let len = k;
            while (len < n && !bases[n - len - 1].novel && bases[n - len - 1].name === bases[n - len - 1 + k].name) len++;
            if (len >= Math.max(minCalls, minCopies * k) && (!best || len > best.calls)) best = { k, calls: len };
        }
        return best;
    }

    // Adds a call to its process's lane and pushes onto out what the lane lets go: whole codons,
    // and a repeat once its calls make one. The repeat already sent on keeps counting while the
    // process stays in it; in a poll that lost calls it goes on from whichever of its calls comes.
    _laneCall(e, now, out, lossy) {
        // without lanes (a broker that predates them) the unit's calls are one sequence
        const key = Number.isInteger(e.lane) ? e.lane : 'unit';
        const lane = this.unitLanes[key] || (this.unitLanes[key] = { key, held: [], repeat: null });
        const base = this._sequencerBase(e);
        lane.at = now;
        const rep = lane.repeat && lane.repeat.repeat;
        if (rep) {
            const next = base.novel ? -1 : base.name === rep.names[rep.next] ? rep.next : lossy ? rep.names.indexOf(base.name) : -1;
            if (next >= 0) {
                if (next !== rep.next) rep.gaps += 1;
                rep.next = (next + 1) % rep.k;
                rep.calls += 1;
                rep.hi = base.seq;
                rep.until = now;
                return;
            }
            rep.live = false;
            lane.repeat = null;
        }
        const held = lane.held;
        held.push(base);
        const run = this._tandemRun(held);
        if (run) {
            const from = held.length - run.calls;
            this._sendCodons(held.slice(0, from), key, out);
            const bases = held.slice(from, from + run.k);
            lane.repeat = {
                bases, lane: key,
                repeat: { names: bases.map(b => b.name), k: run.k, calls: run.calls, next: run.calls % run.k, gaps: 0,
                    lo: held[from].seq, hi: base.seq, since: now, until: now, live: true }
            };
            out.push(lane.repeat);
            lane.held = [];
        } else if (held.length >= this._TANDEM.maxUnit * this._TANDEM.minCopies) {
            this._sendCodons(held.splice(0, 3), key, out);
        }
    }

    _sendCodons(bases, lane, out) {
        for (let i = 0; i < bases.length; i += 3) out.push({ bases: bases.slice(i, i + 3), lane });
    }

    // A process quiet for two seconds has its held calls read, the last codon incomplete, and its repeat ends
    _closeQuietLanes(now, out) {
        Object.entries(this.unitLanes).forEach(([key, lane]) => {
            if (now - lane.at < 2000) return;
            delete this.unitLanes[key];
            if (lane.repeat) lane.repeat.repeat.live = false;
            this._sendCodons(lane.held, lane.key, out);
        });
    }

    _feedUnitGenome(events, now, lossy) {
        const out = [];
        events.forEach(e => this._laneCall(e, now, out, lossy));
        this._closeQuietLanes(now, out);
        out.forEach(codon => this._queueCodon(codon));
    }

    // A unit busier than the reading pace loses whole codons, the oldest first and never one
    // with a mutation or a repeat; the codon read after a loss stands a wider gap apart
    _queueCodon(codon) {
        const queue = this.unitQueue;
        queue.push(codon);
        let queued = queue.reduce((n, c) => n + c.bases.length, 0);
        while (queued > 12) {
            const i = queue.findIndex(c => !c.repeat && !c.bases.some(b => b.novel));
            if (i === -1 || i === queue.length - 1) break;
            const [lost] = queue.splice(i, 1);
            queued -= lost.bases.length;
            queue[i].skippedBefore = (queue[i].skippedBefore || 0) + (lost.skippedBefore || 0) + lost.bases.length;
        }
    }

    // One pair per period, as the strip reads columns; codons sit 0.6 of a step apart. The newest
    // pair enters behind the strip, which hides the helix's lowest four steps from 1280×720 to
    // 2560×1440, so with nothing to read the helix climbs on _UNIT_REST steps and the last pairs -
    // a running repeat's, which bring no more - stand clear of it; what comes after the pause
    // enters at the bottom again.
    _UNIT_REST = 4;

    _tickUnitGenome(now) {
        if (now - this.unitReadAt >= this.seqPeriodMs) {
            if (!this.unitNext && this.unitQueue.length) {
                const codon = this.unitQueue.shift();
                codon.skipped = codon.skippedBefore || 0;
                codon.start = this.unitBases.length
                    ? Math.max(this.unitLast + 1 + (codon.skipped ? 1.6 : 0.6), this.unitPos + 1) : this.unitPos;
                codon.j = 0;
                this.unitNext = codon;
            }
            const codon = this.unitNext;
            if (codon) {
                const base = codon.bases[codon.j];
                base.pos = codon.start + codon.j;
                base.codon = codon;
                this.unitPrevPos = this.unitBases.length ? this.unitPos : base.pos - 1;
                this.unitPos = this.unitLast = base.pos;
                this.unitReadAt = now;
                this.unitBases.push(base);
                while (this.unitBases[0].pos < this.unitPos - this.genomeSpan) this.unitBases.shift();
                this._addGenomePair(base);
                codon.j += 1;
                if (codon.j >= codon.bases.length) this.unitNext = null;
            } else if (this.unitBases.length && this.unitPos < this.unitLast + this._UNIT_REST) {
                this.unitPrevPos = this.unitPos;
                this.unitPos += 1;
                this.unitReadAt = now;
            }
        }
        this.unitPhase = Math.min(1, (now - this.unitReadAt) / this.seqPeriodMs);
    }

    _updateGenomeLegend() {
        const rung = this.container && this.container.querySelector('.dna-legend-rung');
        const codon = this.container && this.container.querySelector('.dna-legend-codon');
        const unit = this.genomeUnit;
        const frag = this.genomeFragment;
        if (rung) {
            rung.textContent = frag ? `rung · the calls of ${frag.unitsLabel} around the attack, in order`
                : unit ? `rung · the calls of ${this._seqUnitLabel(unit, true)}, in order`
                : 'rung · the rarest syscall of each ¼ s';
        }
        if (codon) codon.style.display = unit || frag ? '' : 'none';
        const repeat = this.container && this.container.querySelector('.dna-legend-repeat');
        if (repeat) repeat.style.display = unit && !frag ? '' : 'none';
        const mode = this.seqPanel && this.seqPanel.querySelector('.dna-seq-mode');
        if (mode) {
            mode.textContent = frag ? `◉ helix holds ${frag.unitsLabel} around the attack ×`
                : unit ? `▸ helix reads ${this._seqUnitLabel(unit, true)} ×` : '';
            mode.title = frag ? `${frag.alert.rule || 'SIEM alert'} · ${frag.total} calls captured, ${frag.shown} on the helix · back to the whole kernel`
                : unit ? 'back to the whole kernel' : '';
        }
    }

    // ---- the seccomp karyotype of the unit the helix reads ---------------------

    // The unit's genome is every call it makes: the sensor counts each cgroup's calls by number,
    // past the seccomp check, and the server names them as libseccomp does. Its chromosomes are
    // systemd's syscall groups, largest first. A group clicked off leaves the SystemCallFilter=
    // written under them; the calls it then refuses turn amber and their pairs on the helix are cut.
    _KARYO = { poll: 5000, listMaxAge: 60000, genesPoll: 30000, cut: 0xE6C15A, base: '@system-service' };

    _karyoCutColor() {
        return this._karyoCut || (this._karyoCut = new THREE.Color(this._KARYO.cut).convertSRGBToLinear());
    }

    // A mutation is also a unit's first call of a name it never made (kernel_ai/ml/genes.py); the
    // unit list carries the last day of them, so it is read with the karyotype closed too
    _startGenesPolling() {
        if (this.genesInterval) return;
        const poll = async () => {
            if (!this.isActive) return;
            const replay = this.replay;
            try {
                const list = await (await fetch(this._genomeListUrl(), { cache: 'no-store' })).json();
                if (this.replay !== replay) return;
                if (list && Array.isArray(list.chromosomes)) {
                    this.karyoList = list;
                    this.karyoListAt = performance.now();
                }
                if (list && Array.isArray(list.loud_calls)) this.loudCalls = new Set(list.loud_calls);
            } catch (e) {
                // the legend keeps its last reading
            }
            this._renderGenesLegend();
            this._renderKaryotype();
        };
        this._pollGenes = poll;
        poll();
        this.genesInterval = setInterval(poll, this._KARYO.genesPoll);
    }

    _geneWho(event) {
        return event.admin ? 'admin session' : this._seqUnitLabel(event.unit, true);
    }

    // A mutation is loud when one of its calls reaches past an ordinary service (the server's
    // loud_calls); until the list has come, every one is
    _isLoud(names) {
        return !this.loudCalls || names.some(name => this.loudCalls.has(name));
    }

    // the units' mutations of the day up to the moment shown; their calls and filters are now's
    _genomeListUrl() {
        return this.replay ? `/api/syscall-genome?at=${Math.floor(this.replay.at)}` : '/api/syscall-genome';
    }

    _clock(iso) {
        const at = iso ? new Date(iso) : null;
        return at && !isNaN(at) ? at.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }) : '';
    }

    _renderGenesLegend() {
        const line = this.container && this.container.querySelector('.dna-legend-genes');
        if (!line) return;
        const m = this.karyoList && this.karyoList.mutations;
        line.textContent = '';
        line.title = '';
        line.onclick = null;
        line.style.cursor = '';
        line.style.display = m && m.available ? '' : 'none';
        if (!m || !m.available) return;
        const events = Array.isArray(m.events) ? m.events : [];
        const put = (text, color) => {
            const span = document.createElement('span');
            span.textContent = text;
            if (color) span.style.color = color;
            line.appendChild(span);
        };
        const hours = Math.round((m.window_s || 86400) / 3600);
        const apparatus = m.apparatus && m.apparatus.count
            ? `${m.apparatus.count} more in the nervous system, not counted` : '';
        if (!events.length) {
            const since = m.since ? new Date(m.since) : null;
            put(m.learning_until ? `genomes learning until ${this._clock(m.learning_until)}`
                : since && this._nowMs() - since < (m.window_s || 86400) * 1000 ? `none since ${this._clock(m.since)}`
                : `none in ${hours} h`, '#8A8F95');
            line.title = apparatus;
            return;
        }
        // the last loud one stands for the day; a day of quiet ones is said so, in grey
        const loud = events.filter(e => e.loud !== false);
        const quiet = !loud.length;
        const last = quiet ? events[0] : loud[0];
        put(`${m.count || events.length} in ${hours} h · ` +
            (quiet ? 'all quiet · last ' : `${m.loud_count != null ? m.loud_count : loud.length} loud · last loud `), '#8A8F95');
        put(this._geneWho(last), last.unit ? '#58b6d8' : '#D0D3D6');
        put(` · ${last.call} · ${this._fmtAge(last.age)}`, quiet ? '#8A8F95' : '#D0D3D6');
        line.title = events.slice(0, 8).map(e =>
            `${e.loud !== false ? '◇' : '·'} ${this._geneWho(e)} · ${e.call} · ${this._fmtAge(e.age)}`).join('\n') +
            (apparatus ? `\n${apparatus}` : '') +
            (last.unit ? `\nclick: the helix and the karyotype of ${this._geneWho(last)}` : '');
        if (last.unit) {
            line.style.cursor = 'pointer';
            line.onclick = () => {
                if (last.unit !== this.genomeUnit) this._setGenomeUnit(last.unit);
            };
        }
    }

    _ensureKaryoStyles() {
        if (document.getElementById('kernel-dna-karyo-styles')) return;
        const style = document.createElement('style');
        style.id = 'kernel-dna-karyo-styles';
        style.textContent = `
            .dna-karyo, .dna-lineage {
                position: absolute; right: 20px; width: ${this._COLUMN.width}px; box-sizing: border-box;
                padding: 11px 13px 10px; z-index: 1001; font-family: 'Share Tech Mono', monospace; color: #c8ccd4;
                background: rgba(12, 18, 28, 0.95); border: 1px solid rgba(160, 170, 190, 0.35); border-radius: 4px;
            }
            .dna-karyo-head { display: flex; align-items: center; gap: 10px; }
            .dna-karyo-title { font-size: 10px; letter-spacing: 1.2px; opacity: 0.9; white-space: nowrap; }
            .dna-karyo-unit {
                margin-left: auto; min-width: 0; max-width: 176px; padding: 2px 4px;
                background: rgba(5, 8, 12, 0.8); color: #58b6d8; border: 1px solid rgba(160, 170, 190, 0.25);
                border-radius: 3px; font: 10px 'Share Tech Mono', monospace; cursor: pointer;
            }
            .dna-karyo-state { margin-top: 7px; font-size: 9.5px; line-height: 13px; color: #8A8F95; }
            .dna-karyo-state b { font-weight: normal; color: #D0D3D6; }
            .dna-karyo-new { margin-top: 3px; font-size: 9.5px; line-height: 13px; color: #E6C15A; overflow-wrap: anywhere; }
            .dna-karyo-new[hidden] { display: none; }
            .dna-karyo-plot { display: block; width: 100%; height: 124px; margin-top: 6px; cursor: pointer; }
            .dna-karyo-read {
                height: 13px; margin-top: 3px; font-size: 9.5px; line-height: 13px; color: #8A8F95;
                white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
            }
            .dna-karyo-filter {
                display: flex; align-items: flex-start; gap: 8px; margin-top: 7px; padding-top: 7px;
                border-top: 1px solid rgba(160, 170, 190, 0.2);
            }
            .dna-karyo-line { flex: 1; min-width: 0; font-size: 10px; line-height: 14px; color: #D0D3D6; overflow-wrap: anywhere; }
            .dna-karyo-line span { color: #6B7076; }
            .dna-karyo-tools { display: flex; flex-direction: column; gap: 3px; }
            .dna-karyo-btn {
                padding: 1px 6px; background: rgba(5, 8, 12, 0.8); color: #58b6d8;
                border: 1px solid rgba(88, 182, 216, 0.45); border-radius: 3px;
                font: 9.5px 'Share Tech Mono', monospace; cursor: pointer;
            }
            .dna-karyo-btn[hidden] { display: none; }
            .dna-karyo-verdict { margin-top: 5px; font-size: 9.5px; line-height: 13px; color: #8A8F95; }
            .dna-karyo-verdict.refused { color: #E6C15A; }
            @media (max-width: 960px) { .dna-karyo, .dna-lineage { display: none !important; } }
        `;
        document.head.appendChild(style);
    }

    _ensureKaryotype() {
        if (this.karyoPanel && this.karyoPanel.isConnected) return this.karyoPanel;
        this._ensureKaryoStyles();
        const el = (tag, cls, text) => {
            const node = document.createElement(tag);
            node.className = cls;
            if (text) node.textContent = text;
            return node;
        };
        const panel = el('div', 'dna-karyo');
        const head = el('div', 'dna-karyo-head');
        const pick = el('select', 'dna-karyo-unit');
        pick.title = 'whose calls the karyotype lays out; the helix reads the same unit';
        pick.addEventListener('change', () => {
            if (pick.value && pick.value !== this.genomeUnit) this._setGenomeUnit(pick.value);
        });
        head.append(el('span', 'dna-karyo-title', 'KARYOTYPE'), pick);
        const plot = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        plot.setAttribute('class', 'dna-karyo-plot');
        plot.addEventListener('mousemove', (ev) => this._hoverKaryotype(ev));
        plot.addEventListener('mouseleave', () => {
            this.karyoHover = null;
            this._renderKaryotype();
        });
        plot.addEventListener('click', (ev) => this._clickKaryotype(ev));
        const filter = el('div', 'dna-karyo-filter');
        const tools = el('div', 'dna-karyo-tools');
        const copy = el('button', 'dna-karyo-btn dna-karyo-copy', 'copy');
        copy.type = 'button';
        copy.title = 'copy the filter lines for the unit file';
        copy.addEventListener('click', () => this._copyKaryoFilter(copy));
        const reset = el('button', 'dna-karyo-btn dna-karyo-reset', 'reset');
        reset.type = 'button';
        reset.title = 'back to the groups the unit uses';
        reset.addEventListener('click', () => {
            this.karyoAllowed = null;
            this._renderKaryotype();
        });
        tools.append(copy, reset);
        filter.append(el('div', 'dna-karyo-line'), tools);
        const fresh = el('div', 'dna-karyo-new');
        fresh.hidden = true;
        panel.append(head, el('div', 'dna-karyo-state'), fresh, plot, el('div', 'dna-karyo-read'), filter,
            el('div', 'dna-karyo-verdict'));
        panel.style.display = 'none';
        this.container.appendChild(panel);
        if (this.columnObserver) this.columnObserver.observe(panel);
        this.karyoPanel = panel;
        return panel;
    }

    // Shown while the helix reads one unit, on the main view only
    _syncKaryotype() {
        const unit = this.isActive && !this.timelineMode && this.genomeUnit ? this.genomeUnit : null;
        if (!unit) {
            if (this.karyoPanel) this.karyoPanel.style.display = 'none';
            if (this.karyoInterval) clearInterval(this.karyoInterval);
            this.karyoInterval = null;
            this.karyoUnit = null;
            this.karyoBlocked = null;
            this._layoutRightColumn();
            return;
        }
        const panel = this._ensureKaryotype();
        const changed = this.karyoUnit !== unit;
        if (changed) {
            this.karyoUnit = unit;
            this.karyoData = null;
            this.karyoAllowed = null;
            this.karyoBlocked = null;
            this.karyoHover = null;
        }
        panel.style.display = '';
        this._renderKaryotype();
        if (!this.karyoInterval) {
            this.karyoInterval = setInterval(() => this._pollKaryotype(), this._KARYO.poll);
            this._pollKaryotype();
        } else if (changed) {
            this._pollKaryotype();
        }
    }

    async _pollKaryotype() {
        const unit = this.karyoUnit;
        if (!unit || !this.isActive) return;
        if (this.karyoBusy) {
            // the unit changed under a fetch in flight: ask again once it lands
            this.karyoAgain = true;
            return;
        }
        this.karyoBusy = true;
        try {
            if (!this.karyoList || performance.now() - this.karyoListAt > this._KARYO.listMaxAge) {
                const list = await (await fetch(this._genomeListUrl(), { cache: 'no-store' })).json();
                if (list && Array.isArray(list.chromosomes)) {
                    this.karyoList = list;
                    this.karyoListAt = performance.now();
                }
                if (list && Array.isArray(list.loud_calls)) this.loudCalls = new Set(list.loud_calls);
            }
            const data = await (await fetch(`/api/syscall-genome?unit=${encodeURIComponent(unit)}`, { cache: 'no-store' })).json();
            if (unit === this.karyoUnit) this.karyoData = data;
        } catch (e) {
            if (unit === this.karyoUnit) this.karyoData = { available: false, source: { reason: 'unreachable' } };
        } finally {
            this.karyoBusy = false;
        }
        if (this.karyoAgain || unit !== this.karyoUnit) {
            this.karyoAgain = false;
            this._pollKaryotype();
            return;
        }
        this._renderKaryotype();
    }

    _karyoCalls() {
        const d = this.karyoData;
        return d && d.available && Array.isArray(d.calls) ? d.calls : [];
    }

    // Until a group is clicked, the filter is every group the unit uses, and @system-service whole
    // if the unit uses its own calls: the sensor started after most units did, so their start-up
    // calls were never counted. @default is in it anyway, since systemd adds it to every allow list.
    _karyoAllowedSet() {
        if (this.karyoAllowed) return this.karyoAllowed;
        const used = new Set(this._karyoCalls().map(c => c[0]));
        const chromosomes = this.karyoList ? this.karyoList.chromosomes : [];
        const on = new Set(chromosomes.filter(c => c.id === '@default' || c.calls.some(n => used.has(n))).map(c => c.id));
        const base = chromosomes.find(c => c.id === this._KARYO.base);
        if (base && on.has(base.id)) base.groups.forEach(g => on.add(g));
        return on;
    }

    // The lines systemd would be given, and what they let through. @system-service brings its
    // subgroups, so one clicked off becomes a deny line after it. @privileged never goes in
    // whole: its own calls, like the groupless ones, go in by name, the unit's own only. The
    // verdict follows the lines rather than the clicks, so a call shared with a denied group is
    // refused, as systemd would refuse it.
    _karyoFilter() {
        const chromosomes = this.karyoList ? this.karyoList.chromosomes : [];
        const byId = new Map(chromosomes.map(c => [c.id, c]));
        const on = this._karyoAllowedSet();
        const base = byId.get(this._KARYO.base);
        const brought = new Set(base && on.has(base.id) ? base.groups : []);
        const used = new Set(this._karyoCalls().map(c => c[0]));
        const groups = [];
        const single = [];
        const deny = [];
        chromosomes.forEach(c => {
            if (c.id === '@default') return;
            if (!on.has(c.id)) {
                if (brought.has(c.id)) deny.push(c.id);
            } else if (c === base) {
                groups.push(c.id);
            } else if (!brought.has(c.id)) {
                if (c.groups.length || c.id === 'other') c.calls.forEach(n => { if (used.has(n)) single.push(n); });
                else groups.push(c.id);
            }
        });
        const expand = (word, into) => {
            const c = byId.get(word);
            if (!c) {
                into.add(word);
                return;
            }
            c.calls.forEach(n => into.add(n));
            if (c === base) c.groups.forEach(g => expand(g, into));
        };
        const names = new Set();
        ['@default', ...groups].forEach(w => expand(w, names));
        // @privileged repeats @setuid's calls: a name goes in only if no group already has it
        const allow = groups.concat([...new Set(single)].filter(n => !names.has(n)));
        allow.slice(groups.length).forEach(n => names.add(n));
        const denied = new Set();
        deny.forEach(w => expand(w, denied));
        denied.forEach(n => names.delete(n));
        const lines = [allow.length ? allow.join(' ') : '@default'];
        if (deny.length) lines.push(`~${deny.join(' ')}`);
        return { on, names, lines, refused: this._karyoCalls().filter(c => !names.has(c[0])) };
    }

    _karyoCount(n) {
        if (n < 1000) return String(n);
        if (n < 1e6) return `${(n / 1e3).toFixed(n < 1e4 ? 1 : 0)}k`;
        return `${(n / 1e6).toFixed(n < 1e7 ? 1 : 0)}M`;
    }

    _renderKaryotype() {
        const panel = this.karyoPanel;
        if (!panel || panel.style.display === 'none') return;
        const unit = this.karyoUnit;
        const data = this.karyoData;
        const list = this.karyoList;
        const chromosomes = list ? list.chromosomes : [];
        const calls = this._karyoCalls();
        const label = this._seqUnitLabel(unit, true);

        const pick = panel.querySelector('.dna-karyo-unit');
        const rows = list && Array.isArray(list.units) ? list.units : [];
        const mutated = new Set(rows.filter(u => (u.loud != null ? u.loud : u.mutations) > 0).map(u => u.unit));
        const units = rows.map(u => u.unit).sort();
        if (!units.includes(unit)) units.unshift(unit);
        const key = units.map(u => (mutated.has(u) ? '◇' : '') + u).join('|');
        if (pick.dataset.key !== key) {
            pick.textContent = '';
            units.forEach(u => {
                const option = document.createElement('option');
                option.value = u;
                option.textContent = (mutated.has(u) ? '◇ ' : '') + this._seqUnitLabel(u, true);
                pick.appendChild(option);
            });
            pick.dataset.key = key;
        }
        pick.value = unit;

        // the unit's first calls of the last day, newest first
        const fresh = new Map(data && data.available && Array.isArray(data.mutations) ? data.mutations : []);
        const freshEl = panel.querySelector('.dna-karyo-new');
        freshEl.hidden = !fresh.size;
        const say = list => list.slice(0, 4).map(([name, age]) => `${name} ${this._fmtAge(age)}`).join(' · ') +
            (list.length > 4 ? ` · +${list.length - 4}` : '');
        const loudNew = [...fresh].filter(([name]) => this._isLoud([name]));
        const quietNew = [...fresh].filter(([name]) => !this._isLoud([name]));
        freshEl.textContent = fresh.size ? '◇ new: ' +
            [loudNew.length ? say(loudNew) : '', quietNew.length ? `quiet: ${say(quietNew)}` : ''].filter(Boolean).join(' · ') : '';

        const state = panel.querySelector('.dna-karyo-state');
        const verdictEl = panel.querySelector('.dna-karyo-verdict');
        const lineEl = panel.querySelector('.dna-karyo-line');
        state.textContent = '';
        verdictEl.textContent = '';
        verdictEl.classList.remove('refused');
        lineEl.textContent = '';
        const put = (parent, text, strong) => {
            const node = document.createElement(strong ? 'b' : 'span');
            node.textContent = text;
            parent.appendChild(node);
        };
        if (!data || !data.available) {
            const reason = data && data.source ? data.source.reason : null;
            put(state, !data ? 'reading the sensor’s counts…'
                : reason === 'unit-not-seen' ? `no call of ${label} counted since the sensor started`
                : reason === 'no-collector' ? 'the sensor publishes no syscall counts here'
                : reason === 'stale' ? 'the syscall counts have stopped coming'
                : 'syscall counts unavailable');
        } else {
            const f = data.filter;
            const k = f && f.kernel;
            if (!f) {
                put(state, `${label}: many processes, no filter of their own · `);
            } else {
                put(state, 'seccomp ');
                put(state, k ? (k.mode === 'filter' ? `filter ×${k.filters || 1}` : k.mode)
                    : f.kind === 'none' ? 'none' : `${f.kind} list`, true);
                if (f.kind !== 'none') put(state, ` · ${f.kind} list of ${f.size}`);
                put(state, ' · no_new_privs ');
                put(state, (k ? k.no_new_privs : f.no_new_privs) ? 'yes' : 'no', true);
                put(state, ' · ');
            }
            put(state, `${calls.length} calls`);
        }

        const verdict = this._karyoFilter();
        const used = new Map(calls.map(c => [c[0], c]));
        const recentS = data && data.recent_s ? data.recent_s : 900;
        const NS = 'http://www.w3.org/2000/svg';
        const svg = panel.querySelector('.dna-karyo-plot');
        const W = svg.clientWidth || 266;
        const H = svg.clientHeight || 124;
        svg.textContent = '';
        const draw = (tag, attrs) => {
            const node = document.createElementNS(NS, tag);
            Object.entries(attrs).forEach(([name, value]) => node.setAttribute(name, value));
            svg.appendChild(node);
            return node;
        };
        const n = chromosomes.length;
        const pitch = W / Math.max(1, n);
        const w = Math.max(3, Math.min(6, pitch - 4));
        const base = H - 2;
        const band = (base - 2) / Math.max(1, ...chromosomes.map(c => c.calls.length));
        this.karyoGeom = { pitch, n };
        chromosomes.forEach((c, i) => {
            const x = i * pitch + (pitch - w) / 2;
            const h = c.calls.length * band;
            const y = base - h;
            const on = verdict.on.has(c.id);
            const hover = this.karyoHover === i;
            const body = draw('rect', {
                x: x.toFixed(1), y: y.toFixed(1), width: w, height: h.toFixed(1), rx: w / 2,
                fill: 'none', stroke: '#58b6d8', 'stroke-width': 1,
                'stroke-opacity': on ? (hover ? 1 : 0.6) : (hover ? 0.7 : 0.3)
            });
            if (!on) body.setAttribute('stroke-dasharray', '2 2');
            c.calls.forEach((name, j) => {
                const call = used.get(name);
                if (!call) return;
                const yy = (y + (j + 0.5) * band).toFixed(1);
                draw('line', {
                    x1: (x + 1).toFixed(1), x2: (x + w - 1).toFixed(1), y1: yy, y2: yy,
                    stroke: verdict.names.has(name) ? '#D0D3D6' : '#E6C15A',
                    'stroke-width': Math.max(0.8, Math.min(1.4, band * 0.75)).toFixed(2),
                    'stroke-opacity': call[2] <= recentS ? 1 : 0.45
                });
                if (fresh.has(name)) {
                    const cx = x + w / 2, cy = +yy, r = w / 2 + 0.6;
                    draw('path', {
                        class: 'dna-karyo-gene',
                        d: `M${cx.toFixed(1)} ${(cy - r).toFixed(1)}L${(cx + r).toFixed(1)} ${cy.toFixed(1)}` +
                            `L${cx.toFixed(1)} ${(cy + r).toFixed(1)}L${(cx - r).toFixed(1)} ${cy.toFixed(1)}Z`,
                        fill: 'rgb(12, 18, 28)', stroke: this._isLoud([name]) ? '#E6C15A' : '#8A8F95', 'stroke-width': 1
                    });
                }
            });
        });

        const read = panel.querySelector('.dna-karyo-read');
        const hovered = this.karyoHover != null ? chromosomes[this.karyoHover] : null;
        if (hovered) {
            const mine = hovered.calls.map(name => used.get(name)).filter(Boolean).sort((a, b) => b[1] - a[1]);
            const head = `${hovered.id} · ${hovered.calls.length} calls, ${mine.length} used`;
            const tail = mine.slice(0, 4).map(c => `${c[0]} ${this._karyoCount(c[1])}`).join(' · ');
            const act = hovered.id === '@default' ? 'always in an allow list'
                : verdict.on.has(hovered.id) ? 'click: drop it' : 'click: keep it';
            const born = hovered.calls.filter(name => fresh.has(name));
            read.textContent = `${head}${born.length ? ` · ◇ ${born.join(', ')}` : ''}${tail ? ` · ${tail}` : ''} · ${act}`;
            read.title = hovered.desc || '';
        } else {
            read.textContent = calls.length ? 'band = a call it made · click a group to drop it' : '';
            read.title = '';
        }

        verdict.lines.forEach(line => {
            const row = document.createElement('div');
            put(row, 'SystemCallFilter=');
            row.appendChild(document.createTextNode(line));
            lineEl.appendChild(row);
        });
        panel.querySelector('.dna-karyo-reset').hidden = !this.karyoAllowed;
        if (calls.length) {
            const refused = verdict.refused.slice().sort((a, b) => b[1] - a[1]);
            if (refused.length) {
                const total = refused.reduce((s, c) => s + c[1], 0);
                verdictEl.textContent = `refuses ${refused.length} of its calls (${this._karyoCount(total)} made): ` +
                    refused.slice(0, 4).map(c => c[0]).join(', ') + (refused.length > 4 ? ', …' : '');
                verdictEl.classList.add('refused');
            } else {
                const since = data.since ? new Date(data.since) : null;
                verdictEl.textContent = `lets through every call ${label} made` +
                    (since && !isNaN(since) ? ` since ${since.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })}` : '');
            }
        }
        this.karyoBlocked = new Set(verdict.refused.map(c => c[0]));
        this._layoutRightColumn();
    }

    _karyoIndexAt(ev) {
        const g = this.karyoGeom;
        if (!g || !g.n) return null;
        const x = ev.clientX - ev.currentTarget.getBoundingClientRect().left;
        const i = Math.floor(x / g.pitch);
        return i >= 0 && i < g.n ? i : null;
    }

    _hoverKaryotype(ev) {
        const i = this._karyoIndexAt(ev);
        if (i === this.karyoHover) return;
        this.karyoHover = i;
        this._renderKaryotype();
    }

    _clickKaryotype(ev) {
        const i = this._karyoIndexAt(ev);
        const c = i != null && this.karyoList ? this.karyoList.chromosomes[i] : null;
        if (!c || c.id === '@default' || !this._karyoCalls().length) return;
        const on = new Set(this._karyoAllowedSet());
        if (on.has(c.id)) on.delete(c.id);
        else on.add(c.id);
        this.karyoAllowed = on;
        this._renderKaryotype();
    }

    async _copyKaryoFilter(button) {
        const text = this._karyoFilter().lines.map(line => `SystemCallFilter=${line}`).join('\n');
        try {
            await navigator.clipboard.writeText(text);
            button.textContent = 'copied';
        } catch (e) {
            button.textContent = 'no access';
        }
        setTimeout(() => { button.textContent = 'copy'; }, 1200);
    }

    // SELECT PROCESS gives the karyotype, or in a process's timeline its lineage, the room under
    // it, down to a gutter above SEQUENCER
    _layoutRightColumn() {
        const c = this.container;
        const selector = c && c.querySelector('.dna-process-selector');
        const list = selector && selector.querySelector('.dna-process-list');
        const panel = [this.karyoPanel, this.lineagePanel].find(p => p && p.isConnected && p.style.display !== 'none');
        const profile = this.profilePanel && this.profilePanel.isConnected && this.profilePanel.style.display !== 'none'
            && this.profilePanel.offsetHeight ? this.profilePanel : null;
        if (!panel && !profile) {
            if (selector) selector.style.maxHeight = '500px';
            if (list) list.style.maxHeight = '400px';
            return;
        }
        const seq = this.seqPanel;
        const lowest = panel || profile;
        const under = seq && seq.style.display !== 'none' && seq.offsetWidth
            && seq.offsetLeft + seq.offsetWidth > lowest.offsetLeft;
        const bottom = under ? seq.offsetTop - this._COLUMN.gap : c.clientHeight - 26;
        // with no process followed the profile is the lowest panel, ending where the others end
        let top = bottom + this._COLUMN.gap;
        if (panel) {
            top = Math.max(76, bottom - panel.offsetHeight);
            panel.style.top = `${top}px`;
        }
        const cs = selector && list && getComputedStyle(selector);
        const pad = cs ? parseFloat(cs.paddingTop) + parseFloat(cs.paddingBottom) : 0;
        const frame = cs ? pad + parseFloat(cs.borderTopWidth) + parseFloat(cs.borderBottomWidth) : 0;
        const others = cs ? selector.scrollHeight - pad - list.offsetHeight : 0;
        if (profile) {
            // a short window drops the profile's note before the process list goes under four
            // rows; decided on the full height, so the two never alternate
            if (!profile.classList.contains('compact')) this.profileFullH = profile.offsetHeight;
            const listed = top - 2 * this._COLUMN.gap - this.profileFullH - (cs ? selector.offsetTop : 76) - frame - others;
            profile.classList.toggle('compact', !!cs && listed < this._COLUMN.minList);
            top = Math.max(76, top - this._COLUMN.gap - profile.offsetHeight);
            profile.style.top = `${top}px`;
        }
        if (!cs) return;
        const room = top - this._COLUMN.gap - selector.offsetTop - frame;
        selector.style.maxHeight = `${Math.max(120, Math.min(500, room))}px`;
        list.style.maxHeight = `${Math.max(48, Math.min(400, room - others))}px`;
    }

    // ---- lineage: what a process inherited at fork and where it changed -------------------------

    // The kernel's rule for each trait, read under the table while the pointer is on its column
    _LINEAGE_RULES = {
        user: 'uid passes down at fork and survives exec; only root can change it, or a setuid file at exec',
        caps: 'capabilities are recomputed at every exec; a non-root exec keeps none, the bounding set caps them',
        nnp: 'no_new_privs is inherited and never cleared: setuid files and file capabilities stop working below it',
        sec: 'seccomp filters are inherited across fork and exec; a process can add one, never remove one',
        ns: 'namespaces are inherited at fork; unshare or clone flags give a process its own',
    };
    _LINEAGE_NS = { mnt: 'mount', pid: 'pid', net: 'network', user: 'user' };

    _ensureLineageStyles() {
        if (document.getElementById('kernel-dna-lineage-styles')) return;
        const style = document.createElement('style');
        style.id = 'kernel-dna-lineage-styles';
        style.textContent = `
            .dna-lin-head { display: flex; align-items: baseline; gap: 10px; }
            .dna-lin-who {
                margin-left: auto; min-width: 0; font-size: 10px; color: #58b6d8;
                white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
            }
            .dna-lin-state { margin-top: 7px; font-size: 9.5px; line-height: 13px; color: #8A8F95; }
            .dna-lin-state b { font-weight: normal; color: #D0D3D6; }
            .dna-lin-state .gain { color: #E6C15A; }
            .dna-lin-rows { position: relative; margin-top: 6px; }
            .dna-lin-rows::before {
                content: ''; position: absolute; left: 3px; top: 23px; bottom: 7px; width: 1px;
                background: rgba(88, 182, 216, 0.35);
            }
            .dna-lin-row {
                display: grid; grid-template-columns: minmax(0, 1fr) 8ch 4ch 4ch 4ch 4ch; column-gap: 6px;
                align-items: center; height: 15px; font-size: 10px; line-height: 15px; color: #8A8F95;
            }
            .dna-lin-row > span { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
            .dna-lin-row > span + span { text-align: right; }
            /* the grid's ch are the row's 10px: the column names shrink their text, not their columns */
            .dna-lin-cols { height: 14px; margin-bottom: 2px; color: #6B7076; border-bottom: 1px solid rgba(160, 170, 190, 0.2); }
            .dna-lin-cols > span { font-size: 8.5px; letter-spacing: 0.8px; }
            .dna-lin-gen { cursor: pointer; }
            .dna-lin-gen:hover { background: rgba(160, 170, 190, 0.08); }
            .dna-lin-gen.self { cursor: default; background: rgba(88, 182, 216, 0.12); }
            .dna-lin-name { position: relative; padding-left: 13px; color: #9aa3ad; }
            .dna-lin-gen.self .dna-lin-name { color: #c8ccd4; }
            .dna-lin-node {
                position: absolute; left: 1px; top: 5px; width: 5px; height: 5px; box-sizing: border-box;
                border: 1px solid rgba(88, 182, 216, 0.7); border-radius: 50%; background: rgb(12, 18, 28);
            }
            .dna-lin-node.changed { border-radius: 0; transform: rotate(45deg); border-color: #58b6d8; }
            .dna-lin-node.gain { border-color: #E6C15A; }
            .dna-lin-node.adopted { border-style: dashed; }
            .dna-lin-gen.self .dna-lin-node { background: #58b6d8; }
            .dna-lin-gen.self .dna-lin-node.gain { background: #E6C15A; }
            .dna-lin-row .drop { color: #58b6d8; }
            .dna-lin-row .gain { color: #E6C15A; }
            .dna-lin-row .lit { color: #D0D3D6; }
            .dna-lin-kids {
                height: 13px; margin-top: 2px; padding-left: 13px; font-size: 9.5px; line-height: 13px; color: #6B7076;
                white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
            }
            .dna-lin-kids.walk { cursor: pointer; }
            .dna-lin-kids.walk:hover { color: #9aa3ad; }
            .dna-lin-what {
                height: 13px; margin-top: 6px; padding-top: 6px; border-top: 1px solid rgba(160, 170, 190, 0.2);
                font-size: 9.5px; line-height: 13px; color: #D0D3D6; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
            }
            .dna-lin-what.gain { color: #E6C15A; }
            .dna-lin-rule { height: 26px; margin-top: 2px; font-size: 9.5px; line-height: 13px; color: #8A8F95; overflow: hidden; }
        `;
        document.head.appendChild(style);
    }

    _ensureLineage() {
        if (this.lineagePanel && this.lineagePanel.isConnected) return this.lineagePanel;
        this._ensureKaryoStyles();
        this._ensureLineageStyles();
        const el = (cls, text) => {
            const node = document.createElement('div');
            node.className = cls;
            if (text) node.textContent = text;
            return node;
        };
        const panel = el('dna-lineage');
        const head = el('dna-lin-head');
        const title = document.createElement('span');
        title.className = 'dna-karyo-title';
        title.textContent = 'LINEAGE';
        const who = document.createElement('span');
        who.className = 'dna-lin-who';
        head.append(title, who);
        const rows = el('dna-lin-rows');
        rows.addEventListener('mouseover', (ev) => {
            const cell = ev.target.closest('[data-trait]');
            if (!cell) return;
            this.lineageHover = { index: Number(cell.parentNode.dataset.index), trait: cell.dataset.trait };
            this._readLineageHover();
        });
        rows.addEventListener('mouseleave', () => {
            this.lineageHover = null;
            this._readLineageHover();
        });
        rows.addEventListener('click', (ev) => {
            const row = ev.target.closest('.dna-lin-gen');
            if (row) this._followLineage(Number(row.dataset.pid));
        });
        const kids = el('dna-lin-kids');
        kids.addEventListener('click', () => {
            const data = this.lineageData;
            const first = data && Array.isArray(data.children) && data.children[0];
            if (first) this._followLineage(first.pid);
        });
        panel.append(head, el('dna-lin-state'), rows, kids, el('dna-lin-what'), el('dna-lin-rule'));
        panel.style.display = 'none';
        this.container.appendChild(panel);
        if (this.columnObserver) this.columnObserver.observe(panel);
        this.lineagePanel = panel;
        return panel;
    }

    // Shown while the timeline follows one process; each refresh of the timeline reads it again,
    // since a process may change its credentials, add a filter or exit
    _syncLineage() {
        if (this.phone) return;
        const pid = this.isActive && this.timelineMode && this.selectedPid ? this.selectedPid : null;
        if (!pid) {
            if (this.lineagePanel) this.lineagePanel.style.display = 'none';
            this.lineagePid = null;
            this.lineageData = null;
            this.lineageHover = null;
            this._layoutRightColumn();
            this._syncFingerprint();
            this._syncProfile();
            return;
        }
        const panel = this._ensureLineage();
        const fresh = this.lineagePid !== pid || panel.style.display === 'none';
        if (this.lineagePid !== pid) {
            this.lineagePid = pid;
            this.lineageData = null;
            this.lineageHover = null;
        }
        panel.style.display = '';
        if (fresh) this._renderLineage();
        this._readLineage(pid);
        this._syncFingerprint();
    }

    async _readLineage(pid) {
        const read = ++this.lineageRead;
        let data = null;
        try {
            const response = this._learnYou(await fetch(`/api/process/${pid}/lineage?traits=1`, { cache: 'no-store' }));
            data = await response.json();
        } catch (e) {
            data = null;
        }
        if (read !== this.lineageRead || pid !== this.lineagePid) return;
        // a process that has exited keeps the lineage last read, marked gone
        if (data && Array.isArray(data.chain) && data.chain.length) this.lineageData = data;
        else if (this.lineageData) this.lineageData = { ...this.lineageData, gone: true };
        else this.lineageData = { chain: [], gone: true };
        this._renderLineage();
        this._syncProfile();
    }

    _followLineage(pid) {
        if (!Number.isInteger(pid) || pid <= 0 || pid === this.selectedPid) return;
        this.selectedPid = pid;
        this.selectedLife = null;
        this.timeStart = null;
        this.currentTimelineHeight = 0;
        this.renderTimeline();
    }

    // ---- behavioural fingerprint: whether the followed process acts like its unit ---------------

    // Share of new steps from which a process reads as foreign. On PROD's 27–28 Nov no ordinary
    // window went over 0.19 (nginx), a shell in nginx takes 1.0. Likeness flags nothing: a
    // gunicorn master or a burst of clones is unlike its unit's mix in 122 of 6174 processes there.
    _FP_UNSEEN = 0.3;
    _FP_NOTES = {
        similarity: "how alike its steps and its unit's steps in training are: 1 − their Jensen–Shannon distance",
        nearest: 'the unit whose training steps are nearest; units that only accept, or only connect to the app, read alike',
        unseen: 'steps its unit never took in training, by share; Stage 8 scores those by the whole machine, so they pass it',
        score: 'Stage 8: how unlikely its window is for its unit, mean nats a step; a mutation from the threshold on',
        drift: "its unit's steps over about the last hour against the unit's training",
    };
    _FP_REASONS = {
        session: "a process of a login session: no fingerprint, an admin's work stays unnamed",
        'no-calls': 'no security-relevant calls lately: the fingerprint reads the security stream only',
        stale: "the broker's fingerprints have stopped coming in",
        'no-broker': 'the broker writes no fingerprints here',
        invalid: "the broker's fingerprints could not be read",
    };

    _ensureFingerprintStyles() {
        if (document.getElementById('kernel-dna-fp-styles')) return;
        const style = document.createElement('style');
        style.id = 'kernel-dna-fp-styles';
        style.textContent = `
            .dna-fingerprint {
                position: absolute; left: 20px; width: ${this._COLUMN.width}px; box-sizing: border-box;
                padding: 11px 13px 10px; z-index: 1001; color: #c8ccd4; font-family: 'Share Tech Mono', monospace;
                background: rgba(12, 18, 28, 0.95); border: 1px solid rgba(160, 170, 190, 0.35); border-radius: 4px;
            }
            .dna-fp-gel { margin-top: 8px; }
            .dna-fp-lane { display: grid; grid-template-columns: 54px 1fr; align-items: center; height: 13px; font-size: 9px; color: #6B7076; }
            .dna-fp-bands { display: flex; gap: 4px; height: 9px; }
            .dna-fp-band { flex: 1; }
            .dna-fp-rows { margin-top: 7px; }
            .dna-fp-row { display: grid; grid-template-columns: 92px minmax(0, 1fr); align-items: center; height: 15px; font-size: 10px; color: #8A8F95; }
            .dna-fp-row > b { font-weight: normal; color: #D0D3D6; text-align: right; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
            .dna-fp-row > b.alert { color: #E6C15A; }
            .dna-fp-bar { display: inline-block; width: 74px; height: 4px; margin-right: 7px; vertical-align: middle; background: rgba(160, 170, 190, 0.18); }
            .dna-fp-bar > i { display: block; height: 100%; background: #58b6d8; }
            .dna-fp-note {
                height: 26px; margin-top: 6px; padding-top: 6px; border-top: 1px solid rgba(160, 170, 190, 0.2);
                font-size: 9.5px; line-height: 13px; color: #8A8F95; overflow: hidden;
            }
            .dna-fingerprint.compact .dna-fp-gel,
            .dna-fingerprint.compact .dna-fp-rows:not(:empty) + .dna-fp-note { display: none; }
        `;
        document.head.appendChild(style);
    }

    _ensureFingerprint() {
        if (this.fpPanel && this.fpPanel.isConnected) return this.fpPanel;
        this._ensureKaryoStyles();
        this._ensureLineageStyles();
        this._ensureFingerprintStyles();
        const el = (cls, text) => {
            const node = document.createElement('div');
            node.className = cls;
            if (text) node.textContent = text;
            return node;
        };
        const panel = el('dna-fingerprint');
        const head = el('dna-lin-head');
        const title = document.createElement('span');
        title.className = 'dna-karyo-title';
        title.textContent = 'BEHAVIORAL FINGERPRINT';
        const who = document.createElement('span');
        who.className = 'dna-lin-who';
        head.append(title, who);
        panel.append(head, el('dna-fp-gel'), el('dna-fp-rows'), el('dna-fp-note'));
        panel.addEventListener('mouseover', (ev) => {
            const target = ev.target.closest('[data-fp]');
            this.fpHover = target ? target.dataset.fp : null;
            this._readFingerprintNote();
        });
        panel.addEventListener('mouseleave', () => {
            this.fpHover = null;
            this._readFingerprintNote();
        });
        panel.style.display = 'none';
        this.container.appendChild(panel);
        if (this.columnObserver) this.columnObserver.observe(panel);
        this.fpPanel = panel;
        return panel;
    }

    // Shown with the lineage while the timeline follows one process, read again at each refresh
    _syncFingerprint() {
        const pid = this.isActive && this.timelineMode && this.selectedPid ? this.selectedPid : null;
        if (!pid) {
            if (this.fpPanel) this.fpPanel.style.display = 'none';
            this.fpPid = null;
            this.fpData = null;
            this.fpHover = null;
            this._layoutLeftColumn();
            return;
        }
        const panel = this._ensureFingerprint();
        if (this.fpPid !== pid) {
            this.fpPid = pid;
            this.fpData = null;
            this.fpHover = null;
        }
        if (panel.style.display === 'none' || !this.fpData) {
            panel.style.display = '';
            this._renderFingerprint();
        }
        this._layoutLeftColumn();
        this._readFingerprint(pid);
    }

    async _readFingerprint(pid) {
        const read = ++this.fpRead;
        let data = null;
        try {
            const response = this._learnYou(await fetch(`/api/process/${pid}/fingerprint`, { cache: 'no-store' }));
            data = await response.json();
        } catch (e) {
            data = null;
        }
        if (read !== this.fpRead || pid !== this.fpPid) return;
        this.fpData = data && typeof data === 'object' ? data : { available: false, reason: 'no-broker' };
        this._renderFingerprint();
        this._syncProfile();
    }

    _renderFingerprint() {
        const panel = this.fpPanel;
        if (!panel) return;
        const d = this.fpData;
        const gel = panel.querySelector('.dna-fp-gel');
        const rows = panel.querySelector('.dna-fp-rows');
        panel.querySelector('.dna-lin-who').textContent =
            `${d && d.unit ? this._seqUnitLabel(d.unit) : 'pid'} · ${this.fpPid}`;
        gel.replaceChildren();
        rows.replaceChildren();
        if (d && d.available) {
            // two lanes of one band a step, as a gel holds a sample beside its reference
            const steps = Array.isArray(d.steps) ? d.steps : [];
            [['process', 'process'], ['training', 'unit']].forEach(([label, key]) => {
                const lane = document.createElement('div');
                lane.className = 'dna-fp-lane';
                const name = document.createElement('span');
                name.textContent = label;
                const bands = document.createElement('div');
                bands.className = 'dna-fp-bands';
                steps.forEach((s, i) => {
                    const band = document.createElement('div');
                    band.className = 'dna-fp-band';
                    band.dataset.fp = `step:${i}`;
                    const family = this.seqFamilies[this.seqFamilyOf[s.to]];
                    band.style.background = family ? family.color : '#8A8F95';
                    band.style.opacity = s[key] > 0 ? (0.25 + 0.75 * Math.sqrt(s[key])).toFixed(2) : '0.07';
                    bands.appendChild(band);
                });
                lane.append(name, bands);
                gel.appendChild(lane);
            });
            const row = (key, label, value, alert, bar) => {
                const line = document.createElement('div');
                line.className = 'dna-fp-row';
                line.dataset.fp = key;
                const name = document.createElement('span');
                name.textContent = label;
                const cell = document.createElement('b');
                if (alert) cell.className = 'alert';
                if (bar !== undefined) {
                    const track = document.createElement('span');
                    track.className = 'dna-fp-bar';
                    const fill = document.createElement('i');
                    fill.style.width = `${Math.round(100 * bar)}%`;
                    track.appendChild(fill);
                    cell.appendChild(track);
                }
                cell.appendChild(document.createTextNode(value));
                line.append(name, cell);
                rows.appendChild(line);
            };
            const own = typeof d.similarity === 'number' ? d.similarity : null;
            const near = Array.isArray(d.nearest) && d.nearest[0];
            if (own === null) row('similarity', 'DNA similarity', `${this._seqUnitLabel(d.unit)} not in training`);
            else row('similarity', 'DNA similarity', `${(100 * own).toFixed(1)}%`, false, own);
            row('nearest', 'reads like', !near ? 'no unit in training'
                : near.unit === d.unit ? `its own unit · ${near.similarity.toFixed(2)}`
                    : `${this._seqUnitLabel(near.unit)} · ${near.similarity.toFixed(2)}`);
            const unseen = typeof d.unseen === 'number' ? d.unseen : null;
            row('unseen', 'new steps', unseen === null ? '—' : `${Math.round(100 * unseen)}%`,
                unseen !== null && unseen >= this._FP_UNSEEN);
            const over = typeof d.score === 'number' && typeof d.threshold === 'number' && d.score >= d.threshold;
            row('score', 'anomaly score', typeof d.score === 'number'
                ? `${d.score.toFixed(2)} / ${typeof d.threshold === 'number' ? d.threshold.toFixed(1) : '?'}` : 'window too short', over);
            row('drift', 'baseline drift', typeof d.drift === 'number' ? `${(100 * d.drift).toFixed(1)}%` : 'too few calls lately');
        }
        this._readFingerprintNote();
    }

    _readFingerprintNote() {
        const panel = this.fpPanel;
        if (!panel) return;
        const note = panel.querySelector('.dna-fp-note');
        const d = this.fpData;
        if (!d) {
            note.textContent = 'reading…';
            return;
        }
        if (!d.available) {
            note.textContent = this._FP_REASONS[d.reason] || this._FP_REASONS['no-calls'];
            return;
        }
        const hover = this.fpHover || '';
        const step = hover.startsWith('step:') && Array.isArray(d.steps) ? d.steps[Number(hover.slice(5))] : null;
        const pct = v => `${Math.round(100 * v)}%`;
        if (step) {
            note.textContent = `${step.from} → ${step.to} · this process ${pct(step.process)} · ` +
                `${this._seqUnitLabel(d.unit)} in training ${pct(step.unit)}`;
        } else if (this._FP_NOTES[hover]) {
            note.textContent = this._FP_NOTES[hover];
        } else {
            note.textContent = `its last ${d.calls || '?'} calls, step to step, against ${this._seqUnitLabel(d.unit)} and every unit in training`;
        }
    }

    // ---- behavioural profile: the followed process's unit by kernel subsystem --------------------

    // in kernel_ai/services/syscall_subsystems.py order, legs clockwise from the top
    _PROFILE_PARTS = {
        net: { label: 'NET', where: 'net/' },
        fs: { label: 'FS', where: 'fs/, io_uring/, block/' },
        sched: { label: 'SCHED', where: 'the rest of kernel/' },
        mm: { label: 'MM', where: 'mm/' },
        ipc: { label: 'IPC', where: 'ipc/' },
        sec: { label: 'SEC', where: 'security/, credentials and filters in kernel/' },
        drv: { label: 'DRV', where: 'drivers/' },
    };
    _PROFILE_REASONS = {
        'unit-not-seen': "the sensor has not counted this unit's calls yet",
        stale: "the sensor's call counts have stopped coming in",
    };
    // the genome snapshot is republished every five seconds, the timeline refreshes as often
    _PROFILE_EVERY_MS = 4000;
    // A dial: an arm a subsystem, stowed at its port on the ring until the counts come, then
    // deployed busiest first, joint by joint from the ring out. Reach and thickness follow the
    // square root of the share, the busiest arm ending in a reticle; a tick a kind of call,
    // cyan while it is being made, amber for a kind new in the day, and along an arm with any
    // being made a pulse runs out at each reading; none: the arm stays in.
    _DIAL = {
        w: 146, h: 120, ring: 21, reach: [6, 46], width: [1.2, 3.4],
        unfoldMs: 1100, staggerMs: 120, pulseMs: 900, tick: 1.8,
    };
    // each segment's share of the arm, the turn at each joint deployed and stowed, the width at
    // each joint
    _DIAL_ARM = {
        split: [0.2, 0.32, 0.26, 0.22], bend: [0.12, -0.3, 0.26, -0.16],
        fold: [1.2, -2.4, 2.4, -2.4], taper: [1, 0.85, 0.72, 0.6, 0.5],
    };
    // The ring is the system call boundary, graduated in tenths of the unit's CPU time; the arc
    // from the top is the share spent in ring 0. Under the ring each arm goes on as a root toward
    // the hub, as deep as the log of what the kernel holds for the unit in that directory between
    // lo and hi, a cross-tick at each power of ten; security/ and drivers/ hold nothing cgroups
    // count per unit. The roots' ends are the core's corners
    _DIAL_ROOT = {
        net: { lo: 4096, hi: 16 * 2 ** 20 },
        fs: { lo: 64 * 1024, hi: 2 ** 30 },
        sched: { lo: 1, hi: 512 },
        mm: { lo: 64 * 1024, hi: 2 ** 30 },
        ipc: { lo: 4096, hi: 256 * 2 ** 20 },
    };

    _ensureProfileStyles() {
        if (document.getElementById('kernel-dna-profile-styles')) return;
        const style = document.createElement('style');
        style.id = 'kernel-dna-profile-styles';
        style.textContent = `
            .dna-profile {
                position: absolute; right: 20px; width: ${this._COLUMN.width}px; box-sizing: border-box;
                padding: 11px 13px 10px; z-index: 1001; font-family: 'Share Tech Mono', monospace; color: #c8ccd4;
                background: rgba(12, 18, 28, 0.95); border: 1px solid rgba(160, 170, 190, 0.35); border-radius: 4px;
            }
            .dna-prof-body { display: flex; align-items: center; gap: 14px; margin-top: 8px; }
            .dna-prof-dial { flex: none; display: block; width: ${this._DIAL.w}px; height: ${this._DIAL.h}px; }
            .dna-prof-dial * { pointer-events: none; }
            .dna-prof-dial .ring { fill: none; stroke: rgba(208, 211, 214, 0.6); stroke-width: 0.5; }
            .dna-prof-dial .scale { fill: none; stroke: rgba(138, 143, 149, 0.8); stroke-width: 0.35; }
            .dna-prof-dial .core { fill: none; stroke: rgba(208, 211, 214, 0.5); stroke-width: 0.45; stroke-linejoin: miter; }
            .dna-prof-dial .hub { fill: none; stroke: rgba(138, 143, 149, 0.7); stroke-width: 0.35; }
            .dna-prof-dial .hub.dash { stroke-dasharray: 0.8 1.2; }
            .dna-prof-dial .r0 { fill: none; stroke: #D0D3D6; stroke-width: 1.5; }
            .dna-prof-dial .r0-mark { fill: none; stroke: #D0D3D6; stroke-width: 0.5; }
            .dna-prof-dial .hot .r0, .dna-prof-dial .hot .r0-mark { stroke: #58b6d8; }
            .dna-prof-dial .root { fill: none; stroke: rgba(208, 211, 214, 0.7); stroke-width: 0.45; }
            .dna-prof-dial .root.live { stroke: #58b6d8; }
            .dna-prof-dial .root-end { fill: rgb(12, 18, 28); stroke: rgba(208, 211, 214, 0.85); stroke-width: 0.4; }
            .dna-prof-dial .hot .root, .dna-prof-dial .hot .root-end { stroke: #58b6d8; }
            .dna-prof-dial .beams { fill: rgb(12, 18, 28); stroke: rgba(208, 211, 214, 0.85); stroke-width: 0.5; stroke-linejoin: miter; }
            .dna-prof-dial .nodes, .dna-prof-dial .tip { fill: rgb(12, 18, 28); stroke: rgba(208, 211, 214, 0.85); stroke-width: 0.45; }
            .dna-prof-dial .pip { fill: #D0D3D6; }
            .dna-prof-dial .ticks { fill: none; stroke: rgba(138, 143, 149, 0.8); stroke-width: 0.35; }
            .dna-prof-dial .ticks.live { stroke: #58b6d8; stroke-width: 0.45; }
            .dna-prof-dial .ticks.fresh { stroke: #E6C15A; stroke-width: 0.45; }
            .dna-prof-dial .pulse { fill: none; stroke: #58b6d8; stroke-width: 1; stroke-linecap: round; stroke-linejoin: round; }
            .dna-prof-dial .key { fill: #8A8F95; font-size: 6.5px; text-anchor: middle; dominant-baseline: central; }
            .dna-prof-dial .idle .nodes { stroke: rgba(138, 143, 149, 0.6); }
            .dna-prof-dial .hot .beams, .dna-prof-dial .hot .nodes, .dna-prof-dial .hot .tip { stroke: #58b6d8; }
            .dna-prof-dial .hot .pip { fill: #58b6d8; }
            .dna-prof-dial .hot .key { fill: #58b6d8; }
            .dna-prof-dial .hit { fill: none; stroke: transparent; stroke-width: 9; stroke-linecap: round; pointer-events: stroke; }
            .dna-prof-dial .hit.ring-hit { stroke-width: 4; }
            .dna-prof-legend { flex: 1; min-width: 0; }
            .dna-prof-row {
                display: grid; grid-template-columns: 12px minmax(0, 1fr) auto; column-gap: 6px; align-items: center;
                height: 13px; font-size: 10px; color: #8A8F95; cursor: default;
            }
            .dna-prof-row > i { font-style: normal; font-size: 8px; color: #8A8F95; text-align: right; }
            .dna-prof-row.new > i { color: #E6C15A; }
            .dna-prof-row > b { font-weight: normal; color: #D0D3D6; text-align: right; }
            .dna-prof-row.hot { color: #c8ccd4; }
            .dna-prof-row.r0 { margin-top: 5px; }
            .dna-prof-note {
                height: 52px; margin-top: 7px; padding-top: 6px; border-top: 1px solid rgba(160, 170, 190, 0.2);
                font-size: 9.5px; line-height: 13px; color: #8A8F95; overflow: hidden;
            }
            .dna-profile.compact .dna-prof-note, .dna-profile.compact .dna-prof-row.r0 { display: none; }
            .dna-profile.compact .dna-prof-dial { width: ${this._DIAL.w * 0.75}px; height: ${this._DIAL.h * 0.75}px; }
            @media (max-width: 960px) { .dna-profile, .dna-fingerprint { display: none !important; } }
        `;
        document.head.appendChild(style);
    }

    _ensureProfile() {
        if (this.profilePanel && this.profilePanel.isConnected) return this.profilePanel;
        this._ensureKaryoStyles();
        this._ensureLineageStyles();
        this._ensureProfileStyles();
        const el = (cls) => {
            const node = document.createElement('div');
            node.className = cls;
            return node;
        };
        const panel = el('dna-profile');
        const head = el('dna-lin-head');
        const title = document.createElement('span');
        title.className = 'dna-karyo-title';
        title.textContent = 'BEHAVIORAL PROFILE';
        const who = document.createElement('span');
        who.className = 'dna-lin-who';
        head.append(title, who);
        const body = el('dna-prof-body');
        const { w, h } = this._DIAL;
        const dial = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        dial.setAttribute('class', 'dna-prof-dial');
        dial.setAttribute('width', w);
        dial.setAttribute('height', h);
        dial.setAttribute('viewBox', `0 0 ${w} ${h}`);
        body.append(dial, el('dna-prof-legend'));
        this._dialBuild(dial);
        panel.append(head, body, el('dna-prof-note'));
        panel.addEventListener('mouseover', (ev) => {
            const target = ev.target.closest('[data-prof]');
            const hover = target ? target.getAttribute('data-prof') : null;
            if (hover === this.profileHover) return;
            this.profileHover = hover;
            this._readProfileHover();
        });
        panel.addEventListener('mouseleave', () => {
            this.profileHover = null;
            this._readProfileHover();
        });
        panel.style.display = 'none';
        this.container.appendChild(panel);
        if (this.columnObserver) this.columnObserver.observe(panel);
        this.profilePanel = panel;
        if (!this.profileInterval) {
            this.profileInterval = setInterval(() => {
                if (!document.hidden) this._syncProfile();
            }, this._PROFILE_EVERY_MS);
        }
        return panel;
    }

    // The fingerprint names the unit as the page does; a process without security calls has
    // its unit from the lineage
    _profileUnitOf() {
        const fp = this.fpData;
        if (fp && fp.pid === this.selectedPid && fp.unit) return fp.unit;
        const chain = this.lineageData && Array.isArray(this.lineageData.chain) ? this.lineageData.chain : [];
        const self = chain.find(gen => gen.pid === this.selectedPid);
        return self && self.traits && self.traits.unit ? self.traits.unit : null;
    }

    // Only while a process is followed: its unit's
    _syncProfile() {
        if (!this.isActive || !this.container) return;
        if (!(this.timelineMode && this.selectedPid)) {
            if (this.profilePanel) this.profilePanel.style.display = 'none';
            this.profileUnit = null;
            this.profileData = null;
            this.anatomyData = null;
            this.profileHover = null;
            this._layoutRightColumn();
            return;
        }
        const unit = this._profileUnitOf();
        const panel = this._ensureProfile();
        const fresh = unit !== this.profileUnit;
        if (fresh) {
            this.profileUnit = unit;
            this.profileData = null;
            this.anatomyData = null;
            this.profileHover = null;
        }
        if (panel.style.display === 'none' || fresh) {
            panel.style.display = '';
            this._dialFold();
            this._renderProfile();
        }
        this._layoutRightColumn();
        // a little short of the period, or the timer's jitter skips every other reading
        if (unit && (fresh || Date.now() - this.profileAt >= this._PROFILE_EVERY_MS - 500)) this._readProfile();
    }

    async _readProfile() {
        const read = ++this.profileRead;
        const unit = this.profileUnit;
        this.profileAt = Date.now();
        const ask = async (path) => {
            try {
                const response = this._learnYou(await fetch(`${path}?unit=${encodeURIComponent(unit)}`, { cache: 'no-store' }));
                const data = await response.json();
                return data && typeof data === 'object' ? data : { available: false };
            } catch (e) {
                return { available: false };
            }
        };
        const [data, anatomy] = await Promise.all([ask('/api/syscall-genome'), ask('/api/organism')]);
        if (read !== this.profileRead || unit !== this.profileUnit) return;
        this.profileData = data;
        this.anatomyData = anatomy;
        this._renderProfile();
    }

    _profileRows() {
        const d = this.profileData;
        const rows = d && d.available && Array.isArray(d.subsystems) ? d.subsystems : [];
        const total = rows.reduce((sum, row) => sum + (row.calls || 0), 0);
        return { rows: rows.filter(row => this._PROFILE_PARTS[row.id]), total };
    }

    _renderProfile() {
        const panel = this.profilePanel;
        if (!panel) return;
        const unit = this.profileUnit;
        panel.querySelector('.dna-lin-who').textContent = unit ? this._seqUnitLabel(unit) : `pid ${this.selectedPid}`;
        const legend = panel.querySelector('.dna-prof-legend');
        legend.replaceChildren();
        const { rows, total } = this._profileRows();
        if (rows.length) this._dialAim(rows);
        const ids = Object.keys(this._PROFILE_PARTS);
        rows.forEach(row => {
            const share = total ? row.calls / total : 0;
            const isNew = row.new > 0;
            const line = document.createElement('div');
            line.className = `dna-prof-row${isNew ? ' new' : ''}`;
            line.setAttribute('data-prof', row.id);
            const key = document.createElement('i');
            key.textContent = String(ids.indexOf(row.id) + 1).padStart(2, '0');
            const name = document.createElement('span');
            name.textContent = this._PROFILE_PARTS[row.id].label;
            const pct = document.createElement('b');
            pct.textContent = !row.calls ? '—' : share < 0.001 ? '<0.1%' : `${(100 * share).toFixed(1)}%`;
            line.append(key, name, pct);
            legend.appendChild(line);
        });
        if (rows.length) {
            const ring0 = this._profileRing0();
            const line = document.createElement('div');
            line.className = 'dna-prof-row r0';
            line.setAttribute('data-prof', 'ring0');
            const key = document.createElement('i');
            key.textContent = 'R0';
            const name = document.createElement('span');
            name.textContent = 'RING 0';
            const pct = document.createElement('b');
            pct.textContent = ring0 ? `${(100 * ring0.share).toFixed(1)}%` : '—';
            line.append(key, name, pct);
            legend.appendChild(line);
        }
        this._dialDepth();
        this._readProfileHover();
    }

    _profileRing0() {
        const a = this.anatomyData;
        const r0 = a && a.available && a.ring0;
        return r0 && typeof r0.share === 'number' ? r0 : null;
    }

    // What the kernel holds for the unit under each arm, and whether the arm's root is moving
    // something now: only the disk under fs/ is a rate
    _profileDepth(id) {
        const a = this.anatomyData;
        const d = a && a.available && a.depth ? a.depth[id] : null;
        if (!d) return null;
        const num = v => (typeof v === 'number' ? v : null);
        if (id === 'net') return { value: num(d.sock), live: false };
        if (id === 'fs') return { value: num(d.cache), live: num(d.block_bps) > 0 };
        if (id === 'sched') return { value: num(d.tasks), live: false };
        if (id === 'mm') return num(d.anon) === null ? null : { value: d.anon + (num(d.kernel) || 0), live: false };
        if (id === 'ipc') return { value: num(d.shmem), live: false };
        return null;
    }

    _dialRandom(seed) {
        let h = 2166136261;
        for (const ch of seed) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
        return () => {
            h = Math.imul(h ^ (h >>> 15), 2246822507);
            h = Math.imul(h ^ (h >>> 13), 3266489909);
            h ^= h >>> 16;
            return (h >>> 0) / 4294967296;
        };
    }

    // The core and each arm keep their uneven shapes from a seed of their name, so the dial
    // looks the same on every visit
    _dialBuild(svg) {
        const ns = 'http://www.w3.org/2000/svg';
        const node = (tag, attrs, parent) => {
            const el = document.createElementNS(ns, tag);
            Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, v));
            if (parent) parent.appendChild(el);
            return el;
        };
        const { w, h, ring, reach, width } = this._DIAL;
        const A = this._DIAL_ARM;
        const cx = w / 2;
        const cy = h / 2;
        const f = v => v.toFixed(1);
        const pt = p => `${f(p[0])} ${f(p[1])}`;
        const at = (r, a) => [cx + r * Math.cos(a), cy + r * Math.sin(a)];
        // under the arms: the ring graduated inside every 2% of the CPU time, ring 0's arc on it,
        // the core of the roots' ends, a dashed hub
        let scale = '';
        for (let k = 0; k < 50; k++) {
            const a = (k / 50) * 2 * Math.PI - Math.PI / 2;
            scale += `M ${pt(at(ring, a))} L ${pt(at(ring - (k % 5 ? 1 : 2.2), a))} `;
        }
        node('circle', { class: 'ring', cx, cy, r: ring }, svg);
        node('path', { class: 'scale', d: scale.trim() }, svg);
        const core = node('path', { class: 'core', opacity: 0 }, svg);
        const hub = ring * 0.24;
        node('circle', { class: 'hub dash', cx, cy, r: f(hub) }, svg);
        node('path', { class: 'hub', d: `M ${f(cx - 1.4)} ${f(cy)} h 2.8 M ${f(cx)} ${f(cy - 1.4)} v 2.8` }, svg);
        const r0g = node('g', { class: 'ring0', 'data-prof': 'ring0' }, svg);
        const r0 = {
            arc: node('path', { class: 'r0' }, r0g),
            mark: node('path', { class: 'r0-mark' }, r0g),
        };
        node('circle', { class: 'hit ring-hit', cx, cy, r: ring }, r0g);
        const ids = Object.keys(this._PROFILE_PARTS);
        const arms = {};
        ids.forEach((id, i) => {
            const rand = this._dialRandom(id);
            const g = node('g', { class: 'arm idle', 'data-prof': id }, svg);
            // ticks under the beams, so they stand off the beam's edge
            const paths = {};
            ['root', 'root-end', 'ticks', 'ticks live', 'ticks fresh', 'beams', 'nodes', 'tip', 'pip', 'pulse', 'hit'].forEach(cls => {
                paths[cls.replace('ticks ', '').replace('root-end', 'rootEnd')] = node('path', { class: cls }, g);
            });
            const key = node('text', { class: 'key', opacity: 0 }, g);
            key.textContent = String(i + 1).padStart(2, '0');
            const angle = -Math.PI / 2 + (i + (rand() - 0.5) * 0.3) * 2 * Math.PI / ids.length;
            const split = A.split.map(v => v * (0.8 + 0.4 * rand()));
            const sum = split.reduce((a, b) => a + b, 0);
            const ax = Math.abs(Math.cos(angle));
            const ay = Math.abs(Math.sin(angle));
            arms[id] = {
                g, paths, key, angle,
                // the arms either side mirror each other
                side: Math.cos(angle) >= 0 ? 1 : -1,
                split: split.map(v => v / sum),
                bends: A.bend.map(v => v * (0.7 + 0.6 * rand())),
                // as far as the frame lets the arm and its number go along its direction
                room: Math.min(ax > 1e-6 ? cx / ax : Infinity, ay > 1e-6 ? cy / ay : Infinity) - 10 - ring,
                t: 0, from: 0, to: 0, start: 0,
                len: reach[0], width: width[0], aimLen: reach[0], aimWidth: width[0],
                kinds: 0, live: 0, fresh: 0, lead: false, lift: 0, pulse: 0, pulseAt: -1, pulseAmp: 0, drawn: '',
                depth: 0, aimDepth: 0, hasRoot: false, rootLive: false, decades: [],
            };
        });
        if (this.dial && this.dial.raf) cancelAnimationFrame(this.dial.raf);
        // a root starts under the scale's long ticks and reaches no closer than just off the hub
        this.dial = {
            arms, cx, cy, raf: null, last: 0, unfolded: false,
            core, r0, r0Share: 0, aimR0: 0, shown: false, coreDrawn: '',
            rootTop: ring - 2.6, rootIn: hub + 1.3,
        };
        this._dialDraw();
    }

    _dialDepth() {
        const dial = this.dial;
        if (!dial) return;
        const ring0 = this._profileRing0();
        dial.aimR0 = ring0 ? Math.min(1, Math.max(0, ring0.share)) : 0;
        dial.shown = !!(this.anatomyData && this.anatomyData.available);
        Object.entries(dial.arms).forEach(([id, arm]) => {
            const scale = this._DIAL_ROOT[id];
            const depth = scale ? this._profileDepth(id) : null;
            const value = depth && depth.value > 0 ? depth.value : 0;
            arm.hasRoot = value > 0;
            arm.rootLive = !!(depth && depth.live);
            arm.aimDepth = 0;
            arm.decades = [];
            if (!scale || !value) return;
            const span = Math.log(scale.hi / scale.lo);
            arm.aimDepth = value > scale.lo ? Math.min(1, Math.log(value / scale.lo) / span) : 0;
            for (let p = 10 ** Math.ceil(Math.log10(scale.lo * 1.0001)); p <= Math.min(value, scale.hi); p *= 10) {
                arm.decades.push(Math.log(p / scale.lo) / span);
            }
        });
        this._dialRun();
    }

    _dialFold() {
        const dial = this.dial;
        if (!dial) return;
        Object.values(dial.arms).forEach(arm => {
            arm.t = arm.from = arm.to = 0;
            arm.pulseAt = -1;
            arm.pulse = 0;
            arm.depth = arm.aimDepth = 0;
            arm.hasRoot = arm.rootLive = false;
            arm.decades = [];
            arm.g.setAttribute('class', 'arm idle');
        });
        dial.r0Share = dial.aimR0 = 0;
        dial.shown = false;
        dial.unfolded = false;
        this._dialDraw();
    }

    _dialRun() {
        const dial = this.dial;
        if (dial && !dial.raf) dial.raf = requestAnimationFrame(ts => this._dialTick(ts));
    }

    _dialAim(rows) {
        const dial = this.dial;
        if (!dial) return;
        const [lo, hi] = this._DIAL.reach;
        const [thin, thick] = this._DIAL.width;
        const still = this._dialStill();
        const top = Math.max(0, ...rows.map(row => row.calls || 0));
        const order = rows.filter(row => row.calls > 0).sort((a, b) => b.calls - a.calls).map(row => row.id);
        const now = performance.now();
        rows.forEach(row => {
            const arm = dial.arms[row.id];
            if (!arm) return;
            const share = row.calls > 0 && top ? Math.sqrt(row.calls / top) : 0;
            arm.aimLen = lo + (Math.min(hi, arm.room) - lo) * share;
            arm.aimWidth = thin + (thick - thin) * share;
            arm.kinds = row.distinct || 0;
            arm.live = Math.min(row.live || 0, arm.kinds);
            arm.fresh = Math.min(row.new || 0, arm.kinds);
            arm.lead = row.calls > 0 && row.id === order[0];
            if (!dial.unfolded) {
                arm.len = arm.aimLen;
                arm.width = arm.aimWidth;
            }
            const open = row.calls > 0 ? 1 : 0;
            if (open !== arm.to) {
                arm.from = arm.t;
                arm.to = open;
                arm.start = now + (dial.unfolded || still ? 0 : order.indexOf(row.id) * this._DIAL.staggerMs);
            }
            // a pulse once a reading along an arm with calls being made, the arms out of step
            if (open && arm.live && !still) {
                const ready = arm.t === 1 ? now : arm.start + this._DIAL.unfoldMs;
                arm.pulseAt = ready + 80 + 420 * Math.random();
                arm.pulseAmp = 0.45 + 0.55 * arm.live / Math.max(1, arm.kinds);
            }
            arm.g.setAttribute('class', `arm${row.calls > 0 ? '' : ' idle'}${this.profileHover === row.id ? ' hot' : ''}`);
        });
        dial.unfolded = true;
        this._dialRun();
    }

    _dialStill() {
        return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    }

    _dialTick(now) {
        const dial = this.dial;
        if (!dial) return;
        dial.raf = null;
        const still = this._dialStill();
        const dt = dial.last ? Math.min(64, now - dial.last) : 16;
        dial.last = now;
        const follow = still ? 1 : 1 - Math.exp(-dt / 220);
        const quick = still ? 1 : 1 - Math.exp(-dt / 90);
        let moving = false;
        Object.entries(dial.arms).forEach(([id, arm]) => {
            if (arm.t !== arm.to) {
                const p = still ? 1 : Math.min(1, Math.max(0, (now - arm.start) / this._DIAL.unfoldMs));
                arm.t = p < 1 ? arm.from + (arm.to - arm.from) * p : arm.to;
                moving = moving || p < 1;
            }
            arm.len += (arm.aimLen - arm.len) * follow;
            arm.width += (arm.aimWidth - arm.width) * follow;
            moving = moving || Math.abs(arm.aimLen - arm.len) > 0.05 || Math.abs(arm.aimWidth - arm.width) > 0.02;
            arm.depth += (arm.aimDepth - arm.depth) * follow;
            if (Math.abs(arm.aimDepth - arm.depth) > 0.002) moving = true;
            else arm.depth = arm.aimDepth;
            const lift = this.profileHover === id && arm.to ? 1 : 0;
            arm.lift += (lift - arm.lift) * quick;
            if (Math.abs(lift - arm.lift) > 0.01) moving = true;
            else arm.lift = lift;
            if (arm.pulseAt >= 0) {
                const p = (now - arm.pulseAt) / this._DIAL.pulseMs;
                arm.pulse = p > 0 && p < 1 ? p : 0;
                if (p >= 1) arm.pulseAt = -1;
                else moving = true;
            }
        });
        dial.r0Share += (dial.aimR0 - dial.r0Share) * follow;
        if (Math.abs(dial.aimR0 - dial.r0Share) > 0.001) moving = true;
        else dial.r0Share = dial.aimR0;
        this._dialDraw();
        const shown = this.profilePanel && this.profilePanel.isConnected && this.profilePanel.style.display !== 'none';
        if (moving && shown) dial.raf = requestAnimationFrame(ts => this._dialTick(ts));
        else dial.last = 0;
    }

    // Stowed, each segment has no length and turns back on the one before; deploying, the
    // segments run out from the ring one after another and straighten to their bend
    _dialDraw() {
        const dial = this.dial;
        if (!dial) return;
        const { ring, tick } = this._DIAL;
        const A = this._DIAL_ARM;
        const f = v => v.toFixed(1);
        const pt = p => `${f(p[0])} ${f(p[1])}`;
        const lerp = (p, q, u) => [p[0] + (q[0] - p[0]) * u, p[1] + (q[1] - p[1]) * u];
        const circle = (p, r) => `M ${f(p[0] - r)} ${f(p[1])} a ${f(r)} ${f(r)} 0 1 0 ${f(2 * r)} 0 a ${f(r)} ${f(r)} 0 1 0 ${f(-2 * r)} 0 `;
        const count = A.split.length;
        const delay = 0.12;
        // a root from the port in to its depth, an end square turned to it, a cross-tick at
        // each power of ten it passes
        const inward = (arm, depth) => {
            const r = dial.rootTop - depth * (dial.rootTop - dial.rootIn);
            return [dial.cx + r * Math.cos(arm.angle), dial.cy + r * Math.sin(arm.angle)];
        };
        const roots = [];
        Object.values(dial.arms).forEach(arm => {
            const end = inward(arm, arm.depth);
            roots.push(end);
            if (!arm.hasRoot) {
                arm.paths.root.setAttribute('d', '');
                arm.paths.rootEnd.setAttribute('d', '');
                return;
            }
            const port = [dial.cx + ring * Math.cos(arm.angle), dial.cy + ring * Math.sin(arm.angle)];
            const n = [-Math.sin(arm.angle), Math.cos(arm.angle)];
            let root = `M ${pt(port)} L ${pt(end)} `;
            arm.decades.filter(u => u <= arm.depth + 1e-6).forEach(u => {
                const P = inward(arm, u);
                root += `M ${pt([P[0] - n[0], P[1] - n[1]])} L ${pt([P[0] + n[0], P[1] + n[1]])} `;
            });
            const s = 0.9;
            const c = [Math.cos(arm.angle) * s, Math.sin(arm.angle) * s];
            arm.paths.root.setAttribute('d', root.trim());
            arm.paths.root.setAttribute('class', `root${arm.rootLive ? ' live' : ''}`);
            arm.paths.rootEnd.setAttribute('d', `M ${pt([end[0] + c[0], end[1] + c[1]])} L ${pt([end[0] + c[1], end[1] - c[0]])}`
                + ` L ${pt([end[0] - c[0], end[1] - c[1]])} L ${pt([end[0] - c[1], end[1] + c[0]])} Z`);
        });
        const coreDrawn = [dial.shown, dial.r0Share.toFixed(4), ...roots.map(pt)].join('|');
        if (coreDrawn !== dial.coreDrawn) {
            dial.coreDrawn = coreDrawn;
            dial.core.setAttribute('d', `M ${roots.map(pt).join(' L ')} Z`);
            dial.core.setAttribute('opacity', dial.shown ? 1 : 0);
            const share = dial.shown ? dial.r0Share : 0;
            const arc = (from, to) => {
                const p = [dial.cx + ring * Math.cos(from), dial.cy + ring * Math.sin(from)];
                const q = [dial.cx + ring * Math.cos(to), dial.cy + ring * Math.sin(to)];
                return `M ${pt(p)} A ${ring} ${ring} 0 ${to - from > Math.PI ? 1 : 0} 1 ${pt(q)} `;
            };
            const top = -Math.PI / 2;
            const end = top + share * 2 * Math.PI;
            let d = '';
            if (share >= 0.999) d = arc(top, top + Math.PI) + arc(top + Math.PI, top + 2 * Math.PI);
            else if (share > 0.002) d = arc(top, end);
            dial.r0.arc.setAttribute('d', d.trim());
            const at = r => pt([dial.cx + r * Math.cos(end), dial.cy + r * Math.sin(end)]);
            dial.r0.mark.setAttribute('d', d ? `M ${at(ring - 2.6)} L ${at(ring + 1.8)}` : '');
        }
        Object.values(dial.arms).forEach(arm => {
            const drawn = [arm.t, arm.len, arm.width, arm.lift, arm.pulse, arm.depth].map(v => v.toFixed(3))
                .concat([arm.lead, arm.kinds, arm.live, arm.fresh, arm.hasRoot]).join('|');
            if (drawn === arm.drawn) return;
            arm.drawn = drawn;
            const opens = A.split.map((_, k) => {
                const u = Math.min(1, Math.max(0, (arm.t - delay * k) / (1 - delay * (count - 1))));
                return 1 - Math.pow(1 - u, 3);
            });
            // a short arm runs straight: bent, its segments would crowd into a squiggle
            const straight = Math.min(1, arm.len / 30);
            const pose = lift => {
                const len = arm.len * (1 + 0.07 * lift);
                let a = arm.angle;
                const out = { joints: [[dial.cx + ring * Math.cos(a), dial.cy + ring * Math.sin(a)]], angles: [], lengths: [] };
                opens.forEach((o, k) => {
                    a += arm.side * (arm.bends[k] * straight * (1 - 0.4 * lift) * o + A.fold[k] * (1 - o));
                    const l = arm.split[k] * len * o;
                    const [x, y] = out.joints[k];
                    out.joints.push([x + l * Math.cos(a), y + l * Math.sin(a)]);
                    out.angles.push(a);
                    out.lengths.push(l);
                });
                return out;
            };
            const { joints, angles, lengths } = pose(arm.lift);
            // the pointer's target stays where the arm rests, or a lifted arm slips from under it
            const rest = arm.lift ? pose(0).joints : joints;
            const widths = A.taper.map(v => v * arm.width);
            const total = lengths.reduce((sum, l) => sum + l, 0);
            const along = d => {
                let k = 0;
                while (k < count - 1 && d > lengths[k]) d -= lengths[k++];
                return { k, u: Math.min(1, d / (lengths[k] || 1)) };
            };
            let beams = '';
            let nodes = circle(joints[0], 1.3);
            for (let k = 0; k < count; k++) {
                if (lengths[k] < 0.2) continue;
                const [P, Q] = [joints[k], joints[k + 1]];
                const n = [-Math.sin(angles[k]), Math.cos(angles[k])];
                const [hp, hq] = [widths[k] / 2, widths[k + 1] / 2];
                beams += `M ${pt([P[0] + n[0] * hp, P[1] + n[1] * hp])} L ${pt([Q[0] + n[0] * hq, Q[1] + n[1] * hq])}`
                    + ` L ${pt([Q[0] - n[0] * hq, Q[1] - n[1] * hq])} L ${pt([P[0] - n[0] * hp, P[1] - n[1] * hp])} Z `;
                if (k > 0 && lengths[k - 1] >= 3.5 && lengths[k] >= 3.5) nodes += circle(P, (widths[k] / 2 + 0.3) * opens[k]);
            }
            // the end: a pin, or on the busiest arm a reticle
            const end = joints[count];
            const endAngle = angles[count - 1];
            const o = arm.to ? opens[count - 1] : 0;
            const r = (arm.lead ? 2.4 : 1.1) * o;
            let tip = '';
            let pip = '';
            if (o > 0.01) {
                tip = circle(end, r);
                if (arm.lead) {
                    for (let q = 0; q < 4; q++) {
                        const a = endAngle + Math.PI / 4 + q * Math.PI / 2;
                        tip += `M ${pt([end[0] + Math.cos(a) * (r + 0.6), end[1] + Math.sin(a) * (r + 0.6)])}`
                            + ` L ${pt([end[0] + Math.cos(a) * (r + 1.8 * o), end[1] + Math.sin(a) * (r + 1.8 * o)])} `;
                    }
                    pip = circle(end, 0.6 * o);
                }
            }
            // a scale along the arm's outer edge, a tick a kind of call: from the ring out the
            // kinds being made now, then the rest, the kinds new in the day last, at the end
            let plain = '';
            let live = '';
            let fresh = '';
            const outer = -arm.side;
            const n = arm.kinds;
            for (let i = 0; i < n && total > 0.5; i++) {
                const { k, u } = along((i + 0.5) / n * total);
                const P = lerp(joints[k], joints[k + 1], u);
                const nrm = [-Math.sin(angles[k]) * outer, Math.cos(angles[k]) * outer];
                const half = (widths[k] + (widths[k + 1] - widths[k]) * u) / 2 + 0.5;
                const root = [P[0] + nrm[0] * half, P[1] + nrm[1] * half];
                const l = tick * opens[k];
                const line = `M ${pt(root)} L ${pt([root[0] + nrm[0] * l, root[1] + nrm[1] * l])} `;
                if (i >= n - arm.fresh) fresh += line;
                else if (i < arm.live) live += line;
                else plain += line;
            }
            let pulse = '';
            if (arm.pulse > 0 && total > 0.5) {
                const head = arm.pulse * total;
                const tail = Math.max(0, head - 5);
                pulse = `M ${[tail, (tail + head) / 2, head].map(d => {
                    const { k, u } = along(d);
                    return pt(lerp(joints[k], joints[k + 1], u));
                }).join(' L ')}`;
            }
            const gap = (arm.lead ? 2.4 + 1.8 : 1.1) + 4.5;
            arm.paths.ticks.setAttribute('d', plain.trim());
            arm.paths.live.setAttribute('d', live.trim());
            arm.paths.fresh.setAttribute('d', fresh.trim());
            arm.paths.beams.setAttribute('d', beams.trim());
            arm.paths.nodes.setAttribute('d', nodes.trim());
            arm.paths.tip.setAttribute('d', tip.trim());
            arm.paths.pip.setAttribute('d', pip.trim());
            arm.paths.pulse.setAttribute('d', pulse);
            arm.paths.pulse.setAttribute('stroke-opacity', arm.pulseAmp.toFixed(2));
            arm.key.setAttribute('x', f(end[0] + Math.cos(endAngle) * gap));
            arm.key.setAttribute('y', f(end[1] + Math.sin(endAngle) * gap));
            arm.key.setAttribute('opacity', o.toFixed(2));
            arm.paths.hit.setAttribute('d', `M ${(arm.hasRoot ? [inward(arm, arm.depth), ...rest] : rest).map(pt).join(' L ')}`);
        });
    }

    _readProfileHover() {
        const panel = this.profilePanel;
        if (!panel) return;
        const hover = this.profileHover;
        panel.querySelectorAll('[data-prof]').forEach(node => {
            node.classList.toggle('hot', node.getAttribute('data-prof') === hover);
        });
        this._dialRun();
        const note = panel.querySelector('.dna-prof-note');
        const d = this.profileData;
        if (!this.profileUnit) {
            note.textContent = 'no unit known for this process yet';
            return;
        }
        if (!d) {
            note.textContent = 'reading…';
            return;
        }
        if (!d.available) {
            const reason = d.source && d.source.reason;
            note.textContent = this._PROFILE_REASONS[reason] || this._PROFILE_REASONS.stale;
            return;
        }
        const { rows, total } = this._profileRows();
        const row = rows.find(r => r.id === hover);
        const count = n => n >= 1e9 ? `${(n / 1e9).toFixed(1)}G` : n >= 1e6 ? `${(n / 1e6).toFixed(1)}M`
            : n >= 1e3 ? `${(n / 1e3).toFixed(1)}k` : String(n);
        if (hover === 'ring0') {
            const r0 = this._profileRing0();
            const a = this.anatomyData;
            if (!r0) {
                note.textContent = 'RING 0 · the system call boundary · '
                    + (a && a.source && a.source.reason === 'unit-not-found' ? 'no cgroup of this unit now' : 'no CPU time read');
                return;
            }
            const pct = v => `${(100 * v).toFixed(v < 0.1 ? 1 : 0)}%`;
            const now = typeof a.cpu === 'number' ? ` · now ${pct(a.cpu)} of ${a.cpus} ${a.cpus === 1 ? 'CPU' : 'CPUs'}` : '';
            note.textContent = `RING 0 · the system call boundary · since it started ${pct(r0.share)} of its CPU time`
                + ` in the kernel (${r0.system_s} s), ${pct(1 - r0.share)} in its own code (${r0.user_s} s)${now}`;
            return;
        }
        if (row) {
            const part = this._PROFILE_PARTS[row.id];
            const now = row.live ? `, ${row.live} being made now` : '';
            const news = row.new ? ` · ${row.new} new in the last day` : '';
            note.textContent = (row.calls
                ? `${part.label} · ${part.where} · ${count(row.calls)} calls, ${row.distinct} ${row.distinct === 1 ? 'kind' : 'kinds'}`
                    + `${now}: ${row.top.join(', ')}${news}`
                : `${part.label} · ${part.where} · none`) + this._profileUnder(row.id);
            return;
        }
        const since = typeof d.since === 'string' ? d.since.slice(5, 16).replace('T', ' ') : '';
        note.textContent = `${count(total)} calls${since ? ` since ${since} UTC` : ''} · out: calls by kernel directory,`
            + ' a tick a kind, cyan: now, amber: new in the day · the ring: time in ring 0 · in: what the kernel holds for it';
    }

    _profileUnder(id) {
        const a = this.anatomyData;
        if (!(a && a.available)) return '';
        if (!this._DIAL_ROOT[id]) return ' · under the ring: not counted per unit';
        const d = a.depth && a.depth[id];
        if (!d) return '';
        const bytes = n => n >= 2 ** 30 ? `${(n / 2 ** 30).toFixed(1)} GB` : n >= 2 ** 20 ? `${(n / 2 ** 20).toFixed(1)} MB`
            : n >= 1024 ? `${(n / 1024).toFixed(1)} kB` : `${n} B`;
        const has = v => typeof v === 'number';
        let held = '';
        if (id === 'net' && has(d.sock)) held = `${bytes(d.sock)} socket buffers`;
        if (id === 'sched' && has(d.tasks)) held = `${d.tasks} ${d.tasks === 1 ? 'task' : 'tasks'}`;
        if (id === 'ipc' && has(d.shmem)) held = `${bytes(d.shmem)} shared memory`;
        if (id === 'mm' && has(d.anon)) held = `${bytes(d.anon)} anonymous, ${bytes(d.kernel || 0)} the kernel's own`;
        if (id === 'fs') {
            const parts = [];
            if (has(d.cache)) parts.push(`${bytes(d.cache)} page cache`);
            if (has(d.block_bps)) {
                const moved = (d.read || 0) + (d.written || 0);
                parts.push(d.block_bps ? `disk ${bytes(d.block_bps)}/s` : moved ? `disk ${bytes(moved)} since start` : 'never the disk');
            }
            held = parts.join(', ');
        }
        return held ? ` · under the ring: ${held}` : '';
    }

    // nginx, sshd and postgres write their role into the title: "nginx: worker process"
    _lineageLabel(gen) {
        const name = String(gen.name || '?');
        const cmdline = String(gen.cmdline || '');
        if (cmdline.startsWith(`${name}: `)) {
            const role = cmdline.slice(name.length + 2).split(/\s+/)[0].replace(/:$/, '');
            if (role) return `${name}: ${role}`;
        }
        return this._processLabel(gen);
    }

    _lineageChange(gen, trait) {
        const keys = { user: ['user'], caps: ['caps', 'bound'], nnp: ['nnp'], sec: ['seccomp'], ns: ['ns'] }[trait] || [];
        const found = (gen.changes || []).filter(c => keys.includes(c.trait));
        return found.find(c => c.kind === 'gain') || found[0] || null;
    }

    _lineageClass(gen, trait) {
        const change = this._lineageChange(gen, trait);
        if (!change) return '';
        if (change.userns || change.kind === 'switch') return 'lit';
        return change.kind === 'gain' ? 'gain' : 'drop';
    }

    _lineageCaps(n) {
        const full = this.lineageData && this.lineageData.caps_full;
        return n === null || n === undefined ? '?' : n === full ? 'all' : String(n);
    }

    _lineageNamespaces(kinds) {
        const names = kinds.map(k => this._LINEAGE_NS[k] || k);
        return `${names.join(', ')} namespace${names.length > 1 ? 's' : ''}`;
    }

    _lineageCells(gen) {
        const t = gen.traits;
        if (!t) return ['?', '?', '?', '?', '?'];
        return [
            t.user,
            this._lineageCaps(t.caps),
            t.nnp ? 'on' : '·',
            t.filters ? String(t.filters) : t.seccomp === 1 ? 'S' : '·',
            t.ns.length ? t.ns.map(k => k[0]).join('') : '·',
        ];
    }

    _renderLineage() {
        const panel = this.lineagePanel;
        if (!panel || panel.style.display === 'none') return;
        const data = this.lineageData;
        const chain = data && Array.isArray(data.chain) ? data.chain : [];
        const last = chain[chain.length - 1];
        const who = panel.querySelector('.dna-lin-who');
        const state = panel.querySelector('.dna-lin-state');
        const rows = panel.querySelector('.dna-lin-rows');
        const kids = panel.querySelector('.dna-lin-kids');
        who.textContent = last ? `${this._lineageLabel(last)} · ${last.pid}` : String(this.lineagePid || '');
        rows.replaceChildren();
        kids.textContent = '';
        kids.classList.remove('walk');
        if (!chain.length) {
            state.textContent = data ? 'the process has exited' : 'reading /proc …';
            this._readLineageHover();
            this._layoutRightColumn();
            return;
        }

        const span = (tag, cls, text) => {
            const node = document.createElement(tag);
            if (cls) node.className = cls;
            node.textContent = text;
            return node;
        };
        const flagged = chain.find(gen => gen.privesc === 'flagged');
        if (data.gone) state.textContent = 'the process has exited; its lineage as last read';
        else if (flagged) {
            state.replaceChildren(span('span', 'gain', `▲ ${this._lineageLabel(flagged)}: root under ${flagged.traits.real_user || '?'}`),
                ', Stage 5\'s privilege-escalation rule');
        } else {
            state.replaceChildren(span('b', '', 'lit'), ' · set here   ', span('span', 'gain', 'amber'), ' · privilege gained');
        }

        const columns = document.createElement('div');
        columns.className = 'dna-lin-row dna-lin-cols';
        ['PROCESS', 'USER', 'CAP', 'NNP', 'SEC', 'NS'].forEach(text => {
            const cell = document.createElement('span');
            cell.textContent = text;
            columns.appendChild(cell);
        });
        rows.appendChild(columns);
        const traits = ['user', 'caps', 'nnp', 'sec', 'ns'];
        chain.forEach((gen, index) => {
            const row = document.createElement('div');
            row.className = 'dna-lin-row dna-lin-gen' + (index === chain.length - 1 ? ' self' : '');
            row.dataset.index = String(index);
            row.dataset.pid = String(gen.pid);
            const name = document.createElement('span');
            name.className = 'dna-lin-name';
            name.dataset.trait = 'name';
            const node = document.createElement('i');
            const gained = (gen.changes || []).some(c => c.kind === 'gain' && !c.userns);
            node.className = 'dna-lin-node' + ((gen.changes || []).length ? ' changed' : '')
                + (gained ? ' gain' : '') + (gen.adopted ? ' adopted' : '');
            name.append(node, document.createTextNode(this._lineageLabel(gen)));
            row.appendChild(name);
            this._lineageCells(gen).forEach((value, i) => {
                const cell = document.createElement('span');
                cell.dataset.trait = traits[i];
                cell.className = this._lineageClass(gen, traits[i]);
                cell.textContent = value;
                row.appendChild(cell);
            });
            rows.appendChild(row);
        });

        const children = Array.isArray(data.children) ? data.children : [];
        const count = Number(data.child_count) || children.length;
        if (count) {
            const names = [...new Set(children.map(c => c.name))].slice(0, 3).join(', ');
            kids.textContent = `↓ ${count} ${count === 1 ? 'child' : 'children'}${names ? `: ${names}` : ''}`;
            if (children.length && !data.gone) kids.classList.add('walk');
        }
        this._readLineageHover();
        this._layoutRightColumn();
    }

    _lineageValue(gen, trait, first) {
        const t = gen.traits;
        if (trait === 'user') return t.real_user ? `euid ${t.user}, real uid ${t.real_user}` : `uid ${t.user}`;
        if (trait === 'caps') return `${this._lineageCaps(t.caps)} capabilities, bounding set ${this._lineageCaps(t.bound)}`;
        if (trait === 'nnp') return t.nnp ? 'no_new_privs on' : 'no_new_privs off';
        if (trait === 'sec') return t.filters ? `${t.filters} seccomp filter${t.filters > 1 ? 's' : ''}` : t.seccomp === 1 ? 'strict seccomp' : 'no seccomp';
        return t.ns.length ? `its own ${this._lineageNamespaces(t.ns)}` : `the namespaces of ${first}`;
    }

    _lineageChangeText(change) {
        const caps = (n) => this._lineageCaps(n);
        if (change.trait === 'user') return `${change.from} → ${change.to}${change.kind === 'gain' ? ', root gained' : change.kind === 'drop' ? ', root dropped' : ''}`;
        if (change.trait === 'caps' || change.trait === 'bound') {
            const what = change.trait === 'caps' ? 'capabilities' : 'bounding set';
            return `${what} ${caps(change.from)} → ${caps(change.to)}${change.userns ? ' in its own user namespace' : ''}`;
        }
        if (change.trait === 'nnp') return 'no_new_privs set';
        if (change.trait === 'seccomp') return `seccomp filters ${change.from} → ${change.to}`;
        return `its own ${this._lineageNamespaces(change.to)}`;
    }

    // Under the table: the column under the pointer, or what code run in the process would get
    _readLineageHover() {
        const panel = this.lineagePanel;
        if (!panel) return;
        const what = panel.querySelector('.dna-lin-what');
        const rule = panel.querySelector('.dna-lin-rule');
        const chain = this.lineageData && Array.isArray(this.lineageData.chain) ? this.lineageData.chain : [];
        const hover = this.lineageHover;
        const gen = hover && chain[hover.index];
        let line = '';
        let text = '';
        let gain = false;
        if (gen && !gen.traits) {
            line = `${this._lineageLabel(gen)} · pid ${gen.pid}`;
            text = 'gone before its traits were read';
        } else if (gen && hover.trait === 'name') {
            const parent = chain[hover.index - 1];
            line = `${this._lineageLabel(gen)} · pid ${gen.pid}${gen.traits.unit ? ` · ${gen.traits.unit}` : ''}`;
            const changes = gen.changes || [];
            gain = changes.some(c => c.kind === 'gain' && !c.userns);
            text = !parent ? 'the first process: every trait below starts here'
                : gen.adopted ? `adopted by ${this._lineageLabel(parent)} when its own parent exited: these traits came from elsewhere`
                : changes.length ? changes.map(c => this._lineageChangeText(c)).join(' · ')
                : `inherits every trait from ${this._lineageLabel(parent)}`;
        } else if (gen) {
            const parent = chain[hover.index - 1];
            const change = this._lineageChange(gen, hover.trait);
            const label = this._lineageLabel(gen);
            if (change) {
                const both = hover.trait === 'caps' ? (gen.changes || []).filter(c => c.trait === 'caps' || c.trait === 'bound') : [change];
                line = `${label}: ${both.map(c => this._lineageChangeText(c)).join(', ')}`;
                gain = change.kind === 'gain' && !change.userns;
            } else {
                line = `${label}: ${this._lineageValue(gen, hover.trait, this._lineageLabel(chain[0]))}${parent ? `, inherited from ${this._lineageLabel(parent)}` : ''}`;
            }
            text = this._LINEAGE_RULES[hover.trait] || '';
            if (hover.trait === 'user' && gen.privesc) {
                text = gen.privesc === 'helper'
                    ? 'root under another real uid: a setuid helper, which Stage 5\'s privilege-escalation rule lets pass'
                    : 'root under another real uid: Stage 5 flags this as privilege escalation';
            }
        } else if (chain.length) {
            const self = chain[chain.length - 1];
            const t = self.traits;
            if (t) {
                const caps = this._lineageCaps(t.caps);
                const sec = t.filters ? `${t.filters} filter${t.filters > 1 ? 's' : ''}` : t.seccomp === 1 ? 'strict seccomp' : 'no seccomp';
                line = `taken over: ${t.user} · ${caps} cap${caps === '1' ? '' : 's'} · ${sec}`;
                text = self.privesc ? (self.privesc === 'helper'
                        ? `root under ${t.real_user}: a setuid helper, which Stage 5's privilege-escalation rule lets pass`
                        : `root under ${t.real_user}: Stage 5 flags this as privilege escalation`)
                    : t.nnp ? 'no_new_privs on: no exec below it can raise a privilege'
                    : t.user === 'root' && t.caps === this.lineageData.caps_full ? 'root with every capability: nothing is left to raise'
                    : t.bound === 0 ? 'no_new_privs off, but the bounding set is empty: a setuid file gives no capabilities'
                    : 'no_new_privs off: a setuid-root file can still raise it';
                gain = self.privesc === 'flagged';
            }
        }
        what.textContent = line;
        what.classList.toggle('gain', gain);
        rule.textContent = text;
    }

    // ---- the helix holds what an alert captured --------------------------------

    // The broker cut the attacked units' calls around the attack from this stream when the alert
    // came in; the same alert clicked again gives the helix back to the whole kernel
    async _readAlertFragment(alert) {
        if (this.genomeFragment && this.genomeFragment.alert.id === alert.id) {
            this._setGenomeUnit(null);
            return;
        }
        this.fragmentWanted = alert.id;
        let payload = null;
        try {
            const resp = await fetch(`/api/kernel-events?stream=security&alert=${encodeURIComponent(alert.id)}`);
            payload = await resp.json();
        } catch (e) {
            payload = null;
        }
        if (this.fragmentWanted !== alert.id) return;
        this.fragmentWanted = null;
        if (payload && payload.available && Array.isArray(payload.events)) this._holdFragment(alert, payload);
    }

    _holdFragment(alert, payload) {
        this._releaseFragment();
        this._resetGenomeUnit(null);
        this.genomePairs.forEach(p => this._removeGenomePair(p));
        this.genomePairs = [];
        const atSeq = Number.isInteger(payload.at_seq) ? payload.at_seq : Infinity;
        const events = payload.events.filter(e => this.seqFamilyOf[e.syscall]);
        // codons as the unit helix makes them: three calls of one process, a process being a lane of a unit
        const open = new Map();
        const codons = [];
        events.forEach(e => {
            const lane = Number.isInteger(e.lane) ? e.lane : 'unit';
            const key = `${e.unit || ''}#${lane}`;
            const codon = open.get(key) || { bases: [], lane, skipped: 0 };
            const base = this._sequencerBase(e);
            base.attack = e.seq >= atSeq ? 'after' : 'before';
            codon.bases.push(base);
            open.set(key, codon);
            if (codon.bases.length === 3) {
                open.delete(key);
                codons.push(codon);
            }
        });
        codons.push(...open.values());
        codons.sort((a, b) => a.bases[a.bases.length - 1].seq - b.bases[b.bases.length - 1].seq);
        // more codons than the helix holds: the ones nearest the attack
        let cut = codons.findIndex(c => c.bases.some(b => b.attack === 'after'));
        if (cut === -1) cut = codons.length;
        const fit = Math.floor(this.genomeSpan / 3.6);
        const from = Math.max(0, Math.min(cut - Math.floor(fit / 2), codons.length - fit));
        const shown = codons.slice(from, from + fit);
        shown.forEach((codon, k) => codon.bases.forEach((b, j) => {
            b.pos = 3.6 * k + j;
            b.codon = codon;
            this.unitBases.push(b);
        }));
        const last = this.unitBases.length ? this.unitBases[this.unitBases.length - 1].pos : 0;
        const units = Array.isArray(payload.units) && payload.units.length ? payload.units
            : [...new Set(events.map(e => e.unit).filter(Boolean))];
        const accent = this._accentForRank(this._sevRank(alert.severity));
        const points = [];
        for (let i = 0; i < 64; i++) {
            const a = i / 64 * Math.PI * 2;
            points.push(new THREE.Vector3(2.6 * Math.cos(a), 0, 2.6 * Math.sin(a)));
        }
        const ring = new THREE.LineLoop(new THREE.BufferGeometry().setFromPoints(points),
            new THREE.LineBasicMaterial({ color: new THREE.Color(accent.num), transparent: true, opacity: 0.75 }));
        const at = alert.event_time ? new Date(alert.event_time) : null;
        const text = `◉ attack${at && !isNaN(at) ? ' ' + at.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }) : ''}`;
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        ctx.font = '18px "Share Tech Mono", monospace';
        canvas.width = Math.ceil(ctx.measureText(text).width + 8);
        canvas.height = 28;
        ctx.font = '18px "Share Tech Mono", monospace';
        ctx.fillStyle = accent.hex;
        ctx.fillText(text, 4, 20);
        const label = new THREE.Sprite(new THREE.SpriteMaterial({
            map: new THREE.CanvasTexture(canvas), transparent: true, opacity: 0.9, depthTest: false, depthWrite: false
        }));
        label.center.set(0, 0.5);
        label.scale.set(0.3 * canvas.width / canvas.height, 0.3, 1);
        if (this.genomeGroup) this.genomeGroup.add(ring, label);
        this.genomeFragment = {
            alert, ring, label, units, total: events.length, shown: this.unitBases.length,
            unitsLabel: units.map(u => this._seqUnitLabel(u, true)).join(' + ') || 'the attacked unit',
            // the boundary sits in the gap before the first codon with a call from the attack on,
            // and the fragment stands centred on the helix
            atPos: 3.6 * (cut - from) - 0.8,
            head: (this.genomeSpan - 2) / 2 + last / 2
        };
        this.genomeHead = this.genomeFragment.head;
        this.unitBases.forEach(b => this._addGenomePair(b));
        this._tickGenome(0);
        this._updateGenomeLegend();
        this._renderSequencer();
    }

    _releaseFragment() {
        const frag = this.genomeFragment;
        if (!frag) return;
        this.genomeFragment = null;
        if (this.genomeGroup) this.genomeGroup.remove(frag.ring, frag.label);
        frag.ring.geometry.dispose();
        frag.ring.material.dispose();
        frag.label.material.map.dispose();
        frag.label.material.dispose();
    }

    // The main view's helix starts behind the SEQUENCER and fades out below the title, so every
    // pair it holds is in the frame. The pitch stays 20/3, B-DNA's for its radius.
    _HELIX = { y0: -6.2, height: 11.2, turns: 11.2 / (20 / 3), r: 2 };

    // the main view's strand in closed form, so the pairs sit exactly on the lines
    _genomePoint(t, isLeft, out) {
        const { y0, height, turns, r } = this._HELIX;
        const a = t * Math.PI * 2 * turns;
        const x = r * Math.cos(a);
        return out.set(isLeft ? -x : x, y0 + t * height, r * Math.sin(a));
    }

    _addGenomePair(base) {
        if (!this.genomeGroup) return;
        if (!this.genomeBeadGeometry) {
            this.genomeBeadGeometry = new THREE.SphereGeometry(0.1, 12, 12);
            this.genomeDotGeometry = new THREE.SphereGeometry(0.024, 8, 8);
            this.genomeHitMaterial = new THREE.MeshBasicMaterial({ visible: false });
            this.genomeRingGeometry = new THREE.RingGeometry(0.12, 0.15, 16);
            this.genomeRingMaterial = new THREE.MeshBasicMaterial({
                color: this.colors.signalYellow, side: THREE.DoubleSide, transparent: true, opacity: 0.8
            });
        }
        // The family colours are CSS sRGB and the renderer encodes its output, so they go in linear
        const color = new THREE.Color(this.seqFamilies[base.call].color).convertSRGBToLinear();
        // An end of the pair is a dot in its rung's colour; the hover target is the old bead, unseen
        const bead = () => {
            const mesh = new THREE.Mesh(this.genomeDotGeometry, new THREE.MeshBasicMaterial({
                color, transparent: true, opacity: 0
            }));
            mesh.add(new THREE.Mesh(this.genomeBeadGeometry, this.genomeHitMaterial));
            const ring = new THREE.Mesh(this.genomeRingGeometry, this.genomeRingMaterial);
            ring.rotation.x = Math.PI / 2;
            ring.visible = false;
            mesh.add(ring);
            mesh.userData = { isNucleotide: true, ring, genomeBase: base };
            return mesh;
        };
        // two halves that meet in the middle, so a call the karyotype's filter refuses can be drawn cut
        const rungGeometry = new THREE.BufferGeometry();
        rungGeometry.setAttribute('position', new THREE.BufferAttribute(new Float32Array(12), 3));
        const rung = new THREE.LineSegments(rungGeometry, new THREE.LineBasicMaterial({ color, transparent: true, opacity: 0 }));
        rung.frustumCulled = false;
        const pair = { base, left: bead(), right: bead(), rung, color, cut: false };
        this.genomeGroup.add(pair.left, pair.right, rung);
        if (base.novel) {
            this._addGenomeMutation(pair);
        }
        // a call the kernel refused carries the legend's ⊤ on its left end, as a methyl group marks
        // a silenced gene
        if (base.denied) {
            const geometry = new THREE.BufferGeometry();
            geometry.setAttribute('position', new THREE.BufferAttribute(new Float32Array(12), 3));
            pair.silenced = new THREE.LineSegments(geometry, new THREE.LineBasicMaterial({
                color: new THREE.Color(0xD0D3D6).convertSRGBToLinear(), transparent: true, opacity: 0
            }));
            pair.silenced.frustumCulled = false;
            this.genomeGroup.add(pair.silenced);
        }
        const codon = base.codon;
        if (codon && base === codon.bases[Math.min(1, codon.bases.length - 1)]) {
            pair.codonLabel = new THREE.Sprite(new THREE.SpriteMaterial({
                map: codon.repeat ? this._repeatTexture(pair) : this._codonTexture(codon.bases.map(b => b.call).join('')),
                transparent: true, opacity: 0, depthTest: false, depthWrite: false
            }));
            // anchored by its right edge, so the words line up against the helix
            pair.codonLabel.center.set(1, 0.5);
            pair.codonLabel.scale.set(codon.repeat ? 1.2 : 0.45, 0.3, 1);
            this.genomeGroup.add(pair.codonLabel);
        }
        this.genomePairs.push(pair);
        // a unit's call read after its column was picked joins the ringed ones
        const link = this.dnaLink;
        if (link && link.col && this._pairInColumn(pair, link.col)) {
            this._ringGenomePair(pair, true);
            this.genomeLinkPairs.push(pair);
        }
    }

    // One texture per codon word, shared: there are only 64 of three letters, and an
    // incomplete codon shows its missing calls as dots
    _codonTexture(letters) {
        const cache = this.codonTextures || (this.codonTextures = {});
        if (cache[letters]) return cache[letters];
        const canvas = document.createElement('canvas');
        canvas.width = 48;
        canvas.height = 32;
        const ctx = canvas.getContext('2d');
        ctx.font = '20px "Share Tech Mono", monospace';
        ctx.textAlign = 'center';
        for (let i = 0; i < 3; i++) {
            const letter = letters[i];
            ctx.fillStyle = letter ? this.seqFamilies[letter].color : 'rgba(200, 204, 212, 0.35)';
            ctx.fillText(letter || '·', 9 + i * 15, 23);
        }
        const texture = new THREE.CanvasTexture(canvas);
        cache[letters] = texture;
        return texture;
    }

    _repeatHint(rep) {
        const secs = Math.round((rep.until - rep.since) / 1000);
        return `<div style="color: #D0D3D6; font-size: 10px; margin-top: 4px;">tandem repeat · ${rep.names.join(' · ')} × ${this._repeatCopies(rep)}</div>
            <div style="color: #6B7076; font-size: 10px;">${rep.calls} calls${secs >= 1 ? ` in ${secs} s` : ''}${rep.live ? ', still running' : ''} · one copy on the helix</div>
            ${rep.gaps ? `<div style="color: #6B7076; font-size: 10px;">the stream left calls out ${rep.gaps === 1 ? 'once' : `${rep.gaps} times`} meanwhile, not counted</div>` : ''}`;
    }

    _repeatCopies(rep) {
        const n = Math.floor(rep.calls / rep.k);
        return n < 10000 ? `${n}` : `${(n / 1000).toFixed(n < 100000 ? 1 : 0)}k`;
    }

    // A repeat's word is its unit in brackets and the copies counted so far, as (CA)n is written;
    // each repeat has its own canvas, redrawn while the count runs
    _repeatTexture(pair) {
        const codon = pair.base.codon;
        const canvas = pair.repeatCanvas || (pair.repeatCanvas = document.createElement('canvas'));
        canvas.width = 128;
        canvas.height = 32;
        const ctx = canvas.getContext('2d');
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.font = '20px "Share Tech Mono", monospace';
        const parts = [['(', '#D0D3D6'], ...codon.bases.map(b => [b.call, this.seqFamilies[b.call].color]),
            [`)×${this._repeatCopies(codon.repeat)}`, '#D0D3D6']];
        let x = canvas.width - 3 - parts.reduce((w, [text]) => w + ctx.measureText(text).width, 0);
        parts.forEach(([text, color]) => {
            ctx.fillStyle = color;
            ctx.fillText(text, x, 23);
            x += ctx.measureText(text).width;
        });
        pair.repeatShown = codon.repeat.calls;
        if (pair.codonLabel) {
            pair.codonLabel.material.map.needsUpdate = true;
            return pair.codonLabel.material.map;
        }
        return new THREE.CanvasTexture(canvas);
    }

    // A mutation sits on its rung as the legend's ◇, named by the least likely step of the
    // window that made it (on an older tape, by the three calls that made it)
    _addGenomeMutation(pair) {
        if (!this.genomeMutationGeometry) {
            this.genomeMutationGeometry = new THREE.OctahedronGeometry(0.22, 0);
        }
        const loud = pair.base.loud;
        const marker = new THREE.Mesh(this.genomeMutationGeometry, new THREE.MeshBasicMaterial({
            color: loud ? this.colors.signalYellow : new THREE.Color(0x8A8F95).convertSRGBToLinear(),
            wireframe: true, transparent: true, opacity: 0
        }));
        marker.rotation.set(0.6, Math.random() * Math.PI, 0.3);
        marker.userData = { isNucleotide: true, genomeBase: pair.base };

        const text = pair.base.ngram.join(' → ');
        const tag = this._mutationTag(pair.base);
        const font = '20px "Share Tech Mono", monospace';
        const tagFont = '16px "Share Tech Mono", monospace';
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        ctx.font = font;
        const textWidth = ctx.measureText(text).width;
        ctx.font = tagFont;
        const tagWidth = tag ? 14 + ctx.measureText(tag).width : 0;
        canvas.width = Math.ceil(52 + textWidth + tagWidth + 10);
        canvas.height = 32;
        ctx.fillStyle = 'rgba(14, 17, 20, 0.72)';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.strokeStyle = loud ? 'rgba(230, 193, 90, 0.7)' : 'rgba(138, 143, 149, 0.6)';
        ctx.strokeRect(0.5, 0.5, canvas.width - 1, canvas.height - 1);
        ctx.fillStyle = loud ? '#E6C15A' : '#8A8F95';
        ctx.font = 'bold 13px "Share Tech Mono", monospace';
        ctx.fillText('MUT', 9, 21);
        ctx.fillStyle = loud ? '#D0D3D6' : '#8A8F95';
        ctx.font = font;
        ctx.fillText(text, 52, 23);
        if (tag) {
            ctx.fillStyle = '#8A8F95';
            ctx.font = tagFont;
            ctx.fillText(tag, 52 + textWidth + 14, 22);
        }
        const label = new THREE.Sprite(new THREE.SpriteMaterial({
            map: new THREE.CanvasTexture(canvas), transparent: true, opacity: 0, depthTest: false, depthWrite: false
        }));
        // anchored by its left edge, a little off the marker, so it reads beside it from any angle
        label.center.set(-0.1, 0.5);
        label.scale.set(0.3 * canvas.width / canvas.height, 0.3, 1);
        pair.marker = marker;
        pair.label = label;
        this.genomeGroup.add(marker, label);
    }

    _removeGenomePair(pair) {
        pair.left.material.dispose();
        pair.right.material.dispose();
        pair.rung.geometry.dispose();
        pair.rung.material.dispose();
        this.genomeGroup.remove(pair.left, pair.right, pair.rung);
        if (pair.marker) {
            pair.marker.material.dispose();
            pair.label.material.map.dispose();
            pair.label.material.dispose();
            this.genomeGroup.remove(pair.marker, pair.label);
        }
        if (pair.silenced) {
            pair.silenced.geometry.dispose();
            pair.silenced.material.dispose();
            this.genomeGroup.remove(pair.silenced);
        }
        if (pair.codonLabel) {
            if (pair.repeatCanvas) pair.codonLabel.material.map.dispose();
            pair.codonLabel.material.dispose();
            this.genomeGroup.remove(pair.codonLabel);
        }
        if (this.hoveredNucleotide === pair.left || this.hoveredNucleotide === pair.right
            || (pair.marker && this.hoveredNucleotide === pair.marker)) {
            this.hoveredNucleotide = null;
            this.tooltip.style.display = 'none';
        }
        const k = this.genomeLinkPairs.indexOf(pair);
        if (k !== -1) this.genomeLinkPairs.splice(k, 1);
        if (this.dnaLink && this.dnaLink.pair === pair) this.dnaLink = null;
    }

    // Pairs ride the strip's scroll: the helix climbs a place while a column the body spoke in
    // comes in, and stops with the strip or while only the nervous system speaks. The newest
    // enters at the bottom, behind the strip.
    _tickGenome(dt) {
        const frag = this.genomeFragment;
        const target = frag ? frag.head
            : this.genomeUnit ? this.unitPrevPos + (this.unitPos - this.unitPrevPos) * this.unitPhase
            : this._bodyHead();
        // the lag rounds off the stops and starts when a poll comes back late or empty
        this.genomeHead += (target - this.genomeHead) * (1 - Math.exp(-dt / 0.15));
        if (Math.abs(target - this.genomeHead) < 0.001) this.genomeHead = target;
        const pairs = this.genomePairs;
        const step = 1 / this.genomeSpan;
        // codon words stand in a column just left of the helix, whichever way the camera faces
        const left = this.genomeLeft || (this.genomeLeft = new THREE.Vector3());
        left.setFromMatrixColumn(this.camera.matrixWorld, 0).multiplyScalar(-2.5);
        if (frag) {
            const y = this._HELIX.y0 + (this.genomeHead - frag.atPos + 1) * step * this._HELIX.height;
            frag.ring.position.set(0, y, 0);
            frag.label.position.set(-1.12 * left.x, y, -1.12 * left.z);
        }
        if (!pairs.length) return;
        const a = this.genomeA || (this.genomeA = new THREE.Vector3());
        const b = this.genomeB || (this.genomeB = new THREE.Vector3());
        const refused = !frag && this.genomeUnit && this.genomeUnit === this.karyoUnit ? this.karyoBlocked : null;
        for (let i = pairs.length - 1; i >= 0; i--) {
            const p = pairs[i];
            const t = (this.genomeHead - p.base.pos + 1) * step;
            if (t > 1) {
                this._removeGenomePair(p);
                pairs.splice(i, 1);
                continue;
            }
            const fade = Math.max(0, Math.min(1, t / step, (1 - t) / 0.12));
            this._genomePoint(Math.max(0, t), true, a);
            this._genomePoint(Math.max(0, t), false, b);
            p.left.position.copy(a);
            p.right.position.copy(b);
            const cut = !!(refused && refused.has(p.base.name));
            if (cut !== p.cut) {
                p.cut = cut;
                p.rung.material.color.copy(cut ? this._karyoCutColor() : p.color);
            }
            // a refused call keeps a stub on each strand and loses the middle third
            const g = cut ? 1 / 3 : 0.5;
            const pos = p.rung.geometry.attributes.position;
            pos.setXYZ(0, a.x, a.y, a.z);
            pos.setXYZ(1, a.x + (b.x - a.x) * g, a.y + (b.y - a.y) * g, a.z + (b.z - a.z) * g);
            pos.setXYZ(2, b.x + (a.x - b.x) * g, b.y + (a.y - b.y) * g, b.z + (a.z - b.z) * g);
            pos.setXYZ(3, b.x, b.y, b.z);
            pos.needsUpdate = true;
            p.left.material.opacity = fade * this._frontness(a.x, a.z);
            p.right.material.opacity = fade * this._frontness(b.x, b.z);
            p.rung.material.opacity = (p.base.loud ? 1 : p.base.height) * fade;
            if (p.silenced) {
                // a stem out from the left strand with a bar across its end
                const r = Math.hypot(a.x, a.z) || 1;
                const ox = a.x + a.x / r * 0.3;
                const oz = a.z + a.z / r * 0.3;
                const s = p.silenced.geometry.attributes.position;
                s.setXYZ(0, a.x, a.y, a.z);
                s.setXYZ(1, ox, a.y, oz);
                s.setXYZ(2, ox, a.y - 0.1, oz);
                s.setXYZ(3, ox, a.y + 0.1, oz);
                s.needsUpdate = true;
                p.silenced.material.opacity = p.left.material.opacity;
            }
            if (p.marker) {
                p.marker.position.set(0, a.y, a.z);
                p.marker.rotation.y += 0.8 * dt;
                p.label.position.copy(p.marker.position);
                p.marker.material.opacity = fade;
                p.label.material.opacity = fade;
            }
            if (p.codonLabel) {
                p.codonLabel.position.set(left.x, a.y, left.z);
                p.codonLabel.material.opacity = 0.9 * fade;
                // the count is redrawn four times a second at most, as the strip moves
                const rep = p.repeatCanvas && p.base.codon.repeat;
                if (rep && p.repeatShown !== rep.calls) {
                    const now = performance.now();
                    if (now - (p.repeatAt || 0) >= this.seqPeriodMs) {
                        p.repeatAt = now;
                        this._repeatTexture(p);
                    }
                }
            }
        }
    }

    _renderSequencer() {
        const svg = this.seqPanel && this.seqPanel.querySelector('.dna-seq-plot');
        if (!svg) return;
        const W = svg.clientWidth;
        const H = svg.clientHeight;
        if (!W || !H) return;
        const NS = 'http://www.w3.org/2000/svg';
        const step = this.seqStep;
        const head = W - 4;
        const labelW = this.seqLabelW;
        const keep = Math.ceil((W - labelW) / step) + 3;
        if (this.seqColumns.length > keep) this.seqColumns.splice(0, this.seqColumns.length - keep);
        const columns = this.seqColumns;
        const n = columns.length;
        const tracks = this.seqTracks;
        // the body's tracks, the rest of the body, then the nervous system
        const rowKeys = tracks.concat(this.seqRolesKnown ? ['', this._NERVOUS] : ['']);
        const rows = rowKeys.length;
        const nervousRow = rowKeys.indexOf(this._NERVOUS);
        const laneY = 9;
        const trackTop = 15;
        const rulerY = H - 11;
        // The last track's baseline is the ruler
        const rowH = (rulerY + 2 - trackTop) / rows;
        const sigma = step * 0.36;
        // The newest column starts one step past the read head and scrolls in over one period
        const xOf = i => head + step - (n - 1 - i) * step;
        const el = (tag, attrs, text) => {
            const node = document.createElementNS(NS, tag);
            Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, v));
            if (text != null) node.textContent = text;
            return node;
        };
        // A unit that lost its track since it was read falls into the shared row
        const cells = columns.map(col => {
            const row = new Array(rows).fill(null);
            Object.entries(col.cells).forEach(([unit, base]) => {
                const r = rowKeys.indexOf(unit);
                const at = r === -1 ? tracks.length : r;
                if (!row[at]) row[at] = base;
            });
            return row;
        });

        while (svg.firstChild) svg.removeChild(svg.firstChild);
        const hair = 'rgba(160,170,190,0.22)';
        for (let r = 0; r < rows - 1; r++) {
            const y = trackTop + (r + 1) * rowH - 2 + 0.5;
            svg.appendChild(el('line', { x1: labelW, x2: W, y1: y, y2: y, stroke: hair, 'stroke-width': 1,
                ...(r + 1 === nervousRow ? { 'stroke-dasharray': '2 3' } : {}) }));
        }
        svg.appendChild(el('line', { x1: labelW, x2: W, y1: rulerY + 0.5, y2: rulerY + 0.5,
            stroke: 'rgba(160,170,190,0.35)', 'stroke-width': 1 }));
        svg.appendChild(el('line', { x1: labelW - 8.5, x2: labelW - 8.5, y1: trackTop, y2: rulerY + 2,
            stroke: hair, 'stroke-width': 1 }));
        svg.appendChild(el('line', { x1: head + 0.5, x2: head + 0.5, y1: 0, y2: H,
            stroke: 'rgba(200,204,212,0.4)', 'stroke-width': 1 }));

        const clipId = 'dna-seq-clip';
        const defs = el('defs', {});
        const clip = el('clipPath', { id: clipId });
        clip.appendChild(el('rect', { x: labelW, y: 0, width: Math.max(0, W - labelW), height: H }));
        defs.appendChild(clip);
        svg.appendChild(defs);
        // The clip sits outside the scrolling group so it stays put while the bases move
        const window_ = el('g', { 'clip-path': `url(#${clipId})` });
        const scroll = el('g', {});
        const mine = [];
        for (let r = 0; r < rows; r++) {
            const top = trackTop + r * rowH;
            const callY = top + 8;
            const baseY = top + rowH - 2;
            const amp = baseY - callY - 3;
            // with the helix on one unit, the other rows step back; the nervous system stays a step
            // behind the body, since the helix does not read it
            const dim = this.genomeUnit ? this._seqRowKey(this.genomeUnit) !== rowKeys[r] : r === nervousRow;
            const into = dim ? scroll.appendChild(el('g', { opacity: this.genomeUnit ? 0.4 : 0.55 })) : scroll;
            Object.keys(this.seqFamilies).forEach(letter => {
                // Drawn only where the family has peaks, so absent families leave the baseline alone
                let d = '';
                let drawing = false;
                for (let x = labelW - step; x <= W + 2 * step; x += 2) {
                    const near = Math.round(n - 1 - (head + step - x) / step);
                    let v = 0;
                    for (let i = Math.max(0, near - 3); i <= Math.min(n - 1, near + 3); i++) {
                        const b = cells[i][r];
                        if (!b || b.call !== letter) continue;
                        const dx = x - xOf(i);
                        v += b.height * Math.exp(-(dx * dx) / (2 * sigma * sigma));
                    }
                    if (v < 0.01) {
                        drawing = false;
                        continue;
                    }
                    d += `${drawing ? 'L' : 'M'}${x},${(baseY - Math.min(1.15, v) * amp).toFixed(1)}`;
                    drawing = true;
                }
                if (d) {
                    into.appendChild(el('path', { d, fill: 'none', stroke: this.seqFamilies[letter].color,
                        'stroke-width': 1, 'stroke-linejoin': 'round' }));
                }
            });
            // A run of one call on a track shows its letter once, then a thin line in its colour.
            // A run that began off the strip shows the letter again at its first column that stays
            // in view through the scroll period; a mutation and the reader's own call keep their letter.
            const cy = callY - 3.2;
            const inView = i => xOf(i) >= labelW + step;
            for (let i = 0; i < n; i++) {
                const b = cells[i][r];
                if (!b) continue;
                let end = i;
                while (end + 1 < n && cells[end + 1][r] && cells[end + 1][r].call === b.call) end++;
                let lead = i;
                while (lead < end && !inView(lead)) lead++;
                const color = this.seqFamilies[b.call].color;
                let cursor = xOf(i);
                let d = '';
                for (let k = i; k <= end; k++) {
                    const c = cells[k][r];
                    if (k !== lead && !c.novel && !c.mine) continue;
                    const x = xOf(k);
                    if (x - 4.5 > cursor) d += `M${cursor.toFixed(1)},${cy}H${(x - 4.5).toFixed(1)}`;
                    cursor = Math.max(cursor, x + 4.5);
                    into.appendChild(el('text', { x, y: callY, 'text-anchor': 'middle', 'font-size': 9.5, fill: color }, c.call));
                    if (c.novel) {
                        const s = 5.2;
                        into.appendChild(el('path', { d: `M${x},${cy - s}L${x + s},${cy}L${x},${cy + s}L${x - s},${cy}Z`,
                            fill: 'none', stroke: c.loud ? '#E6C15A' : '#8A8F95', 'stroke-width': 1 }));
                    }
                    if (c.mine) {
                        into.appendChild(el('path', { d: `M${x - 4.5},${callY + 1}V${callY + 3}H${x + 4.5}V${callY + 1}`,
                            fill: 'none', stroke: '#D0D3D6', 'stroke-width': 1 }));
                        mine.push({ x, top: callY - 8, bottom: callY + 3, seq: c.seq, name: c.name, kind: c.mine });
                    }
                }
                if (xOf(end) > cursor) d += `M${cursor.toFixed(1)},${cy}H${xOf(end).toFixed(1)}`;
                if (d) into.appendChild(el('path', { d, fill: 'none', stroke: color, 'stroke-width': 1, opacity: 0.6 }));
                i = end;
            }
        }
        // One hop of the reader's request: nginx's connect, then the app's accept of the same port
        mine.sort((a, b) => a.seq - b.seq);
        mine.forEach((from, j) => {
            const to = mine[j + 1];
            if (from.name !== 'connect' || !to || !to.name.startsWith('accept') || to.kind !== 'request' ||
                from.kind !== 'request' || Math.abs(to.x - from.x) > 2 * step) return;
            const down = to.top > from.bottom;
            scroll.appendChild(el('line', { x1: from.x, y1: down ? from.bottom : from.top, x2: to.x, y2: down ? to.top : to.bottom,
                stroke: '#D0D3D6', 'stroke-width': 1, 'stroke-dasharray': '2 2', opacity: 0.7 }));
        });
        columns.forEach((col, i) => {
            const x = xOf(i);
            const major = col.num % 10 === 0;
            scroll.appendChild(el('line', { x1: x, x2: x, y1: rulerY, y2: rulerY + (major ? 4 : 2.5),
                stroke: 'rgba(160,170,190,0.5)', 'stroke-width': 1 }));
            if (major) {
                scroll.appendChild(el('text', { x, y: H - 1, 'text-anchor': 'middle', 'font-size': 8,
                    fill: 'rgba(200,204,212,0.5)' }, String(col.seq)));
            }
        });
        // The column of the pair hovered on the helix, or the column hovered here, framed; the call
        // itself boxed when the strip shows it. A unit's call the sampling left out still gets the
        // column of its quarter second.
        const link = this.dnaLink;
        if (link) {
            const col = link.col || (link.num != null ? columns.find(c => c.num === link.num)
                : columns.find(c => Object.values(c.cells).some(b => b.seq === link.seq))
                    || columns.find(c => c.lo <= link.seq && link.seq <= c.hi));
            const i = columns.indexOf(col);
            if (i !== -1) {
                const x = xOf(i);
                scroll.appendChild(el('rect', { x: x - step / 2 + 0.5, y: trackTop - 2.5, width: step - 1,
                    height: rulerY - trackTop + 2.5, fill: 'none', stroke: 'rgba(208,211,214,0.45)', 'stroke-width': 1 }));
                const r = link.seq == null ? -1 : cells[i].findIndex(b => b && b.seq === link.seq);
                if (r !== -1) {
                    const cy = trackTop + r * rowH + 8 - 3.2;
                    scroll.appendChild(el('rect', { x: x - 5.5, y: cy - 5.5, width: 11, height: 11,
                        fill: 'none', stroke: '#D0D3D6', 'stroke-width': 1 }));
                }
            } else if (link.col) {
                // the picked column has scrolled off the strip
                this.dnaLink = null;
                this._showGenomeLink();
            }
        }
        window_.appendChild(scroll);
        svg.appendChild(window_);
        this.seqScroll = scroll;

        const totals = {};
        let all = 0;
        this.seqTally.forEach(t => Object.entries(t.units).forEach(([unit, s]) => {
            totals[unit] = (totals[unit] || 0) + s.total;
            all += s.total;
        }));
        const nervous = Object.keys(totals).filter(u => this._unitRole(u) !== 'body')
            .reduce((s, u) => s + totals[u], 0);
        for (let r = 0; r < rows; r++) {
            const unit = rowKeys[r];
            const count = r === nervousRow ? nervous : unit ? (totals[unit] || 0)
                : all - nervous - tracks.reduce((s, u) => s + (totals[u] || 0), 0);
            const y = trackTop + r * rowH + rowH / 2 + 2;
            const reading = unit && unit === this.genomeUnit;
            svg.appendChild(el('text', { x: 0, y, 'font-size': 9,
                fill: reading ? '#E6C15A' : r === nervousRow ? '#8A8F95' : 'rgba(200,204,212,0.8)' },
                this._seqUnitLabel(unit)));
            if (all) {
                svg.appendChild(el('text', { x: labelW - 14, y, 'text-anchor': 'end', 'font-size': 8,
                    fill: 'rgba(200,204,212,0.45)' }, `${Math.round(count / all * 100)}%`));
            }
        }

        // A day of SIEM alerts on the same right edge as the read head, so the head is "now" on both scales
        const day = 86400000;
        const now = this._nowMs();
        const ax = t => labelW + (t - (now - day)) / day * (head - labelW);
        const green = '#39e67a';
        svg.appendChild(el('text', { x: 0, y: laneY, 'font-size': 8, fill: green,
            opacity: this.siemAvailable ? 0.8 : 0.35 }, 'SIEM 24h'));
        svg.appendChild(el('line', { x1: labelW, x2: head, y1: laneY + 0.5, y2: laneY + 0.5,
            stroke: 'rgba(57,230,122,0.3)', 'stroke-width': 1 }));
        for (let h = 6; h < 24; h += 6) {
            const x = Math.round(ax(now - h * 3600000)) + 0.5;
            svg.appendChild(el('line', { x1: x, x2: x, y1: laneY - 1, y2: laneY + 3,
                stroke: 'rgba(160,170,190,0.4)', 'stroke-width': 1 }));
        }
        const timeline = this.siemTimeline || {};
        const interval = (timeline.interval_min || 15) * 60000;
        const bins = [];
        let alerts = 0;
        (timeline.buckets || []).forEach(b => {
            const t = Date.parse(b.time);
            if (isNaN(t) || t + interval <= now - day) return;
            const x0 = Math.max(labelW, ax(t));
            const x1 = Math.max(x0 + 1.5, Math.min(head, ax(t + interval)));
            const loud = b.severity === 'high' || b.severity === 'critical';
            const top = loud ? 1 : 4;
            svg.appendChild(el('rect', { x: x0.toFixed(1), y: top, width: (x1 - x0).toFixed(1), height: laneY - top,
                fill: green, opacity: (0.2 + 0.7 * Math.min(1, Math.log10(b.count + 1) / 3)).toFixed(2) }));
            bins.push({ x0, x1, t, count: b.count, rule: b.rule });
            alerts += b.count;
        });
        this.seqGrid = { head, trackTop, rowH, cells, bins, interval, alerts, tracks: tracks.slice(), nervousRow,
            nervous: Object.keys(totals).filter(u => this._unitRole(u) !== 'body').sort((a, b) => totals[b] - totals[a]),
            columns: columns.slice() };

        const sums = { A: 0, C: 0, G: 0, T: 0 };
        this.seqTally.forEach(t => Object.keys(sums).forEach(k => { sums[k] += t.fam[k]; }));
        const total = sums.A + sums.C + sums.G + sums.T;
        const keys = this.seqPanel.querySelectorAll('.dna-seq-key b');
        Object.keys(this.seqFamilies).forEach((letter, i) => {
            if (keys[i]) keys[i].textContent = total ? `${Math.round(sums[letter] / total * 100)}%` : '–';
        });
    }

    appendInDevelopmentLabel(topPx = 52) {
        const existing = this.container.querySelectorAll('.dna-dev-label');
        existing.forEach((node) => node.remove());

        const devLabel = document.createElement('div');
        devLabel.className = 'dna-dev-label';
        devLabel.textContent = '(in development)';
        devLabel.style.cssText = `
            position: absolute;
            top: ${topPx}px;
            left: 50%;
            transform: translateX(-50%);
            color: rgba(200, 204, 212, 0.68);
            font-family: 'Share Tech Mono', monospace;
            font-size: 11px;
            letter-spacing: 0.55px;
            z-index: 1001;
            pointer-events: none;
            text-transform: lowercase;
        `;
        this.container.appendChild(devLabel);
        return devLabel;
    }

    animate() {
        if (!this.isActive || !this.isAnimating) {
            this.isAnimating = false;
            this.lastFrameTime = null; // Reset when stopping
            return;
        }
        
        this.animationId = requestAnimationFrame(() => this.animate());
        
        // Use delta time for smooth rotation (frame-rate independent)
        if (!this.lastFrameTime) {
            this.lastFrameTime = performance.now();
        }
        const currentTime = performance.now();
        const deltaTime = (currentTime - this.lastFrameTime) / 1000; // Convert to seconds
        this.lastFrameTime = currentTime;
        
        // Rotate the process timeline's helix - smooth, frame-rate independent rotation.
        // The main view's strands stand still under the stream's pairs (_tickGenome below).
        const rotationSpeed = 0.5; // radians per second
        if (this.timelineMode && !this.timelineBranchMode) {
            if (this.helixLeft) {
                this.helixLeft.rotation.y += rotationSpeed * deltaTime;
            }
            if (this.helixRight) {
                this.helixRight.rotation.y -= rotationSpeed * deltaTime;
            }
        }
        
        // Animate SIEM attack orbits: rings spin (gyroscope), the line gently
        // breathes, and the focused/hovered orbit brightens.
        if (this.siemScars && this.siemScars.length) {
            const now = currentTime * 0.001;
            const right = this._orbitRight || (this._orbitRight = new THREE.Vector3());
            right.setFromMatrixColumn(this.camera.matrixWorld, 0);
            this.siemScars.forEach(rec => {
                if (rec.group) rec.group.rotation.z += rec.spin * deltaTime;
                const focused = (rec.focusUntil && currentTime < rec.focusUntil)
                    || (this.hoveredScarId && (this.hoveredScarId === rec.key || this.scarById[this.hoveredScarId] === rec))
                    || (this.genomeFragment && this.scarById[this.genomeFragment.alert.id] === rec);
                if (rec.ring) {
                    if (rec.decor) {
                        // faint ambient arcs: breathe around their staggered depth level
                        const b = rec.baseOpacity != null ? rec.baseOpacity : 0.11;
                        rec.ring.material.opacity = b + Math.sin(now * 0.8 + rec.phase) * 0.03;
                    } else {
                        // real orbits: brightness scales with severity, loud ones pulse
                        let base = 0.60 + rec.rank * 0.07;          // low..crit -> ~.67/.74/.81/.88
                        if (rec.rank >= 3) base += Math.sin(now * 3 + rec.phase) * 0.12;
                        else base += Math.sin(now * 1.4 + rec.phase) * 0.08;
                        rec.ring.material.opacity = focused ? 1 : Math.max(0.4, Math.min(1, base));
                    }
                }
                if (rec.label) {
                    const r = rec.R + 0.12;
                    rec.label.position.set(right.x * r, rec.group.position.y, right.z * r);
                    rec.label.material.opacity = focused ? 1 : 0.82 + Math.sin(now * 1.2 + rec.phase) * 0.1;
                }
            });
        }
        
        // Rotate camera around helix - smooth camera movement
        // In timeline mode, camera looks from side to see growth
        if (this.timelineBranchMode) {
            this.camera.position.set(0, 0.5, 16);
            this.camera.lookAt(0, 0, 0);
        } else if (this.timelineMode && this.lifeView) {
            const c = this._LIFE_CAMERA;
            this.camera.position.set(c.x, c.y, c.z);
            this.camera.lookAt(0, c.lookY, 0);
        } else if (this.timelineMode) {
            // Side view for timeline (better to see growth along Y axis)
            this.camera.position.set(10, 5, 0);
            this.camera.lookAt(0, 0, 0);
        } else {
            // Smooth camera rotation
            const cameraSpeed = 0.2; // radians per second
            this.cameraAngle += cameraSpeed * deltaTime;
            this.camera.position.x = Math.cos(this.cameraAngle) * 15;
            this.camera.position.z = Math.sin(this.cameraAngle) * 15;
            this.camera.position.y = 5;
            this.camera.lookAt(0, 0, 0);
        }
        if (this.strandMaterial) {
            this.strandMaterial.uniforms.bearing.value.set(this.camera.position.x, this.camera.position.z).normalize();
        }
        this.genes.forEach(gene => {
            const label = gene.userData.label;
            if (label) label.material.opacity = 0.55 * this._frontness(label.position.x, label.position.z);
        });

        if (!this.seqHeld) this._tickSequencer(currentTime);
        // after the sequencer, so a pair it just released is placed before this frame draws
        if (!this.timelineMode) {
            if (this.genomeUnit && !this.seqHeld) this._tickUnitGenome(currentTime);
            this._tickGenome(deltaTime);
        } else if (this.lifeView) {
            this._tickLife(deltaTime);
        }
        this.updatePinnedTimelineLabels();
        this.renderer.render(this.scene, this.camera);
    }

    clear({ keepPanels = false } = {}) {
        this.clearPinnedTimelineLabels();

        // Properly dispose of geometries and materials to prevent memory leaks
        const disposeObject = (obj) => {
            if (obj.geometry) {
                obj.geometry.dispose();
            }
            if (obj.material) {
                if (Array.isArray(obj.material)) {
                    obj.material.forEach(mat => mat.dispose());
                } else {
                    if (obj.material.map && obj.material.userData.ownMap) obj.material.map.dispose();
                    obj.material.dispose();
                }
            }
            if (obj.children) {
                obj.children.forEach(child => disposeObject(child));
            }
        };
        
        // Dispose all objects before removing
        this.scene.children.forEach(child => {
            disposeObject(child);
        });
        
        // Remove all objects from scene
        while (this.scene.children.length > 0) {
            this.scene.remove(this.scene.children[0]);
        }
        
        // Clear arrays
        this.nucleotides = [];
        this.genes = [];
        this.mutationAnimations = [];
        // Scars live under helixLeft and were disposed above; drop stale refs.
        this.siemScars = [];
        this.scarById = {};
        this.siemLayer = null;
        this.helixLeft = null;
        this.helixRight = null;
        this.genomePairs = [];
        this.genomeLinkPairs = [];
        this.dnaLink = null;
        this.genomeFragment = null;
        this.genomeGroup = null;
        this.lifeGroup = null;
        this.lifeSig = null;
        // the hovered bead goes with the scene; a turning life would wait on it
        this.hoveredNucleotide = null;
        this.lifePoints = [];
        this.lifeLeaders = null;
        this.lifeMarkers = [];
        this.lifeView = false;
        
        // Hide tooltip when clearing
        if (this.tooltip) {
            this.tooltip.style.display = 'none';
        }
        
        // Remove labels (but keep exit button)
        if (keepPanels) return;
        const labels = this.container.querySelectorAll('.dna-title, .dna-timeline-subtitle, .dna-legend, .dna-dev-label, .dna-timeline-info, .dna-life-trace, .dna-process-selector, .dna-window-selector, .dna-phone-note, .dna-phone-legend, .dna-phone-pick');
        labels.forEach(label => label.remove());
        this._phonePick = null;
    }

    async activate({ open = null } = {}) {
        debugLog('🧬 Activating Kernel DNA Visualization');
        debugLog('🔍 Container exists:', !!this.container);
        debugLog('🔍 Container element:', this.container);
        
        this.isActive = true;
        this._ensureUxStyles();
        
        // Ensure container exists and is visible
        if (!this.container) {
            console.error('❌ Container not found, reinitializing...');
            this.init();
        }
        
        if (this.container) {
            debugLog('✅ Setting container display to block');
            this.container.style.display = 'block';
            this.container.style.zIndex = '9999';
            this.container.style.opacity = '0';
            this.container.style.transform = 'translateY(14px)';
            requestAnimationFrame(() => {
                requestAnimationFrame(() => {
                    if (!this.container || !this.isActive) return;
                    this.container.style.opacity = '1';
                    this.container.style.transform = 'translateY(0)';
                });
            });
            debugLog('✅ Container display:', this.container.style.display);
            debugLog('✅ Container z-index:', this.container.style.zIndex);
            const computed = window.getComputedStyle(this.container);
            debugLog('✅ Container computed display:', computed.display);
            debugLog('✅ Container computed z-index:', computed.zIndex);
            debugLog('✅ Container in DOM:', document.body.contains(this.container));
        } else {
            console.error('❌ Container still not found after init!');
            return;
        }
        
        this._takeMoment();
        if (open && !this.timelineMode) await this._openProcess(open);
        // a phone has no whole kernel to fall back on
        if (this.phone && !this.timelineMode) {
            this.deactivate();
            return false;
        }
        // Initial render
        debugLog('🎯 Starting initial render...');
        try {
            await this.render();
            debugLog('✅ Initial render completed');
        } catch (error) {
            console.error('❌ Error during initial render:', error);
        }
        
        // Auto-update only timeline data, as a refresh that leaves the panels be. Full Kernel DNA
        // rebuild recreates UI controls.
        this.updateInterval = setInterval(() => {
            if (this.isActive && !this.isUpdating) {
                if (!this.timelineMode) return;
                this.isUpdating = true;
                // Use requestAnimationFrame to sync update with rendering
                requestAnimationFrame(async () => {
                    try {
                        // "Show all kernel" may have come between the tick and this frame
                        if (this.timelineMode) await this.renderTimeline({ refresh: true });
                    } catch (error) {
                        console.error('❌ Error during update:', error);
                    } finally {
                        this.isUpdating = false;
                    }
                });
            }
        }, 5000); // Increased from 2 to 5 seconds
    }

    deactivate() {
        debugLog('🧬 Deactivating Kernel DNA Visualization');
        this.isActive = false;
        this.renderGen++; // a render still loading draws nothing
        this.isAnimating = false; // Stop animation loop
        this.timelineMode = false; // Reset timeline mode
        this.timelineBranchMode = false;
        this.selectedPid = null;
        this.selectedLife = null;
        this.timeStart = null;
        this.currentTimelineHeight = 0;
        
        // Stop all mutation animations
        this.mutationAnimations.forEach(animId => {
            cancelAnimationFrame(animId);
        });
        this.mutationAnimations = [];
        
        if (this.animationId) {
            cancelAnimationFrame(this.animationId);
            this.animationId = null;
        }
        
        if (this.updateInterval) {
            clearInterval(this.updateInterval);
            this.updateInterval = null;
        }

        if (this.columnObserver) {
            this.columnObserver.disconnect();
            this.columnObserver = null;
        }
        if (this.driftInterval) {
            clearInterval(this.driftInterval);
            this.driftInterval = null;
        }
        const driftPanel = this.container && this.container.querySelector('.dna-drift-indicator');
        if (driftPanel && driftPanel.parentNode) driftPanel.parentNode.removeChild(driftPanel);

        if (this.siemInterval) {
            clearInterval(this.siemInterval);
            this.siemInterval = null;
        }
        const threatPanel = this.container && this.container.querySelector('.dna-threat-feed');
        if (threatPanel && threatPanel.parentNode) threatPanel.parentNode.removeChild(threatPanel);

        if (this.seqInterval) {
            clearInterval(this.seqInterval);
            this.seqInterval = null;
        }
        if (this.seqPanel && this.seqPanel.parentNode) this.seqPanel.parentNode.removeChild(this.seqPanel);
        this.seqPanel = null;
        if (this.karyoInterval) clearInterval(this.karyoInterval);
        this.karyoInterval = null;
        if (this.genesInterval) clearInterval(this.genesInterval);
        this.genesInterval = null;
        if (this.karyoPanel && this.karyoPanel.parentNode) this.karyoPanel.parentNode.removeChild(this.karyoPanel);
        this.karyoPanel = null;
        this.karyoUnit = null;
        this.karyoData = null;
        this.karyoAllowed = null;
        this.karyoBlocked = null;
        if (this.lineagePanel && this.lineagePanel.parentNode) this.lineagePanel.parentNode.removeChild(this.lineagePanel);
        this.lineagePanel = null;
        this.lineagePid = null;
        this.lineageData = null;
        this.lineageHover = null;
        this.lineageRead++;
        if (this.fpPanel && this.fpPanel.parentNode) this.fpPanel.parentNode.removeChild(this.fpPanel);
        this.fpPanel = null;
        this.fpPid = null;
        this.fpData = null;
        this.fpHover = null;
        this.fpRead++;
        if (this.profilePanel && this.profilePanel.parentNode) this.profilePanel.parentNode.removeChild(this.profilePanel);
        this.profilePanel = null;
        if (this.dial && this.dial.raf) cancelAnimationFrame(this.dial.raf);
        this.dial = null;
        if (this.profileInterval) clearInterval(this.profileInterval);
        this.profileInterval = null;
        this.profileUnit = null;
        this.profileData = null;
        this.anatomyData = null;
        this.profileHover = null;
        this.profileRead++;
        this.seqScroll = null;
        this.seqColumns = [];
        this.seqQueue = [];
        this.seqTally = [];
        this.seqTracks = [];
        this.seqGrid = null;
        this.seqCursor = 0;
        this.seqDropped = 0;
        this.seqHover = false;
        this.genomeBases = [];
        this.genomeHead = 0;
        this._resetGenomeUnit(null);
        this.seqRecent = [];
        this.replay = null;
        this.seqHeld = null;
        this.tapeSpan = null;
        if (this.container) this.container.classList.remove('dna-replaying');
        Object.values(this.codonTextures || {}).forEach(tex => tex.dispose());
        this.codonTextures = {};
        this.siemScars = [];
        this.scarById = {};
        this.hoveredScarId = null;
        
        // Explicitly remove exit button before hiding container
        if (this.exitButton && this.exitButton.parentNode) {
            this.exitButton.parentNode.removeChild(this.exitButton);
            this.exitButton = null;
        }
        
        // Also remove by class name (in case reference is lost)
        const exitButtons = document.querySelectorAll('.kernel-dna-exit-button');
        exitButtons.forEach(btn => {
            if (btn.parentNode) {
                btn.parentNode.removeChild(btn);
            }
        });
        
        const finalizeHide = () => {
            this._hideLoadingOverlayImmediate();
            if (this.container) {
                this.container.style.display = 'none';
                this.container.style.pointerEvents = '';
                this.container.style.opacity = '';
                this.container.style.transform = '';
            }
            this.clear();
        };

        if (this.container && this.container.style.display !== 'none') {
            this.container.style.pointerEvents = 'none';
            let finalized = false;
            const runFinalize = () => {
                if (finalized) return;
                finalized = true;
                window.clearTimeout(fallbackTimer);
                if (this.container) {
                    this.container.removeEventListener('transitionend', onEnd);
                }
                finalizeHide();
            };
            const onEnd = (e) => {
                if (e && e.propertyName && e.propertyName !== 'opacity' && e.propertyName !== 'transform') return;
                runFinalize();
            };
            this.container.addEventListener('transitionend', onEnd);
            this.container.style.opacity = '0';
            this.container.style.transform = 'translateY(12px)';
            const fallbackTimer = window.setTimeout(runFinalize, 480);
        } else {
            finalizeHide();
        }
    }

    onWindowResize() {
        if (!this.camera || !this.renderer) return;
        
        const width = window.innerWidth;
        const height = window.innerHeight;
        
        this.camera.aspect = width / height;
        this.camera.updateProjectionMatrix();
        this.renderer.setSize(width, height);
        if (this.phone) this._phoneFrame();
    }

    // The strand from birth to now fitted between the lines above it and the note below, shrunk
    // if it must be, and moved left of centre until the clock column meets the screen's edge.
    // Labelled points keep a gap of px apart on the screen, whatever the strand's scale.
    _phoneFrame() {
        const width = window.innerWidth;
        const height = window.innerHeight;
        const P = this._PHONE;
        const c = this._LIFE_CAMERA;
        const probe = new THREE.PerspectiveCamera(this.camera.fov, width / height, 0.1, 1000);
        probe.position.set(c.x, c.y, c.z);
        probe.lookAt(0, c.lookY, 0);
        probe.updateMatrixWorld();
        const screenY = y => (0.5 - new THREE.Vector3(0, y, 0).project(probe).y * 0.5) * height;
        const { y0, height: span } = this._HELIX;
        // the fading tip runs past now, and past the end of a finished life
        const life = this.lifeData && this.lifeData.life;
        const tip = life && life.end ? 1.2 : this._LIFE_TIP;
        const top = screenY(y0 + span + tip);
        const bottom = screenY(y0);
        const info = this.container && this.container.querySelector('.dna-timeline-info');
        const note = this.container && this.container.querySelector('.dna-phone-note');
        const legend = this.container && this.container.querySelector('.dna-phone-legend');
        const floor = legend || note;
        const bandTop = (info ? info.getBoundingClientRect().bottom : P.infoH) + P.margin;
        const bandBottom = (floor ? floor.getBoundingClientRect().top : height - P.noteH) - P.margin;
        const zoom = Math.min(1, Math.max(0.4, (bandBottom - bandTop) / (bottom - top)));
        const mid = height / 2 + ((top + bottom) / 2 - height / 2) * zoom;
        const perUnit = zoom * height / (2 * Math.hypot(c.z, c.y - c.lookY) * Math.tan(THREE.MathUtils.degToRad(this.camera.fov / 2)));
        const axis = Math.min(width / 2, P.edge + P.stampW + this._LIFE_LABEL_X * perUnit);
        this.phoneLabelGap = Math.max(this._LIFE_LABEL_GAP, P.gapPx / perUnit);
        this.camera.zoom = zoom;
        this.camera.setViewOffset(width, height, Math.round(width / 2 - axis), Math.round(mid - (bandTop + bandBottom) / 2), width, height);
    }

    onMouseMove(event) {
        if (!this.isActive || !this.raycaster || !this.tooltip) return;
        
        const rect = this.renderer.domElement.getBoundingClientRect();
        this.mouse.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
        this.mouse.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
        
        this.raycaster.setFromCamera(this.mouse, this.camera);
        
        // Collect all interactive objects (nucleotides, genes, mutations, rungs, helix strands)
        const allInteractiveObjects = [];
        
        // Add nucleotides
        if (this.nucleotides && this.nucleotides.length > 0) {
            allInteractiveObjects.push(...this.nucleotides);
        }
        this.genomePairs.forEach(p => allInteractiveObjects.push(p.left, p.right, ...(p.marker ? [p.marker] : [])));
        
        // Add genes
        if (this.genes && this.genes.length > 0) {
            this.genes.forEach(gene => {
                if (gene.children) {
                    allInteractiveObjects.push(...gene.children);
                }
                allInteractiveObjects.push(gene);
            });
        }
        
        // Add SIEM attack orbits (invisible torus carries the tooltip payload)
        if (this.siemScars && this.siemScars.length > 0) {
            this.siemScars.forEach(rec => {
                if (rec.hit) allInteractiveObjects.push(rec.hit);
            });
        }
        
        // Add helix strands (for timeline markers, etc.)
        if (this.helixLeft && this.helixLeft.children) {
            this.helixLeft.children.forEach(child => {
                if (child.userData && (child.userData.isTimelineMarker || child.userData.isNucleotide)) {
                    allInteractiveObjects.push(child);
                }
            });
        }
        if (this.helixRight && this.helixRight.children) {
            this.helixRight.children.forEach(child => {
                if (child.userData && (child.userData.isTimelineMarker || child.userData.isNucleotide)) {
                    allInteractiveObjects.push(child);
                }
            });
        }
        
        // Hide previous hover effects
        if (this.hoveredNucleotide && this.hoveredNucleotide.userData && this.hoveredNucleotide.userData.ring) {
            this.hoveredNucleotide.userData.ring.visible = false;
        }
        this.hoveredNucleotide = null;
        this.hoveredSiemGroup = null;
        let linkPair = null;
        
        // Check intersections with all objects
        const intersects = this.raycaster.intersectObjects(allInteractiveObjects, true);
        
        if (intersects.length > 0) {
            // Find the first object with userData
            let targetObject = null;
            for (let i = 0; i < intersects.length; i++) {
                const obj = intersects[i].object;
                // Traverse up the parent chain to find object with userData
                let current = obj;
                while (current) {
                    if (current.userData && (current.userData.name || current.userData.code || current.userData.event || current.userData.isNucleotide || current.userData.isSiemScar || current.userData.isSiemRing)) {
                        targetObject = current;
                        break;
                    }
                    current = current.parent;
                }
                if (targetObject) break;
            }
            
            if (targetObject && targetObject.userData) {
                const userData = targetObject.userData;
                
                // Show yellow ring on hover for nucleotides
                if (userData.isNucleotide && targetObject.userData.ring) {
                    targetObject.userData.ring.visible = true;
                    this.hoveredNucleotide = targetObject;
                }
                
                // Show tooltip, at 0 until its width is known: its width is what is left of
                // the screen right of where it stands
                this.tooltip.style.display = 'block';
                this.tooltip.style.left = '0px';
                this.tooltip.style.top = '0px';
                
                // Format tooltip content based on object type
                let tooltipContent = '';
                this.hoveredScarId = null; // re-set below only when a scar is hovered
                
                if (userData.lifePoint) {
                    tooltipContent = this._lifeHint(userData.lifePoint);
                } else if (userData.genomeBase) {
                    const b = userData.genomeBase;
                    linkPair = this.genomePairs.find(p => p.left === targetObject || p.right === targetObject
                        || p.marker === targetObject) || null;
                    const fam = this.seqFamilies[b.call];
                    tooltipContent = `
                        <div style="font-weight: bold; color: ${fam.color}; margin-bottom: 4px;">${b.call} · ${fam.label.toUpperCase()}</div>
                        <div style="margin-bottom: 2px; color: #D0D3D6;">${b.name}</div>
                        <div style="color: #8A8F95; font-size: 10px;">${this._seqUnitLabel(b.unit, true)} · ring 3 → ring 0</div>
                        <div style="color: #6B7076; font-size: 10px;">${b.surprise} · seq ${b.seq}</div>
                        ${b.codon ? `<div style="color: #8A8F95; font-size: 10px; margin-top: 4px;">${b.codon.repeat ? `repeat (${b.codon.bases.map(x => x.call).join('')})` : `codon ${b.codon.bases.map(x => x.call).join('').padEnd(3, '·')}`} · ${b.codon.lane === 'unit' ? 'calls of the unit' : `process #${b.codon.lane} of the unit`}</div>` : ''}
                        ${b.codon && b.codon.repeat ? this._repeatHint(b.codon.repeat) : ''}
                        ${b.codon && b.codon.skipped ? `<div style="color: #6B7076; font-size: 10px;">${b.codon.skipped} calls skipped before it</div>` : ''}
                        ${b.attack ? `<div style="color: #39e67a; font-size: 10px; margin-top: 4px;">◉ ${b.attack} the attack · kept with its SIEM alert</div>` : ''}
                        ${b.denied ? `<div style="color: #D0D3D6; font-size: 10px; margin-top: 4px;">⊢ silenced · ${b.denied} · the kernel refused the call: ${{ EPERM: 'not permitted', EACCES: 'access denied', ENOSYS: 'no such call here' }[b.denied]}</div>` : ''}
                        ${b.novel ? `<div style="color: ${b.loud ? '#E6C15A' : '#8A8F95'}; font-size: 10px; margin-top: 4px;">◇ ${b.loud ? 'mutation' : 'quiet mutation'} · ${b.ngram.join(' → ')}</div>
                        <div style="color: #6B7076; font-size: 10px;">${b.judged ? "Stage 8 · its process's last 64 calls are unlikely for its unit; this step the least likely" : `this process's last ${b.ngram.length} calls are outside the normal profile`}</div>
                        ${this._kinText(b) ? `<div style="color: #8A8F95; font-size: 10px;">${this._kinText(b)}</div>` : ''}
                        ${b.why ? `<div style="color: ${b.loud ? '#D0D3D6' : '#8A8F95'}; font-size: 10px;">why now · ${b.why}</div>` : ''}` : ''}
                        ${b.mine ? `<div style="color: #D0D3D6; font-size: 10px; margin-top: 4px;">${b.mine === 'connection' ? 'your connection · nginx takes it from your browser' : `your request · ${b.name.startsWith('accept') ? 'the app takes it from nginx' : 'nginx hands it to the app'}`}</div>` : ''}
                    `;
                } else if (userData.event && userData.timestamp) {
                    // Timeline event
                    tooltipContent = this.buildEventTooltipHtml(userData);
                } else if (userData.code && userData.type) {
                    // Regular nucleotide - yellow accent on hover
                    const subsystem = userData.subsystem || 'kernel';
                    const filePath = this.getFilePathForNucleotide(userData.type, userData.name);
                    tooltipContent = `
                        <div style="font-weight: bold; color: #E6C15A; margin-bottom: 4px;">
                            ${userData.type.toUpperCase()}
                        </div>
                        <div style="margin-bottom: 2px; color: #D0D3D6;">${userData.name || 'Nucleotide'}</div>
                        <div style="color: #6B7076; font-size: 10px;">Subsystem: ${subsystem}/</div>
                        ${filePath ? `<div style="color: #6B7076; font-size: 10px;">${filePath}</div>` : ''}
                        ${userData.count ? `<div style="color: #8A8F95; font-size: 10px;">Count: ${userData.count}</div>` : ''}
                    `;
                } else if (userData.geneName) {
                    // Gene segment - yellow accent when active
                    tooltipContent = `
                        <div style="font-weight: bold; color: #E6C15A; margin-bottom: 4px;">
                            GENE: ${userData.geneName}
                        </div>
                        <div style="color: #6B7076; font-size: 10px;">Subsystem: ${userData.subsystem || 'kernel'}</div>
                    `;
                } else if (userData.isSiemRing && userData.siemGroup) {
                    // Attack orbit = one MITRE tactic. Summary; per-alert detail in feed.
                    const g = userData.siemGroup;
                    const acc = this._accentForRank(g.maxRank);
                    this.hoveredScarId = g.tactic || 'unmapped';
                    this.hoveredSiemGroup = g;
                    const captured = g.alerts.filter(a => a.fragment != null);
                    const feedPanel = this.container.querySelector('.dna-threat-feed');
                    this.feedActive = this.hoveredScarId;
                    if (feedPanel) feedPanel.querySelectorAll('.dna-threat-row')
                        .forEach(r => r.classList.toggle('active', r.dataset.tactic === this.hoveredScarId));
                    const sevParts = ['critical', 'high', 'medium', 'low']
                        .filter(k => g.sev[k]).map(k => `${g.sev[k]} ${k}`).join(' · ');
                    const tech = g.topTechnique ? `<div style="color:#8A8F95;font-size:10px;">technique: ${g.topTechnique}</div>` : '';
                    tooltipContent = `
                        <div style="font-weight:bold;color:${acc.hex};margin-bottom:4px;">⦿ ${(g.tactic || 'UNMAPPED').toUpperCase()}</div>
                        <div style="margin-bottom:2px;color:#D0D3D6;">${g.count} attack${g.count > 1 ? 's' : ''} on this orbit</div>
                        <div style="color:#8A8F95;font-size:10px;">${sevParts || '—'}</div>
                        ${tech}
                        <div style="color:#6B7076;font-size:10px;margin-top:3px;">e.g. ${g.topRule || 'web attack'}</div>
                        ${captured.length ? `<div style="color:${acc.hex};font-size:10px;margin-top:4px;">◉ ${captured.length} captured what the attacked unit did · click: the helix holds the latest</div>` : ''}
                        <div style="color:#6B7076;font-size:9px;margin-top:5px;opacity:0.7;">Elastic SIEM · see feed for detail</div>
                    `;
                } else if (userData.mutationSource === 'siem' && userData.siem) {
                    // Real Elastic SIEM detection alert (attack "scar").
                    const a = userData.siem;
                    const headColor = this._accentForRank(this._sevRank(a.severity)).hex;
                    const sev = String(a.severity || 'medium').toUpperCase();
                    this.hoveredScarId = a.id;
                    const feedPanel = this.container.querySelector('.dna-threat-feed');
                    if (feedPanel) {
                        feedPanel.querySelectorAll('.dna-threat-row.active').forEach(r => r.classList.remove('active'));
                        const r = feedPanel.querySelector(`.dna-threat-row[data-id="${(a.id || '').replace(/"/g, '')}"]`);
                        if (r) r.classList.add('active');
                    }
                    const tactic = a.tactic ? `<div style="color:#8A8F95;font-size:10px;">ATT&CK: ${a.tactic}${a.technique ? ' · ' + a.technique : ''}</div>` : '';
                    const req = (a.method || a.url_path)
                        ? `<div style="color:#6B7076;font-size:10px;margin-top:4px;word-break:break-all;">${a.method || ''} ${a.url_path || ''}</div>` : '';
                    const q = a.url_query
                        ? `<div style="color:#e6c15a;font-size:10px;word-break:break-all;">?${a.url_query}</div>` : '';
                    const rel = this._relTime(a.time);
                    tooltipContent = `
                        <div style="font-weight:bold;color:${headColor};margin-bottom:4px;">⚠ ATTACK — ${sev}</div>
                        <div style="margin-bottom:2px;color:#D0D3D6;">${a.rule || 'web attack'}</div>
                        <div style="color:#8A8F95;font-size:10px;">src ${a.source_ip || '—'}${rel ? ' · ' + rel : ''}</div>
                        ${tactic}${req}${q}
                        <div style="color:#6B7076;font-size:9px;margin-top:5px;opacity:0.7;">Elastic SIEM detection</div>
                    `;
                } else {
                    // Generic tooltip
                    tooltipContent = `
                        <div style="font-weight: bold; color: #E6C15A; margin-bottom: 4px;">
                            ${userData.name || 'Object'}
                        </div>
                    `;
                }
                
                window.setSafeHtml(this.tooltip, tooltipContent);
                const tipX = Math.min(event.clientX + 10, window.innerWidth - this.tooltip.offsetWidth - 8);
                const tipY = Math.min(event.clientY - 10, window.innerHeight - this.tooltip.offsetHeight - 8);
                this.tooltip.style.left = Math.max(8, tipX) + 'px';
                this.tooltip.style.top = Math.max(8, tipY) + 'px';
            } else {
                // Hide tooltip if no valid userData found
                this.tooltip.style.display = 'none';
            }
        } else {
            // Hide tooltip and hover effects
            this.tooltip.style.display = 'none';
            if (this.hoveredNucleotide && this.hoveredNucleotide.userData && this.hoveredNucleotide.userData.ring) {
                this.hoveredNucleotide.userData.ring.visible = false;
            }
            this.hoveredNucleotide = null;
            this.hoveredScarId = null;
        }
        const orbit = this.hoveredSiemGroup;
        this.renderer.domElement.style.cursor = orbit && orbit.alerts.some(a => a.fragment != null) ? 'pointer' : '';
        this._setDnaLink(linkPair
            ? { pair: linkPair, num: this.genomeUnit ? null : linkPair.base.col, seq: linkPair.base.seq } : null);
    }

    getFilePathForNucleotide(type, name) {
        // Map nucleotide types to kernel source files
        const fileMap = {
            'syscall': {
                'read': 'fs/read_write.c',
                'write': 'fs/read_write.c',
                'open': 'fs/open.c',
                'close': 'fs/open.c',
                'socket': 'net/socket.c',
                'connect': 'net/socket.c',
                'mmap': 'mm/mmap.c',
                'clone': 'kernel/fork.c',
                'execve': 'fs/exec.c'
            },
            'interrupt': {
                'timer': 'kernel/time/timer.c',
                'keyboard': 'drivers/input/keyboard/',
                'network': 'net/core/dev.c'
            },
            'context_switch': {
                'context_switch': 'kernel/sched/core.c'
            },
            'lock': {
                'mutex/lock': 'kernel/locking/mutex.c'
            }
        };
        
        if (fileMap[type] && fileMap[type][name]) {
            return fileMap[type][name];
        }
        
        // Generic mappings
        if (type === 'syscall') {
            return 'kernel/sys.c';
        } else if (type === 'interrupt') {
            return 'kernel/irq/';
        }
        
        return null;
    }
}

// Make it globally available
// Export to window for global access
window.KernelDNAVisualization = KernelDNAVisualization;
debugLog('🧬 kernel-dna.js: KernelDNAVisualization class exported to window');
debugLog('🧬 kernel-dna.js: window.KernelDNAVisualization:', typeof window.KernelDNAVisualization);
