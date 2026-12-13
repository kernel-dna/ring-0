// Module for working with system calls

// The list is the key to the strands drawn from the processes into ring 0:
// the same threads, counted by the call they are parked in, grouped under the
// look a strand takes for what it waits on. It speaks the right menu's
// language, dark pill and round badge, and hangs as a tree off one spine: all
// parked threads, then the kind of wait, then the call. Every bar is a share
// of all parked threads, on one scale.
const SYSCALL_LEGEND = {
    left: 30,
    right: 262,
    top: 34, // baseline of the head pill's words
    spineX: 43,
    indent: 60,
    chipH: 13,
    rowStep: 15,
    // From a kind's label to its first call, and the air above the next kind.
    keyDrop: 18,
    kindGap: 5,
    firstKind: 27,
    footGap: 14,
    pad: 12,
    order: ["thread", "io", "other"],
    pinned: "rgba(176, 108, 22, 0.95)",
    dark: "#3c3c3c",
    bar: "#333",
    edge: "#555",
    light: "#d9d9c7",
    words: "#c8ccd4",
    quiet: "rgba(200, 204, 212, 0.6)",
    share: "rgba(217, 217, 199, 0.13)",
};

// The right menu's bar: square where it meets its badge, the far end rounded
// with quadratic corners.
function menuBarPath(x, y, width, height, radius) {
    const r = Math.max(0, Math.min(radius, height / 2, width));
    return `M${x},${y}H${x + width - r}Q${x + width},${y} ${x + width},${y + r}V${y + height - r}`
        + `Q${x + width},${y + height} ${x + width - r},${y + height}H${x}Z`;
}

// The column keeps clear of the ring: on a narrow desktop the kernel threads'
// arc, 250px from the centre, comes within reach of a full-width column.
function leftColumnRight() {
    const clear = Math.round(window.innerWidth / 2 - 250 - 18 - SYSCALL_LEGEND.pad);
    return Math.max(214, Math.min(SYSCALL_LEGEND.right, clear));
}

// One panel in the plates' colour holds the list and the subsystem bars under
// it, so the column reads as one thing; the list's head pill sits on its top
// edge as a tab. Both call this after drawing, and it measures what is there.
function placeLeftColumnPanel() {
    const svg = d3.select("svg");
    const legend = svg.select(".syscall-legend").node();
    if (!legend || (typeof isMobileLayout === "function" && isMobileLayout())) {
        svg.selectAll(".left-column-panel").remove();
        return;
    }
    const L = SYSCALL_LEGEND;
    const own = legend.getBBox();
    let bottom = own.y + own.height;
    svg.selectAll(".subsystem-indicator-row, text.subsystem-indicator").each(function () {
        const box = this.getBBox();
        bottom = Math.max(bottom, box.y + box.height);
    });
    const top = L.top - 4;
    let panel = svg.select("rect.left-column-panel");
    if (panel.empty()) {
        // The plates' tint laid over the page, made solid: on a narrow
        // desktop the outer orbits reach the column and pass behind it.
        panel = svg.append("rect")
            .attr("class", "left-column-panel syscall-box")
            .attr("rx", 5)
            .attr("fill", "rgb(218, 218, 219)")
            .attr("stroke", "rgba(58, 61, 68, 0.44)")
            .attr("stroke-width", 1.1)
            .style("pointer-events", "none");
    }
    // Over the map, under whichever of the list and the bars came first.
    const first = svg.node().querySelector(":scope > .syscall-legend, :scope > .subsystem-indicator");
    if (first && first !== panel.node().nextSibling) svg.node().insertBefore(panel.node(), first);
    panel.attr("x", L.left - L.pad).attr("y", top)
        .attr("width", leftColumnRight() - L.left + 2 * L.pad)
        .attr("height", bottom + L.pad - top);
}

class SyscallsManager {
    constructor() {
        this.currentSyscalls = [];
        this.updateInterval = null;
        this.updateCallback = null;
        this.hiddenCount = 0;
        this.sampledAt = "";
        this.pinnedSubsystemKey = null;
        this.hoveredSubsystemKey = null;
        this.updateInFlight = false;
        // "loading" until the first answer arrives, then "ok" or "unavailable".
        this.feedState = "loading";
        // "machine" when the root collector answered, "self" when the backend
        // could only read its own processes. The footer says which.
        this.sampleScope = null;
        this.blockedTotal = null;
    }

    // How many rows fit above the subsystem bars and the IRQ panel, which is
    // docked to the bottom of the window. The list used to stop at eight on
    // every screen; a tall window can hold the whole sample.
    maxVisibleRows() {
        const irqTop = Math.max(20, window.innerHeight - 230);
        // Below the list: a 30px gap, four 25px bars, the load line, some air.
        const barsBlock = 30 + 4 * 25 + 14 + 8;
        const L = SYSCALL_LEGEND;
        const chrome = L.top + L.firstKind + L.order.length * (L.keyDrop + L.kindGap) + L.footGap + 8;
        return Math.max(4, Math.min(16, Math.floor((irqTop - barsBlock - chrome) / L.rowStep)));
    }

    getSubsystemKeyForSyscall(syscallName) {
        const name = String(syscallName || "").toLowerCase();
        if (!name) return "process_scheduler";

        if (
            name.includes("socket") || name.includes("connect") || name.includes("accept") ||
            name.includes("recv") || name.includes("send") || name.includes("poll") ||
            name.includes("epoll") || name.includes("select")
        ) {
            return "network_stack";
        }
        if (
            name.includes("open") || name.includes("close") || name.includes("read") ||
            name.includes("write") || name.includes("stat") || name.includes("lseek") ||
            name.includes("fsync") || name.includes("fdatasync") || name.includes("rename") ||
            name.includes("unlink") || name.includes("mkdir") || name.includes("rmdir") ||
            name.includes("getdents") || name.includes("chmod") || name.includes("chown") ||
            name.includes("mount") ||
            // Descriptor and path plumbing shows up constantly in real samples.
            name.includes("flock") || name.includes("fcntl") || name.includes("ioctl") ||
            name.includes("umask") || name.includes("dup") || name.includes("pipe") ||
            name.includes("access") || name.includes("truncate") || name.includes("sync") ||
            name.includes("link") || name.includes("xattr") || name.includes("chdir")
        ) {
            return "file_system";
        }
        if (
            name.includes("mmap") || name.includes("munmap") || name.includes("mprotect") ||
            name.includes("brk") || name.includes("madvise") || name.includes("mlock") ||
            name.includes("shm")
        ) {
            return "memory_management";
        }
        if (
            name.includes("futex") || name.includes("clone") || name.includes("fork") ||
            name.includes("exec") || name.includes("wait") || name.includes("sched") ||
            name.includes("nanosleep") || name.includes("timer") || name.includes("kill") ||
            name.includes("signal") || name.includes("sigreturn") || name.includes("rusage") ||
            name.includes("prctl") || name.includes("getpid") || name.includes("getppid") ||
            name.includes("exit")
        ) {
            return "process_scheduler";
        }
        // Anything unrecognised used to be filed under the scheduler, which put a
        // confident but wrong tag on real samples. Say "core" instead.
        return "kernel_core";
    }

    getSubsystemTag(subsystemKey) {
        const tags = {
            network_stack: { text: "NET", color: "rgba(103, 190, 224, 0.92)" },
            file_system: { text: "FS", color: "rgba(188, 188, 188, 0.92)" },
            process_scheduler: { text: "SCHED", color: "rgba(167, 200, 120, 0.9)" },
            memory_management: { text: "MEM", color: "rgba(180, 160, 214, 0.9)" }
        };
        return tags[subsystemKey] || { text: "CORE", color: "rgba(176, 186, 198, 0.9)" };
    }

    emitSubsystemFocus(subsystemKey, source = "hover") {
        const activeKey = subsystemKey || this.pinnedSubsystemKey || null;
        window.dispatchEvent(
            new CustomEvent("syscall-subsystem-focus", {
                detail: {
                    subsystemKey: activeKey,
                    source,
                    pinnedSubsystemKey: this.pinnedSubsystemKey
                }
            })
        );
    }

    // /proc/<pid>/syscall reports which processes are parked in a syscall at this
    // instant and nothing else, so the panel shows exactly that: no padding rows,
    // no counts carried over from the previous poll.
    normalizeSyscalls(syscalls) {
        const input = Array.isArray(syscalls) ? syscalls : [];
        const byName = new Map();

        input.forEach((entry) => {
            const name = entry && entry.name !== undefined ? String(entry.name).trim() : "";
            if (!name) return;
            const key = name.toLowerCase();
            const count = Number(entry.count) || 0;
            const known = byName.get(key);
            // Who is parked here. Counter-derived rows (vmstat, block, sockstat)
            // carry no processes, and those rows simply do not open.
            const waiters = (Array.isArray(entry.waiters) ? entry.waiters : [])
                .map((w) => ({ pid: Number(w && w.pid), comm: String((w && w.comm) || "") }))
                .filter((w) => Number.isFinite(w.pid) && w.pid > 0);
            byName.set(key, {
                name,
                count: (known ? known.count : 0) + count,
                waiters: (known ? known.waiters : []).concat(waiters)
            });
        });

        const limit = this.maxVisibleRows();
        const ordered = [...byName.values()].sort((a, b) => b.count - a.count);
        return {
            rows: ordered.slice(0, limit),
            hidden: Math.max(0, ordered.length - limit)
        };
    }

    // Nothing parked is a normal, frequent state — say so instead of padding.
    placeholderNote() {
        if (this.feedState === "loading") return "reading /proc …";
        if (this.feedState === "unavailable") return "collector unavailable";
        return "nothing parked in a syscall";
    }

    // Update system calls data
    async updateSyscallsTable() {
        // A slow host must not turn this interval into an unbounded request
        // queue. The next timer tick will collect the newest snapshot.
        if (this.updateInFlight) return;
        this.updateInFlight = true;
        try {
            const response = await fetch("/api/syscalls-realtime");
            const data = await response.json();
            const rowsGiven = Array.isArray(data.syscalls);
            const normalized = this.normalizeSyscalls(rowsGiven ? data.syscalls : []);

            this.currentSyscalls = normalized.rows;
            this.hiddenCount = normalized.hidden;
            this.feedState = rowsGiven ? "ok" : "unavailable";
            this.sampleScope = (data.sample && data.sample.scope) || null;
            const blocked = data.sample ? Number(data.sample.blocked_total) : NaN;
            this.blockedTotal = Number.isFinite(blocked) ? blocked : null;
            this.sampledAt = this.formatSampleTime(data.timestamp);
            this.renderSyscallsTable();
            if (typeof window.publishKernelTelemetry === "function") {
                window.publishKernelTelemetry("syscalls", data);
            }
            debugLog(`✅ System calls rendered: ${this.currentSyscalls.length} parked`);

            if (this.updateCallback) {
                this.updateCallback(data);
            }
        } catch (error) {
            console.error('❌ Error getting system calls:', error);
            this.markFeedUnavailable();
        } finally {
            this.updateInFlight = false;
        }
    }

    formatSampleTime(timestamp) {
        const when = timestamp ? new Date(timestamp) : new Date();
        if (Number.isNaN(when.getTime())) return "";
        return when.toTimeString().slice(0, 8);
    }

    markFeedUnavailable() {
        this.currentSyscalls = [];
        this.hiddenCount = 0;
        this.blockedTotal = null;
        this.feedState = "unavailable";
        this.renderSyscallsTable();
    }


    // Render system calls table
    renderSyscallsTable() {
        // Don't render if Matrix View is active
        if (window.kernelContextMenu && window.kernelContextMenu.currentView === 'matrix') {
            debugLog('⏸️ Skipping syscalls render - Matrix View is active');
            return;
        }
        
        const svg = d3.select("svg");

        svg.selectAll(".syscall-legend, .syscall-box, .syscall-text, .syscall-panel-group").remove();

        debugLog(`🎨 Rendering ${this.currentSyscalls.length} system calls`);
        const manager = this;
        const rows = this.currentSyscalls;
        const L = { ...SYSCALL_LEGEND, right: leftColumnRight() };
        const ink = (alpha) => `rgba(29, 28, 24, ${alpha})`;

        // The whole list carries .syscall-box, so the views that hide the list
        // and the process names that keep clear of it see it as one block.
        const root = svg.append("g").attr("class", "syscall-legend syscall-box");
        const text = (parent, x, y, value, size, alpha, extra) => parent.append("text")
            .attr("x", x)
            .attr("y", y)
            .attr("class", `syscall-text${extra && extra.cls ? ` ${extra.cls}` : ""}`)
            .attr("fill", (extra && extra.fill) || ink(alpha))
            .style("font-family", "Share Tech Mono, monospace")
            .style("font-size", `${size}px`)
            .style("letter-spacing", (extra && extra.spacing) || "0.3px")
            .style("text-anchor", (extra && extra.anchor) || "start")
            .text(value);

        // The spine goes in first so the pills and badges sit on it.
        const spine = root.append("line")
            .attr("class", "syscall-box")
            .attr("stroke", ink(0.35))
            .attr("stroke-width", 0.9);
        const head = root.append("g").attr("class", "syscall-panel-group syscall-legend-head");
        const total = this.blockedTotal != null
            ? this.blockedTotal
            : rows.reduce((acc, row) => acc + row.count, 0);
        const share = (count) => (total > 0 ? Math.min(1, count / total) : 0);
        const headY = L.top - 4;
        // The head is built as the right menu's items are: the bar runs from
        // under its badge, with a hairline highlight along the top and a shade
        // along the bottom.
        head.append("path")
            .attr("class", "syscall-box")
            .attr("d", menuBarPath(L.spineX, headY - 11, L.right - L.spineX, 22, 12.7))
            .attr("fill", L.bar).attr("stroke", L.edge).attr("stroke-width", 0.95);
        [[headY - 9.7, "rgba(206, 212, 220, 0.22)"], [headY + 9.8, "rgba(12, 14, 18, 0.35)"]].forEach(([y, stroke]) => {
            head.append("line")
                .attr("class", "syscall-box")
                .attr("x1", L.spineX + 16).attr("x2", L.right - 14)
                .attr("y1", y).attr("y2", y)
                .attr("stroke", stroke).attr("stroke-width", 0.6);
        });
        // Its badge: ring 0 with a strand docked in it.
        head.append("circle")
            .attr("class", "syscall-box")
            .attr("cx", L.spineX).attr("cy", headY).attr("r", 14)
            .attr("fill", L.dark).attr("stroke", L.edge).attr("stroke-width", 0.95);
        head.append("circle")
            .attr("class", "syscall-box")
            .attr("cx", L.spineX).attr("cy", headY).attr("r", 10)
            .attr("fill", L.bar);
        head.append("circle")
            .attr("class", "syscall-box")
            .attr("cx", L.spineX).attr("cy", headY).attr("r", 4.5)
            .attr("fill", "none").attr("stroke", L.light).attr("stroke-width", 0.9);
        head.append("path")
            .attr("class", "syscall-box")
            .attr("d", `M${L.spineX + 9.5},${headY - 7}Q${L.spineX + 5.5},${headY - 6.5} ${L.spineX + 3.2},${headY - 3.2}`)
            .attr("fill", "none").attr("stroke", L.light).attr("stroke-width", 0.9);
        head.append("circle")
            .attr("class", "syscall-box")
            .attr("cx", L.spineX + 9.5).attr("cy", headY - 7).attr("r", 1.2)
            .attr("fill", L.light);
        const title = text(head, L.spineX + 21, L.top - 0.5, "PARKED IN A CALL", 9.5, 1,
            { spacing: "1.3px", fill: L.words });
        if (this.feedState === "ok") {
            const count = text(head, L.right - 11, L.top - 0.5, `${total} ${total === 1 ? "THREAD" : "THREADS"}`, 9, 1,
                { spacing: "1px", anchor: "end", fill: L.words });
            // A narrow column keeps the number and drops the word.
            const titleEnd = L.spineX + 21 + title.node().getComputedTextLength();
            if (L.right - 11 - count.node().getComputedTextLength() < titleEnd + 8) count.text(total);
        }

        let cursorY = L.top + L.firstKind;
        let spineEnd = headY;

        // Nothing waiting is a normal state, and it says so rather than padding
        // rows out with numbers nobody measured.
        if (!rows.length) {
            text(head, L.indent, cursorY, this.placeholderNote(), 10, 0.62);
            cursorY += L.rowStep;
        }

        const waitOf = (name) => (typeof strandWait === "function" ? strandWait(name) : null)
            || { key: "other", label: "parked", bow: 1, dot: 0 };
        const kinds = [];
        rows.forEach((row) => {
            const wait = waitOf(row.name);
            let kind = kinds.find((k) => k.wait.key === wait.key);
            if (!kind) {
                kind = { wait, rows: [] };
                kinds.push(kind);
            }
            kind.rows.push(row);
        });
        kinds.sort((a, b) => L.order.indexOf(a.wait.key) - L.order.indexOf(b.wait.key));

        const chipWidth = L.right - L.indent;
        let index = 0;
        kinds.forEach(({ wait, rows: own }, k) => {
            if (k > 0) cursorY += L.kindGap;
            const kindCount = own.reduce((acc, row) => acc + row.count, 0);
            const key = root.append("g").attr("class", "syscall-panel-group syscall-legend-key");
            const badgeY = cursorY - 3.5;
            key.append("circle")
                .attr("class", "syscall-box")
                .attr("cx", L.spineX).attr("cy", badgeY).attr("r", 8)
                .attr("fill", L.dark).attr("stroke", L.edge).attr("stroke-width", 0.95);
            // The badge holds a strand in the look the drawing gives this wait,
            // process end on the left, with the dot where the drawing puts one.
            key.append("path")
                .attr("class", "syscall-box")
                .attr("d", `M${L.spineX - 4.5},${badgeY + 2}Q${L.spineX},${badgeY + 2 - wait.bow * 4.5} ${L.spineX + 4.5},${badgeY - 2.5}`)
                .attr("fill", "none").attr("stroke", L.light).attr("stroke-width", 0.9);
            if (wait.dot) {
                key.append("circle")
                    .attr("class", "syscall-box")
                    .attr("cx", L.spineX - 4.5).attr("cy", badgeY + 2).attr("r", wait.dot * 0.6)
                    .attr("fill", L.light);
            }
            // The kind is a bar of the right menu's, run from under its badge;
            // the lighter part of it is the kind's share.
            key.insert("path", ":first-child")
                .attr("class", "syscall-box")
                .attr("d", menuBarPath(L.spineX, badgeY - 6.5, L.right - L.spineX, 13, 6.5))
                .attr("fill", L.bar).attr("stroke", L.edge).attr("stroke-width", 0.95);
            key.insert("rect", "circle")
                .attr("class", "syscall-box")
                .attr("x", L.spineX).attr("y", badgeY - 4.5)
                .attr("width", Math.max(0, (L.right - 7 - L.spineX) * share(kindCount))).attr("height", 9)
                .attr("fill", L.share);
            text(key, L.indent, cursorY - 1, wait.label.replace(/^wait /, "").toUpperCase(), 7.5, 1,
                { spacing: "0.9px", fill: L.words });
            text(key, L.right - 8, cursorY - 1, kindCount, 7.5, 1, { anchor: "end", fill: L.words });
            spineEnd = badgeY;
            cursorY += L.keyDrop;

            own.forEach((syscall) => {
                const subsystemKey = this.getSubsystemKeyForSyscall(syscall.name);
                const subsystemTag = this.getSubsystemTag(subsystemKey);
                // Unmapped calls have no subsystem to light up, so they stay inert
                // instead of offering a link that leads nowhere.
                const linked = subsystemKey !== "kernel_core";
                const isPinned = linked && this.pinnedSubsystemKey === subsystemKey;
                // Counter-derived rows (vmstat, block, sockstat) are not calls and
                // have no anatomy to open.
                const openable = !/^(vm|disk|net):/.test(syscall.name);
                const rowY = cursorY;
                const chipY = rowY - 10;
                cursorY += L.rowStep;

                const row = root.append("g")
                    .attr("class", "syscall-panel-group syscall-legend-row")
                    .attr("data-syscall-index", index)
                    .attr("data-syscall", syscall.name);
                index += 1;

                // The calls of a kind stack under it as the reference's ladders
                // do: dark bars nearly touching, each with a knob at its head.
                const chip = row.append("path")
                    .attr("class", `syscall-box syscall-legend-chip${isPinned ? " is-pinned" : ""}`)
                    .attr("d", menuBarPath(L.indent, chipY, chipWidth, L.chipH, 5))
                    .attr("fill", L.bar).attr("stroke", L.edge).attr("stroke-width", 0.95);
                row.append("rect")
                    .attr("class", "syscall-box syscall-legend-share")
                    .attr("x", L.indent).attr("y", chipY + 2)
                    .attr("width", Math.max(2, (chipWidth - 5) * share(syscall.count)))
                    .attr("height", L.chipH - 4)
                    .attr("fill", L.share)
                    .style("pointer-events", "none");
                row.append("circle")
                    .attr("class", "syscall-box syscall-legend-knob")
                    .attr("cx", L.indent + 6.5).attr("cy", chipY + L.chipH / 2).attr("r", 2.3)
                    .attr("fill", "none").attr("stroke", L.light).attr("stroke-width", 0.8)
                    .style("pointer-events", "none");
                text(row, L.indent + 14, rowY, syscall.name, 9, 1, { cls: "syscall-legend-value", fill: L.words });
                text(row, L.right - 36, rowY, syscall.count, 9, 1,
                    { cls: "syscall-legend-value", anchor: "end", fill: L.words });
                row.append("rect")
                    .attr("class", `syscall-box syscall-legend-tag${isPinned ? " is-pinned" : ""}`)
                    .attr("x", L.right - 31).attr("y", chipY + 2.5)
                    .attr("width", 24).attr("height", L.chipH - 5).attr("rx", 1.5)
                    .attr("fill", "transparent")
                    .style("pointer-events", "none");
                text(row, L.right - 19, chipY + 8.6, subsystemTag.text, 6, 1,
                    { cls: "syscall-legend-tagtext", anchor: "middle", spacing: "0.5px", fill: L.quiet });

                // A counter row that maps to no subsystem has nothing to offer.
                if (!linked && !openable) return;
                chip.style("cursor", "pointer");
                row
                    .on("mouseenter", function () {
                        d3.select(this).classed("is-hover", true);
                        // "core" is not a subsystem row, so focusing it would only
                        // dim every bar without lighting one.
                        if (linked) manager.emitSubsystemFocus(subsystemKey, "hover");
                    })
                    .on("mouseleave", function () {
                        d3.select(this).classed("is-hover", false);
                        if (linked) manager.emitSubsystemFocus(null, "hover-clear");
                    })
                    .on("click", () => {
                        // The row opens the call itself: what it is in this kernel,
                        // the path it takes through it, and who is standing in it.
                        // The subsystem stays lit for as long as the card is open,
                        // so the bar below and the card tell the same story.
                        if (openable && window.SyscallCard) {
                            window.SyscallCard.open(
                                syscall, { x: L.right, y: rowY - 4 }, subsystemTag
                            );
                        }
                        if (linked) this.pinnedSubsystemKey = isPinned ? null : subsystemKey;
                        this.renderSyscallsTable();
                        this.emitSubsystemFocus(this.pinnedSubsystemKey, "pin-toggle");
                    });
            });
        });
        spine.attr("x1", L.spineX).attr("x2", L.spineX).attr("y1", headY).attr("y2", spineEnd);

        // When the sample was taken, and whether the list had to be cut short.
        const foot = [
            // Claiming a sample time would be wrong when nothing was sampled.
            this.feedState === "ok" && this.sampledAt ? `SAMPLED ${this.sampledAt}` : "",
            this.hiddenCount ? `+${this.hiddenCount} MORE` : "",
            // Without the root collector the backend can only read its own
            // processes. Saying so beats passing one row off as the machine.
            this.sampleScope === "self" ? "BACKEND ONLY" : ""
        ].filter(Boolean).join("  ");
        const footY = cursorY + L.footGap - L.rowStep + 4;
        if (foot) {
            const footGroup = root.append("g").attr("class", "syscall-panel-group syscall-legend-foot");
            text(footGroup, L.left, footY, foot, 8, 0.58, { spacing: "0.5px" });
        }

        // The subsystem bars sit under this list, so tell them where it now ends:
        // its height moves with the number of waiters.
        const bottom = footY + 6;
        if (window.__leftColumnCursor !== bottom) {
            window.__leftColumnCursor = bottom;
            if (window.SubsystemFocus) window.SubsystemFocus.reflow();
        }
        placeLeftColumnPanel();

        debugLog(`✅ Rendered ${rows.length} system call rows`);
        this.emitSubsystemFocus(this.pinnedSubsystemKey, "render-sync");
        // Display active connections below system calls
        // this.displayActiveConnections();
    }

    // Start auto update
    startAutoUpdate(intervalMs = 3000) {
        this.updateSyscallsTable();
        this.updateInterval = setInterval(() => {
            this.updateSyscallsTable();
        }, intervalMs);
    }

    // Stop auto update
    stopAutoUpdate() {
        if (this.updateInterval) {
            clearInterval(this.updateInterval);
            this.updateInterval = null;
        }
    }

    // Set update callback
    setUpdateCallback(callback) {
        this.updateCallback = callback;
    }

    // Get current data
    getCurrentSyscalls() {
        return this.currentSyscalls;
    }

    // Restore state
    restoreState() {
        if (this.currentSyscalls.length > 0) {
            this.renderSyscallsTable();
        } else {
            this.updateSyscallsTable();
        }
    }
}

// Export for use in other modules
if (typeof module !== 'undefined' && module.exports) {
    module.exports = SyscallsManager;
}
