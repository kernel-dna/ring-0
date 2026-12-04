// Realtime panels often need the same machine snapshot. Publish it once so
// secondary views such as KERNEL can subscribe instead of polling again.
export function publishKernelTelemetry(kind, data) {
    if (!kind || !data) return;
    window.dispatchEvent(new CustomEvent('kernel-telemetry', {
        detail: {
            kind: String(kind),
            data,
            observedAt: Date.now()
        }
    }));
}
