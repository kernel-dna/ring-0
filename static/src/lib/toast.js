const UX_TOAST_CONTAINER_ID = 'ux-toast-container';
const uxToastCooldown = new Map();

function ensureToastContainer() {
    let container = document.getElementById(UX_TOAST_CONTAINER_ID);
    if (container) return container;
    container = document.createElement('div');
    container.id = UX_TOAST_CONTAINER_ID;
    container.style.cssText = [
        'position: fixed',
        'top: 14px',
        'right: 14px',
        'display: flex',
        'flex-direction: column',
        'gap: 8px',
        'z-index: 12000',
        'pointer-events: none'
    ].join(';');
    document.body.appendChild(container);
    return container;
}

export function showToast(message, type = 'info', opts = {}) {
    const text = String(message || '').trim();
    if (!text) return;
    const dedupeKey = String(opts.dedupeKey || `${type}:${text}`);
    const now = Date.now();
    const cooldownMs = Number(opts.cooldownMs || 3000);
    const until = uxToastCooldown.get(dedupeKey) || 0;
    if (until > now) return;
    uxToastCooldown.set(dedupeKey, now + cooldownMs);

    const container = ensureToastContainer();
    const toast = document.createElement('div');
    const isError = type === 'error';
    const isWarn = type === 'warn' || type === 'warning';
    const bg = isError
        ? 'rgba(47, 17, 17, 0.96)'
        : (isWarn ? 'rgba(44, 32, 12, 0.96)' : 'rgba(12, 18, 28, 0.95)');
    const border = isError
        ? 'rgba(235, 126, 126, 0.7)'
        : (isWarn ? 'rgba(244, 201, 119, 0.7)' : 'rgba(145, 180, 220, 0.45)');
    const color = isError
        ? '#ffd9d9'
        : (isWarn ? '#ffebc2' : '#d7e7fb');

    toast.style.cssText = [
        'max-width: 360px',
        'padding: 9px 11px',
        'border-radius: 6px',
        `background: ${bg}`,
        `border: 1px solid ${border}`,
        `color: ${color}`,
        'font-family: "Share Tech Mono", monospace',
        'font-size: 11px',
        'line-height: 1.4',
        'pointer-events: auto',
        'opacity: 0',
        'transform: translateY(-4px)',
        'transition: opacity 140ms ease, transform 140ms ease'
    ].join(';');
    toast.textContent = text;
    container.appendChild(toast);
    requestAnimationFrame(() => {
        toast.style.opacity = '1';
        toast.style.transform = 'translateY(0)';
    });

    const ttl = Math.max(1200, Number(opts.ttlMs || 3200));
    window.setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(-4px)';
        window.setTimeout(() => {
            if (toast.parentNode) {
                toast.parentNode.removeChild(toast);
            }
        }, 160);
    }, ttl);
}
