// Shared safety/debug utilities. New modules import them from ./lib; the
// classic scripts in static/js reach the same functions through window, so
// this bundle has to load before them and after d3.
import { debugLog } from './lib/debug.js';
import { fetchJson } from './lib/fetch-json.js';
import { patchD3Html, sanitizeHtml, setSafeHtml } from './lib/html.js';
import { placeHoverPopup } from './lib/layout.js';
import { publishKernelTelemetry } from './lib/telemetry.js';
import { showToast } from './lib/toast.js';

if (!window.__safeUtilsReady) {
    window.__safeUtilsReady = true;
    window.DEBUG_UI = window.DEBUG_UI === true;
    Object.assign(window, {
        debugLog,
        sanitizeHtml,
        setSafeHtml,
        publishKernelTelemetry,
        showToast,
        placeHoverPopup,
        fetchJson,
    });
    patchD3Html(window.d3);
}
