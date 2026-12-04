import { showToast } from './toast.js';

const UX_DEFAULT_TIMEOUT_MS = 8000;

export async function fetchJson(url, fetchOptions = {}, requestOptions = {}) {
    const timeoutMs = Math.max(500, Number(requestOptions.timeoutMs || UX_DEFAULT_TIMEOUT_MS));
    const retries = Math.max(0, Number(requestOptions.retries || 0));
    const retryDelayMs = Math.max(0, Number(requestOptions.retryDelayMs || 220));
    const suppressToast = Boolean(requestOptions.suppressToast);
    const context = String(requestOptions.context || 'request');
    const toastMessage = String(requestOptions.toastMessage || 'Backend request failed');

    let attempt = 0;
    let lastError = null;
    while (attempt <= retries) {
        const controller = new AbortController();
        const timeoutId = window.setTimeout(() => controller.abort(), timeoutMs);
        try {
            const options = {
                ...fetchOptions,
                signal: controller.signal
            };
            const response = await fetch(url, options);
            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }
            const data = await response.json();
            return data;
        } catch (error) {
            lastError = error;
            const isAbort = error && error.name === 'AbortError';
            const description = isAbort ? 'timeout' : (error && error.message ? error.message : 'unknown error');
            // frontend-logger.js is a classic script loaded after this bundle.
            if (window.frontendLogger && typeof window.frontendLogger.warn === 'function') {
                window.frontendLogger.warn('frontend request failed', {
                    context,
                    url: String(url || ''),
                    attempt,
                    retries,
                    timeoutMs,
                    error: description
                });
            }
            if (attempt < retries) {
                await new Promise((resolve) => window.setTimeout(resolve, retryDelayMs));
            } else if (!suppressToast) {
                showToast(`${toastMessage} (${description})`, 'warn', {
                    dedupeKey: `req:${context}:${String(url || '')}`
                });
            }
        } finally {
            window.clearTimeout(timeoutId);
        }
        attempt += 1;
    }
    throw lastError || new Error('Request failed');
}
