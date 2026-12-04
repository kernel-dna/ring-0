export function debugLog(...args) {
    if (window.DEBUG_UI) {
        console.log(...args);
    }
}
