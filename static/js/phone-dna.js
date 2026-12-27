// A phone gets one Kernel DNA strand on every page. The desktop page stays in the
// HTML for a wide screen and for a crawler; this file only decides which one runs.
(function () {
    const MOBILE_LAYOUT_BREAKPOINT = 900;
    const MOBILE_TOUCH_SHORT_SIDE = 820;

    function phoneIsMobileLayout() {
        if (window.innerWidth <= MOBILE_LAYOUT_BREAKPOINT) return true;
        const mm = typeof window.matchMedia === 'function' ? window.matchMedia.bind(window) : null;
        const isTouch = (mm && (mm('(pointer: coarse)').matches || mm('(hover: none)').matches))
            || (typeof navigator !== 'undefined' && Number(navigator.maxTouchPoints || 0) > 0);
        const shortSide = Math.min(window.innerWidth, window.innerHeight);
        return Boolean(isTouch && shortSide <= MOBILE_TOUCH_SHORT_SIDE);
    }

    function loadScript(src) {
        return new Promise((resolve, reject) => {
            const found = document.querySelector(`script[src^="${src}"]`);
            if (found) {
                if (found.dataset.loaded === '1' || (src.indexOf('three') >= 0 && window.THREE)
                    || (src.indexOf('kernel-dna') >= 0 && window.KernelDNAVisualization)) {
                    resolve();
                    return;
                }
                found.addEventListener('load', () => resolve());
                found.addEventListener('error', () => reject(new Error(src)));
                return;
            }
            const script = document.createElement('script');
            script.src = src;
            script.onload = () => { script.dataset.loaded = '1'; resolve(); };
            script.onerror = () => reject(new Error(src));
            document.head.appendChild(script);
        });
    }

    function hideDesktopPage() {
        if (document.getElementById('phone-dna-hide')) return;
        document.documentElement.classList.add('phone-dna-page');
        const style = document.createElement('style');
        style.id = 'phone-dna-hide';
        style.textContent = 'html.phone-dna-page,html.phone-dna-page body{background:#0E1114}'
            + 'html.phone-dna-page body>*:not(#kernel-dna-container){visibility:hidden}';
        document.head.appendChild(style);
    }

    function showDesktopPage() {
        document.documentElement.classList.remove('phone-dna-page');
        const style = document.getElementById('phone-dna-hide');
        if (style) style.remove();
    }

    let reloadBound = false;
    function reloadWhenDesktop() {
        if (reloadBound) return;
        reloadBound = true;
        window.addEventListener('resize', () => {
            if (window.phoneStrand && !phoneIsMobileLayout()) window.location.reload();
        });
    }

    // Starts the phone strand. THREE and kernel-dna.js must already be on the page.
    // Returns the visualization, or null when this screen is not a phone or WebGL failed.
    function mountPhoneStrand(fallback) {
        if (!phoneIsMobileLayout() || typeof window.KernelDNAVisualization !== 'function') return null;
        const viz = new window.KernelDNAVisualization({ phone: true });
        if (!viz.init()) return null;
        window.phoneStrand = viz;
        hideDesktopPage();
        reloadWhenDesktop();
        viz.activate({ open: 'systemd' }).then((shown) => {
            if (shown !== false) return;
            window.phoneStrand = null;
            viz.deactivate();
            showDesktopPage();
            if (typeof fallback === 'function') fallback();
        });
        return viz;
    }

    async function mountPhoneStrandWhenReady(fallback) {
        try {
            if (typeof window.THREE === 'undefined') {
                await loadScript('/static/vendor/three/three-r128.min.js');
            }
            if (typeof window.KernelDNAVisualization !== 'function') {
                await loadScript('/static/js/kernel-dna.js');
            }
        } catch (err) {
            showDesktopPage();
            if (typeof fallback === 'function') fallback();
            return null;
        }
        const viz = mountPhoneStrand(fallback);
        if (!viz) {
            showDesktopPage();
            if (typeof fallback === 'function') fallback();
        }
        return viz;
    }

    window.phoneIsMobileLayout = phoneIsMobileLayout;
    window.mountPhoneStrand = mountPhoneStrand;
    window.mountPhoneStrandWhenReady = mountPhoneStrandWhenReady;

    const self = document.currentScript;
    window.phoneDnaPage = Boolean(self && self.dataset.phoneDna === 'auto' && phoneIsMobileLayout());
    if (!window.phoneDnaPage) return;
    hideDesktopPage();
    const start = () => mountPhoneStrandWhenReady(() => {
        window.phoneDnaPage = false;
        if (typeof window.startDesktopPage === 'function') window.startDesktopPage();
    });
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
