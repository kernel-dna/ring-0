"""Every page in a real browser: requests that leave the site, failed requests, page and console errors,
which fonts arrived, and which shared globals the page ended up with.

usage: python3 tools/pages_check.py [BASE] [SECONDS] [JSON_OUT]

Prints one line per page; JSON_OUT keeps the full result so two runs can be diffed.
"""
import json
import sys
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
SECONDS = float(sys.argv[2]) if len(sys.argv) > 2 else 6.0
JSON_OUT = sys.argv[3] if len(sys.argv) > 3 else None

PAGES = [
    "/", "/kernel-dna",
    "/linux-crypto-subsystem", "/linux-security-subsystem", "/linux-processes-subsystem",
    "/linux-memory-subsystem", "/linux-network-subsystem", "/linux-filesystem-subsystem",
    "/linux-devices-subsystem",
]
GLOBALS = [
    "d3", "THREE", "debugLog", "sanitizeHtml", "setSafeHtml", "publishKernelTelemetry",
    "showToast", "placeHoverPopup", "fetchJson", "frontendLogger", "__d3HtmlSanitizedPatch",
]
ARGS = ["--use-gl=swiftshader", "--enable-webgl", "--ignore-gpu-blocklist"]
PROBE = """
(names) => ({
  globals: names.filter((n) => window[n] !== undefined),
  fonts: [...document.fonts].map((f) => `${f.family.replace(/["']/g, '')} ${f.weight} ${f.status}`).sort(),
  shareTechMono: document.fonts.check('12px "Share Tech Mono"'),
})
"""


def check(browser, path):
    origin = urlsplit(BASE)[:2]
    foreign, failed, errors = [], [], []
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.on("pageerror", lambda e: errors.append("pageerror: " + str(e)[:160]))
    page.on("console", lambda m: errors.append("console.error: " + m.text[:160]) if m.type == "error" else None)

    def on_request(req):
        parts = urlsplit(req.url)
        if parts.scheme in ("http", "https") and parts[:2] != origin:
            foreign.append(f"{parts.netloc}{parts.path}")

    page.on("request", on_request)
    page.on("requestfailed", lambda r: failed.append(f"{r.failure} {r.url}"))
    page.on("response", lambda r: failed.append(f"{r.status} {r.url}") if r.status >= 400 else None)
    resp = page.goto(BASE + path, wait_until="domcontentloaded")
    page.wait_for_timeout(SECONDS * 1000)
    probe = page.evaluate(PROBE, GLOBALS)
    ctx.close()
    return {"path": path, "status": resp.status if resp else None, "foreign": sorted(set(foreign)),
            "failed": sorted(set(failed)), "errors": errors, **probe}


def main():
    results = []
    with sync_playwright() as p:
        browser = p.chromium.launch(args=ARGS)
        for path in PAGES:
            r = check(browser, path)
            results.append(r)
            print(f"{r['status']} {path}: foreign={len(r['foreign'])} failed={len(r['failed'])} "
                  f"errors={len(r['errors'])} share-tech-mono={r['shareTechMono']} globals={','.join(r['globals'])}")
            for key in ("foreign", "failed", "errors"):
                for item in r[key][:4]:
                    print(f"    {key}: {item}")
            print(f"    fonts: {'; '.join(r['fonts'])}")
        browser.close()
    if JSON_OUT:
        with open(JSON_OUT, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=1)


if __name__ == "__main__":
    main()
