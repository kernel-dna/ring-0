"""Front-end assets: bundle the ES modules in static/src, then stamp every script and stylesheet
reference in the pages with a hash of the file's content.

usage: python3 tools/assets.py [--check]

Top-level files in static/src are entries. Each is bundled with its imports into a classic script
(IIFE) at static/dist/<name>.js, so it can take any place in the existing script order. Then every
"/static/<path>.js|css" in index.html and templates/*.html gets ?v= set to the first 10 hex digits
of that file's sha256. Run it after editing anything under static/; templates are cached by
gunicorn, so the subsystem pages pick up a new stamp only after a restart.

--check changes nothing: it builds into a temporary directory and exits 1 if static/dist or any
stamp is out of date.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "static" / "src"
DIST = ROOT / "static" / "dist"
PAGES = [ROOT / "index.html", *sorted((ROOT / "templates").glob("*.html"))]

ESBUILD_VERSION = "0.28.2"
ESBUILD = ROOT / "tools" / "bin" / "esbuild"
BANNER = "// Built by tools/assets.py from static/src. Edit the source, not this file."

REF = re.compile(r"""(?P<q>["'])(?P<path>/static/[^"'?#\s]+\.(?:js|css))(?:\?v=[^"'#\s]*)?(?P=q)""")


def entries():
    return sorted(p for p in SRC.iterdir() if p.is_file() and p.suffix in (".js", ".ts"))


def esbuild():
    """The pinned esbuild; go install verifies the module against the Go checksum database."""
    if ESBUILD.exists():
        found = subprocess.run([str(ESBUILD), "--version"], capture_output=True, text=True).stdout.strip()
        if found == ESBUILD_VERSION:
            return ESBUILD
    env = dict(os.environ, GOBIN=str(ESBUILD.parent), GOFLAGS="")
    subprocess.run(["go", "install", f"github.com/evanw/esbuild/cmd/esbuild@v{ESBUILD_VERSION}"],
                   check=True, env=env)
    return ESBUILD


def build(outdir):
    outdir.mkdir(parents=True, exist_ok=True)
    if not entries():
        return
    subprocess.run([str(esbuild()), *[str(p.relative_to(ROOT)) for p in entries()],
                    "--bundle", "--format=iife", "--target=es2020", "--charset=utf8",
                    f"--banner:js={BANNER}", f"--outdir={outdir}", "--log-level=warning"],
                   check=True, cwd=ROOT)


def stale_dist(built):
    """Names in static/dist that differ from a fresh build in `built`."""
    fresh = {p.name: p.read_bytes() for p in built.iterdir()}
    current = {p.name: p.read_bytes() for p in DIST.iterdir()} if DIST.exists() else {}
    return sorted(n for n in fresh.keys() | current.keys() if fresh.get(n) != current.get(n))


def content_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()[:10]


def stamp(write):
    """Rewrite ?v= in the pages; returns (page, path, "stale" | "missing") for every reference that
    needed a new stamp or points at no file."""
    problems = []
    for page in PAGES:
        text = page.read_text(encoding="utf-8")

        def fix(m):
            target = ROOT / m["path"].lstrip("/")
            if not target.is_file():
                problems.append((page.relative_to(ROOT), m["path"], "missing"))
                return m[0]
            ref = f"{m['q']}{m['path']}?v={content_hash(target)}{m['q']}"
            if ref != m[0]:
                problems.append((page.relative_to(ROOT), m["path"], "stale"))
            return ref

        new = REF.sub(fix, text)
        if write and new != text:
            page.write_text(new, encoding="utf-8")
    return problems


def main():
    check = "--check" in sys.argv[1:]
    with tempfile.TemporaryDirectory() as tmp:
        built = Path(tmp) / "dist"
        build(built)
        dist = stale_dist(built)
        if not check and dist:
            shutil.rmtree(DIST, ignore_errors=True)
            shutil.copytree(built, DIST)
    for name in dist:
        print(f"static/dist/{name}: {'out of date' if check else 'rebuilt'}")
    problems = stamp(write=not check)
    for page, path, kind in problems:
        print(f"{page}: {path}: {kind if check or kind == 'missing' else 'stamped'}")
    if any(kind == "missing" for _, _, kind in problems) or (check and (dist or problems)):
        sys.exit(1)


if __name__ == "__main__":
    main()
