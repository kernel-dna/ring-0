import importlib.util
import re
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("assets", ROOT / "tools" / "assets.py")
assets = importlib.util.module_from_spec(_spec)
sys.modules["assets"] = assets
_spec.loader.exec_module(assets)

TAG = re.compile(r"<(?:script|link)\b[^>]*>", re.I)
URL = re.compile(r"""\b(?:src|href)=["']((?:https?:)?//[^"']*)""", re.I)
REL = re.compile(r"""\brel=["']([^"']*)""", re.I)
# Links the browser does not fetch while rendering the page.
NAVIGATION = {"canonical", "alternate", "author", "license", "me", "next", "prev", "help", "search"}


@pytest.mark.parametrize("page", assets.PAGES, ids=lambda p: p.name)
def test_pages_load_nothing_from_another_host(page):
    foreign = []
    for tag in TAG.findall(page.read_text(encoding="utf-8")):
        url, rel = URL.search(tag), REL.search(tag)
        if url and not (rel and set(rel[1].lower().split()) <= NAVIGATION):
            foreign.append(url[1])
    assert foreign == []


def test_every_script_and_style_is_stamped_with_its_content():
    assert assets.stamp(write=False) == [], "run python3 tools/assets.py"


@pytest.mark.skipif(not assets.ESBUILD.exists(), reason="esbuild not installed in tools/bin")
def test_dist_is_built_from_the_current_source():
    with tempfile.TemporaryDirectory() as tmp:
        built = Path(tmp) / "dist"
        assets.build(built)
        assert assets.stale_dist(built) == [], "run python3 tools/assets.py"
