#!/usr/bin/env python3
"""Guard against marketing overclaims in user-facing text."""
import re
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
BANNED = re.compile(r"\b(secure|safe|protects|compliant|certified)\b", re.IGNORECASE)

TARGETS = [ROOT / "README.md"]
web = ROOT / "cloud" / "web"
if web.exists():
    TARGETS += list(web.rglob("*"))

def test_no_banned_overclaim_phrases():
    hits = []
    for p in TARGETS:
        if not p.is_file():
            continue
        if p.suffix in {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2"}:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if BANNED.search(line):
                hits.append(f"{p.relative_to(ROOT)}:{i}: {line.strip()}")
    assert not hits, "Banned overclaim phrase found:\n" + "\n".join(hits)
