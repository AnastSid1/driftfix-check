"""Shared test helpers (avoid importing from conftest)."""

from __future__ import annotations

import json
from pathlib import Path

FIXTURES_ROOT = Path(__file__).parent / "fixtures"

FIXTURE_NAMES = [
    "classic_motors_demo",
    "ecommerce_card_grid",
    "job_board_table",
    "real_estate_jsonld",
    "cloudflare_challenge_200",
    "rate_limit_429",
    "upstream_503",
    "pii_contact_page",
]


def load_fixture(name: str) -> dict:
    root = FIXTURES_ROOT / name
    meta = json.loads((root / "meta.json").read_text(encoding="utf-8"))
    items = json.loads((root / "items.json").read_text(encoding="utf-8"))
    html = (root / "page.html").read_text(encoding="utf-8")
    return {"name": name, "meta": meta, "items": items, "html": html, "root": root}
