"""End-to-end coverage across all 8 anonymized fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from driftfix_check import check, prune_dom, redact_html
from driftfix_check.models import FailureClassification
from helpers import FIXTURE_NAMES, load_fixture


def test_all_eight_fixtures_present(fixtures_root: Path) -> None:
    assert sorted(p.name for p in fixtures_root.iterdir() if p.is_dir()) == sorted(FIXTURE_NAMES)
    for name in FIXTURE_NAMES:
        root = fixtures_root / name
        assert (root / "meta.json").is_file()
        assert (root / "items.json").is_file()
        assert (root / "page.html").is_file()


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_fixture_classification(name: str) -> None:
    case = load_fixture(name)
    meta = case["meta"]
    result = check(
        case["items"],
        html=case["html"],
        status_code=meta.get("status_code"),
        url=meta.get("url"),
        headers=meta.get("headers"),
        min_items=meta.get("min_items"),
        max_null_rate=meta.get("max_null_rate"),
        required_fields=meta.get("required_fields"),
        schema={"field_types": meta.get("field_types") or {}},
    )
    expected = FailureClassification(meta["expected_classification"])
    assert result.classification is expected, (
        f"{name}: expected {expected.value}, got {result.classification.value} "
        f"codes={result.reason_codes} evidence={result.evidence}"
    )
    if expected is FailureClassification.HEALTHY:
        assert result.ok is True
    else:
        assert result.ok is False


def test_cloudflare_is_not_dom_drift() -> None:
    case = load_fixture("cloudflare_challenge_200")
    meta = case["meta"]
    result = check(
        case["items"],
        html=case["html"],
        status_code=meta["status_code"],
        headers=meta["headers"],
        min_items=meta["min_items"],
        required_fields=meta["required_fields"],
    )
    assert result.classification is FailureClassification.ANTI_BOT_BLOCK
    assert result.classification is not FailureClassification.DOM_DRIFT
    assert "ANTI_BOT_BLOCK" in result.reason_codes


def test_pii_fixture_redaction_and_prune() -> None:
    case = load_fixture("pii_contact_page")
    redacted, report = redact_html(case["html"])
    assert report.emails >= 3
    assert report.phones >= 2
    assert report.tokens >= 1
    assert report.api_keys >= 1
    assert "support@example.test" not in redacted
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in redacted

    pruned = prune_dom(case["html"], max_bytes=8192)
    assert len(pruned.encode("utf-8")) <= 8192
    assert "<script" not in pruned.lower()
    assert "<svg" not in pruned.lower()
    assert "support@example.test" not in pruned


def test_classic_motors_null_spike() -> None:
    case = load_fixture("classic_motors_demo")
    meta = case["meta"]
    result = check(
        case["items"],
        html=case["html"],
        status_code=200,
        min_items=meta["min_items"],
        max_null_rate=meta["max_null_rate"],
        required_fields=meta["required_fields"],
        schema={"field_types": meta["field_types"]},
    )
    assert result.classification is FailureClassification.DOM_DRIFT
    assert result.null_rates.get("price", 0) > meta["max_null_rate"]
    codes = result.reason_codes
    assert "NULL_RATE_EXCEEDED" in codes or "NULL_REQUIRED_FIELDS" in codes


def test_ecommerce_zero_items() -> None:
    case = load_fixture("ecommerce_card_grid")
    result = check(
        case["items"],
        html=case["html"],
        status_code=200,
        min_items=1,
        required_fields=["title", "price", "sku"],
    )
    assert result.item_count == 0
    assert "ZERO_ITEMS" in result.reason_codes
    assert result.classification is FailureClassification.DOM_DRIFT


def test_real_estate_type_and_missing_price() -> None:
    case = load_fixture("real_estate_jsonld")
    meta = case["meta"]
    result = check(
        case["items"],
        html=case["html"],
        status_code=200,
        min_items=meta["min_items"],
        max_null_rate=meta["max_null_rate"],
        required_fields=meta["required_fields"],
        schema={"field_types": meta["field_types"]},
    )
    assert result.classification is FailureClassification.DOM_DRIFT
    assert any(e.field == "beds" for e in result.schema_errors)
    assert "TYPE_MISMATCH" in result.reason_codes


def test_fixture_meta_is_valid_json(fixtures_root: Path) -> None:
    for name in FIXTURE_NAMES:
        meta = json.loads((fixtures_root / name / "meta.json").read_text(encoding="utf-8"))
        assert meta["name"] == name
        assert "expected_classification" in meta
