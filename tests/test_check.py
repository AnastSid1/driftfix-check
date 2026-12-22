"""Unit tests for the output-boundary checker."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from driftfix_check import DriftDetected, FailureClassification, check


def test_healthy_dict_items() -> None:
    items = [
        {"title": "A", "price": 10, "url": "https://example.test/a"},
        {"title": "B", "price": 20, "url": "https://example.test/b"},
    ]
    result = check(
        items,
        min_items=2,
        max_null_rate=0.1,
        required_fields=["title", "price", "url"],
        schema={"field_types": {"title": "string", "price": "number", "url": "url"}},
        status_code=200,
        html="<html><body><div class='item'>ok</div></body></html>",
    )
    assert result.ok is True
    assert result.classification is FailureClassification.HEALTHY
    assert result.item_count == 2
    assert result.to_dict()["ok"] is True
    assert '"HEALTHY"' in result.to_json()


def test_zero_items_dom_drift() -> None:
    result = check([], min_items=1, status_code=200, html="<html><body>empty grid</body></html>")
    assert result.ok is False
    assert result.classification is FailureClassification.DOM_DRIFT
    assert "ZERO_ITEMS" in result.reason_codes


def test_raise_on_drift() -> None:
    with pytest.raises(DriftDetected) as exc:
        check([], min_items=1, status_code=200, html="<html></html>", raise_on_drift=True)
    assert exc.value.result.classification is FailureClassification.DOM_DRIFT


@dataclass
class Listing:
    title: str
    price: float
    url: str


def test_dataclass_items_and_schema() -> None:
    items = [Listing("X", 9.5, "https://example.test/x")]
    result = check(
        items,
        schema=Listing,
        min_items=1,
        status_code=200,
        html="<html><body>ok</body></html>",
    )
    assert result.ok is True
    assert result.item_count == 1


def test_missing_required_and_type_mismatch() -> None:
    items = [{"title": "A", "price": "free", "url": "not-a-url"}]
    result = check(
        items,
        required_fields=["title", "price", "sku"],
        schema={"field_types": {"price": "number", "url": "url"}},
        min_items=1,
        status_code=200,
        html="<html><body>page</body></html>",
    )
    assert result.ok is False
    assert "MISSING_REQUIRED_FIELDS" in result.reason_codes
    assert "TYPE_MISMATCH" in result.reason_codes
    fields = {e.field for e in result.schema_errors}
    assert "sku" in fields
    assert "price" in fields
    assert "url" in fields


def test_null_rate_exceeded() -> None:
    items = [
        {"title": "A", "price": None},
        {"title": "B", "price": None},
        {"title": "C", "price": 1},
    ]
    result = check(
        items,
        required_fields=["title", "price"],
        max_null_rate=0.2,
        min_items=1,
        status_code=200,
        html="<html><body>x</body></html>",
    )
    codes = result.reason_codes
    assert "NULL_RATE_EXCEEDED" in codes or "NULL_REQUIRED_FIELDS" in codes
    assert result.null_rates["price"] == pytest.approx(2 / 3)


def test_pattern_field_type() -> None:
    items = [{"sku": "AB-12"}, {"sku": "!!"}]
    result = check(
        items,
        schema={"field_types": {"sku": r"pattern:^[A-Z0-9\-]{4,}$"}},
        required_fields=["sku"],
        min_items=2,
        status_code=200,
        html="<html></html>",
    )
    assert any(e.field == "sku" and e.item_index == 1 for e in result.schema_errors)


def test_duck_typed_pydantic_like_object() -> None:
    class FakeModel:
        def __init__(self, data: dict) -> None:
            self._data = data

        def model_dump(self) -> dict:
            return dict(self._data)

    items = [FakeModel({"title": "T", "price": 1})]
    result = check(
        items,
        required_fields=["title", "price"],
        min_items=1,
        status_code=200,
        html="<html><body>ok</body></html>",
    )
    assert result.ok is True


def test_anti_bot_overrides_zero_items() -> None:
    html = "<html><body>Just a moment... cf-browser-verification challenge</body></html>"
    result = check(
        [],
        min_items=1,
        status_code=200,
        html=html,
        headers={"cf-ray": "abc-IAD", "server": "cloudflare"},
    )
    assert result.classification is FailureClassification.ANTI_BOT_BLOCK


def test_types_alias_for_field_types() -> None:
    items = [{"title": "A", "price": 10}]
    result = check(
        items,
        schema={"types": {"title": "string", "price": "number"}, "required_fields": ["title"]},
        min_items=1,
        status_code=200,
        html="<html><body>ok</body></html>",
    )
    assert result.ok is True


def test_unknown_schema_key_raises() -> None:
    with pytest.raises(ValueError, match="Unknown schema key"):
        check(
            [{"title": "A"}],
            schema={"typo_fields": {"title": "string"}},
            min_items=1,
            status_code=200,
            html="<html></html>",
        )


def test_fields_alias_still_works() -> None:
    items = [{"title": "A", "price": 3}]
    result = check(
        items,
        schema={"fields": {"title": "string", "price": "number"}},
        required_fields=["title", "price"],
        min_items=1,
        status_code=200,
        html="<html><body>ok</body></html>",
    )
    assert result.ok is True


def test_malformed_items_collected_not_raised() -> None:
    items = [{"title": "ok"}, "not-a-dict", 42]
    result = check(
        items,
        required_fields=["title"],
        min_items=1,
        status_code=200,
        html="<html><body>page</body></html>",
    )
    assert result.ok is False
    assert "INVALID_ITEMS" in result.reason_codes
    assert result.item_count == 1
    assert any("invalid item" in e.message for e in result.schema_errors)


def test_generator_items() -> None:
    def rows():
        yield {"title": "A", "price": 1}

    result = check(
        rows(),
        required_fields=["title", "price"],
        min_items=1,
        status_code=200,
        html="<html><body>ok</body></html>",
    )
    assert result.ok is True
    assert result.item_count == 1


def test_currency_string_fails_number_type() -> None:
    items = [{"price": "$1,299.00"}, {"price": "€45,000"}]
    result = check(
        items,
        schema={"field_types": {"price": "number"}},
        required_fields=["price"],
        min_items=1,
        status_code=200,
        html="<html></html>",
    )
    assert result.ok is False
    assert "TYPE_MISMATCH" in result.reason_codes
    assert all(e.field == "price" for e in result.schema_errors)


def test_nested_value_type_mismatch() -> None:
    items = [{"meta": {"nested": True}}]
    result = check(
        items,
        schema={"field_types": {"meta": "string"}},
        required_fields=["meta"],
        min_items=1,
        status_code=200,
        html="<html></html>",
    )
    assert "TYPE_MISMATCH" in result.reason_codes


def test_binary_html_coercion() -> None:
    result = check(
        [{"title": "A"}],
        required_fields=["title"],
        min_items=1,
        status_code=200,
        html=b"<html><body>ok</body></html>",
    )
    assert result.ok is True


def test_bare_string_items_raises() -> None:
    with pytest.raises(TypeError, match="bare str/bytes"):
        check("not-items", min_items=1, status_code=200, html="<html></html>")
