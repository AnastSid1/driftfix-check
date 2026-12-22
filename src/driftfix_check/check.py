"""Output-boundary checker — validates scraper results across any Python stack."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

from driftfix_check.classify import classify_failure
from driftfix_check.config import ScraperConfig, load_config, scraper_config_to_schema
from driftfix_check.models import CheckResult, DriftDetected, FailureClassification, SchemaError

# Soft / optional Pydantic support via duck-typing.
_PYDANTIC_V2_MODEL = None
_PYDANTIC_V1_MODEL = None
try:  # pragma: no cover - exercised when pydantic is installed
    from pydantic import BaseModel as _PydanticBaseModel

    _PYDANTIC_V2_MODEL = _PydanticBaseModel
except Exception:  # pragma: no cover
    try:
        from pydantic.v1 import BaseModel as _PydanticV1BaseModel

        _PYDANTIC_V1_MODEL = _PydanticV1BaseModel
    except Exception:
        pass


_URL_RE = re.compile(r"^https?://", re.I)
_INT_TYPES = {"int", "integer"}
_FLOAT_TYPES = {"float", "number", "numeric", "decimal"}
_STR_TYPES = {"str", "string", "text"}
_BOOL_TYPES = {"bool", "boolean"}
_URL_TYPES = {"url", "uri"}
_PATTERN_PREFIX = "pattern:"

# Keys accepted on a dict schema. Unknown keys raise ValueError instead of
# being silently ignored (e.g. typos like ``{"typo": ...}``).
_KNOWN_SCHEMA_KEYS = frozenset(
    {
        "required_fields",
        "required",
        "field_types",
        "fields",
        "types",  # clean alias for field_types
        "min_items",
        "max_null_rate",
    }
)


def _coerce_html(html: str | bytes | None) -> str | None:
    if html is None:
        return None
    if isinstance(html, bytes):
        return html.decode("utf-8", errors="replace")
    return str(html)


def _item_to_dict(item: Any) -> dict[str, Any]:
    if item is None:
        return {}
    if isinstance(item, Mapping):
        return dict(item)
    # Pydantic v2
    if _PYDANTIC_V2_MODEL is not None and isinstance(item, _PYDANTIC_V2_MODEL):
        if hasattr(item, "model_dump"):
            return dict(item.model_dump())
        return dict(item.dict())  # type: ignore[attr-defined]
    # Pydantic v1
    if _PYDANTIC_V1_MODEL is not None and isinstance(item, _PYDANTIC_V1_MODEL):
        return dict(item.dict())  # type: ignore[attr-defined]
    # Duck-typed Pydantic (installed or not — attribute probes)
    if hasattr(item, "model_dump") and callable(item.model_dump):
        try:
            return dict(item.model_dump())
        except Exception:
            pass
    if hasattr(item, "dict") and callable(item.dict) and not isinstance(item, type):
        try:
            dumped = item.dict()
            if isinstance(dumped, Mapping):
                return dict(dumped)
        except Exception:
            pass
    if is_dataclass(item) and not isinstance(item, type):
        return asdict(item)
    if hasattr(item, "__dict__"):
        return {k: v for k, v in vars(item).items() if not k.startswith("_")}
    raise TypeError(
        f"Unsupported item type {type(item)!r}; expected dict, dataclass, or Pydantic model"
    )


def _normalize_items(
    items: Sequence[Any] | Iterable[Any] | None,
) -> tuple[list[dict[str, Any]], list[SchemaError]]:
    if items is None:
        return [], []
    if isinstance(items, (str, bytes)):
        raise TypeError(
            "items must be a sequence of records, not a bare str/bytes payload"
        )
    rows: list[dict[str, Any]] = []
    errors: list[SchemaError] = []
    for idx, it in enumerate(items):
        try:
            row = _item_to_dict(it)
        except TypeError as exc:
            errors.append(
                SchemaError(
                    item_index=idx,
                    field="",
                    message=f"invalid item: {exc}",
                    expected="dict, dataclass, or Pydantic model",
                    actual=type(it).__name__,
                )
            )
            continue
        if not isinstance(row, dict):
            errors.append(
                SchemaError(
                    item_index=idx,
                    field="",
                    message="item did not normalize to a mapping",
                    expected="dict-like record",
                    actual=type(row).__name__,
                )
            )
            continue
        rows.append(row)
    return rows, errors


def _schema_from_pydantic(model: Any) -> dict[str, Any]:
    required: list[str] = []
    field_types: dict[str, str] = {}
    # v2
    if hasattr(model, "model_fields"):
        for name, finfo in model.model_fields.items():
            ann = getattr(finfo, "annotation", Any)
            field_types[name] = _annotation_to_type_name(ann)
            if getattr(finfo, "is_required", lambda: True)():
                required.append(name)
        return {"required_fields": required, "field_types": field_types}
    # v1
    if hasattr(model, "__fields__"):
        for name, finfo in model.__fields__.items():
            field_types[name] = _annotation_to_type_name(getattr(finfo, "type_", Any))
            if getattr(finfo, "required", True):
                required.append(name)
        return {"required_fields": required, "field_types": field_types}
    return {"required_fields": required, "field_types": field_types}


def _annotation_to_type_name(ann: Any) -> str:
    if ann is None:
        return "string"
    name = getattr(ann, "__name__", None) or str(ann)
    lower = name.lower()
    if "int" in lower and "point" not in lower:
        return "integer"
    if any(t in lower for t in ("float", "decimal", "number")):
        return "number"
    if "bool" in lower:
        return "boolean"
    return "string"


def _schema_from_dataclass(cls: type) -> dict[str, Any]:
    from dataclasses import MISSING, fields

    required: list[str] = []
    field_types: dict[str, str] = {}
    for f in fields(cls):
        field_types[f.name] = _annotation_to_type_name(f.type)
        if f.default is MISSING and f.default_factory is MISSING:
            required.append(f.name)
    return {"required_fields": required, "field_types": field_types}


def _resolve_schema(
    schema: Any,
    *,
    config_path: str | Path | None,
    scraper: str | None,
) -> tuple[dict[str, Any], ScraperConfig | None]:
    """Normalize schema input into a dict of check constraints."""
    scraper_cfg: ScraperConfig | None = None

    if scraper is not None:
        cfg = load_config(config_path)
        scraper_cfg = cfg.get_scraper(scraper)
        base = scraper_config_to_schema(scraper_cfg)
    elif isinstance(schema, (str, Path)) and str(schema).endswith((".yml", ".yaml")):
        cfg = load_config(schema)
        # If only one scraper, use it; else require explicit name via schema dict
        if len(cfg.scrapers) == 1:
            scraper_cfg = next(iter(cfg.scrapers.values()))
            base = scraper_config_to_schema(scraper_cfg)
        else:
            base = {}
    elif schema is None:
        base = {}
    elif isinstance(schema, ScraperConfig):
        scraper_cfg = schema
        base = scraper_config_to_schema(schema)
    elif isinstance(schema, Mapping):
        base = dict(schema)
        unknown = sorted(k for k in base if k not in _KNOWN_SCHEMA_KEYS)
        if unknown:
            raise ValueError(
                f"Unknown schema key(s): {unknown}. "
                f"Valid keys: {sorted(_KNOWN_SCHEMA_KEYS)}"
            )
    elif isinstance(schema, type) and is_dataclass(schema):
        base = _schema_from_dataclass(schema)
    elif isinstance(schema, type) and (
        hasattr(schema, "model_fields") or hasattr(schema, "__fields__")
    ):
        base = _schema_from_pydantic(schema)
    elif hasattr(schema, "model_fields") or hasattr(schema, "__fields__"):
        # instance or model class duck-type
        base = _schema_from_pydantic(schema if isinstance(schema, type) else type(schema))
    else:
        raise TypeError(
            "schema must be a dict, dataclass type, Pydantic model, ScraperConfig, "
            "or path to .driftfix.yml"
        )

    # Normalize aliases
    if "required" in base and "required_fields" not in base:
        base["required_fields"] = list(base["required"])
    if "field_types" not in base:
        if "fields" in base:
            base["field_types"] = dict(base["fields"])
        elif "types" in base:
            base["field_types"] = dict(base["types"])
    return base, scraper_cfg


def _is_null(value: Any) -> bool:
    if value is None:
        return True
    return isinstance(value, str) and value.strip() == ""


def _type_ok(value: Any, expected: str) -> bool:
    if _is_null(value):
        return True  # null handled separately
    if isinstance(value, (dict, list, tuple, set)):
        return False
    exp = expected.strip().lower()
    if exp.startswith(_PATTERN_PREFIX):
        pattern = expected[len(_PATTERN_PREFIX) :]
        return isinstance(value, str) and re.search(pattern, value) is not None
    if exp in _INT_TYPES:
        return isinstance(value, int) and not isinstance(value, bool)
    if exp in _FLOAT_TYPES:
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if exp in _BOOL_TYPES:
        return isinstance(value, bool)
    if exp in _URL_TYPES:
        return isinstance(value, str) and bool(_URL_RE.match(value))
    if exp in _STR_TYPES:
        return isinstance(value, str)
    # Unknown type label — treat as opaque string equality of type name
    return True


def _compute_null_rates(
    rows: list[dict[str, Any]],
    fields: Sequence[str],
) -> dict[str, float]:
    if not rows:
        return {f: 1.0 for f in fields}
    rates: dict[str, float] = {}
    n = len(rows)
    for f in fields:
        nulls = sum(1 for row in rows if f not in row or _is_null(row.get(f)))
        rates[f] = nulls / n
    return rates


def check(
    items: Sequence[Any] | Iterable[Any] | None = None,
    schema: Any = None,
    *,
    html: str | None = None,
    status_code: int | None = None,
    url: str | None = None,
    headers: Mapping[str, Any] | None = None,
    min_items: int | None = None,
    max_null_rate: float | None = None,
    required_fields: Sequence[str] | None = None,
    config: str | Path | None = None,
    scraper: str | None = None,
    raise_on_drift: bool = False,
) -> CheckResult:
    """Validate a scraper's **output boundary**.

    Works the same for Scrapy, Playwright, BeautifulSoup/lxml, Selenium,
    httpx/requests, or custom Python scrapers — you pass the extracted
    ``items`` (and optionally the response metadata) and driftfix checks
    for silent HTTP 200 regressions.

    Parameters
    ----------
    items:
        Sequence of dicts, dataclasses, or Pydantic v1/v2 models.
    schema:
        Dict field specs, dataclass type, Pydantic model, ``ScraperConfig``,
        or path to ``.driftfix.yml``.
    html, status_code, url, headers:
        Optional response metadata used by the deterministic classifier.
    min_items, max_null_rate, required_fields:
        Threshold overrides (win over schema/config when provided).
    config, scraper:
        Load thresholds from ``.driftfix.yml`` for a named scraper.
    raise_on_drift:
        When True, raise :class:`DriftDetected` if the run is not healthy.
    """
    schema_dict, scraper_cfg = _resolve_schema(schema, config_path=config, scraper=scraper)

    eff_min_items = (
        min_items
        if min_items is not None
        else schema_dict.get("min_items", scraper_cfg.min_items if scraper_cfg else 1)
    )
    eff_max_null = (
        max_null_rate
        if max_null_rate is not None
        else schema_dict.get(
            "max_null_rate", scraper_cfg.max_null_rate if scraper_cfg else 0.3
        )
    )
    eff_required = list(
        required_fields
        if required_fields is not None
        else schema_dict.get(
            "required_fields", scraper_cfg.required_fields if scraper_cfg else []
        )
    )
    field_types: dict[str, str] = dict(schema_dict.get("field_types") or {})

    html = _coerce_html(html)
    rows, item_errors = _normalize_items(items)
    item_count = len(rows)
    reason_codes: list[str] = []
    schema_errors: list[SchemaError] = list(item_errors)
    if item_errors:
        reason_codes.append("INVALID_ITEMS")

    # Track fields for null-rate: required + typed fields + union of keys seen
    observed: list[str] = []
    if rows and not eff_required and not field_types:
        observed = [k for row in rows for k in row]
    tracked_fields = list(dict.fromkeys(list(eff_required) + list(field_types) + observed))
    # If nothing explicit, still compute null rates for observed keys
    if not tracked_fields and rows:
        tracked_fields = list(dict.fromkeys(k for row in rows for k in row))

    null_rates = _compute_null_rates(rows, tracked_fields)

    # Count / emptiness
    min_required = int(eff_min_items) if eff_min_items is not None else 1
    if item_count < min_required:
        if item_count == 0:
            reason_codes.append("ZERO_ITEMS")
        reason_codes.append("BELOW_MIN_ITEMS")

    # Required keys + null spikes
    for idx, row in enumerate(rows):
        for key in eff_required:
            if key not in row:
                schema_errors.append(
                    SchemaError(
                        item_index=idx,
                        field=key,
                        message="missing required field",
                        expected="present",
                        actual=None,
                    )
                )
            elif _is_null(row.get(key)):
                schema_errors.append(
                    SchemaError(
                        item_index=idx,
                        field=key,
                        message="required field is null/empty",
                        expected="non-null",
                        actual=row.get(key),
                    )
                )
        for key, expected in field_types.items():
            if key not in row:
                continue
            val = row.get(key)
            if _is_null(val):
                continue
            if not _type_ok(val, expected):
                schema_errors.append(
                    SchemaError(
                        item_index=idx,
                        field=key,
                        message="type/pattern mismatch",
                        expected=expected,
                        actual=(
                            val
                            if not isinstance(val, (bytes, bytearray))
                            else type(val).__name__
                        ),
                    )
                )

    if any(e.message.startswith("missing") for e in schema_errors):
        reason_codes.append("MISSING_REQUIRED_FIELDS")
    if any(e.message.startswith("required field is null") for e in schema_errors):
        reason_codes.append("NULL_REQUIRED_FIELDS")
    if any(e.message.startswith("type/pattern") for e in schema_errors):
        reason_codes.append("TYPE_MISMATCH")

    for field_name, rate in null_rates.items():
        if field_name in eff_required or field_name in field_types:
            if rate > float(eff_max_null):
                reason_codes.append("NULL_RATE_EXCEEDED")
                break
        elif eff_required or field_types:
            # only enforce max_null_rate on declared fields
            continue
        elif rate > float(eff_max_null) and item_count > 0:
            reason_codes.append("NULL_RATE_EXCEEDED")
            break

    # Deduplicate reason codes while preserving order
    seen: set[str] = set()
    reason_codes = [c for c in reason_codes if not (c in seen or seen.add(c))]  # type: ignore[func-returns-value]

    output_ok = len(reason_codes) == 0

    classification, class_codes, evidence = classify_failure(
        status_code=status_code,
        html=html,
        headers=headers,
        output_ok=output_ok,
        item_count=item_count,
        reason_codes=reason_codes,
    )

    # Merge codes: classifier may add ANTI_BOT_BLOCK etc.; keep output codes too
    merged_codes: list[str] = []
    for c in reason_codes + class_codes:
        if c not in merged_codes and c != "HEALTHY":
            merged_codes.append(c)
    if classification is FailureClassification.HEALTHY and not merged_codes:
        merged_codes = ["HEALTHY"]

    ok = classification is FailureClassification.HEALTHY and output_ok

    result = CheckResult(
        ok=ok,
        classification=classification,
        reason_codes=merged_codes,
        evidence=evidence,
        item_count=item_count,
        null_rates=null_rates,
        schema_errors=schema_errors,
        min_items=int(eff_min_items) if eff_min_items is not None else None,
        max_null_rate=float(eff_max_null) if eff_max_null is not None else None,
        status_code=status_code,
        url=url,
    )

    if raise_on_drift and not result.ok:
        raise DriftDetected(result)
    return result
