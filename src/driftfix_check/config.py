"""YAML config loader for ``.driftfix.yml`` scraper rules."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_NAME = ".driftfix.yml"

STARTER_TEMPLATE = """\
# driftfix-check configuration
# Docs: https://github.com/AnastSid1/driftfix-check
#
# Privacy: all checks, redaction, and DOM pruning run locally.
# Nothing is sent anywhere. No telemetry. No credentials collected.

version: 1

# Global defaults (overridden per scraper)
defaults:
  min_items: 1
  max_null_rate: 0.3
  max_snapshot_bytes: 8192
  redaction: true

scrapers:
  # Example scraper rule set — rename and edit for your pipelines.
  example_listings:
    # Human-readable name
    name: example_listings
    # Fail when fewer than N items are extracted
    min_items: 5
    # Fail when any required/tracked field is null above this rate (0..1)
    max_null_rate: 0.25
    # Keys that must be present and non-null on every item
    required_fields:
      - title
      - price
      - url
    # Optional per-field type/pattern expectations
    field_types:
      title: string
      price: number
      url: url
      # beds: integer
      # sku: pattern:^[A-Z0-9\\-]{4,}$
    # Optional local test command (for your own CI / Makefile)
    test_command: "pytest -q tests/test_example_listings.py"
    # Client-side redaction before any snapshot is written
    redaction: true
    # Structural HTML snapshot budget (bytes)
    max_snapshot_bytes: 8192
"""


@dataclass
class ScraperConfig:
    """Validated per-scraper rules loaded from ``.driftfix.yml``."""

    name: str
    min_items: int = 1
    max_null_rate: float = 0.3
    required_fields: list[str] = field(default_factory=list)
    field_types: dict[str, str] = field(default_factory=dict)
    test_command: str | None = None
    redaction: bool = True
    max_snapshot_bytes: int = 8192

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "min_items": self.min_items,
            "max_null_rate": self.max_null_rate,
            "required_fields": list(self.required_fields),
            "field_types": dict(self.field_types),
            "test_command": self.test_command,
            "redaction": self.redaction,
            "max_snapshot_bytes": self.max_snapshot_bytes,
        }


@dataclass
class DriftfixConfig:
    """Top-level config document."""

    version: int = 1
    defaults: dict[str, Any] = field(default_factory=dict)
    scrapers: dict[str, ScraperConfig] = field(default_factory=dict)
    path: str | None = None

    def get_scraper(self, name: str) -> ScraperConfig:
        if name not in self.scrapers:
            known = ", ".join(sorted(self.scrapers)) or "(none)"
            raise KeyError(f"Unknown scraper {name!r}. Known: {known}")
        return self.scrapers[name]


def _as_float(value: Any, field_name: str) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be a number, got {value!r}") from exc
    if not 0.0 <= out <= 1.0:
        raise ValueError(f"{field_name} must be between 0 and 1, got {out}")
    return out


def _as_int(value: Any, field_name: str, *, minimum: int = 0) -> int:
    try:
        out = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer, got {value!r}") from exc
    if out < minimum:
        raise ValueError(f"{field_name} must be >= {minimum}, got {out}")
    return out


def _merge_defaults(defaults: Mapping[str, Any], scraper: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(defaults)
    merged.update({k: v for k, v in scraper.items() if v is not None})
    return merged


def _parse_scraper(name: str, raw: Mapping[str, Any], defaults: Mapping[str, Any]) -> ScraperConfig:
    data = _merge_defaults(defaults, raw)
    scraper_name = str(data.get("name") or name)
    required = data.get("required_fields") or []
    if not isinstance(required, list):
        raise ValueError(f"scrapers.{name}.required_fields must be a list")
    field_types = data.get("field_types") or {}
    if not isinstance(field_types, dict):
        raise ValueError(f"scrapers.{name}.field_types must be a mapping")
    return ScraperConfig(
        name=scraper_name,
        min_items=_as_int(data.get("min_items", 1), f"scrapers.{name}.min_items", minimum=0),
        max_null_rate=_as_float(data.get("max_null_rate", 0.3), f"scrapers.{name}.max_null_rate"),
        required_fields=[str(x) for x in required],
        field_types={str(k): str(v) for k, v in field_types.items()},
        test_command=str(data["test_command"]) if data.get("test_command") else None,
        redaction=bool(data.get("redaction", True)),
        max_snapshot_bytes=_as_int(
            data.get("max_snapshot_bytes", 8192),
            f"scrapers.{name}.max_snapshot_bytes",
            minimum=64,
        ),
    )


def load_config(path: str | Path | None = None) -> DriftfixConfig:
    """Load and validate a ``.driftfix.yml`` config file.

    When ``path`` is None, looks for ``.driftfix.yml`` in the current working directory.
    """
    cfg_path = Path(path) if path else Path.cwd() / DEFAULT_CONFIG_NAME
    if not cfg_path.is_file():
        raise FileNotFoundError(f"Config not found: {cfg_path}")

    with cfg_path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    if not isinstance(raw, dict):
        raise ValueError("Config root must be a mapping")

    version = int(raw.get("version", 1))
    defaults = raw.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise ValueError("'defaults' must be a mapping")

    scrapers_raw = raw.get("scrapers") or {}
    if not isinstance(scrapers_raw, dict):
        raise ValueError("'scrapers' must be a mapping")

    scrapers = {
        str(name): _parse_scraper(str(name), body or {}, defaults)
        for name, body in scrapers_raw.items()
    }
    return DriftfixConfig(
        version=version,
        defaults=dict(defaults),
        scrapers=scrapers,
        path=str(cfg_path),
    )


def write_starter_config(path: str | Path | None = None, *, force: bool = False) -> Path:
    """Write the commented starter ``.driftfix.yml`` template."""
    cfg_path = Path(path) if path else Path.cwd() / DEFAULT_CONFIG_NAME
    if cfg_path.exists() and not force:
        raise FileExistsError(f"Refusing to overwrite existing config: {cfg_path}")
    cfg_path.write_text(STARTER_TEMPLATE, encoding="utf-8")
    return cfg_path


def scraper_config_to_schema(scraper: ScraperConfig) -> dict[str, Any]:
    """Convert a scraper config into a schema dict understood by ``check``."""
    schema: dict[str, Any] = {
        "required_fields": list(scraper.required_fields),
        "field_types": dict(scraper.field_types),
        "min_items": scraper.min_items,
        "max_null_rate": scraper.max_null_rate,
    }
    return schema
