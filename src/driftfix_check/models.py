"""Shared result types and classification enums for driftfix-check."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class FailureClassification(str, Enum):
    """Deterministic scraper failure classification."""

    HEALTHY = "HEALTHY"
    DOM_DRIFT = "DOM_DRIFT"
    ANTI_BOT_BLOCK = "ANTI_BOT_BLOCK"
    RATE_LIMITED = "RATE_LIMITED"
    AUTH_OR_FORBIDDEN = "AUTH_OR_FORBIDDEN"
    NETWORK_OR_UPSTREAM = "NETWORK_OR_UPSTREAM"


@dataclass
class SchemaError:
    """A single schema validation error for one field on one item."""

    item_index: int
    field: str
    message: str
    expected: str | None = None
    actual: Any = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CheckResult:
    """Structured result from an output-boundary check."""

    ok: bool
    classification: FailureClassification
    reason_codes: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    item_count: int = 0
    null_rates: dict[str, float] = field(default_factory=dict)
    schema_errors: list[SchemaError] = field(default_factory=list)
    min_items: int | None = None
    max_null_rate: float | None = None
    status_code: int | None = None
    url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "classification": self.classification.value,
            "reason_codes": list(self.reason_codes),
            "evidence": list(self.evidence),
            "item_count": self.item_count,
            "null_rates": dict(self.null_rates),
            "schema_errors": [e.to_dict() for e in self.schema_errors],
            "min_items": self.min_items,
            "max_null_rate": self.max_null_rate,
            "status_code": self.status_code,
            "url": self.url,
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)


@dataclass
class RedactionReport:
    """Counts of sensitive values redacted from HTML."""

    emails: int = 0
    phones: int = 0
    tokens: int = 0
    api_keys: int = 0
    cookies: int = 0
    query_params: int = 0

    @property
    def total(self) -> int:
        return (
            self.emails
            + self.phones
            + self.tokens
            + self.api_keys
            + self.cookies
            + self.query_params
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "emails": self.emails,
            "phones": self.phones,
            "tokens": self.tokens,
            "api_keys": self.api_keys,
            "cookies": self.cookies,
            "query_params": self.query_params,
            "total": self.total,
        }


class DriftDetected(Exception):
    """Raised when ``check(..., raise_on_drift=True)`` finds drift or a block."""

    def __init__(self, result: CheckResult) -> None:
        self.result = result
        codes = ", ".join(result.reason_codes) or result.classification.value
        super().__init__(f"Drift / failure detected: {result.classification.value} ({codes})")
