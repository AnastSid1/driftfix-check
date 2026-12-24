"""driftfix-check — detect silent web scraper drift, locally.

MIT licensed. Zero telemetry. Zero credentials or proxies collected.
All checks, redaction, and DOM pruning run on the developer's machine.
"""

from __future__ import annotations

from driftfix_check.check import check
from driftfix_check.classify import classify_failure
from driftfix_check.config import (
    DriftfixConfig,
    ScraperConfig,
    load_config,
    write_starter_config,
)
from driftfix_check.models import (
    CheckResult,
    DriftDetected,
    FailureClassification,
    RedactionReport,
    SchemaError,
)
from driftfix_check.prune import prune_dom, prune_dom_with_stats
from driftfix_check.redact import redact_html

__version__ = "0.1.1"

__all__ = [
    "CheckResult",
    "DriftDetected",
    "DriftfixConfig",
    "FailureClassification",
    "RedactionReport",
    "SchemaError",
    "ScraperConfig",
    "check",
    "classify_failure",
    "load_config",
    "prune_dom",
    "prune_dom_with_stats",
    "redact_html",
    "write_starter_config",
    "__version__",
]
