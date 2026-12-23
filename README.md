# driftfix-check

[![PyPI](https://img.shields.io/pypi/v/driftfix-check)](https://pypi.org/project/driftfix-check/)
[![Python](https://img.shields.io/pypi/pyversions/driftfix-check)](https://pypi.org/project/driftfix-check/)
[![Release](https://img.shields.io/github/v/release/AnastSid1/driftfix-check)](https://github.com/AnastSid1/driftfix-check/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/AnastSid1/driftfix-check/actions/workflows/ci.yml/badge.svg)](https://github.com/AnastSid1/driftfix-check/actions/workflows/ci.yml)

Open-source Python SDK & CLI to detect **silent web scraper drift**, classify failure causes deterministically, and prune/redact HTML **locally** before anything leaves a developer's machine.

![driftfix-check terminal demo](assets/demo.gif)

## Why

Scrapers fail quietly: HTTP 200 pages that still return 0 items, null price spikes after a CSS class rename, or Cloudflare challenges that look like “success.” `driftfix-check` validates the **output boundary** of any Python scraper and tells you *why* it failed — without sending HTML, cookies, or credentials anywhere.

## Privacy & security guarantees

- **MIT licensed** — free to use, modify, and ship.
- **Zero telemetry** — no analytics, phoning home, or usage reporting.
- **Zero credentials / proxies collected** — the library never asks for API keys, proxy lists, or account secrets.
- **Client-side only** — `redact_html` and `prune_dom` run entirely on your machine so PII and tokens are stripped before any snapshot is written or shared.

## Install

```bash
pip install driftfix-check
```

Published on PyPI as **[driftfix-check](https://pypi.org/project/driftfix-check/)** (v0.1.0). For contributors:

```bash
git clone https://github.com/AnastSid1/driftfix-check.git
cd driftfix-check
pip install -e ".[dev]"
```

Requires **Python 3.10+**. Runtime deps are intentionally small: `beautifulsoup4`, `lxml`, `pyyaml`. Pydantic is **optional** (duck-typed soft import).

## GitHub Actions (5-line CI setup)

Add a step after your scraper writes `items.json` (and optional HTML for classification):

```yaml
- uses: AnastSid1/driftfix-check@v0.1.0
  with:
    items-file: output/items.json
    schema-file: .driftfix.yml
    extra-args: --html output/page.html --status 200
```

When drift is detected the step fails (non-zero exit) and writes a step summary plus JSON report outputs (`status`, `report-path`). Pair with **[DriftFix repair](https://driftfix.apps.grok.bot)** to open verified selector-repair pull requests automatically.

## 1-line SDK quickstart

```python
import driftfix_check as driftfix

result = driftfix.check(
    items,                              # list[dict] | dataclasses | Pydantic models
    schema={"required_fields": ["title", "price"], "field_types": {"price": "number"}},
    html=response_text,
    status_code=response.status_code,
    headers=dict(response.headers),
    min_items=5,
    max_null_rate=0.25,
)

if not result.ok:
    print(result.classification, result.reason_codes, result.evidence)
```

Public API:

```python
from driftfix_check import check, classify_failure, prune_dom, redact_html
```

`CheckResult` exposes `.ok`, `.classification`, `.reason_codes`, `.item_count`, `.null_rates`, `.schema_errors`, `.to_dict()`, `.to_json()`. Pass `raise_on_drift=True` to raise `DriftDetected`.

### Failure classifications (deterministic — no LLMs)

| Classification | Meaning |
|---|---|
| `HEALTHY` | Output checks passed; no block signatures |
| `DOM_DRIFT` | HTTP 200 / valid page, but schema / null / count checks failed — actionable for selector repair |
| `ANTI_BOT_BLOCK` | Cloudflare / Turnstile / DataDome / Akamai / PerimeterX / CAPTCHA / JS challenge (even on HTTP 200 or 403) |
| `RATE_LIMITED` | HTTP 429, `Retry-After`, rate-limit body signatures |
| `AUTH_OR_FORBIDDEN` | HTTP 401/403 without an anti-bot challenge (login wall) |
| `NETWORK_OR_UPSTREAM` | HTTP 5xx, empty / truncated response |

### Local redaction & pruning

```python
redacted, report = driftfix.redact_html(html)
# report.emails / .phones / .tokens / .api_keys / .cookies / .query_params

snapshot = driftfix.prune_dom(html, max_bytes=8192)
# strips script/style/svg/noscript/comments/base64; collapses repetitive siblings;
# keeps id/class/data-*/itemprop/aria-label/href path skeleton for selector repair
```

## CLI

```bash
# Starter config
driftfix init

# Validate extracted items (+ optional HTML/status for classification)
driftfix check --items items.json --config .driftfix.yml --scraper example_listings \
  --html page.html --status 200

driftfix check --items items.jsonl --min-items 5 --json

# Redact + prune to a structural snapshot under 8 KB
driftfix snapshot --html page.html --out page.pruned.html --max-bytes 8192

# Audit redaction counts before sharing anything
driftfix redaction-preview --html page.html
```

Exit codes: `0` healthy, non-zero on drift / block (or over-budget snapshot).

### `.driftfix.yml`

```yaml
version: 1
defaults:
  min_items: 1
  max_null_rate: 0.3
  max_snapshot_bytes: 8192
  redaction: true

scrapers:
  example_listings:
    name: example_listings
    min_items: 5
    max_null_rate: 0.25
    required_fields: [title, price, url]
    field_types:
      title: string
      price: number
      url: url
    test_command: "pytest -q"
    redaction: true
    max_snapshot_bytes: 8192
```

## Works with any Python scraper

Because driftfix validates the **output boundary**, the same `check()` call works for Scrapy pipelines, Playwright/Selenium extractors, BeautifulSoup/lxml parsers, httpx/requests fetchers, or custom spiders — pass whatever items you already built.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
pytest -v
```

CI runs `ruff` + `pytest` on Python 3.10, 3.11, and 3.12.

Eight anonymized fixtures under `tests/fixtures/` cover DOM drift, healthy runs, Cloudflare 200 challenges, 429 rate limits, 503 upstream failures, and PII redaction/pruning — all synthetic, never referencing real dealers, brokers, or live brands.

## License

MIT — see [LICENSE](LICENSE).
