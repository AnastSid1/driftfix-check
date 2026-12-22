"""Tests for client-side PII / secret redaction."""

from __future__ import annotations

from driftfix_check import redact_html

# Build Stripe-like / AWS-like shapes at runtime so the repo blob never contains
# contiguous secret-scanner lookalikes (push protection), while still exercising
# the redactor patterns.
_FAKE_STRIPE = "sk_" + "test_" + "51ExampleSyntheticKeyDoNotUse0001"
_FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
_FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxIn0."
    "sigpart"
)

SAMPLE = f"""
<html>
<body>
  Email me at alice.support@example.test or bob+tag@mail.example.test.
  Call +1 (555) 010-4421 or 555-010-8899.
  Authorization: Bearer {_FAKE_JWT}
  api_key={_FAKE_STRIPE}
  {_FAKE_AWS}
  Cookie: sessionid=rawSyntheticSessionValue; Path=/
  <a href="https://api.example.test/v1?access_token=tok_abc&amp;id=1">link</a>
  <div data-token="csrf-synthetic-001"></div>
</body>
</html>
"""


def test_redact_counts_and_masks() -> None:
    redacted, report = redact_html(SAMPLE)
    assert report.emails >= 2
    assert report.phones >= 2
    assert report.tokens >= 1
    assert report.api_keys >= 1
    assert report.cookies >= 1
    assert report.query_params >= 1
    assert report.total == (
        report.emails
        + report.phones
        + report.tokens
        + report.api_keys
        + report.cookies
        + report.query_params
    )
    assert "alice.support@example.test" not in redacted
    assert "[REDACTED_EMAIL]" in redacted
    assert "[REDACTED_PHONE]" in redacted
    assert "[REDACTED_TOKEN]" in redacted
    assert "[REDACTED_API_KEY]" in redacted
    assert "rawSyntheticSessionValue" not in redacted
    assert "tok_abc" not in redacted
    assert "csrf-synthetic-001" not in redacted
    assert _FAKE_STRIPE not in redacted
    assert _FAKE_AWS not in redacted


def test_redact_report_to_dict() -> None:
    _, report = redact_html("user@example.test")
    d = report.to_dict()
    assert d["emails"] == 1
    assert d["total"] >= 1


def test_redact_empty_string() -> None:
    redacted, report = redact_html("")
    assert redacted == ""
    assert report.total == 0


def test_phone_redaction_skips_timestamps_and_numeric_ids() -> None:
    """Asset versions, shop_id, and path IDs must not become [REDACTED_PHONE]."""
    html = """
    <html><body>
      <img src="/cdn/assets/hero.jpg?v=1712345678" data-shop-id="12345678901"/>
      <link rel="stylesheet" href="/static/app.css?v=1712345678"/>
      <a class="product" href="/products/1234567890/detail">Trail Tent</a>
      <script>window.SHOP_ID = 12345678901; var ts = 1712345678;</script>
      <p>shop_id: 12345678901</p>
      <p>Call +1 (555) 234-5678 for support.</p>
      <a href="tel:+302101234567">Call store</a>
      <p>Email desk@catalog.example.test</p>
    </body></html>
    """
    redacted, report = redact_html(html)

    assert "?v=1712345678" in redacted
    assert "12345678901" in redacted
    assert "/products/1234567890/" in redacted
    assert "shop_id: 12345678901" in redacted
    assert report.phones >= 2
    assert "+1 (555) 234-5678" not in redacted
    assert "tel:+302101234567" not in redacted
    assert "[REDACTED_PHONE]" in redacted
    assert report.emails >= 1
    assert "desk@catalog.example.test" not in redacted
    assert "[REDACTED_EMAIL]" in redacted


def test_phone_redaction_preserves_query_string_versions() -> None:
    html = '<html><body><script src="/a.js?v=1712345678"></script></body></html>'
    redacted, report = redact_html(html)
    assert report.phones == 0
    assert "1712345678" in redacted
    assert "[REDACTED_PHONE]" not in redacted
