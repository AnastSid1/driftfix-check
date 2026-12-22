"""Tests for the deterministic failure classifier."""

from __future__ import annotations

from driftfix_check.classify import classify_failure
from driftfix_check.models import FailureClassification


def test_healthy() -> None:
    cls, codes, evidence = classify_failure(
        status_code=200,
        html="<html><body>ok</body></html>",
        output_ok=True,
    )
    assert cls is FailureClassification.HEALTHY
    assert "HEALTHY" in codes
    assert evidence


def test_dom_drift() -> None:
    cls, codes, evidence = classify_failure(
        status_code=200,
        html="<html><body><div class='card'>item</div></body></html>",
        output_ok=False,
        item_count=0,
        reason_codes=["ZERO_ITEMS"],
    )
    assert cls is FailureClassification.DOM_DRIFT
    assert "DOM_DRIFT" in codes
    assert any("item_count" in e for e in evidence)


def test_cloudflare_challenge_200() -> None:
    html = """
    <html><title>Just a moment...</title>
    <div class="cf-browser-verification">Checking your browser</div>
    <div class="cf-turnstile"></div>
    </html>
    """
    cls, codes, evidence = classify_failure(
        status_code=200,
        html=html,
        headers={"cf-ray": "xyz", "server": "cloudflare"},
        output_ok=False,
        item_count=0,
    )
    assert cls is FailureClassification.ANTI_BOT_BLOCK
    assert "ANTI_BOT_BLOCK" in codes


def test_datadome_and_perimeterx() -> None:
    cls, _, _ = classify_failure(
        status_code=403,
        html="<html>px-captcha please verify you are human</html>",
        output_ok=False,
    )
    assert cls is FailureClassification.ANTI_BOT_BLOCK

    cls2, _, _ = classify_failure(
        status_code=200,
        html="<script src='https://geo.captcha-delivery.com/dd.js'></script>datadome",
        headers={"x-datadome": "protected"},
        output_ok=False,
    )
    assert cls2 is FailureClassification.ANTI_BOT_BLOCK


def test_rate_limited_429() -> None:
    cls, codes, evidence = classify_failure(
        status_code=429,
        html='{"message":"Too many requests"}',
        headers={"retry-after": "60", "x-rate-limit-remaining": "0"},
        output_ok=False,
    )
    assert cls is FailureClassification.RATE_LIMITED
    assert "RATE_LIMITED" in codes
    assert any("Retry-After" in e for e in evidence)


def test_auth_forbidden_without_challenge() -> None:
    cls, codes, evidence = classify_failure(
        status_code=401,
        html="<html><body>Please sign in to continue</body></html>",
        headers={"www-authenticate": "Bearer"},
        output_ok=False,
    )
    assert cls is FailureClassification.AUTH_OR_FORBIDDEN
    assert "AUTH_OR_FORBIDDEN" in codes


def test_auth_403_plain() -> None:
    cls, _, _ = classify_failure(
        status_code=403,
        html="<html><body>Forbidden</body></html>",
        output_ok=False,
    )
    assert cls is FailureClassification.AUTH_OR_FORBIDDEN


def test_upstream_5xx() -> None:
    cls, codes, evidence = classify_failure(
        status_code=503,
        html="<html><h1>maintenance</h1></html>",
        output_ok=False,
    )
    assert cls is FailureClassification.NETWORK_OR_UPSTREAM
    assert "NETWORK_OR_UPSTREAM" in codes
    assert any("503" in e for e in evidence)


def test_empty_200_body() -> None:
    cls, codes, _ = classify_failure(status_code=200, html="   ", output_ok=True)
    assert cls is FailureClassification.NETWORK_OR_UPSTREAM
    assert "EMPTY_RESPONSE" in codes
