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


def test_http_200_catalog_with_cf_ray_and_recaptcha_modal_is_dom_drift() -> None:
    """CDN cf-ray + contact-modal reCAPTCHA must NOT false-positive as anti-bot."""
    html = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <title>Catalog Store — Outdoor Gear</title>
      <script id="captcha-bootstrap" src="/assets/captcha-bootstrap.js"></script>
    </head>
    <body>
      <header><nav>Home / Catalog / Cart</nav></header>
      <main id="catalog">
        <article class="product-card">
          <h2>Trail Backpack 40L</h2><span class="price">$89</span>
        </article>
        <article class="product-card">
          <h2>Camp Stove Mini</h2><span class="price">$45</span>
        </article>
        <article class="product-card">
          <h2>Rain Shell Jacket</h2><span class="price">$120</span>
        </article>
      </main>
      <div id="contact-modal" class="modal" role="dialog" hidden>
        <form>
          <label>Email</label>
          <input type="email" name="email"/>
          <div class="g-recaptcha" data-sitekey="synthetic-recaptcha-sitekey"></div>
          <script src="https://www.example.test/recaptcha/api.js"></script>
          <button type="submit">Send</button>
        </form>
      </div>
      <footer>Help &amp; Contact</footer>
    </body>
    </html>
    """
    cls, codes, evidence = classify_failure(
        status_code=200,
        html=html,
        headers={"cf-ray": "8f0a1b2c3d4e-ORD", "server": "cloudflare"},
        output_ok=False,
        item_count=0,
        reason_codes=["ZERO_ITEMS"],
    )
    assert cls is FailureClassification.DOM_DRIFT
    assert "DOM_DRIFT" in codes
    assert "ANTI_BOT_BLOCK" not in codes
    assert not any("captcha" in e.lower() for e in evidence)


def test_http_403_challenge_platform_still_anti_bot() -> None:
    """Genuine block page with challenge-platform + cf-ray must stay ANTI_BOT_BLOCK."""
    html = """
    <html>
      <head><title>Attention Required</title></head>
      <body>
        <script src="/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1"></script>
        <div class="cf-browser-verification">Checking your browser</div>
      </body>
    </html>
    """
    cls, codes, evidence = classify_failure(
        status_code=403,
        html=html,
        headers={"cf-ray": "9a8b7c6d5e4f-IAD", "server": "cloudflare"},
        output_ok=False,
        item_count=0,
    )
    assert cls is FailureClassification.ANTI_BOT_BLOCK
    assert "ANTI_BOT_BLOCK" in codes
    assert evidence


def test_cf_mitigated_challenge_header() -> None:
    cls, codes, evidence = classify_failure(
        status_code=403,
        html="<html><body>blocked</body></html>",
        headers={"cf-mitigated": "challenge", "cf-ray": "abc"},
        output_ok=False,
        item_count=0,
    )
    assert cls is FailureClassification.ANTI_BOT_BLOCK
    assert "ANTI_BOT_BLOCK" in codes
    assert any("cf-mitigated" in e for e in evidence)
    assert any("cf-ray" in e for e in evidence)


def test_cf_ray_omitted_from_403_evidence_without_cf_mitigated() -> None:
    _, _, evidence = classify_failure(
        status_code=403,
        html="<html><body>cdn-cgi/challenge-platform Checking your browser</body></html>",
        headers={"cf-ray": "9a8b7c6d5e4f-IAD", "server": "cloudflare"},
        output_ok=False,
        item_count=0,
    )
    assert evidence
    assert not any("cf-ray" in e.lower() for e in evidence)


def test_hydration_shell_dom_drift_evidence() -> None:
    html = """<!DOCTYPE html><html><head><title>App</title></head>
    <body><div id="root"></div><script src="/bundle.js"></script></body></html>"""
    cls, codes, evidence = classify_failure(
        status_code=200,
        html=html,
        output_ok=False,
        item_count=0,
        reason_codes=["ZERO_ITEMS"],
    )
    assert cls is FailureClassification.DOM_DRIFT
    assert "DOM_DRIFT" in codes
    assert any("hydration shell" in e.lower() for e in evidence)


def test_login_link_in_large_catalog_stays_dom_drift() -> None:
    html = """
    <html><body>
    <main>""" + ("<p>Product line " + "x" * 200 + "</p>") * 40 + """
    <footer><a href="/login">Sign in</a> for order history</footer>
    </main></body></html>
    """
    cls, codes, _ = classify_failure(
        status_code=200,
        html=html,
        output_ok=False,
        item_count=0,
        reason_codes=["ZERO_ITEMS"],
    )
    assert cls is FailureClassification.DOM_DRIFT
    assert "AUTH_OR_FORBIDDEN" not in codes


def test_small_login_wall_200_is_auth() -> None:
    html = "<html><body><h1>Login required</h1><p>Sign in to continue</p></body></html>"
    cls, codes, _ = classify_failure(
        status_code=200,
        html=html,
        output_ok=False,
        item_count=0,
    )
    assert cls is FailureClassification.AUTH_OR_FORBIDDEN
    assert "AUTH_OR_FORBIDDEN" in codes


def test_classify_accepts_bytes_html_and_case_insensitive_headers() -> None:
    cls, codes, _ = classify_failure(
        status_code=200,
        html=b"<html><body>ok</body></html>",
        headers={b"Server": b"nginx"},
        output_ok=True,
    )
    assert cls is FailureClassification.HEALTHY
    assert "HEALTHY" in codes


def test_classify_none_and_empty_inputs() -> None:
    cls, codes, _ = classify_failure(status_code=None, html=None, headers=None, output_ok=True)
    assert cls is FailureClassification.HEALTHY
    assert "HEALTHY" in codes
    cls2, _, _ = classify_failure(
        status_code=200, html="", headers={"X-Test": None}, output_ok=True
    )
    assert cls2 is FailureClassification.NETWORK_OR_UPSTREAM
