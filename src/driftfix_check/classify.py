"""Deterministic failure classifier — zero LLM calls."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from driftfix_check.models import FailureClassification

# HTTP statuses where challenge/block signatures are authoritative.
_BLOCK_STATUSES = frozenset({403, 429, 503})

# Genuine full-page interstitial / challenge markers (case-insensitive).
# These are strong enough to flag HTTP 200 when the body is a small interstitial
# with zero extracted items. Deliberately excludes bare "captcha"/"recaptcha"/
# "cloudflare"/"cf-ray" which appear on normal CDN-proxied catalog pages.
_STRONG_INTERSTITIAL_SUBSTRINGS: tuple[str, ...] = (
    "cf-browser-verification",
    "cf-challenge",
    "cf-turnstile",
    "challenge-platform",
    "cdn-cgi/challenge",
    "attention required! | cloudflare",
    "just a moment",
    "checking your browser",
    "enable javascript and cookies",
    "geo.captcha-delivery.com",
    "px-captcha",
    "human challenge",
    "verify you are human",
    "are you a robot",
    "bot detection",
    "please wait while we verify",
    "js challenge",
)

# Weaker challenge/block tokens — only meaningful on block statuses (or with
# cf-mitigated: challenge), and only when found outside <script> tags / chrome.
_WEAK_CHALLENGE_SUBSTRINGS: tuple[str, ...] = (
    "captcha",
    "recaptcha",
    "hcaptcha",
    "datadome",
    "dd.js",
    "perimeterx",
    "akamai-bm",
    "_abck",
    "access denied",
)

# Headers that indicate an active challenge. ``cf-ray`` alone is NOT included —
# every Cloudflare/CDN-proxied site sends it on healthy HTTP 200 responses.
_STRONG_ANTI_BOT_HEADERS: tuple[str, ...] = (
    "cf-mitigated",
    "cf-challenge",
    "x-datadome",
    "x-px",
)

# Soft size ceiling for "small interstitial" bodies (typical challenge pages).
_INTERSTITIAL_MAX_BYTES = 25_000

_RATE_LIMIT_BODY: tuple[str, ...] = (
    "rate limit",
    "rate-limit",
    "too many requests",
    "retry later",
    "throttled",
    "quota exceeded",
)

_LOGIN_WALL_SUBSTRINGS: tuple[str, ...] = (
    "sign in",
    "log in",
    "login required",
    "please authenticate",
    "unauthorized",
    "access denied",
    "forbidden",
)

# Cap HTML scan size so pathological multi‑MB responses stay bounded in CI.
_HTML_SCAN_MAX_CHARS = 512_000

_SCRIPT_OR_STYLE_RE = re.compile(
    r"<(script|style)\b[^>]*>.*?</\1\s*>",
    re.IGNORECASE | re.DOTALL,
)
_HYDRATION_SHELL_RE = re.compile(
    r'<div\s+[^>]*\bid\s*=\s*["\'](?:root|__next|app)["\'][^>]*>\s*</div>',
    re.IGNORECASE,
)
_TAG_RE = re.compile(r"<[^>]+>")

# Block-like body tokens on HTTP 200 small interstitials (not login walls).
_SOFT_BLOCK_200_SUBSTRINGS: tuple[str, ...] = (
    "access denied",
)

_LOGIN_WALL_200_SUBSTRINGS: tuple[str, ...] = (
    "login required",
    "please authenticate",
    "sign in to continue",
    "you must be logged in",
)
_MODAL_OR_CHROME_RE = re.compile(
    r"<[^>]+\b(?:id|class)\s*=\s*[\"'][^\"']*"
    r"(?:modal|cookie|newsletter|contact-form|captcha-bootstrap)"
    r"[^\"']*[\"'][^>]*>.*?</[^>]+>",
    re.IGNORECASE | re.DOTALL,
)


def _coerce_html(html: str | bytes | None) -> str | None:
    if html is None:
        return None
    if isinstance(html, bytes):
        return html.decode("utf-8", errors="replace")
    return str(html)


def _normalize_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    if headers is None or not headers:
        return {}
    if not isinstance(headers, Mapping):
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        if k is None:
            continue
        if v is None:
            out[str(k).lower()] = ""
        else:
            out[str(k).lower()] = str(v)
    return out


def _scan_html(html: str | None) -> str:
    """Lowercased HTML slice used for substring scans (bounded)."""
    text = html or ""
    if len(text) > _HTML_SCAN_MAX_CHARS:
        text = text[:_HTML_SCAN_MAX_CHARS]
    return text.lower()


def _html_blob(html: str | None) -> str:
    return _scan_html(html)


def _html_without_scripts_and_chrome(html: str | None) -> str:
    """Lowercased HTML with scripts/styles and modal/cookie chrome removed.

    Prevents hidden contact-form reCAPTCHA widgets and ``#captcha-bootstrap``
    loaders from looking like full-page anti-bot walls.
    """
    text = html or ""
    if len(text) > _HTML_SCAN_MAX_CHARS:
        text = text[:_HTML_SCAN_MAX_CHARS]
    text = _SCRIPT_OR_STYLE_RE.sub(" ", text)
    text = _MODAL_OR_CHROME_RE.sub(" ", text)
    return text.lower()


def _visible_text_length(html: str | None) -> int:
    """Approximate visible text length after stripping scripts/styles/tags."""
    visible = _html_without_scripts_and_chrome(html)
    plain = _TAG_RE.sub(" ", visible)
    return len("".join(plain.split()))


def _body_bytes(html: str | None) -> int:
    if not html:
        return 0
    return len(html.encode("utf-8"))


def _is_small_interstitial(html: str | None) -> bool:
    return 0 < _body_bytes(html) <= _INTERSTITIAL_MAX_BYTES


def _hydration_shell_detected(html: str | None) -> bool:
    if not html:
        return False
    sample = html if len(html) <= _HTML_SCAN_MAX_CHARS else html[:_HTML_SCAN_MAX_CHARS]
    if not _HYDRATION_SHELL_RE.search(sample):
        return False
    return _visible_text_length(html) <= 120


def _soft_block_200_hits(visible: str) -> list[str]:
    return [s for s in _SOFT_BLOCK_200_SUBSTRINGS if s in visible]


def _login_wall_200_hits(visible: str) -> list[str]:
    return [s for s in _LOGIN_WALL_200_SUBSTRINGS if s in visible]


def _cf_mitigated_challenge(headers: dict[str, str]) -> bool:
    value = headers.get("cf-mitigated", "")
    return "challenge" in value.lower()


def _find_anti_bot_evidence(
    status_code: int | None,
    html: str | None,
    headers: dict[str, str],
    *,
    item_count: int | None,
) -> list[str]:
    """Collect anti-bot evidence using status-aware rules.

    Rules
    -----
    - Never treat ``cf-ray`` alone as anti-bot (especially on HTTP 200).
    - Never treat bare ``captcha`` / ``recaptcha`` inside ``<script>`` tags,
      contact/footer modals, or content-rich HTTP 200 pages as a block.
    - Flag when:
      (a) status is 403/429/503 with challenge signatures, or ``cf-mitigated:
          challenge``, OR
      (b) a genuine small full-page interstitial (strong markers) with
          0 extracted items.
    """
    evidence: list[str] = []
    blob = _html_blob(html)
    visible = _html_without_scripts_and_chrome(html)
    zero_items = item_count is not None and item_count == 0

    if _cf_mitigated_challenge(headers):
        evidence.append(
            f"anti-bot response header: cf-mitigated={headers['cf-mitigated']!r}"
        )

    for key in _STRONG_ANTI_BOT_HEADERS:
        if key == "cf-mitigated":
            continue  # already handled with value check
        if key in headers:
            evidence.append(f"anti-bot response header: {key}={headers[key]!r}")

    strong_hits = [s for s in _STRONG_INTERSTITIAL_SUBSTRINGS if s in blob]
    weak_hits = [s for s in _WEAK_CHALLENGE_SUBSTRINGS if s in visible]
    soft_200_hits = _soft_block_200_hits(visible)

    on_block_status = status_code in _BLOCK_STATUSES
    interstitial_200 = (
        (status_code is None or status_code == 200)
        and (strong_hits or soft_200_hits)
        and _is_small_interstitial(html)
        and (zero_items or item_count is None)
    )

    if on_block_status:
        for needle in strong_hits[:1]:
            evidence.append(f"anti-bot HTML signature: {needle!r}")
        for needle in weak_hits[:1]:
            evidence.append(f"anti-bot HTML signature: {needle!r}")
        if _cf_mitigated_challenge(headers) and "cf-ray" in headers:
            evidence.append(f"anti-bot response header: cf-ray={headers['cf-ray']!r}")
    elif interstitial_200:
        hits = strong_hits or soft_200_hits
        for needle in hits[:1]:
            evidence.append(f"anti-bot HTML signature: {needle!r}")
        if _cf_mitigated_challenge(headers) and "cf-ray" in headers:
            evidence.append(f"anti-bot response header: cf-ray={headers['cf-ray']!r}")
    elif _cf_mitigated_challenge(headers) or (
        any(k in headers for k in ("cf-challenge", "x-datadome", "x-px"))
        and (zero_items or item_count is None)
        and _is_small_interstitial(html)
        and strong_hits
    ):
        for needle in strong_hits[:1]:
            evidence.append(f"anti-bot HTML signature: {needle!r}")

    return evidence


def _find_rate_limit_evidence(
    status_code: int | None,
    html: str | None,
    headers: dict[str, str],
) -> list[str]:
    evidence: list[str] = []
    if status_code == 429:
        evidence.append("HTTP status 429 Too Many Requests")
    if "retry-after" in headers:
        evidence.append(f"Retry-After header: {headers['retry-after']!r}")
    for key, value in headers.items():
        if "rate" in key and "limit" in key:
            evidence.append(f"rate-limit header: {key}={value!r}")
    blob = _html_blob(html)
    for needle in _RATE_LIMIT_BODY:
        if needle in blob:
            evidence.append(f"rate-limit body signature: {needle!r}")
            break
    return evidence


def classify_failure(
    *,
    status_code: int | None = None,
    html: str | None = None,
    headers: Mapping[str, Any] | None = None,
    output_ok: bool | None = None,
    item_count: int | None = None,
    reason_codes: list[str] | None = None,
) -> tuple[FailureClassification, list[str], list[str]]:
    """Classify a scraper response into a deterministic failure category.

    Parameters
    ----------
    status_code:
        HTTP status from the fetch (may be None for offline / fixture runs).
    html:
        Response body HTML (or text).
    headers:
        Response headers (case-insensitive).
    output_ok:
        Whether the output-boundary schema/count/null checks passed.
        ``None`` means "not evaluated yet / unknown".
    item_count:
        Number of extracted items (optional evidence).
    reason_codes:
        Output-boundary reason codes already collected by ``check``.

    Returns
    -------
    (classification, reason_codes, evidence)
    """
    hdrs = _normalize_headers(headers)
    html = _coerce_html(html)
    codes: list[str] = list(reason_codes or [])
    evidence: list[str] = []

    # 1) Rate limiting — status or clear Retry-After / rate-limit signatures
    rate_evidence = _find_rate_limit_evidence(status_code, html, hdrs)
    is_rate_limited = status_code == 429 or (
        "retry-after" in hdrs
        and any("rate" in e.lower() or "too many" in e.lower() for e in rate_evidence)
    )
    if is_rate_limited:
        codes.append("RATE_LIMITED")
        evidence.extend(rate_evidence or ["HTTP status 429"])
        return FailureClassification.RATE_LIMITED, _uniq(codes), _uniq(evidence)

    # 2) Anti-bot / challenge walls (status-aware; never cf-ray-alone on 200)
    anti_bot = _find_anti_bot_evidence(
        status_code, html, hdrs, item_count=item_count
    )
    if anti_bot:
        # Distinguish bare 403 "access denied" without challenge from real anti-bot.
        challenge_like = [
            e
            for e in anti_bot
            if not any(
                weak in e.lower()
                for weak in ("'access denied'", "'forbidden'", "'unauthorized'")
            )
        ]
        if challenge_like or status_code not in (401, 403):
            codes.append("ANTI_BOT_BLOCK")
            evidence.extend(anti_bot)
            return FailureClassification.ANTI_BOT_BLOCK, _uniq(codes), _uniq(evidence)

    # 3) Auth / forbidden (no anti-bot challenge)
    if status_code in (401, 403):
        codes.append("AUTH_OR_FORBIDDEN")
        evidence.append(f"HTTP status {status_code}")
        blob = _html_blob(html)
        for needle in _LOGIN_WALL_SUBSTRINGS:
            if needle in blob:
                evidence.append(f"login/auth wall signature: {needle!r}")
                break
        if "location" in hdrs and re.search(
            r"login|signin|auth|sso", hdrs["location"], re.I
        ):
            evidence.append(f"redirect Location suggests login: {hdrs['location']!r}")
        return FailureClassification.AUTH_OR_FORBIDDEN, _uniq(codes), _uniq(evidence)

    # 4) Upstream / network failures
    if status_code is not None and status_code >= 500:
        codes.append("NETWORK_OR_UPSTREAM")
        evidence.append(f"HTTP status {status_code}")
        return FailureClassification.NETWORK_OR_UPSTREAM, _uniq(codes), _uniq(evidence)

    body = html if html is not None else ""
    if status_code == 200 and html is not None and len(body.strip()) == 0:
        codes.append("EMPTY_RESPONSE")
        evidence.append("HTTP 200 with empty body")
        return FailureClassification.NETWORK_OR_UPSTREAM, _uniq(codes), _uniq(evidence)

    # Truncated / clearly broken HTML (opened without close, very short)
    if html is not None and 0 < len(body.strip()) < 40 and "<html" not in body.lower():
        codes.append("TRUNCATED_RESPONSE")
        evidence.append(f"suspiciously short response body ({len(body)} bytes)")
        return FailureClassification.NETWORK_OR_UPSTREAM, _uniq(codes), _uniq(evidence)

    # HTTP 200 login wall (small page, not a footer nav link on a catalog)
    login_hits_200 = _login_wall_200_hits(_html_without_scripts_and_chrome(html))
    if (
        status_code == 200
        and item_count == 0
        and _is_small_interstitial(html)
        and login_hits_200
        and not _find_anti_bot_evidence(status_code, html, hdrs, item_count=item_count)
    ):
        codes.append("AUTH_OR_FORBIDDEN")
        evidence.append(f"login/auth wall signature: {login_hits_200[0]!r}")
        evidence.append("HTTP 200 with zero extracted items and login-wall body")
        return FailureClassification.AUTH_OR_FORBIDDEN, _uniq(codes), _uniq(evidence)

    # 5) Output-boundary failures on an otherwise valid page → DOM drift
    if output_ok is False:
        codes.append("DOM_DRIFT")
        if item_count is not None:
            evidence.append(f"extracted item_count={item_count}")
        if _hydration_shell_detected(html):
            evidence.append(
                "JS hydration shell detected (empty #root/#__next/#app, near-zero visible text)"
            )
        if status_code is not None:
            evidence.append(f"HTTP status {status_code} with failed output checks")
        else:
            evidence.append("output boundary checks failed on fetched content")
        return FailureClassification.DOM_DRIFT, _uniq(codes), _uniq(evidence)

    # 6) Healthy
    if not codes:
        codes.append("HEALTHY")
    evidence.append("no failure signatures detected; output checks passed or not required")
    return FailureClassification.HEALTHY, _uniq(codes), _uniq(evidence)


def _uniq(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out
