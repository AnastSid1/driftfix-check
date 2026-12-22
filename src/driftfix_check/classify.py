"""Deterministic failure classifier — zero LLM calls."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from driftfix_check.models import FailureClassification

# Anti-bot / challenge signatures (case-insensitive substring or regex).
_ANTI_BOT_SUBSTRINGS: tuple[str, ...] = (
    "cf-browser-verification",
    "cf-challenge",
    "cf-turnstile",
    "challenge-platform",
    "cdn-cgi/challenge",
    "cloudflare",
    "attention required! | cloudflare",
    "just a moment",
    "checking your browser",
    "enable javascript and cookies",
    "datadome",
    "dd.js",
    "geo.captcha-delivery.com",
    "akamai",
    "akamai-bm",
    "_abck",
    "perimeterx",
    "px-captcha",
    "human challenge",
    "captcha",
    "recaptcha",
    "hcaptcha",
    "verify you are human",
    "are you a robot",
    "bot detection",
    "access denied",
    "please wait while we verify",
    "js challenge",
)

_ANTI_BOT_HEADER_KEYS: tuple[str, ...] = (
    "cf-ray",
    "cf-mitigated",
    "cf-challenge",
    "x-datadome",
    "x-px",
    "x-akamai-transformed",
)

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


def _normalize_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    if not headers:
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _html_blob(html: str | None) -> str:
    return (html or "").lower()


def _find_anti_bot_evidence(html: str | None, headers: dict[str, str]) -> list[str]:
    evidence: list[str] = []
    blob = _html_blob(html)
    for needle in _ANTI_BOT_SUBSTRINGS:
        if needle in blob:
            evidence.append(f"anti-bot HTML signature: {needle!r}")
            break  # one HTML hit is enough for evidence; keep scanning headers

    for key in _ANTI_BOT_HEADER_KEYS:
        if key in headers:
            evidence.append(f"anti-bot response header: {key}={headers[key]!r}")

    # Cloudflare often sets cf-ray even on soft challenges
    cf_body = any(
        s in blob for s in ("challenge", "turnstile", "just a moment", "checking your browser")
    )
    if "cf-ray" in headers and cf_body and not any("cf-ray" in e for e in evidence):
        evidence.append(f"cloudflare challenge headers/body (cf-ray={headers['cf-ray']!r})")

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

    # 2) Anti-bot / challenge walls (even on HTTP 200 or 403)
    anti_bot = _find_anti_bot_evidence(html, hdrs)
    if anti_bot:
        # Distinguish bare 403 "access denied" without challenge from real anti-bot.
        # If we only matched generic "access denied" / "forbidden" and status is 401/403
        # with no other challenge markers, fall through to AUTH.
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

    # 5) Output-boundary failures on an otherwise valid page → DOM drift
    if output_ok is False:
        codes.append("DOM_DRIFT")
        if item_count is not None:
            evidence.append(f"extracted item_count={item_count}")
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
