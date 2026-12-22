"""Client-side PII / secret redactor — runs entirely on the developer's machine."""

from __future__ import annotations

import re
from collections.abc import Callable

from bs4 import BeautifulSoup, Comment, NavigableString

from driftfix_check.models import RedactionReport

# Synthetic-safe patterns (deterministic, no ML).
_EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b",
)

# Realistic phone numbers only: require a leading +, parentheses, or separators.
# Bare digit runs (Unix timestamps, shop_id, numeric path IDs) are intentionally
# excluded so asset URLs like ``?v=1712345678`` are never masked as phones.
_PHONE_RE = re.compile(
    r"(?<!\w)(?:"
    r"\+\d{1,3}(?:[\s\-.]?\(?\d{1,4}\)?[\s\-.]?\d{2,4}){1,3}(?:[\s\-.]?\d{2,4})?"
    r"|"
    r"\(\d{2,4}\)[\s\-.]?\d{2,4}[\s\-.]?\d{2,4}(?:[\s\-.]?\d{2,4})?"
    r"|"
    r"\d{2,4}[\s\-.]\d{2,4}[\s\-.]\d{2,4}(?:[\s\-.]\d{2,4})?"
    r")(?!\w)",
)

# JWT (header.payload.signature) or Bearer tokens
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_\-]+=*\.[A-Za-z0-9_\-]+=*\.[A-Za-z0-9_\-+=]*\b",
)
_BEARER_RE = re.compile(
    r"(?i)(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)",
)
# Common API key shapes: sk_live_..., sk_test_..., AKIA..., hex/base64-ish long tokens
_API_KEY_RE = re.compile(
    r"(?i)\b(?:sk_live_|sk_test_|rk_live_|rk_test_|pk_live_|pk_test_)"
    r"[A-Za-z0-9]{16,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\b(?:api[_-]?key|apikey|x-api-key)[=:\s\"']+([A-Za-z0-9_\-]{16,})",
)
# Cookie / auth header values
_COOKIE_ASSIGN_RE = re.compile(
    r"(?i)((?:Set-Cookie|Cookie)\s*[:=]\s*)([^;\n<]+)",
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)((?:Authorization|X-Auth-Token|X-Access-Token|X-CSRF-Token|X-API-Key)"
    r"\s*[:=]\s*)([^\s<;\"']+)",
)
_COOKIE_ATTR_RE = re.compile(
    r"""(?i)(\b(?:data-token|data-auth|data-session|data-csrf)\s*=\s*["'])([^"']+)(["'])""",
)
# Sensitive query parameters in URLs
_SENSITIVE_QS_RE = re.compile(
    r"""(?i)([?&](?:token|access_token|refresh_token|id_token|auth|authorization|"""
    r"""api_key|apikey|key|password|passwd|secret|session|sid|jwt|bearer)=)"""
    r"""([^&#\s"'<>]+)""",
)

_EMAIL_MASK = "[REDACTED_EMAIL]"
_PHONE_MASK = "[REDACTED_PHONE]"
_TOKEN_MASK = "[REDACTED_TOKEN]"
_API_KEY_MASK = "[REDACTED_API_KEY]"
_COOKIE_MASK = "[REDACTED_COOKIE]"
_QS_MASK = "[REDACTED]"


def _count_sub(
    pattern: re.Pattern[str],
    text: str,
    repl: str | Callable[..., str],
) -> tuple[str, int]:
    count = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        if callable(repl):
            return repl(match)
        return repl

    return pattern.sub(_repl, text), count


def _redact_phones_dom(html: str) -> tuple[str, int]:
    """Redact phones only in visible text nodes and ``tel:`` href attributes.

    Skips ``src`` / non-``tel:`` ``href`` URLs, ``data-*`` attributes, and
    ``<script>`` / ``<style>`` bodies so timestamps and numeric IDs stay intact.
    """
    soup = BeautifulSoup(html, "lxml")
    count = 0

    for node in list(soup.find_all(string=True)):
        if isinstance(node, Comment) or not isinstance(node, NavigableString):
            continue
        parent = node.parent
        if parent is not None and getattr(parent, "name", None) in {"script", "style"}:
            continue
        new_text, n = _count_sub(_PHONE_RE, str(node), _PHONE_MASK)
        if n:
            count += n
            node.replace_with(new_text)

    for tag in soup.find_all(True):
        href = tag.attrs.get("href") if hasattr(tag, "attrs") else None
        if not isinstance(href, str):
            continue
        if not href.lower().startswith("tel:"):
            continue
        prefix, _, rest = href.partition(":")
        new_rest, n = _count_sub(_PHONE_RE, rest, _PHONE_MASK)
        if n:
            count += n
            tag.attrs["href"] = f"{prefix}:{new_rest}"
        elif rest.strip():
            # Explicit tel: context — mask even compact international numbers
            # that the separator-based pattern may miss.
            digits = re.sub(r"\D", "", rest)
            if 8 <= len(digits) <= 15:
                tag.attrs["href"] = f"{prefix}:{_PHONE_MASK}"
                count += 1

    return str(soup), count


def redact_html(html: str) -> tuple[str, RedactionReport]:
    """Strip / mask emails, phones, JWTs, API keys, cookies, and sensitive query params.

    Returns ``(redacted_html, RedactionReport)`` with per-category counts.
    Deterministic and local — nothing is sent anywhere.

    Phone redaction is restricted to visible text and ``tel:`` links with
    realistic formatting — never URL query strings, numeric asset versions,
    ``data-*`` IDs, or raw Unix timestamps.
    """
    if html is None:
        raise TypeError("html must be a string")
    report = RedactionReport()
    text = html

    text, n = _count_sub(_EMAIL_RE, text, _EMAIL_MASK)
    report.emails += n

    text, n = _count_sub(_JWT_RE, text, _TOKEN_MASK)
    report.tokens += n

    def _bearer_repl(m: re.Match[str]) -> str:
        return f"{m.group(1)}{_TOKEN_MASK}"

    text, n = _count_sub(_BEARER_RE, text, _bearer_repl)
    report.tokens += n

    def _api_repl(m: re.Match[str]) -> str:
        # Preserve key= prefix when present
        full = m.group(0)
        if m.lastindex and m.group(1) and m.group(1) != full:
            return full[: m.start(1) - m.start(0)] + _API_KEY_MASK
        return _API_KEY_MASK

    text, n = _count_sub(_API_KEY_RE, text, _api_repl)
    report.api_keys += n

    def _cookie_repl(m: re.Match[str]) -> str:
        return f"{m.group(1)}{_COOKIE_MASK}"

    text, n = _count_sub(_COOKIE_ASSIGN_RE, text, _cookie_repl)
    report.cookies += n

    text, n = _count_sub(_AUTH_HEADER_RE, text, _cookie_repl)
    report.cookies += n

    def _attr_repl(m: re.Match[str]) -> str:
        return f"{m.group(1)}{_COOKIE_MASK}{m.group(3)}"

    text, n = _count_sub(_COOKIE_ATTR_RE, text, _attr_repl)
    report.cookies += n

    def _qs_repl(m: re.Match[str]) -> str:
        return f"{m.group(1)}{_QS_MASK}"

    text, n = _count_sub(_SENSITIVE_QS_RE, text, _qs_repl)
    report.query_params += n

    # Phones last — DOM-scoped so URL/attribute numeric IDs are never touched
    text, n = _redact_phones_dom(text)
    report.phones += n

    return text, report
