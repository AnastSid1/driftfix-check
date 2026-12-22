"""Local DOM pruner — compress HTML into a selector-preserving structural snapshot."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from bs4 import BeautifulSoup, Comment, NavigableString, Tag

from driftfix_check.redact import redact_html

# Tags removed entirely (no selector value for repair).
_DROP_TAGS = frozenset({"script", "style", "svg", "noscript", "iframe", "canvas", "template"})

# Attributes kept because they are selector / structure signals.
_KEEP_ATTR_EXACT = frozenset(
    {
        "id",
        "class",
        "name",
        "role",
        "type",
        "itemprop",
        "itemtype",
        "itemscope",
        "aria-label",
        "aria-labelledby",
        "aria-describedby",
        "href",
        "src",
        "action",
        "method",
        "for",
        "placeholder",
        "alt",
        "title",
        "rel",
        "datetime",
    }
)

_DATA_URI_RE = re.compile(r"data:[^;]+;base64,[A-Za-z0-9+/=]+", re.I)
_WS_RE = re.compile(r"\s+")

# Max identical sibling elements kept as representatives.
_MAX_SIBLING_SAMPLE = 2
_TEXT_MAX = 80


def _is_keep_attr(name: str) -> bool:
    n = name.lower()
    return n in _KEEP_ATTR_EXACT or n.startswith("data-") or n.startswith("aria-")


def _skeleton_url(value: str) -> str:
    """Keep scheme/host/path skeleton; drop query/fragment and long opaque ids."""
    if not value or value.startswith("#") or value.startswith("javascript:"):
        return value[:64]
    if value.startswith("data:"):
        return "data:[redacted]"
    try:
        parts = urlsplit(value)
    except ValueError:
        return value[:96]
    path = parts.path or ""
    # Collapse long numeric / uuid path segments
    segs = []
    for seg in path.split("/"):
        if not seg:
            continue
        if len(seg) > 24 and re.fullmatch(r"[0-9a-fA-F\-]+", seg) or re.fullmatch(r"\d{5,}", seg):
            segs.append(":id")
        else:
            segs.append(seg[:40])
    new_path = "/" + "/".join(segs) if segs else path
    return urlunsplit((parts.scheme, parts.netloc, new_path, "", ""))


def _trim_text(text: str) -> str:
    cleaned = _WS_RE.sub(" ", text).strip()
    if len(cleaned) <= _TEXT_MAX:
        return cleaned
    return cleaned[: _TEXT_MAX - 1] + "…"


def _signature(tag: Tag) -> tuple:
    classes = tuple(sorted(tag.get("class", [])[:5])) if tag.has_attr("class") else ()
    return (tag.name, classes, tag.get("itemprop"), tag.get("role"), tag.get("data-testid"))


def _prune_attrs(tag: Tag) -> None:
    for attr in list(tag.attrs):
        if not _is_keep_attr(attr):
            del tag.attrs[attr]
            continue
        val = tag.attrs[attr]
        if isinstance(val, list):
            tag.attrs[attr] = val[:8]
        elif isinstance(val, str):
            if attr in {"href", "src", "action"}:
                tag.attrs[attr] = _skeleton_url(val)
            elif attr.startswith("data-") and len(val) > 64:
                tag.attrs[attr] = val[:32] + "…"
            elif _DATA_URI_RE.search(val):
                tag.attrs[attr] = _DATA_URI_RE.sub("data:[redacted]", val)


def _collapse_siblings(parent: Tag) -> None:
    children = [c for c in parent.children if isinstance(c, Tag)]
    if len(children) <= _MAX_SIBLING_SAMPLE:
        return

    groups: dict[tuple, list[Tag]] = {}
    order: list[tuple] = []
    for child in children:
        sig = _signature(child)
        if sig not in groups:
            groups[sig] = []
            order.append(sig)
        groups[sig].append(child)

    for sig in order:
        group = groups[sig]
        if len(group) <= _MAX_SIBLING_SAMPLE:
            continue
        # Keep first N, remove the rest, insert a comment marker once.
        keep = group[:_MAX_SIBLING_SAMPLE]
        drop = group[_MAX_SIBLING_SAMPLE:]
        for node in drop:
            node.decompose()
        marker = Comment(f" pruned {len(drop)} similar <{sig[0]}> siblings ")
        keep[-1].insert_after(marker)


def _walk_prune(soup: BeautifulSoup) -> None:
    # Remove comments
    for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
        comment.extract()

    for tag in soup.find_all(_DROP_TAGS):
        tag.decompose()

    # Strip inline base64 data URIs in remaining attrs / text
    for tag in soup.find_all(True):
        _prune_attrs(tag)

    # Collapse repetitive siblings bottom-up
    for tag in list(soup.find_all(True)):
        if tag.parent is None and tag is not soup:
            continue
        _collapse_siblings(tag)

    # Trim text nodes
    for node in list(soup.find_all(string=True)):
        if isinstance(node, Comment):
            continue
        if not isinstance(node, NavigableString):
            continue
        parent = node.parent
        if parent and parent.name in {"script", "style"}:
            continue
        trimmed = _trim_text(str(node))
        if not trimmed:
            node.extract()
        elif trimmed != str(node):
            node.replace_with(trimmed)


def _serialize(soup: BeautifulSoup) -> str:
    # Prefer compact HTML
    return str(soup)


def _aggressive_trim(soup: BeautifulSoup, max_bytes: int) -> str:
    """If still over budget, drop deep leaf text and extra body children."""
    html = _serialize(soup)
    if len(html.encode("utf-8")) <= max_bytes:
        return html

    # Drop remaining comments
    for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
        comment.extract()

    # Remove text from deep leaves first
    for tag in reversed(list(soup.find_all(True))):
        if len(_serialize(soup).encode("utf-8")) <= max_bytes:
            break
        texts = [
            c
            for c in tag.children
            if isinstance(c, NavigableString) and not isinstance(c, Comment)
        ]
        for t in texts:
            t.extract()

    html = _serialize(soup)
    if len(html.encode("utf-8")) <= max_bytes:
        return html

    # Keep only head + truncated body children
    body = soup.body
    if body:
        kids = [c for c in list(body.children) if isinstance(c, Tag)]
        while kids and len(_serialize(soup).encode("utf-8")) > max_bytes:
            kids[-1].decompose()
            kids.pop()

    html = _serialize(soup)
    raw = html.encode("utf-8")
    if len(raw) > max_bytes:
        # Hard byte cut as last resort (still valid-enough for inspection)
        cut = raw[: max_bytes - 20]
        html = cut.decode("utf-8", errors="ignore") + "<!-- truncated -->"
    return html


def prune_dom(
    html: str,
    max_bytes: int = 8192,
    *,
    redact: bool = True,
) -> str:
    """Prune HTML into a structural snapshot that fits under ``max_bytes``.

    Removes ``<script>``, ``<style>``, ``<svg>``, ``<noscript>``, comments,
    inline base64 data URIs, and repetitive sibling items (keeping a small
    representative sample). Preserves selector-relevant attributes
    (``id``, ``class``, ``data-*``, ``itemprop``, ``aria-label``, href path
    skeleton, etc.).

    When ``redact`` is True (default), PII/secrets are masked first via
    :func:`redact_html`.
    """
    if html is None:
        raise TypeError("html must be a string")
    if max_bytes < 64:
        raise ValueError("max_bytes must be >= 64")

    working = html
    if redact:
        working, _ = redact_html(working)

    soup = BeautifulSoup(working, "lxml")
    _walk_prune(soup)

    # Also collapse top-level repetitive lists / grids
    root: Tag | BeautifulSoup = soup.body if soup.body else soup
    if isinstance(root, Tag):
        _collapse_siblings(root)
        for child in list(root.find_all(True, recursive=False)):
            _collapse_siblings(child)

    result = _aggressive_trim(soup, max_bytes)
    return result


def prune_dom_with_stats(
    html: str,
    max_bytes: int = 8192,
    *,
    redact: bool = True,
) -> dict:
    """Convenience helper returning pruned HTML plus size stats."""
    original = len(html.encode("utf-8"))
    redacted_html = html
    report = None
    if redact:
        redacted_html, report = redact_html(html)
    pruned = prune_dom(redacted_html if redact else html, max_bytes=max_bytes, redact=False)
    out = {
        "html": pruned,
        "original_bytes": original,
        "pruned_bytes": len(pruned.encode("utf-8")),
        "max_bytes": max_bytes,
        "under_budget": len(pruned.encode("utf-8")) <= max_bytes,
    }
    if report is not None:
        out["redaction"] = report.to_dict()
    return out
