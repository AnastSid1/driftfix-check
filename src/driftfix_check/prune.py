"""Local DOM pruner — compress HTML into a selector-preserving structural snapshot."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from bs4 import BeautifulSoup, Comment, NavigableString, Tag

from driftfix_check.models import RedactionReport
from driftfix_check.redact import redact_html

# Tags removed entirely (no selector value for repair).
_DROP_TAGS = frozenset(
    {"script", "style", "svg", "noscript", "iframe", "canvas", "template", "head"}
)

# Landmark chrome removed before content prioritization.
_CHROME_TAGS = frozenset({"nav", "header", "footer", "aside"})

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

# Max identical sibling elements kept as representatives (2–3 cards).
_MAX_SIBLING_SAMPLE = 3
# Short sample leaf text so repair can see title/price/spec formatting.
_TEXT_MAX = 60

# Class/id tokens that mark non-content chrome (modals, cookies, announcements).
_CHROME_TOKEN_RE = re.compile(
    r"(?:^|[\s_-])(?:modal|dialog|cookie|consent|newsletter|announcement|"
    r"promo-banner|currency-picker|currency-selector|captcha-bootstrap)(?:$|[\s_-])",
    re.I,
)

_CONTACT_FORM_HINT_RE = re.compile(
    r"contact|newsletter|subscribe|signup|sign-up|mailing",
    re.I,
)

# Decorative / promotional storefront sections (Shopify OS 2.0, WooCommerce themes).
_PROMO_SECTION_RE = re.compile(
    r"(?:^|[\s_-])(?:slideshow|hero|banner|rich-text|multicolumn|announcement|"
    r"featured-banner|newsletter|testimonial|faq|cookie|modal|drawer|marquee|"
    r"image-with-text|video-section|collage|countdown)(?:$|[\s_-])",
    re.I,
)

# Product listing / card grid signals.
_LISTING_SIGNAL_RE = re.compile(
    r"(?:^|[\s_-])(?:product(?:-grid|-card|-item|-list)?|card-wrapper|"
    r"contains-card|collection(?:-grid)?|listing-item|catalog-item|"
    r"woocommerce-loop|product-grid-item)(?:$|[\s_-])",
    re.I,
)

_GRID_ITEM_RE = re.compile(r"(?:^|[\s_-])grid__item(?:$|[\s_-])", re.I)

_PRICE_CLASS_RE = re.compile(r"(?:^|[\s_-])price(?:$|[\s_-]|\d)", re.I)
_CURRENCY_TEXT_RE = re.compile(
    r"[\$£€¥₹]|\b(?:USD|EUR|GBP|CAD|AUD)\b|\d{1,4}[.,]\d{2}",
)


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


def _attr_blob(tag: Tag) -> str:
    parts: list[str] = []
    if tag.has_attr("id"):
        parts.append(str(tag.get("id")))
    if tag.has_attr("class"):
        classes = tag.get("class")
        if isinstance(classes, list):
            parts.extend(str(c) for c in classes)
        else:
            parts.append(str(classes))
    if tag.has_attr("role"):
        parts.append(str(tag.get("role")))
    return " ".join(parts)


def _is_chrome_element(tag: Tag) -> bool:
    if tag.name in _CHROME_TAGS:
        return True
    role = (tag.get("role") or "").lower()
    if role in {"dialog", "alertdialog", "banner", "contentinfo", "navigation", "complementary"}:
        return True
    return bool(_CHROME_TOKEN_RE.search(_attr_blob(tag)))


def _is_standalone_chrome_form(tag: Tag) -> bool:
    if tag.name != "form":
        return False
    blob = _attr_blob(tag)
    action = str(tag.get("action") or "")
    # Keep search forms inside main content; drop contact/newsletter chrome forms.
    if _CONTACT_FORM_HINT_RE.search(blob) or _CONTACT_FORM_HINT_RE.search(action):
        return True
    return bool(_CHROME_TOKEN_RE.search(blob))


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


def _collapse_siblings(parent: Tag, max_sample: int = _MAX_SIBLING_SAMPLE) -> None:
    children = [c for c in parent.children if isinstance(c, Tag)]
    if len(children) <= max_sample:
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
        if len(group) <= max_sample:
            continue
        # Keep first N, remove the rest, insert a comment marker once.
        keep = group[:max_sample]
        drop = group[max_sample:]
        for node in drop:
            node.decompose()
        marker = Comment(f" pruned {len(drop)} similar <{sig[0]}> siblings ")
        keep[-1].insert_after(marker)


def _strip_chrome(soup: BeautifulSoup) -> None:
    """Remove non-content chrome before any budget trimming."""
    for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
        comment.extract()

    for tag in soup.find_all(_DROP_TAGS):
        tag.decompose()

    # Landmark chrome
    for tag in list(soup.find_all(_CHROME_TAGS)):
        tag.decompose()

    # Modals / dialogs / cookie / announcement bars / captcha bootstrap chrome
    for tag in list(soup.find_all(True)):
        if not isinstance(tag, Tag) or tag.parent is None:
            continue
        if _is_chrome_element(tag):
            tag.decompose()
            continue
        if _is_standalone_chrome_form(tag):
            tag.decompose()


def _has_listing_signal(blob: str) -> bool:
    if _LISTING_SIGNAL_RE.search(blob):
        return True
    return bool(
        _GRID_ITEM_RE.search(blob)
        and re.search(r"product|card-wrapper|product-card", blob, re.I)
    )


def _max_repeating_listing_group(tag: Tag) -> int:
    """Largest cluster of same-signature siblings that look like product cards."""
    best = 0
    for parent in tag.find_all(True):
        children = [c for c in parent.children if isinstance(c, Tag)]
        if len(children) < 2:
            continue
        groups: dict[tuple, int] = {}
        for child in children:
            blob = _attr_blob(child)
            card_like = _has_listing_signal(blob) or child.find(class_=_PRICE_CLASS_RE)
            snippet = child.get_text(" ", strip=True)[:200]
            if not card_like and not _CURRENCY_TEXT_RE.search(snippet):
                continue
            sig = _signature(child)
            groups[sig] = groups.get(sig, 0) + 1
        if groups:
            best = max(best, max(groups.values()))
    return best


def _section_listing_strength(tag: Tag) -> int:
    """Higher scores mean the subtree is more likely a product/listing grid."""
    strength = 0
    root_blob = _attr_blob(tag)
    tag_id = (tag.get("id") or "").lower()
    if tag_id == "product-grid":
        strength += 14
    if _LISTING_SIGNAL_RE.search(root_blob):
        strength += 6
    if _PROMO_SECTION_RE.search(root_blob) and not _LISTING_SIGNAL_RE.search(root_blob):
        strength -= 8

    repeat = _max_repeating_listing_group(tag)
    if repeat >= 2:
        strength += repeat * 3
    if repeat >= 3:
        strength += 8

    if tag.find(class_=_PRICE_CLASS_RE) or tag.find(attrs={"itemprop": "price"}):
        strength += 6

    text_sample = tag.get_text(" ", strip=True)[:4000]
    currency_hits = len(_CURRENCY_TEXT_RE.findall(text_sample))
    if currency_hits:
        strength += min(currency_hits, 12) * 2

    for node in tag.find_all(True):
        blob = _attr_blob(node)
        if _has_listing_signal(blob):
            strength += 1
        if _PROMO_SECTION_RE.search(blob) and not _has_listing_signal(blob):
            strength -= 1

    return strength


def _best_listing_section(soup: BeautifulSoup) -> Tag | None:
    """Return the strongest product/listing subtree, if any."""
    best: Tag | None = None
    best_score = 0

    main = _find_main(soup)
    roots: list[Tag] = []
    if main is not None:
        roots.extend(_main_content_sections(main))
        roots.append(main)
    body = soup.body
    if isinstance(body, Tag):
        roots.append(body)

    seen: set[int] = set()
    for root in roots:
        if id(root) in seen:
            continue
        seen.add(id(root))
        score = _section_listing_strength(root)
        if score > best_score:
            best_score = score
            best = root

    search_from = main if main is not None else body
    if isinstance(search_from, Tag):
        for tag in search_from.find_all(True):
            blob = _attr_blob(tag)
            if tag.get("id") == "product-grid":
                score = _section_listing_strength(tag) + 6
            elif _has_listing_signal(blob) and tag.name in {
                "ul",
                "ol",
                "section",
                "div",
                "motion-list",
            }:
                score = _section_listing_strength(tag)
            else:
                continue
            if score > best_score:
                best_score = score
                best = tag

    if best_score < 4:
        return None
    return best


def _listing_fallback_snapshot(soup: BeautifulSoup, max_bytes: int) -> str | None:
    """Build a minimal HTML snapshot from the best listing grid when the full doc cannot fit."""
    source = _best_listing_section(soup)
    if source is None:
        return None

    fragment = BeautifulSoup(str(source), "lxml")
    node = fragment.find(source.name)
    if not isinstance(node, Tag):
        return None

    mini = BeautifulSoup("<html><body></body></html>", "lxml")
    mini_body = mini.body
    if mini_body is None:
        return None
    mini_body.append(node)

    _walk_prune(mini)
    for tag in list(mini_body.find_all(True)):
        _collapse_siblings(tag)

    for sample in (3, 2, 1):
        if _byte_len(mini) <= max_bytes:
            break
        for tag in list(mini_body.find_all(True)):
            _collapse_siblings(tag, max_sample=sample)

    for limit in (40, 24, 12, 8):
        if _byte_len(mini) <= max_bytes:
            break
        _shorten_texts(mini, limit)

    html = _serialize(mini)
    if len(html.encode("utf-8")) <= max_bytes and _max_repeating_listing_group(mini_body) >= 1:
        return html
    return None


def _main_content_sections(main: Tag) -> list[Tag]:
    return [c for c in main.children if isinstance(c, Tag)]


def _prioritize_main_listings(soup: BeautifulSoup) -> None:
    """Drop promotional sections when a stronger listing grid exists; put listings first in DOM."""
    main = _find_main(soup)
    if main is None:
        return
    sections = _main_content_sections(main)
    if len(sections) < 2:
        return

    scored = [(sec, _section_listing_strength(sec)) for sec in sections]
    max_strength = max(st for _, st in scored)
    if max_strength < 4:
        return

    # Remove decorative sections when a real product grid is present.
    for sec, strength in scored:
        sec_blob = _attr_blob(sec)
        is_promo = bool(_PROMO_SECTION_RE.search(sec_blob))
        if strength < max_strength and (strength <= 0 or is_promo):
            sec.decompose()

    sections = [c for c in main.children if isinstance(c, Tag)]
    if len(sections) < 2:
        return
    scored = [(sec, _section_listing_strength(sec)) for sec in sections]
    sections_sorted = sorted(sections, key=_section_listing_strength, reverse=True)
    for sec in sections:
        sec.extract()
    for sec in sections_sorted:
        main.append(sec)


def _trim_main_sections_for_budget(
    soup: BeautifulSoup, max_bytes: int, *, current_bytes: int | None = None
) -> int:
    """Drop lowest-priority ``<main>`` sections until under budget.

    Returns the serialized byte length after trimming (recomputed only on mutation).
    """
    nbytes = current_bytes if current_bytes is not None else _byte_len(soup)
    while nbytes > max_bytes:
        main = _find_main(soup)
        if main is None:
            break
        sections = [c for c in list(main.children) if isinstance(c, Tag)]
        if len(sections) <= 1:
            break
        scored = [(sec, _section_listing_strength(sec)) for sec in sections]
        max_strength = max(st for _, st in scored)
        prefer_drop = sorted(
            (pair for pair in scored if pair[1] < max_strength),
            key=lambda pair: pair[1],
        )
        if not prefer_drop:
            prefer_drop = sorted(scored, key=lambda pair: pair[1])
            if len(prefer_drop) <= 1:
                break
            min_weak = prefer_drop[0][1]
            tied = [sec for sec, st in prefer_drop if st == min_weak]
            if len(tied) > 1:
                for sec in tied:
                    sec.decompose()
                nbytes = _byte_len(soup)
                continue
        else:
            min_weak = prefer_drop[0][1]
            tied = [sec for sec, st in scored if st < max_strength and st == min_weak]
            if len(tied) > 1:
                for sec in tied:
                    sec.decompose()
                nbytes = _byte_len(soup)
                continue
        victim, _ = prefer_drop[0]
        victim.decompose()
        nbytes = _byte_len(soup)
    return nbytes


def _find_main(soup: BeautifulSoup) -> Tag | None:
    main = soup.find("main")
    if isinstance(main, Tag):
        return main
    main = soup.find(attrs={"role": "main"})
    if isinstance(main, Tag):
        return main
    return None


def _promote_main(soup: BeautifulSoup) -> None:
    """Prefer ``<main>`` / ``[role=main]`` as the body content when present."""
    main = _find_main(soup)
    body = soup.body
    if main is None or body is None:
        return
    # Already the only meaningful child — nothing to do.
    body_kids = [c for c in body.children if isinstance(c, Tag)]
    if body_kids == [main]:
        return
    # Move main to the front and drop other top-level chrome leftovers.
    main.extract()
    for kid in list(body.children):
        if isinstance(kid, Tag):
            kid.decompose()
        elif isinstance(kid, NavigableString) and not isinstance(kid, Comment):
            if not str(kid).strip():
                kid.extract()
            else:
                kid.extract()
    body.insert(0, main)


def _walk_prune(soup: BeautifulSoup) -> None:
    for tag in soup.find_all(True):
        _prune_attrs(tag)

    # Collapse repetitive siblings bottom-up (keep 2–3 representative cards)
    for tag in list(soup.find_all(True)):
        if tag.parent is None and tag is not soup:
            continue
        _collapse_siblings(tag)

    # Retain short sample leaf text (title/price/spec formatting)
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
    return str(soup)


def _byte_len(soup: BeautifulSoup) -> int:
    return len(_serialize(soup).encode("utf-8"))


def _shorten_texts(soup: BeautifulSoup, max_len: int) -> None:
    for node in list(soup.find_all(string=True)):
        if isinstance(node, Comment) or not isinstance(node, NavigableString):
            continue
        text = _WS_RE.sub(" ", str(node)).strip()
        if not text:
            node.extract()
            continue
        if len(text) > max_len:
            node.replace_with(text[: max_len - 1] + "…")


def _structure_prune_pass(soup: BeautifulSoup) -> None:
    _promote_main(soup)
    # Drop promo / nav sections and move listing grids first before size-driven pruning.
    _prioritize_main_listings(soup)
    _walk_prune(soup)
    root: Tag | BeautifulSoup = soup.body if soup.body else soup
    if isinstance(root, Tag):
        _collapse_siblings(root)
        for child in list(root.find_all(True, recursive=False)):
            _collapse_siblings(child)


def _aggressive_trim(soup: BeautifulSoup, max_bytes: int) -> str:
    """Shrink under budget while preserving representative content cards + sample text."""
    nbytes = _byte_len(soup)
    if nbytes <= max_bytes:
        return _serialize(soup)

    nbytes = _trim_main_sections_for_budget(soup, max_bytes, current_bytes=nbytes)
    if nbytes <= max_bytes:
        return _serialize(soup)

    # 1) Drop remaining comments
    for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
        comment.extract()
    nbytes = _byte_len(soup)
    if nbytes <= max_bytes:
        return _serialize(soup)

    # 2) Reduce sibling samples gradually (3 → 2 → 1) but keep at least one card
    for sample in (2, 1):
        if nbytes <= max_bytes:
            break
        for tag in list(soup.find_all(True)):
            _collapse_siblings(tag, max_sample=sample)
        nbytes = _byte_len(soup)
        if nbytes <= max_bytes:
            return _serialize(soup)

    # 3) Shorten leaf text further, but keep a small sample (never strip all text)
    for limit in (40, 24, 12):
        if nbytes <= max_bytes:
            break
        _shorten_texts(soup, limit)
        nbytes = _byte_len(soup)
    if nbytes <= max_bytes:
        return _serialize(soup)

    # 4) Drop non-main body children first (preserve main / role=main)
    body = soup.body
    main = _find_main(soup)
    if body:
        kids = [c for c in list(body.children) if isinstance(c, Tag)]
        # Drop from the edges, skipping main
        removable = [k for k in kids if k is not main]
        while removable and nbytes > max_bytes:
            removable.pop().decompose()
            nbytes = _byte_len(soup)

    if nbytes <= max_bytes:
        return _serialize(soup)

    nbytes = _trim_main_sections_for_budget(soup, max_bytes, current_bytes=nbytes)
    if nbytes <= max_bytes:
        return _serialize(soup)

    # 5) If still over budget inside main, drop deepest non-repeating leaves carefully
    #    but leave sample text on remaining cards.
    if main is not None:
        # Remove non-card decorative nodes deeper in the tree
        for tag in reversed(list(main.find_all(True))):
            if nbytes <= max_bytes:
                break
            # Don't destroy the last representative of a repeating signature group
            parent = tag.parent
            if not isinstance(parent, Tag):
                continue
            siblings = [c for c in parent.children if isinstance(c, Tag)]
            same = [c for c in siblings if _signature(c) == _signature(tag)]
            if len(same) > 1 and tag is same[-1]:
                tag.decompose()
                nbytes = _byte_len(soup)

    nbytes = _trim_main_sections_for_budget(soup, max_bytes, current_bytes=nbytes)
    html = _serialize(soup)
    raw = html.encode("utf-8")
    if len(raw) > max_bytes:
        fallback = _listing_fallback_snapshot(soup, max_bytes)
        if fallback is not None:
            return fallback
        # Hard byte cut as last resort (listing sections were moved first in DOM).
        cut = raw[: max_bytes - 20]
        html = cut.decode("utf-8", errors="ignore") + "<!-- truncated -->"
    return html


def _prune_dom_impl(
    html: str,
    max_bytes: int,
    *,
    redact: bool,
) -> tuple[str, RedactionReport | None]:
    soup = BeautifulSoup(html, "lxml")
    _strip_chrome(soup)
    _structure_prune_pass(soup)

    report: RedactionReport | None = None
    if redact:
        trimmed = _aggressive_trim(soup, max_bytes)
        redacted, report = redact_html(trimmed)
        out_bytes = len(redacted.encode("utf-8"))
        if out_bytes <= max_bytes:
            return redacted, report
        soup = BeautifulSoup(redacted, "lxml")
        _strip_chrome(soup)
        _structure_prune_pass(soup)
        return _aggressive_trim(soup, max_bytes), report

    return _aggressive_trim(soup, max_bytes), report


def prune_dom(
    html: str,
    max_bytes: int = 8192,
    *,
    redact: bool = True,
) -> str:
    """Prune HTML into a structural snapshot that fits under ``max_bytes``.

    Strips non-content chrome first (``<head>``, nav/header/footer, scripts,
    modals, cookie/announcement bars), prioritizes ``<main>`` / ``[role=main]``
    and repeating card/item subtrees (keeping 2–3 representatives), and retains
    short sample leaf text so repair can see title/price formatting.

    When ``redact`` is True (default), structural chrome removal and budget
    trimming run before :func:`redact_html` so redaction regexes are not
    applied to multi-megabyte ``<script>`` / ``<style>`` blocks.
    """
    if html is None:
        raise TypeError("html must be a string")
    if max_bytes < 64:
        raise ValueError("max_bytes must be >= 64")

    pruned, _ = _prune_dom_impl(html, max_bytes, redact=redact)
    return pruned


def prune_dom_with_stats(
    html: str,
    max_bytes: int = 8192,
    *,
    redact: bool = True,
) -> dict:
    """Convenience helper returning pruned HTML plus size stats."""
    original = len(html.encode("utf-8"))
    pruned, report = _prune_dom_impl(html, max_bytes, redact=redact)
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
