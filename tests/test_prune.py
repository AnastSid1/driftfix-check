"""Tests for local DOM pruning."""

from __future__ import annotations

from pathlib import Path

from driftfix_check import prune_dom, prune_dom_with_stats, redact_html


def test_prune_removes_noise_and_keeps_structure() -> None:
    html = """
    <html><head><style>.x{color:red}</style><script>alert(1)</script></head>
    <body>
      <!-- secret comment -->
      <svg><circle/></svg>
      <noscript>nope</noscript>
      <div id="main" class="grid" data-page="1" itemprop="ItemList">
        <article class="card" data-id="1"><h2 class="title">One</h2></article>
        <article class="card" data-id="2"><h2 class="title">Two</h2></article>
        <article class="card" data-id="3"><h2 class="title">Three</h2></article>
        <article class="card" data-id="4"><h2 class="title">Four</h2></article>
        <article class="card" data-id="5"><h2 class="title">Five</h2></article>
      </div>
      <img src="data:image/png;base64,AAAA"/>
      <a href="https://example.test/products/12345/detail?token=secret">x</a>
    </body></html>
    """
    pruned = prune_dom(html, max_bytes=8192)
    low = pruned.lower()
    assert "<script" not in low
    assert "<style" not in low
    assert "<svg" not in low
    assert "<noscript" not in low
    assert "secret comment" not in low
    assert 'id="main"' in pruned or "id='main'" in pruned or "id=\"main\"" in pruned
    assert "card" in pruned
    assert "data-page" in pruned or "itemprop" in pruned
    # sibling collapse should drop some cards
    assert pruned.count("card") < html.count("card")
    assert len(pruned.encode("utf-8")) <= 8192


def test_prune_under_budget_on_pii_fixture(fixtures_root: Path) -> None:
    html = (fixtures_root / "pii_contact_page" / "page.html").read_text(encoding="utf-8")
    assert len(html.encode("utf-8")) > 8192 or "<svg" in html.lower()
    pruned = prune_dom(html, max_bytes=8192)
    assert len(pruned.encode("utf-8")) <= 8192
    assert "support@example.test" not in pruned


def test_prune_dom_with_stats() -> None:
    html = "<html><body>" + ("<div class='row'>item</div>" * 40) + "</body></html>"
    stats = prune_dom_with_stats(html, max_bytes=2048)
    assert stats["under_budget"] is True
    assert stats["pruned_bytes"] <= 2048
    assert stats["pruned_bytes"] < stats["original_bytes"]
    assert "redaction" in stats


def test_prune_without_redact_keeps_email() -> None:
    html = "<html><body><p>contact@example.test</p><script>x</script></body></html>"
    pruned = prune_dom(html, max_bytes=8192, redact=False)
    assert "contact@example.test" in pruned
    assert "<script" not in pruned.lower()


def test_redact_then_manual_compare() -> None:
    html = "<html><body>user@example.test<script>1</script></body></html>"
    redacted, _ = redact_html(html)
    pruned = prune_dom(redacted, max_bytes=1024, redact=False)
    assert "[REDACTED_EMAIL]" in pruned
