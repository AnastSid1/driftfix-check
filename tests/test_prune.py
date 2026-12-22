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


def _large_storefront_html(n_cards: int = 24, pad_kb: int = 420) -> str:
    """Synthetic 400KB+ catalog page with heavy chrome and repeating product cards."""
    head_pad = "<!-- " + ("X" * 1024) + " -->\n"
    head_block = head_pad * pad_kb
    cards = []
    for i in range(1, n_cards + 1):
        cards.append(
            f"""
            <article class="product-card" data-sku="SKU-{i:04d}">
              <h2 class="title">Catalog Item {i} — Trail Series</h2>
              <p class="price">${20 + i}.99</p>
              <p class="specs">Weight {i + 3}oz · Color variant {i % 5}</p>
              <a class="detail-link" href="/products/item-{i}">View</a>
            </article>
            """
        )
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="utf-8"/>
      <title>Catalog Storefront — Outdoor Gear</title>
      <style>.product-card{{display:block}}</style>
      <script>window.__BOOT__ = true;</script>
      {head_block}
    </head>
    <body>
      <div class="announcement-bar">Free shipping on orders over $50 — this week only!</div>
      <header>
        <nav class="site-nav">Home · Catalog · Cart · Account</nav>
        <div class="currency-selector" id="currency-picker">
          <select><option>USD</option><option>EUR</option><option>GBP</option></select>
        </div>
      </header>
      <div id="contact-modal" class="modal" role="dialog">
        <form class="contact-form">
          <input name="email" placeholder="you@example.test"/>
          <div class="g-recaptcha"></div>
          <button>Send</button>
        </form>
      </div>
      <main id="catalog-main" role="main">
        <h1>Outdoor Gear Catalog</h1>
        <section class="product-grid">
          {"".join(cards)}
        </section>
      </main>
      <footer class="site-footer">© Catalog Storefront</footer>
    </body>
    </html>
    """


def test_large_storefront_keeps_product_cards_and_sample_text() -> None:
    html = _large_storefront_html()
    assert len(html.encode("utf-8")) >= 400_000

    for budget in (8 * 1024, 32 * 1024):
        pruned = prune_dom(html, max_bytes=budget)
        assert len(pruned.encode("utf-8")) <= budget
        assert "product-card" in pruned
        # Representative cards retained (collapsed, not wiped)
        assert pruned.count("product-card") >= 1
        # Sample title/price leaf text survives chrome-first pruning
        assert "Catalog Item" in pruned or "Trail Series" in pruned
        assert "$" in pruned
        # Chrome stripped preferentially
        low = pruned.lower()
        assert "announcement-bar" not in low
        assert "contact-modal" not in low
        assert "<script" not in low
        assert "currency-picker" not in low or "product-card" in pruned
