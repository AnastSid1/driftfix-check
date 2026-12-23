"""Tests for local DOM pruning."""

from __future__ import annotations

import time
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


def _shopify_dawn_storefront_html(n_cards: int = 24, n_unique_promo_slides: int = 40) -> str:
    """Large OS 2.0-style page: heavy promo sections before a repeating product grid."""
    head_pad = "<!-- " + ("X" * 1024) + " -->\n"
    head_block = head_pad * 380

    promo_slides = []
    for j in range(n_unique_promo_slides):
        promo_slides.append(
            f"""
            <section class="shopify-section section-{j} slideshow-section"
                     id="shopify-section-slide-{j}">
              <motion-reveal class="slideshow banner hero" data-section-type="slideshow">
                <div class="slideshow__slide banner__content" id="Slide-{j}">
                  <h2 class="banner__heading">Seasonal highlight {j}</h2>
                  <p class="banner__text rte">
                    Limited-time outdoor promo block {j} with extra marketing copy.
                  </p>
                  <img class="hero__image" src="/cdn/hero-{j}.jpg" alt="Hero visual {j}"/>
                  <a class="button banner__button" href="/collections/promo-{j}">Shop promo {j}</a>
                </div>
              </motion-reveal>
            </section>
            """
        )

    rich_pad = " Free shipping and easy returns on trail gear worldwide. " * 60
    rich_text = f"""
    <section class="shopify-section rich-text-section" id="shopify-section-rich-text">
      <motion-reveal class="rich-text page-width">
        <h2 class="rich-text__heading">Why hikers choose us</h2>
        <p class="rte">{rich_pad}</p>
      </motion-reveal>
    </section>
    """

    multicolumn = (
        '<section class="shopify-section multicolumn-section" id="shopify-section-multicolumn">'
        '<div class="multicolumn page-width">'
        + "".join(
            f"""
        <div class="multicolumn-card grid__item" id="multicolumn-{i}">
          <h3 class="inline-richtext">Feature pillar {i}</h3>
          <p class="rte">Comfort, durability, and packability for every elevation band {i}.</p>
        </div>
        """
            for i in range(8)
        )
        + "</div></section>"
    )

    cards = []
    for i in range(1, n_cards + 1):
        currency = "€" if i % 3 == 0 else ("£" if i % 3 == 1 else "$")
        cards.append(
            f"""
            <motion-card class="grid__item card-wrapper product-card-wrapper" data-product-id="{i}">
              <div class="card product-card card--standard">
                <a class="full-unstyled-link" href="/products/trail-pack-{i}">
                  <h3 class="card__heading">Trail Pack {i}</h3>
                  <span class="price price--large">{currency}{40 + i}.00</span>
                </a>
              </div>
            </motion-card>
            """
        )

    product_grid = f"""
    <section class="shopify-section featured-collection product-grid-section"
             id="shopify-section-product-grid" data-section-type="featured-collection">
      <div class="collection page-width">
        <h2 class="collection__title title">All trail packs</h2>
        <motion-list class="product-grid contains-card--product" role="list">
          {"".join(cards)}
        </motion-list>
      </div>
    </section>
    """

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="utf-8"/>
      <title>Trail Supply — Dawn-style storefront</title>
      <style>.product-grid{{display:grid}}</style>
      <script>window.Shopify = {{}}</script>
      {head_block}
    </head>
    <body>
      <header class="header"><nav class="header__inline-menu">Home</nav></header>
      <main id="MainContent" class="content-for-layout" role="main">
        {"".join(promo_slides)}
        {rich_text}
        {multicolumn}
        {product_grid}
      </main>
      <footer class="footer">© Trail Supply</footer>
    </body>
    </html>
    """


def test_shopify_storefront_preserves_product_grid_over_promo_sections() -> None:
    html = _shopify_dawn_storefront_html()
    assert len(html.encode("utf-8")) >= 400_000
    assert html.count("card-wrapper") >= 20

    for budget in (8 * 1024, 32 * 1024):
        pruned = prune_dom(html, max_bytes=budget)
        assert len(pruned.encode("utf-8")) <= budget

        assert "product-grid" in pruned or "product-grid-section" in pruned
        assert "card-wrapper" in pruned
        assert pruned.count("product-card") >= 2
        assert "price" in pruned
        assert any(symbol in pruned for symbol in ("€", "$", "£"))
        assert "Trail Pack" in pruned

        low = pruned.lower()
        assert "slideshow-section" not in low
        assert "rich-text-section" not in low
        assert "multicolumn-section" not in low
        assert "hero__image" not in low

        assert 'class="card product-card' in pruned or "product-card" in pruned
        assert "href=" in pruned
        assert "data-product-id" in pruned


def _pathological_large_html(*, pad_kb: int = 2000, n_decor: int = 8000) -> str:
    """>2 MB page: heavy head chrome + many unique nodes + product cards."""
    nodes = "".join(
        f'<div class="wrapper"><span class="decor uniq-{i}">{"x" * 200}</span></div>'
        for i in range(n_decor)
    )
    cards = "".join(
        f'<div class="grid__item card-wrapper product-card" data-id="{i}">'
        f'<span class="price">${i}.99</span><h3>Sku {i}</h3></div>'
        for i in range(30)
    )
    pad = "<!-- " + "P" * 1024 + " -->\n" * pad_kb
    return (
        f"<html><head><script>{'y' * 50_000}</script>{pad}"
        f"<style>{'z' * 50_000}</style></head>"
        f"<body><main>{nodes}{cards}</main></body></html>"
    )


def test_large_dom_prunes_quickly_under_byte_cap() -> None:
    html = _pathological_large_html()
    assert len(html.encode("utf-8")) > 2_000_000
    started = time.perf_counter()
    pruned = prune_dom(html, max_bytes=8 * 1024)
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0, f"prune took {elapsed:.2f}s"
    assert len(pruned.encode("utf-8")) <= 8 * 1024
    assert "card-wrapper" in pruned
    assert "product-card" in pruned
    assert "$" in pruned


def _shopify_dawn_collection_with_multicolumn_nav(
    *,
    n_cards: int = 12,
    body_pad_kb: int = 520,
    n_multicolumn_links: int = 24,
    n_slideshow_sections: int = 35,
) -> str:
    """~200–800 KB Dawn-style collection: multicolumn nav links above ``ul#product-grid``."""
    head_block = "<!-- " + ("X" * 1024) + " -->\n" * 80
    body_pad = (
        '<section class="shopify-section rich-text-section">'
        '<p class="rte">' + (" Storewide editorial padding text. " * 400) + "</p>"
        "</section>"
    ) * max(1, body_pad_kb // 8)

    slideshows = []
    for j in range(n_slideshow_sections):
        slideshows.append(
            f"""
            <section class="shopify-section slideshow-section" id="shopify-section-hero-{j}">
              <motion-reveal class="slideshow banner hero">
                <div class="slideshow__slide banner__content" id="Slide-{j}">
                  <h2 class="banner__heading">Hero headline {j}</h2>
                  <p class="banner__text rte">
                    {"Promotional marketing filler sentence. " * 12}
                  </p>
                  <a class="button banner__button" href="/collections/sale-{j}">Shop sale {j}</a>
                </div>
              </motion-reveal>
            </section>
            """
        )

    multicolumn_items = []
    for i in range(n_multicolumn_links):
        multicolumn_items.append(
            f"""
            <li class="multicolumn-list__item grid__item" id="multicolumn-item-{i}">
              <a class="multicolumn-card__link" href="/collections/category-{i}">
                Browse category {i}
              </a>
              <p class="rte multicolumn-card__info">
                Curated picks and seasonal edits for segment {i}.
              </p>
            </li>
            """
        )
    multicolumn = f"""
    <section class="shopify-section multicolumn-section" id="shopify-section-multicolumn">
      <div class="multicolumn color-background-1 page-width">
        <ul class="multicolumn-list grid grid--2-col" role="list">
          {"".join(multicolumn_items)}
        </ul>
      </div>
    </section>
    """

    cards = []
    for i in range(1, n_cards + 1):
        cards.append(
            f"""
            <li class="grid__item card-wrapper product-card-wrapper" id="product-card-{i}">
              <motion-card class="card product-card card--standard">
                <a class="full-unstyled-link" href="/products/trail-sku-{i}">
                  <h3 class="card__heading">Trail SKU {i}</h3>
                  <span class="price price--large price-item--regular">${30 + i}.99</span>
                </a>
              </motion-card>
            </li>
            """
        )
    product_grid = f"""
    <section class="shopify-section featured-collection product-grid-section"
             id="shopify-section-product-grid">
      <div class="collection page-width">
        <h2 class="collection__title">All products</h2>
        <ul id="product-grid" class="product-grid contains-card--product" role="list">
          {"".join(cards)}
        </ul>
      </div>
    </section>
    """

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="utf-8"/>
      <title>Collection — Dawn multicolumn + product grid</title>
      <style>.product-grid{{display:grid}}</style>
      <script>window.Shopify = {{}}</script>
      {head_block}
    </head>
    <body>
      <header class="header"><nav class="header__inline-menu">Home · Catalog</nav></header>
      <main id="MainContent" class="content-for-layout" role="main">
        {body_pad}
        {"".join(slideshows)}
        {multicolumn}
        {product_grid}
      </main>
      <footer class="footer">© Store</footer>
    </body>
    </html>
    """


def test_shopify_multicolumn_nav_preserves_product_grid_under_8k() -> None:
    """Regression: byte-cap pruning must keep product cards, not multicolumn nav links."""
    html = _shopify_dawn_collection_with_multicolumn_nav()
    original_bytes = len(html.encode("utf-8"))
    assert original_bytes >= 200_000
    assert html.count("product-card-wrapper") == 12

    stats = prune_dom_with_stats(html, max_bytes=8192)
    pruned = stats["html"]
    assert stats["under_budget"] is True
    assert stats["pruned_bytes"] <= 8192

    assert pruned.count("product-card-wrapper") >= 2
    assert "/products/trail-sku-" in pruned
    assert "price" in pruned
    assert "$" in pruned
    assert "Trail SKU" in pruned

    low = pruned.lower()
    assert "slideshow-section" not in low
    assert "multicolumn-list__item" not in low
    assert "multicolumn-section" not in low
    assert 'id="product-grid"' in pruned or "id='product-grid'" in pruned


def test_unique_promo_slideshow_sections_do_not_evict_product_cards() -> None:
    """Regression: serial order used to truncate away listing grids under byte caps."""
    cards = []
    for i in range(1, 25):
        cards.append(
            f'<div class="grid__item card-wrapper product-card" data-id="{i}">'
            f'<span class="price">${i}.99</span><h3>Sku {i}</h3></div>'
        )
    promos = []
    for j in range(80):
        promos.append(
            f'<section class="shopify-section slideshow-section uniq-{j}">'
            f'<div class="slideshow hero banner" id="slide-{j}">'
            f'<p>Promo slide {j}</p><img class="hero__image" src="/slide/{j}.jpg" alt="{j}"/>'
            f"</div></section>"
        )
    html = (
        "<html><body><main>"
        + "".join(promos)
        + '<section class="product-grid-section"><div class="product-grid">'
        + "".join(cards)
        + "</div></section></main></body></html>"
    )
    pruned = prune_dom(html, max_bytes=8 * 1024)
    assert len(pruned.encode("utf-8")) <= 8 * 1024
    assert pruned.count("product-card") >= 2
    assert "$" in pruned
    assert "slideshow-section" not in pruned.lower()
