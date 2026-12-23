"""CLI smoke tests for ``driftfix`` subcommands."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from driftfix_check.cli import _format_redaction_summary, main
from helpers import FIXTURES_ROOT


def test_cli_init(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == 0
    assert (tmp_path / ".driftfix.yml").is_file()
    assert main(["init"]) == 1  # exists
    assert main(["init", "--force"]) == 0


def test_cli_check_healthy(tmp_path: Path) -> None:
    items = [
        {
            "title": "Backend Engineer",
            "company": "Northwind Labs",
            "location": "Remote",
            "url": "https://jobs.example.test/postings/backend-engineer-42",
            "salary_min": 120000,
        },
        {
            "title": "Data Platform Specialist",
            "company": "Cedar Analytics",
            "location": "Austin, TX",
            "url": "https://jobs.example.test/postings/data-platform-87",
            "salary_min": 135000,
        },
        {
            "title": "SRE",
            "company": "Harbor Systems",
            "location": "Denver",
            "url": "https://jobs.example.test/postings/sre-15",
            "salary_min": 140000,
        },
    ]
    items_path = tmp_path / "items.json"
    items_path.write_text(json.dumps(items), encoding="utf-8")
    html = FIXTURES_ROOT / "job_board_table" / "page.html"
    code = main(
        [
            "check",
            "--items",
            str(items_path),
            "--html",
            str(html),
            "--status",
            "200",
            "--min-items",
            "3",
            "--json",
        ]
    )
    assert code == 0


def test_cli_check_drift_nonzero(tmp_path: Path) -> None:
    items_path = tmp_path / "items.json"
    items_path.write_text("[]", encoding="utf-8")
    html = FIXTURES_ROOT / "ecommerce_card_grid" / "page.html"
    code = main(
        [
            "check",
            "--items",
            str(items_path),
            "--html",
            str(html),
            "--status",
            "200",
            "--min-items",
            "1",
        ]
    )
    assert code == 1


def test_cli_check_jsonl_and_config(tmp_path: Path) -> None:
    cfg = tmp_path / ".driftfix.yml"
    cfg.write_text(
        """
version: 1
scrapers:
  jobs:
    min_items: 2
    max_null_rate: 0.2
    required_fields: [title, url]
    field_types:
      title: string
      url: url
""",
        encoding="utf-8",
    )
    items_path = tmp_path / "items.jsonl"
    rows = [
        {"title": "A", "url": "https://example.test/a"},
        {"title": "B", "url": "https://example.test/b"},
    ]
    items_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    code = main(
        [
            "check",
            "--items",
            str(items_path),
            "--config",
            str(cfg),
            "--scraper",
            "jobs",
            "--status",
            "200",
            "--html",
            str(FIXTURES_ROOT / "job_board_table" / "page.html"),
            "--json",
        ]
    )
    assert code == 0


def test_cli_reads_non_utf8_html_without_crash(tmp_path: Path) -> None:
    """Latin-1 / Windows-1252 bytes must not raise UnicodeDecodeError on --html."""
    items_path = tmp_path / "items.json"
    items_path.write_text("[]", encoding="utf-8")
    html_path = tmp_path / "latin1.html"
    # é in Latin-1 (0xE9) is invalid standalone UTF-8
    html_path.write_bytes(
        b"<html><body><main><p>Caf\xe9 r\xe9sum\xe9</p></main></body></html>"
    )
    code = main(
        [
            "check",
            "--items",
            str(items_path),
            "--html",
            str(html_path),
            "--status",
            "200",
            "--min-items",
            "1",
        ]
    )
    assert code == 1  # empty items drift, not a decode crash
    code_preview = main(["redaction-preview", "--html", str(html_path), "--chars", "200"])
    assert code_preview == 0


def test_cli_snapshot_and_redaction_preview(tmp_path: Path) -> None:
    src = FIXTURES_ROOT / "pii_contact_page" / "page.html"
    out = tmp_path / "out.pruned.html"
    assert main(["snapshot", "--html", str(src), "--out", str(out), "--max-bytes", "8192"]) in {
        0,
        2,
    }
    assert out.is_file()
    assert len(out.read_bytes()) <= 8192
    assert main(["redaction-preview", "--html", str(src), "--chars", "500"]) == 0


def test_format_redaction_summary_zero_is_none() -> None:
    assert _format_redaction_summary({}) is None
    assert (
        _format_redaction_summary(
            {
                "emails": 0,
                "phones": 0,
                "tokens": 0,
                "api_keys": 0,
                "cookies": 0,
                "query_params": 0,
                "total": 0,
            }
        )
        is None
    )


def test_format_redaction_summary_nonzero_omits_zero_categories() -> None:
    summary = _format_redaction_summary(
        {
            "emails": 3,
            "phones": 0,
            "tokens": 1,
            "api_keys": 0,
            "cookies": 2,
            "query_params": 0,
            "total": 6,
        }
    )
    assert summary == "6 (emails: 3, tokens: 1, cookies: 2)"
    assert "{" not in summary


def test_cli_snapshot_hides_zero_redactions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "clean.html"
    src.write_text(
        "<html><body><main><h1>Catalog</h1><p>No secrets here.</p></main></body></html>",
        encoding="utf-8",
    )
    out = tmp_path / "clean.pruned.html"
    code = main(["snapshot", "--html", str(src), "--out", str(out), "--max-bytes", "8192"])
    assert code == 0
    captured = capsys.readouterr().out
    assert "redactions" not in captured
    assert "{" not in captured


def test_cli_snapshot_prints_nonzero_redactions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src = FIXTURES_ROOT / "pii_contact_page" / "page.html"
    out = tmp_path / "pii.pruned.html"
    code = main(["snapshot", "--html", str(src), "--out", str(out), "--max-bytes", "8192"])
    assert code in {0, 2}
    captured = capsys.readouterr().out
    assert "redactions" in captured
    assert "{" not in captured
    # Only non-zero categories appear after the total.
    redaction_line = next(line for line in captured.splitlines() if "redactions" in line)
    assert "emails:" in redaction_line
    assert "phones: 0" not in redaction_line
    assert "api_keys: 0" not in redaction_line


def test_cli_check_missing_items_exits_2(tmp_path: Path) -> None:
    code = main(
        [
            "check",
            "--items",
            str(tmp_path / "missing.json"),
            "--status",
            "200",
            "--min-items",
            "1",
        ]
    )
    assert code == 2


def test_cli_check_invalid_json_exits_2(tmp_path: Path) -> None:
    bad = tmp_path / "items.json"
    bad.write_text("{not json", encoding="utf-8")
    assert (
        main(
            [
                "check",
                "--items",
                str(bad),
                "--status",
                "200",
                "--min-items",
                "1",
            ]
        )
        == 2
    )


def test_cli_check_invalid_headers_json_exits_2(tmp_path: Path) -> None:
    items_path = tmp_path / "items.json"
    items_path.write_text("[]", encoding="utf-8")
    headers = tmp_path / "headers.json"
    headers.write_text("[1,2,3]", encoding="utf-8")
    assert (
        main(
            [
                "check",
                "--items",
                str(items_path),
                "--headers",
                str(headers),
                "--status",
                "200",
                "--min-items",
                "1",
            ]
        )
        == 2
    )


def test_cli_check_cloudflare_fixture(tmp_path: Path) -> None:
    items = FIXTURES_ROOT / "cloudflare_challenge_200" / "items.json"
    html = FIXTURES_ROOT / "cloudflare_challenge_200" / "page.html"
    headers = tmp_path / "headers.json"
    headers.write_text(
        json.dumps({"cf-ray": "8a1b2c3d4e5f-IAD", "server": "cloudflare"}),
        encoding="utf-8",
    )
    code = main(
        [
            "check",
            "--items",
            str(items),
            "--html",
            str(html),
            "--status",
            "200",
            "--headers",
            str(headers),
            "--min-items",
            "1",
            "--json",
        ]
    )
    assert code == 1
