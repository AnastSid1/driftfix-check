"""Tests for ``.driftfix.yml`` config loading."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from driftfix_check import check
from driftfix_check.config import (
    load_config,
    scraper_config_to_schema,
    write_starter_config,
)


def test_write_and_load_starter(tmp_path: Path) -> None:
    path = tmp_path / ".driftfix.yml"
    written = write_starter_config(path)
    assert written == path
    assert path.is_file()
    cfg = load_config(path)
    assert cfg.version == 1
    assert "example_listings" in cfg.scrapers
    scraper = cfg.get_scraper("example_listings")
    assert scraper.min_items == 5
    assert "title" in scraper.required_fields
    assert scraper.max_snapshot_bytes == 8192
    schema = scraper_config_to_schema(scraper)
    assert schema["min_items"] == 5


def test_refuse_overwrite_without_force(tmp_path: Path) -> None:
    path = tmp_path / ".driftfix.yml"
    write_starter_config(path)
    with pytest.raises(FileExistsError):
        write_starter_config(path)
    write_starter_config(path, force=True)


def test_validation_errors(tmp_path: Path) -> None:
    path = tmp_path / "bad.yml"
    path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "scrapers": {
                    "x": {"min_items": -1, "max_null_rate": 0.2},
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="min_items"):
        load_config(path)

    path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "scrapers": {
                    "x": {"max_null_rate": 2.5},
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="max_null_rate"):
        load_config(path)


def test_check_uses_named_scraper_config(tmp_path: Path) -> None:
    path = tmp_path / ".driftfix.yml"
    path.write_text(
        """
version: 1
defaults:
  min_items: 1
  max_null_rate: 0.1
scrapers:
  demo:
    name: demo
    min_items: 2
    max_null_rate: 0.25
    required_fields: [title, price]
    field_types:
      title: string
      price: number
""",
        encoding="utf-8",
    )
    items = [{"title": "A", "price": 1}, {"title": "B", "price": 2}]
    result = check(
        items,
        config=path,
        scraper="demo",
        status_code=200,
        html="<html><body>ok</body></html>",
    )
    assert result.ok is True
    assert result.min_items == 2

    with pytest.raises(KeyError):
        check([], config=path, scraper="missing")


def test_unknown_config_path() -> None:
    with pytest.raises(FileNotFoundError):
        load_config("/tmp/does-not-exist-driftfix-0050.yml")
