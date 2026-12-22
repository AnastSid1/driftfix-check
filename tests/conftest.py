"""Shared pytest fixtures for driftfix-check."""

from __future__ import annotations

from pathlib import Path

import pytest

from helpers import FIXTURE_NAMES, FIXTURES_ROOT, load_fixture


@pytest.fixture(scope="session")
def fixtures_root() -> Path:
    return FIXTURES_ROOT


@pytest.fixture(params=FIXTURE_NAMES)
def fixture_case(request: pytest.FixtureRequest) -> dict:
    return load_fixture(request.param)
