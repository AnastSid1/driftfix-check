"""Validate root ``action.yml`` and the CLI invocation it encodes."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from driftfix_check.cli import main
from helpers import FIXTURES_ROOT

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_PATH = REPO_ROOT / "action.yml"

REQUIRED_INPUTS = {
    "items-file",
    "schema-file",
    "min-items",
    "max-null-rate",
    "python-version",
    "package-version",
    "extra-args",
}
REQUIRED_OUTPUTS = {"status", "report-path"}


def load_action() -> dict:
    data = yaml.safe_load(ACTION_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def build_check_argv(
    *,
    items_file: str,
    schema_file: str = "",
    min_items: str = "1",
    max_null_rate: str = "0.3",
    extra_args: str = "",
) -> list[str]:
    """Mirror ``action.yml`` `driftfix check` argument assembly (without pip/setup)."""
    argv = [
        "check",
        "--items",
        items_file,
        "--min-items",
        min_items,
        "--max-null-rate",
        max_null_rate,
        "--json",
    ]
    if schema_file:
        argv.extend(["--config", schema_file])
    if extra_args:
        argv.extend(extra_args.split())
    return argv


def test_action_yml_structure() -> None:
    action = load_action()
    assert action["name"] == "DriftFix Check — Scraper Drift Detector"
    assert "schema drift" in action["description"].lower()
    branding = action.get("branding")
    assert isinstance(branding, dict)
    assert branding.get("icon") == "activity"
    assert branding.get("color") == "blue"

    inputs = action.get("inputs")
    assert isinstance(inputs, dict)
    assert set(inputs.keys()) >= REQUIRED_INPUTS
    assert inputs["items-file"].get("required") is True
    assert inputs["min-items"].get("default") == "1"
    assert inputs["max-null-rate"].get("default") == "0.3"
    assert inputs["python-version"].get("default") == "3.12"

    outputs = action.get("outputs")
    assert isinstance(outputs, dict)
    assert set(outputs.keys()) >= REQUIRED_OUTPUTS

    runs = action.get("runs")
    assert isinstance(runs, dict)
    assert runs.get("using") == "composite"
    steps = runs.get("steps")
    assert isinstance(steps, list) and len(steps) >= 2

    run_script = ""
    for step in steps:
        if step.get("id") == "driftfix" or step.get("name") == "Run driftfix check":
            run_script = step.get("run") or ""
    assert "driftfix check" in run_script
    assert "--json" in run_script
    assert "GITHUB_STEP_SUMMARY" in run_script
    assert "GITHUB_OUTPUT" in run_script


def test_action_encoded_cli_healthy(tmp_path: Path) -> None:
    raw_items = FIXTURES_ROOT / "job_board_table" / "items.json"
    items = json.loads(raw_items.read_text(encoding="utf-8"))
    items_path = tmp_path / "items.json"
    items_path.write_text(json.dumps(items), encoding="utf-8")
    html = FIXTURES_ROOT / "job_board_table" / "page.html"
    argv = build_check_argv(
        items_file=str(items_path),
        min_items="1",
        extra_args=f"--html {html} --status 200",
    )
    assert main(argv) == 0


def test_action_encoded_cli_drift(tmp_path: Path) -> None:
    items_path = tmp_path / "items.json"
    items_path.write_text("[]", encoding="utf-8")
    html = FIXTURES_ROOT / "ecommerce_card_grid" / "page.html"
    argv = build_check_argv(
        items_file=str(items_path),
        min_items="1",
        extra_args=f"--html {html} --status 200",
    )
    assert main(argv) == 1