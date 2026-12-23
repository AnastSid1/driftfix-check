"""``driftfix`` console script — check, snapshot, redaction-preview, init."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from driftfix_check import __version__
from driftfix_check.check import check
from driftfix_check.config import write_starter_config
from driftfix_check.prune import prune_dom_with_stats
from driftfix_check.redact import redact_html

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_USAGE = 2


def _cli_error(message: str, *, hint: str | None = None) -> SystemExit:
    print(f"error: {message}", file=sys.stderr)
    if hint:
        print(f"hint: {hint}", file=sys.stderr)
    return SystemExit(EXIT_USAGE)


def _read_text(path: Path, *, label: str) -> str:
    """Read a config/JSON path as strict UTF-8 (invalid bytes fail)."""
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise _cli_error(f"{label} not found: {path}") from exc
    except IsADirectoryError as exc:
        raise _cli_error(f"{label} is a directory, expected a file: {path}") from exc
    except UnicodeDecodeError as exc:
        raise _cli_error(f"{label} is not valid UTF-8: {path}") from exc
    except OSError as exc:
        raise _cli_error(f"cannot read {label} {path}: {exc}") from exc


def _read_html_text(path: Path, *, label: str) -> str:
    """Read scraper HTML; tolerate Latin-1 / Windows-1252 bytes like :func:`check._coerce_html`."""
    try:
        return path.read_bytes().decode("utf-8", errors="replace")
    except FileNotFoundError as exc:
        raise _cli_error(f"{label} not found: {path}") from exc
    except IsADirectoryError as exc:
        raise _cli_error(f"{label} is a directory, expected a file: {path}") from exc
    except OSError as exc:
        raise _cli_error(f"cannot read {label} {path}: {exc}") from exc


def _load_items(path: Path) -> list[Any]:
    text = _read_text(path, label="items file")
    if path.suffix.lower() == ".jsonl":
        items: list[Any] = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise _cli_error(f"invalid JSONL at {path}:{line_no}: {exc}") from exc
        return items
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise _cli_error(f"invalid JSON in {path}: {exc}") from exc
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and "items" in data and isinstance(data["items"], list):
        return data["items"]
    raise _cli_error(
        f"items file {path} must be a JSON array, JSONL, or an object with an 'items' array",
        hint="export scraper output as [{...}, ...] or {\"items\": [...]}",
    )


def _load_headers(path: Path | None) -> dict[str, str] | None:
    if path is None:
        return None
    try:
        data = json.loads(_read_text(path, label="headers file"))
    except json.JSONDecodeError as exc:
        raise _cli_error(f"invalid JSON in headers file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise _cli_error("--headers must be a JSON object mapping header names to values")
    return {str(k): str(v) if v is not None else "" for k, v in data.items()}


def _github_actions_summary(result: Any, *, drift: bool) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    status = "drift / block" if drift else "ok"
    lines = [
        "## driftfix check",
        "",
        f"- **status**: {status}",
        f"- **classification**: `{result.classification.value}`",
        f"- **item_count**: {result.item_count}",
        f"- **reason_codes**: {', '.join(result.reason_codes) or '—'}",
    ]
    if result.evidence:
        lines.append("- **evidence**:")
        for ev in result.evidence[:6]:
            lines.append(f"  - {ev}")
    try:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError:
        pass


def _print_check_summary(result: Any, *, as_json: bool) -> None:
    if as_json:
        print(result.to_json())
        return
    status = "OK" if result.ok else "DRIFT/BLOCK"
    print(f"driftfix check: {status}")
    print(f"  classification : {result.classification.value}")
    print(f"  item_count     : {result.item_count}")
    if result.min_items is not None:
        print(f"  min_items      : {result.min_items}")
    if result.status_code is not None:
        print(f"  status_code    : {result.status_code}")
    if result.url:
        print(f"  url            : {result.url}")
    print(f"  reason_codes   : {', '.join(result.reason_codes)}")
    if result.null_rates:
        top = sorted(result.null_rates.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
        rates = ", ".join(f"{k}={v:.0%}" for k, v in top)
        print(f"  null_rates     : {rates}")
    if result.schema_errors:
        print(f"  schema_errors  : {len(result.schema_errors)}")
        for err in result.schema_errors[:5]:
            field = err.field or "<item>"
            print(f"    - [{err.item_index}] {field}: {err.message}")
        if len(result.schema_errors) > 5:
            print(f"    … {len(result.schema_errors) - 5} more")
    if result.evidence:
        print("  evidence:")
        for ev in result.evidence[:8]:
            print(f"    - {ev}")


def cmd_check(args: argparse.Namespace) -> int:
    items_path = Path(args.items)
    items = _load_items(items_path)
    html = _read_html_text(Path(args.html), label="HTML file") if args.html else None
    headers = _load_headers(Path(args.headers) if args.headers else None)
    try:
        result = check(
            items,
            schema=None,
            html=html,
            status_code=args.status,
            url=args.url,
            headers=headers,
            min_items=args.min_items,
            max_null_rate=args.max_null_rate,
            config=args.config,
            scraper=args.scraper,
            raise_on_drift=False,
        )
    except (TypeError, ValueError) as exc:
        raise _cli_error(str(exc)) from exc
    _print_check_summary(result, as_json=args.json)
    drift = not result.ok
    _github_actions_summary(result, drift=drift)
    return EXIT_OK if result.ok else EXIT_DRIFT


_REDACTION_CATEGORIES = (
    "emails",
    "phones",
    "tokens",
    "api_keys",
    "cookies",
    "query_params",
)


def _format_redaction_summary(counts: dict[str, Any]) -> str | None:
    """Human summary of redaction counts, or ``None`` when nothing was redacted."""
    total = counts.get("total")
    if total is None:
        total = sum(int(counts.get(key, 0) or 0) for key in _REDACTION_CATEGORIES)
    else:
        total = int(total)
    if total <= 0:
        return None
    parts = [
        f"{key}: {int(counts[key])}"
        for key in _REDACTION_CATEGORIES
        if int(counts.get(key, 0) or 0) > 0
    ]
    if parts:
        return f"{total} ({', '.join(parts)})"
    return str(total)


def cmd_snapshot(args: argparse.Namespace) -> int:
    html_path = Path(args.html)
    raw = _read_html_text(html_path, label="HTML file")
    original = len(raw.encode("utf-8"))
    stats = prune_dom_with_stats(raw, max_bytes=args.max_bytes, redact=True)
    pruned = stats["html"]
    report_dict = stats.get("redaction")
    pruned_bytes = len(pruned.encode("utf-8"))

    out_path = Path(args.out) if args.out else html_path.with_suffix(".pruned.html")
    out_path.write_text(pruned, encoding="utf-8")

    print("driftfix snapshot")
    print(f"  input          : {html_path}")
    print(f"  output         : {out_path}")
    print(f"  original_bytes : {original}")
    print(f"  pruned_bytes   : {pruned_bytes}")
    reduction = 0.0 if original == 0 else (1 - pruned_bytes / original) * 100
    print(f"  reduction      : {reduction:.1f}%")
    print(f"  under_budget   : {pruned_bytes <= args.max_bytes} (max {args.max_bytes})")
    summary = _format_redaction_summary(report_dict or {})
    if summary is not None:
        print(f"  redactions     : {summary}")
    return EXIT_OK if pruned_bytes <= args.max_bytes else EXIT_USAGE


def cmd_redaction_preview(args: argparse.Namespace) -> int:
    html_path = Path(args.html)
    raw = _read_html_text(html_path, label="HTML file")
    redacted, report = redact_html(raw)
    print("driftfix redaction-preview")
    print(f"  input      : {html_path}")
    print(f"  counts     : {json.dumps(report.to_dict(), indent=2)}")
    limit = args.chars
    preview = redacted if len(redacted) <= limit else redacted[:limit] + "\n… [truncated]"
    print("  preview:")
    print(preview)
    return EXIT_OK


def cmd_init(args: argparse.Namespace) -> int:
    path = Path(args.path) if args.path else Path.cwd() / ".driftfix.yml"
    try:
        written = write_starter_config(path, force=args.force)
    except FileExistsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        print("hint: pass --force to overwrite", file=sys.stderr)
        return EXIT_DRIFT
    print(f"Wrote starter config: {written}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="driftfix",
        description=(
            "Detect silent web scraper drift, classify failures, and prune/redact HTML locally."
        ),
    )
    parser.add_argument("--version", action="version", version=f"driftfix-check {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Validate scraper output against schema/thresholds")
    p_check.add_argument("--items", required=True, help="Path to items JSON or JSONL")
    p_check.add_argument("--config", default=None, help="Path to .driftfix.yml")
    p_check.add_argument("--scraper", default=None, help="Scraper name inside the config")
    p_check.add_argument("--html", default=None, help="Optional response HTML for classification")
    p_check.add_argument("--status", type=int, default=None, help="HTTP status code")
    p_check.add_argument("--url", default=None, help="Request URL (metadata only)")
    p_check.add_argument("--headers", default=None, help="Path to response headers JSON object")
    p_check.add_argument("--min-items", type=int, default=None, dest="min_items")
    p_check.add_argument("--max-null-rate", type=float, default=None, dest="max_null_rate")
    p_check.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_check.set_defaults(func=cmd_check)

    p_snap = sub.add_parser("snapshot", help="Redact + prune HTML into a structural snapshot")
    p_snap.add_argument("--html", required=True, help="Input HTML file")
    p_snap.add_argument("--out", default=None, help="Output path (default: *.pruned.html)")
    p_snap.add_argument(
        "--max-bytes",
        type=int,
        default=8192,
        dest="max_bytes",
        help="Snapshot size budget (default 8192)",
    )
    p_snap.set_defaults(func=cmd_snapshot)

    p_red = sub.add_parser(
        "redaction-preview",
        help="Show redaction counts and a redacted HTML preview",
    )
    p_red.add_argument("--html", required=True, help="Input HTML file")
    p_red.add_argument(
        "--chars",
        type=int,
        default=2000,
        help="Max preview characters (default 2000)",
    )
    p_red.set_defaults(func=cmd_redaction_preview)

    p_init = sub.add_parser("init", help="Write a commented .driftfix.yml starter template")
    p_init.add_argument(
        "--path",
        default=None,
        help="Output path (default: ./.driftfix.yml)",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite if the file exists")
    p_init.set_defaults(func=cmd_init)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return EXIT_USAGE
        if isinstance(code, int):
            return code
        return EXIT_USAGE
    except BrokenPipeError:  # pragma: no cover
        return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())