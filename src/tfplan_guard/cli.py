"""Zero-dependency argparse CLI for tfplan-guard."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from typing import TextIO

from tfplan_guard.config import load_bundled_rules, resolve_configuration
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.formatters import render_json, render_markdown, render_sarif, render_table
from tfplan_guard.models import SEVERITIES, PlanParseError, TfplanGuardError
from tfplan_guard.plan import load_plan_text

__version__ = "0.1.0"
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tfplan-guard",
        description=(
            "Evaluate terraform show -json or tofu show -json plan output against "
            "cloud security guardrails before merge."
        ),
    )
    parser.add_argument(
        "plan",
        nargs="?",
        default=None,
        help="Path to terraform/tofu show -json plan file, or '-' to read from stdin.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("table", "json", "sarif", "markdown"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default=None,
        help=("Minimum severity that causes exit code 1 (overrides config fail_on; default: low)."),
    )
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=None,
        help="Path to YAML config file for rule severity/parameter overrides and ignores.",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="ADDR=RULE,owner=OWNER,expires=YYYY-MM-DD",
        help=(
            "Ignore a specific resource_address=rule_id violation. "
            "Must include owner and an unexpired ISO date (YYYY-MM-DD). Repeatable."
        ),
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write formatted output to a file instead of stdout.",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List all built-in security rules and exit 0.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _render_rule_list() -> str:
    rules = load_bundled_rules()
    headers = ("ID", "SEVERITY", "RESOURCE TYPES", "TITLE")
    rows = [(r.id, r.severity.upper(), ", ".join(r.resource_types), r.title) for r in rules]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    lines = [
        "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))).rstrip(),
        "  ".join("-" * w for w in widths),
    ]
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(headers))).rstrip())
    return "\n".join(lines) + "\n"


def _read_plan_input(plan_arg: str | None, stdin: TextIO) -> tuple[str, str]:
    if plan_arg == "-" or (plan_arg is None and not stdin.isatty()):
        try:
            raw = stdin.read()
        except UnicodeDecodeError as exc:
            raise PlanParseError(
                f"Plan input from stdin is not valid UTF-8 text: {exc}. "
                "Provide UTF-8 JSON output from 'terraform show -json' or 'tofu show -json' "
                "rather than a binary plan file."
            ) from exc
        except OSError as exc:
            raise PlanParseError(f"Unable to read plan input from stdin: {exc}") from exc
        if _SURROGATE_RE.search(raw):
            raise PlanParseError(
                "Plan input from stdin is not valid UTF-8 text. "
                "Provide UTF-8 JSON output from 'terraform show -json' or 'tofu show -json' "
                "rather than a binary plan file."
            )
        return raw, "-"
    if plan_arg is None:
        raise TfplanGuardError(
            "Missing plan JSON path. Pass a file path (e.g. 'tfplan-guard plan.json') "
            "or pipe 'tofu show -json tfplan | tfplan-guard'."
        )
    path = Path(plan_arg)
    try:
        return path.read_text(encoding="utf-8"), plan_arg
    except UnicodeDecodeError as exc:
        raise PlanParseError(
            f"Plan file {plan_arg} is not valid UTF-8 text: {exc}. "
            "Provide UTF-8 JSON output from 'terraform show -json' or 'tofu show -json' "
            "rather than a binary plan file."
        ) from exc
    except OSError as exc:
        raise TfplanGuardError(f"Unable to read plan file {plan_arg}: {exc}") from exc


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    as_of: date | None = None,
) -> int:
    """Run the tfplan-guard CLI and return exit code 0 (clean), 1 (violations), or 2 (error)."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code

    try:
        if args.list_rules:
            out_stream.write(_render_rule_list())
            return 0

        rules, fail_on, ignore_map = resolve_configuration(
            config_path=args.config,
            cli_fail_on=args.fail_on,
            cli_ignores=args.ignore,
            as_of=as_of,
        )
        raw_plan, plan_source = _read_plan_input(args.plan, in_stream)
        plan_ctx = load_plan_text(raw_plan, source=plan_source)
        report = evaluate_plan(
            plan_ctx,
            rules,
            fail_on=fail_on,
            ignores=ignore_map,
            plan_source=plan_source,
        )

        if args.format == "table":
            rendered = render_table(report)
        elif args.format == "json":
            rendered = render_json(report, version=__version__)
        elif args.format == "markdown":
            rendered = render_markdown(report)
        else:
            rendered = render_sarif(report, version=__version__)

        if args.output is not None:
            try:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(rendered, encoding="utf-8")
            except OSError as exc:
                raise TfplanGuardError(f"Unable to write output file {args.output}: {exc}") from exc
        else:
            out_stream.write(rendered)

        return 0 if report.passed else 1
    except TfplanGuardError as exc:
        err_stream.write(f"Error: {exc}\n")
        return 2


def main_entry() -> None:
    """Console script entry point for `tfplan-guard`."""
    sys.exit(main())
