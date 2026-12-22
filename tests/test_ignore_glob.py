"""Tests for config-file ignore patterns that cover every instance of a resource."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from tfplan_guard.config import resolve_configuration
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.models import EvaluationReport, Finding, IgnoreEntry, IgnoreValidationError
from tfplan_guard.plan import PlanContext, parse_plan_dict

FIXED_TODAY = date(2026, 12, 12)
PATTERN = 'module.logs.aws_s3_bucket.this["*"]'
TEAM_A = 'module.logs.aws_s3_bucket.this["team-a"]'
TEAM_B = 'module.logs.aws_s3_bucket.this["team-b"]'


def _ignore(resource: str, rule_id: str, owner: str = "secops") -> str:
    return (
        f"  - resource: {resource}\n    rule: {rule_id}\n"
        f'    owner: {owner}\n    expires: "2027-06-01"\n'
    )


def _config(tmp_path: Path, *entries: str) -> Path:
    cfg = tmp_path / "rules.yaml"
    cfg.write_text("ignores:\n" + "".join(entries), encoding="utf-8")
    return cfg


def _unprotected_buckets(*addresses: str) -> PlanContext:
    """Each bucket violates TFPG-S3-001 (no public access block) and TFPG-S3-004 (no encryption)."""
    return parse_plan_dict(
        {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": address,
                    "mode": "managed",
                    "type": "aws_s3_bucket",
                    "name": "this",
                    "change": {"actions": ["create"], "before": None, "after": {"bucket": address}},
                }
                for address in addresses
            ],
        }
    )


def _evaluate(
    plan: PlanContext, cfg: Path | None = None, cli_ignores: list[str] | None = None
) -> EvaluationReport:
    rules, fail_on, ignores = resolve_configuration(
        config_path=cfg, cli_ignores=cli_ignores, as_of=FIXED_TODAY
    )
    return evaluate_plan(plan, rules, fail_on=fail_on, ignores=ignores)


def _rule_addresses(findings: list[Finding]) -> list[tuple[str, str]]:
    return [(f.rule_id, f.resource_address) for f in findings]


def _ignored_by(report: EvaluationReport) -> dict[str, IgnoreEntry]:
    """Map each ignored finding's address to the ignore entry that suppressed it."""
    return {f.resource_address: f.ignored_by for f in report.ignored_findings if f.ignored_by}


def test_config_pattern_covers_every_instance_for_one_rule_only(tmp_path: Path) -> None:
    cfg = _config(tmp_path, _ignore(PATTERN, "TFPG-S3-001"))
    report = _evaluate(_unprotected_buckets(TEAM_A, TEAM_B), cfg=cfg)

    assert _rule_addresses(report.findings) == [("TFPG-S3-004", TEAM_A), ("TFPG-S3-004", TEAM_B)]
    assert _rule_addresses(report.ignored_findings) == [
        ("TFPG-S3-001", TEAM_A),
        ("TFPG-S3-001", TEAM_B),
    ]
    assert set(_ignored_by(report).values()) == {
        IgnoreEntry(PATTERN, "TFPG-S3-001", "secops", date(2027, 6, 1), source="config:rules.yaml")
    }


@pytest.mark.parametrize(
    "pattern,address,expected",
    [
        # for_each keys, count indexes, and nested module instances
        (PATTERN, TEAM_A, True),
        (PATTERN, 'module.logs.aws_s3_bucket.this["us,east"]', True),
        ("aws_ebs_volume.data[*]", "aws_ebs_volume.data[0]", True),
        ("aws_ebs_volume.data[*]", "aws_ebs_volume.data[12]", True),
        ('*aws_s3_bucket.this["*"]', 'module.a.module.b.aws_s3_bucket.this["x"]', True),
        # '*' matches an empty run too
        ('aws_s3_bucket.this["*"]', 'aws_s3_bucket.this[""]', True),
        # every other character is literal: '.', '[', '"', '?' are not metacharacters
        (PATTERN, 'moduleXlogs.aws_s3_bucket.this["team-a"]', False),
        ('aws_s3_bucket.this["*"]', "aws_s3_bucket.this[0]", False),
        ('aws_s3_bucket.this["team?*"]', 'aws_s3_bucket.this["teamx"]', False),
        ('aws_s3_bucket.this["team?*"]', 'aws_s3_bucket.this["team?x"]', True),
        # the whole address must match, so a root-level pattern stops at module boundaries
        ('aws_s3_bucket.this["*"]', TEAM_A, False),
    ],
)
def test_star_matches_any_run_of_characters_and_everything_else_is_literal(
    pattern: str, address: str, expected: bool
) -> None:
    entry = IgnoreEntry(pattern, "TFPG-S3-001", "secops", FIXED_TODAY, source="config:rules.yaml")
    assert entry.matches(address, "TFPG-S3-001") is expected


@pytest.mark.parametrize(
    "spelling",
    [
        PATTERN,
        f"'{PATTERN}'",
        '"module.logs.aws_s3_bucket.this[\\"*\\"]"',
    ],
)
def test_pattern_address_parses_the_same_unquoted_or_quoted(tmp_path: Path, spelling: str) -> None:
    _, _, ignores = resolve_configuration(
        config_path=_config(tmp_path, _ignore(spelling, "TFPG-S3-001")), as_of=FIXED_TODAY
    )
    assert list(ignores) == [(PATTERN, "TFPG-S3-001")]


def test_exact_config_ignore_with_brackets_and_quotes_matches_only_that_instance(
    tmp_path: Path,
) -> None:
    cfg = _config(tmp_path, _ignore(TEAM_A, "TFPG-S3-001"))
    report = _evaluate(_unprotected_buckets(TEAM_A, TEAM_B), cfg=cfg)

    assert _rule_addresses(report.findings) == [
        ("TFPG-S3-004", TEAM_A),
        ("TFPG-S3-001", TEAM_B),
        ("TFPG-S3-004", TEAM_B),
    ]
    assert _rule_addresses(report.ignored_findings) == [("TFPG-S3-001", TEAM_A)]


def test_cli_ignore_with_star_matches_only_that_literal_text() -> None:
    cli_ignores = [f"{PATTERN}=TFPG-S3-001,owner=secops,expires=2027-06-01"]

    report = _evaluate(_unprotected_buckets(TEAM_A, TEAM_B), cli_ignores=cli_ignores)
    assert len(report.findings) == 4
    assert report.ignored_findings == []

    # Only an instance whose key is literally "*" (for_each = toset(["*"])) is covered.
    report = _evaluate(_unprotected_buckets(PATTERN), cli_ignores=cli_ignores)
    assert _rule_addresses(report.ignored_findings) == [("TFPG-S3-001", PATTERN)]
    assert _ignored_by(report) == {
        PATTERN: IgnoreEntry(PATTERN, "TFPG-S3-001", "secops", date(2027, 6, 1), source="cli")
    }


def test_exact_config_ignore_beats_patterns_and_the_first_pattern_beats_later_ones(
    tmp_path: Path,
) -> None:
    sandbox = 'module.logs.aws_s3_bucket.this["sandbox"]'
    cfg = _config(
        tmp_path,
        _ignore('module.logs.aws_s3_bucket.this["team-*"]', "TFPG-S3-001", owner="data-team"),
        _ignore(PATTERN, "TFPG-S3-001", owner="secops"),
        _ignore(TEAM_B, "TFPG-S3-001", owner="auditor"),
    )
    report = _evaluate(_unprotected_buckets(TEAM_A, TEAM_B, sandbox), cfg=cfg)

    assert {address: entry.owner for address, entry in _ignored_by(report).items()} == {
        TEAM_A: "data-team",
        TEAM_B: "auditor",
        sandbox: "secops",
    }


def test_cli_ignore_beats_a_matching_config_pattern(tmp_path: Path) -> None:
    report = _evaluate(
        _unprotected_buckets(TEAM_A, TEAM_B),
        cfg=_config(tmp_path, _ignore(PATTERN, "TFPG-S3-001", owner="secops")),
        cli_ignores=[f"{TEAM_A}=TFPG-S3-001,owner=release-bot,expires=2027-06-01"],
    )

    assert {address: entry.owner for address, entry in _ignored_by(report).items()} == {
        TEAM_A: "release-bot",
        TEAM_B: "secops",
    }


@pytest.mark.parametrize(
    "fields,match",
    [
        ('rule: TFPG-S3-001\n    expires: "2027-06-01"\n', "owner"),
        ('rule: TFPG-S3-001\n    owner: secops\n    expires: "2025-01-01"\n', "expired"),
    ],
)
def test_pattern_ignore_still_requires_owner_and_unexpired_date(
    tmp_path: Path, fields: str, match: str
) -> None:
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(f"ignores:\n  - resource: '{PATTERN}'\n    {fields}", encoding="utf-8")

    with pytest.raises(IgnoreValidationError, match=match):
        resolve_configuration(config_path=cfg, as_of=FIXED_TODAY)


def test_identical_config_patterns_for_one_rule_keep_the_last_entry(tmp_path: Path) -> None:
    cfg = _config(
        tmp_path,
        _ignore(PATTERN, "TFPG-S3-001", owner="first"),
        _ignore(PATTERN, "TFPG-S3-001", owner="second"),
    )

    _, _, ignores = resolve_configuration(config_path=cfg, as_of=FIXED_TODAY)
    assert [(entry.resource_address, entry.owner) for entry in ignores.values()] == [
        (PATTERN, "second")
    ]
    report = _evaluate(_unprotected_buckets(TEAM_A, TEAM_B), cfg=cfg)
    assert {entry.owner for entry in _ignored_by(report).values()} == {"second"}
