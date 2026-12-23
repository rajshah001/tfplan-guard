"""Tests for configuration overrides, precedence, and strict ignore validation."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from tfplan_guard.config import parse_cli_ignore, resolve_configuration
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.models import ConfigError, IgnoreValidationError
from tfplan_guard.plan import parse_plan_dict

FIXED_TODAY = date(2026, 12, 12)


def _single_cloudtrail_plan():
    return parse_plan_dict(
        {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_cloudtrail.audit",
                    "mode": "managed",
                    "type": "aws_cloudtrail",
                    "name": "audit",
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": {"enable_log_file_validation": False},
                    },
                }
            ],
        }
    )


def test_config_severity_override_and_fail_on_precedence(tmp_path: Path) -> None:
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        """
fail_on: critical
rules:
  TFPG-CT-001:
    severity: high
""",
        encoding="utf-8",
    )

    # Config fail_on=critical overrides default 'low' -> high finding passes
    rules, fail_on, ignores = resolve_configuration(config_path=cfg, as_of=FIXED_TODAY)
    assert fail_on == "critical"
    report = evaluate_plan(_single_cloudtrail_plan(), rules, fail_on=fail_on, ignores=ignores)
    assert len(report.findings) == 1
    assert report.findings[0].severity == "high"
    assert report.passed

    # CLI --fail-on=high overrides config fail_on=critical -> fails!
    rules2, fail_on2, ignores2 = resolve_configuration(
        config_path=cfg, cli_fail_on="high", as_of=FIXED_TODAY
    )
    assert fail_on2 == "high"
    report2 = evaluate_plan(_single_cloudtrail_plan(), rules2, fail_on=fail_on2, ignores=ignores2)
    assert not report2.passed


def test_config_shorthand_severity_and_disable_rule(tmp_path: Path) -> None:
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        """
rules:
  TFPG-CT-001: critical
  TFPG-DDB-001:
    enabled: false
""",
        encoding="utf-8",
    )
    rules, _, _ = resolve_configuration(config_path=cfg, as_of=FIXED_TODAY)
    by_id = {r.id: r for r in rules}
    assert by_id["TFPG-CT-001"].severity == "critical"
    assert by_id["TFPG-DDB-001"].enabled is False


def test_config_allowed_ports_override(tmp_path: Path) -> None:
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        """
rules:
  TFPG-NET-001:
    severity: critical
    allowed_ports: [443]
""",
        encoding="utf-8",
    )
    rules, _, _ = resolve_configuration(config_path=cfg, as_of=FIXED_TODAY)
    by_id = {r.id: r for r in rules}
    assert by_id["TFPG-NET-001"].severity == "critical"
    assert by_id["TFPG-NET-001"].params["allowed_ports"] == [443]


def test_config_params_override_tunes_rule_thresholds(tmp_path: Path) -> None:
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        """
rules:
  TFPG-IAM-005:
    params:
      require_symbols: false
      min_password_reuse_prevention: 12
""",
        encoding="utf-8",
    )
    plan = parse_plan_dict(
        {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_iam_account_password_policy.tolerant",
                    "mode": "managed",
                    "type": "aws_iam_account_password_policy",
                    "name": "tolerant",
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": {
                            "require_lowercase_characters": True,
                            "require_uppercase_characters": True,
                            "require_numbers": True,
                            "require_symbols": False,
                            "password_reuse_prevention": 12,
                        },
                    },
                }
            ],
        }
    )

    default_rules, fail_on, ignores = resolve_configuration(as_of=FIXED_TODAY)
    default_report = evaluate_plan(plan, default_rules, fail_on=fail_on, ignores=ignores)
    assert [f.rule_id for f in default_report.findings] == ["TFPG-IAM-005"]

    tuned_rules, fail_on, ignores = resolve_configuration(config_path=cfg, as_of=FIXED_TODAY)
    tuned_report = evaluate_plan(plan, tuned_rules, fail_on=fail_on, ignores=ignores)
    assert tuned_report.findings == []


def test_valid_cli_and_config_ignores_suppress_finding(tmp_path: Path) -> None:
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        """
ignores:
  - resource: aws_cloudtrail.audit
    rule: TFPG-CT-001
    owner: secops
    expires: "2027-01-15"
    reason: "Migrating trail to control tower"
""",
        encoding="utf-8",
    )
    rules, fail_on, ignores = resolve_configuration(config_path=cfg, as_of=FIXED_TODAY)
    report = evaluate_plan(_single_cloudtrail_plan(), rules, fail_on=fail_on, ignores=ignores)
    assert report.passed
    assert report.findings == []
    assert len(report.ignored_findings) == 1
    assert report.ignored_findings[0].ignored_by is not None
    assert report.ignored_findings[0].ignored_by.owner == "secops"

    # CLI ignore overrides config ignore for same resource/rule pair
    _, _, merged = resolve_configuration(
        config_path=cfg,
        cli_ignores=[
            "aws_cloudtrail.audit=TFPG-CT-001,owner=platform-lead,expires=2026-12-31,reason=hotfix"
        ],
        as_of=FIXED_TODAY,
    )
    entry = merged[("aws_cloudtrail.audit", "TFPG-CT-001")]
    assert entry.owner == "platform-lead"
    assert entry.source == "cli"
    assert entry.expires == date(2026, 12, 31)


def test_ignore_expiry_boundary_today_is_accepted_and_yesterday_is_rejected() -> None:
    known = {"TFPG-CT-001"}
    same_day = parse_cli_ignore(
        "aws_cloudtrail.audit=TFPG-CT-001,owner=secops,expires=2026-12-12",
        known_rule_ids=known,
        as_of=FIXED_TODAY,
    )
    assert same_day.expires == FIXED_TODAY

    with pytest.raises(IgnoreValidationError, match="expired"):
        parse_cli_ignore(
            "aws_cloudtrail.audit=TFPG-CT-001,owner=secops,expires=2026-12-11",
            known_rule_ids=known,
            as_of=FIXED_TODAY,
        )


@pytest.mark.parametrize(
    "bad_spec,match",
    [
        ("aws_cloudtrail.audit=TFPG-CT-001", "owner"),
        ("aws_cloudtrail.audit=TFPG-CT-001,expires=2027-01-01", "owner"),
        ("aws_cloudtrail.audit=TFPG-CT-001,owner=,expires=2027-01-01", "owner"),
        ("aws_cloudtrail.audit=TFPG-CT-001,owner=secops", "expires"),
        ("aws_cloudtrail.audit=TFPG-CT-001,owner=secops,expires=2027/01/01", "malformed"),
        ("aws_cloudtrail.audit=TFPG-CT-001,owner=secops,expires=2027-02-30", "invalid calendar"),
        ("aws_cloudtrail.audit=TFPG-UNKNOWN-999,owner=secops,expires=2027-01-01", "unknown rule"),
        ("not-an-assignment", "Invalid --ignore format"),
    ],
)
def test_invalid_cli_ignore_is_rejected(bad_spec: str, match: str) -> None:
    with pytest.raises(IgnoreValidationError, match=match):
        parse_cli_ignore(bad_spec, known_rule_ids={"TFPG-CT-001"}, as_of=FIXED_TODAY)


def test_config_ignore_missing_owner_or_expired_is_rejected(tmp_path: Path) -> None:
    missing_owner = tmp_path / "missing_owner.yaml"
    missing_owner.write_text(
        """
ignores:
  - resource: aws_cloudtrail.audit
    rule: TFPG-CT-001
    expires: "2027-06-01"
""",
        encoding="utf-8",
    )
    with pytest.raises(IgnoreValidationError, match="owner"):
        resolve_configuration(config_path=missing_owner, as_of=FIXED_TODAY)

    expired = tmp_path / "expired.yaml"
    expired.write_text(
        """
ignores:
  - resource: aws_cloudtrail.audit
    rule: TFPG-CT-001
    owner: secops
    expires: "2025-01-01"
""",
        encoding="utf-8",
    )
    with pytest.raises(IgnoreValidationError, match="expired"):
        resolve_configuration(config_path=expired, as_of=FIXED_TODAY)


def test_cli_ignore_preserves_commas_in_terraform_map_key_addresses() -> None:
    entry = parse_cli_ignore(
        'aws_s3_bucket.data["us,east"]=TFPG-S3-001,owner=secops,expires=2027-06-01',
        known_rule_ids={"TFPG-S3-001"},
        as_of=FIXED_TODAY,
    )
    assert entry.resource_address == 'aws_s3_bucket.data["us,east"]'
    assert entry.rule_id == "TFPG-S3-001"
    assert entry.owner == "secops"


def test_invalid_config_raises_config_error(tmp_path: Path) -> None:
    bad_rule = tmp_path / "bad_rule.yaml"
    bad_rule.write_text("rules:\n  TFPG-FAKE-999: high\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Unknown rule ID"):
        resolve_configuration(config_path=bad_rule, as_of=FIXED_TODAY)

    bad_sev = tmp_path / "bad_sev.yaml"
    bad_sev.write_text("rules:\n  TFPG-CT-001: extreme\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid severity"):
        resolve_configuration(config_path=bad_sev, as_of=FIXED_TODAY)
