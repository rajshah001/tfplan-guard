"""Tests for create, update, replace, delete, no-op, and data source evaluation semantics."""

from __future__ import annotations

from typing import Any

from tfplan_guard.config import load_bundled_rules
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.plan import parse_plan_dict


def _eval(changes: list[dict[str, Any]], **extra: Any):
    plan = parse_plan_dict({"format_version": "1.2", "resource_changes": changes, **extra})
    return evaluate_plan(plan, load_bundled_rules())


def test_delete_action_is_ignored_even_when_resource_was_non_compliant() -> None:
    report = _eval(
        [
            {
                "address": "aws_ebs_volume.old_unencrypted",
                "mode": "managed",
                "type": "aws_ebs_volume",
                "name": "old_unencrypted",
                "change": {
                    "actions": ["delete"],
                    "before": {"encrypted": False},
                    "after": None,
                },
            }
        ]
    )
    assert report.findings == []
    assert report.resources_evaluated == 0
    assert report.passed


def test_noop_read_and_data_sources_are_ignored() -> None:
    report = _eval(
        [
            {
                "address": "aws_ebs_volume.unchanged",
                "mode": "managed",
                "type": "aws_ebs_volume",
                "name": "unchanged",
                "change": {
                    "actions": ["no-op"],
                    "before": {"encrypted": False},
                    "after": {"encrypted": False},
                },
            },
            {
                "address": "data.aws_iam_policy.existing",
                "mode": "data",
                "type": "aws_iam_policy",
                "name": "existing",
                "change": {
                    "actions": ["read"],
                    "before": None,
                    "after": {
                        "policy": '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
                    },
                },
            },
        ]
    )
    assert report.findings == []
    assert report.resources_evaluated == 0


def test_update_that_remediates_violation_does_not_fire() -> None:
    report = _eval(
        [
            {
                "address": "aws_cloudtrail.main",
                "mode": "managed",
                "type": "aws_cloudtrail",
                "name": "main",
                "change": {
                    "actions": ["update"],
                    "before": {"enable_log_file_validation": False},
                    "after": {"enable_log_file_validation": True},
                },
            }
        ]
    )
    assert report.findings == []
    assert report.resources_evaluated == 1
    assert report.passed


def test_update_that_remains_compliant_does_not_fire() -> None:
    report = _eval(
        [
            {
                "address": "aws_db_instance.prod",
                "mode": "managed",
                "type": "aws_db_instance",
                "name": "prod",
                "change": {
                    "actions": ["update"],
                    "before": {"storage_encrypted": True, "tags": {"env": "prod"}},
                    "after": {"storage_encrypted": True, "tags": {"env": "prod", "team": "core"}},
                },
            }
        ]
    )
    assert report.findings == []
    assert report.resources_evaluated == 1


def test_update_that_removes_protection_fires_as_regression() -> None:
    report = _eval(
        [
            {
                "address": "aws_cloudtrail.main",
                "mode": "managed",
                "type": "aws_cloudtrail",
                "name": "main",
                "change": {
                    "actions": ["update"],
                    "before": {"enable_log_file_validation": True},
                    "after": {"enable_log_file_validation": False},
                },
            }
        ]
    )
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.rule_id == "TFPG-CT-001"
    assert finding.change_status == "regression"
    assert finding.actions == ("update",)


def test_update_that_leaves_resource_non_compliant_fires_as_persisting() -> None:
    report = _eval(
        [
            {
                "address": "aws_ebs_volume.legacy",
                "mode": "managed",
                "type": "aws_ebs_volume",
                "name": "legacy",
                "change": {
                    "actions": ["update"],
                    "before": {"encrypted": False, "size": 50},
                    "after": {"encrypted": False, "size": 100},
                },
            }
        ]
    )
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.rule_id == "TFPG-EBS-001"
    assert finding.change_status == "persisting"


def test_s3_versioning_update_regression_persisting_and_remediation() -> None:
    def _bucket(name: str, before: bool, after: bool) -> dict[str, Any]:
        return {
            "address": f"aws_s3_bucket.{name}",
            "mode": "managed",
            "type": "aws_s3_bucket",
            "name": name,
            "change": {
                "actions": ["update"],
                "before": {"versioning": [{"enabled": before}]},
                "after": {"versioning": [{"enabled": after}]},
            },
        }

    report = _eval(
        [
            _bucket("disabled", True, False),
            _bucket("untouched", False, False),
            _bucket("fixed", False, True),
        ]
    )
    statuses = {
        f.resource_address: f.change_status for f in report.findings if f.rule_id == "TFPG-S3-005"
    }
    assert statuses == {
        "aws_s3_bucket.disabled": "regression",
        "aws_s3_bucket.untouched": "persisting",
    }


def _versioning_change(
    name: str, actions: list[str], before: dict[str, Any] | None, after: dict[str, Any] | None
) -> dict[str, Any]:
    return {
        "address": f"aws_s3_bucket_versioning.{name}",
        "mode": "managed",
        "type": "aws_s3_bucket_versioning",
        "name": name,
        "change": {"actions": actions, "before": before, "after": after},
    }


def _versioning_values(status: str) -> dict[str, Any]:
    return {"bucket": "example-app", "versioning_configuration": [{"status": status}]}


def test_s3_versioning_dedicated_resource_update_regression_and_remediation() -> None:
    report = _eval(
        [
            _versioning_change(
                "disabled",
                ["update"],
                _versioning_values("Enabled"),
                _versioning_values("Suspended"),
            ),
            _versioning_change(
                "fixed", ["update"], _versioning_values("Suspended"), _versioning_values("Enabled")
            ),
        ]
    )
    assert [(f.rule_id, f.resource_address, f.change_status) for f in report.findings] == [
        ("TFPG-S3-005", "aws_s3_bucket_versioning.disabled", "regression")
    ]


def _in_place_bucket_update() -> dict[str, Any]:
    return {
        "address": "aws_s3_bucket.app",
        "mode": "managed",
        "type": "aws_s3_bucket",
        "name": "app",
        "change": {
            "actions": ["update"],
            "before": {"bucket": "example-app", "tags": {"v": "1"}, "versioning": []},
            "after": {"bucket": "example-app", "tags": {"v": "2"}, "versioning": []},
        },
    }


def test_s3_versioning_enabled_companion_created_beside_in_place_bucket_update_passes() -> None:
    report = _eval(
        [
            _in_place_bucket_update(),
            {
                "address": "aws_s3_bucket_versioning.app",
                "mode": "managed",
                "type": "aws_s3_bucket_versioning",
                "name": "app",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {"mfa": None, "versioning_configuration": [{"status": "Enabled"}]},
                    "after_unknown": {
                        "bucket": True,
                        "id": True,
                        "versioning_configuration": [{"mfa_delete": True}],
                    },
                },
            },
        ],
        configuration={
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket_versioning.app",
                        "expressions": {
                            "bucket": {"references": ["aws_s3_bucket.app.id", "aws_s3_bucket.app"]}
                        },
                    }
                ]
            }
        },
    )
    assert [f for f in report.findings if f.rule_id == "TFPG-S3-005"] == []


def test_s3_versioning_bucket_reports_when_its_companion_is_untouched_or_deleted() -> None:
    untouched = _eval(
        [_in_place_bucket_update()],
        planned_values={
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket_versioning.app",
                        "mode": "managed",
                        "type": "aws_s3_bucket_versioning",
                        "name": "app",
                        "values": _versioning_values("Suspended"),
                    }
                ]
            }
        },
    )
    deleted = _eval(
        [
            _in_place_bucket_update(),
            _versioning_change("app", ["delete"], _versioning_values("Enabled"), None),
        ]
    )

    def _bucket_findings(report) -> list[tuple[str, str, str]]:
        return [
            (f.resource_address, f.attribute_path, f.change_status)
            for f in report.findings
            if f.rule_id == "TFPG-S3-005"
        ]

    assert _bucket_findings(untouched) == [
        ("aws_s3_bucket.app", "versioning.enabled", "persisting")
    ]
    assert _bucket_findings(deleted) == [("aws_s3_bucket.app", "versioning.enabled", "regression")]


def test_replace_actions_evaluate_before_vs_after() -> None:
    report = _eval(
        [
            {
                "address": "aws_rds_cluster.fixed",
                "mode": "managed",
                "type": "aws_rds_cluster",
                "name": "fixed",
                "change": {
                    "actions": ["delete", "create"],
                    "before": {"storage_encrypted": False},
                    "after": {"storage_encrypted": True},
                },
            },
            {
                "address": "aws_rds_cluster.regressed",
                "mode": "managed",
                "type": "aws_rds_cluster",
                "name": "regressed",
                "change": {
                    "actions": ["create", "delete"],
                    "before": {"storage_encrypted": True},
                    "after": {"storage_encrypted": False},
                },
            },
        ]
    )
    assert len(report.findings) == 1
    assert report.findings[0].resource_address == "aws_rds_cluster.regressed"
    assert report.findings[0].change_status == "regression"


def test_cross_resource_update_removing_s3_pab_fires_as_regression() -> None:
    report = _eval(
        [
            {
                "address": "aws_s3_bucket.app",
                "mode": "managed",
                "type": "aws_s3_bucket",
                "name": "app",
                "change": {
                    "actions": ["update"],
                    "before": {
                        "bucket": "example-app",
                        "versioning": [{"enabled": True}],
                        "tags": {"v": "1"},
                        "server_side_encryption_configuration": [
                            {
                                "rule": [
                                    {
                                        "apply_server_side_encryption_by_default": [
                                            {"sse_algorithm": "AES256"}
                                        ]
                                    }
                                ]
                            }
                        ],
                    },
                    "after": {
                        "bucket": "example-app",
                        "versioning": [{"enabled": True}],
                        "tags": {"v": "2"},
                        "server_side_encryption_configuration": [
                            {
                                "rule": [
                                    {
                                        "apply_server_side_encryption_by_default": [
                                            {"sse_algorithm": "AES256"}
                                        ]
                                    }
                                ]
                            }
                        ],
                    },
                },
            },
            {
                "address": "aws_s3_bucket_public_access_block.app",
                "mode": "managed",
                "type": "aws_s3_bucket_public_access_block",
                "name": "app",
                "change": {
                    "actions": ["delete"],
                    "before": {
                        "bucket": "example-app",
                        "block_public_acls": True,
                        "block_public_policy": True,
                        "ignore_public_acls": True,
                        "restrict_public_buckets": True,
                    },
                    "after": None,
                },
            },
        ]
    )
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "TFPG-S3-001"
    assert report.findings[0].resource_address == "aws_s3_bucket.app"
    assert report.findings[0].change_status == "regression"
