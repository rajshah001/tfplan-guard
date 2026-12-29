"""Tests for create, update, replace, delete, no-op, and data source evaluation semantics."""

from __future__ import annotations

from typing import Any

from tfplan_guard.config import load_bundled_rules
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.plan import parse_plan_dict


def _eval(changes: list[dict[str, Any]]):
    plan = parse_plan_dict({"format_version": "1.2", "resource_changes": changes})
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


def test_sns_topic_delete_noop_and_read_are_ignored_when_unencrypted() -> None:
    report = _eval(
        [
            {
                "address": "aws_sns_topic.retired",
                "mode": "managed",
                "type": "aws_sns_topic",
                "name": "retired",
                "change": {
                    "actions": ["delete"],
                    "before": {"name": "example-retired", "kms_master_key_id": ""},
                    "after": None,
                },
            },
            {
                "address": "aws_sns_topic.untouched",
                "mode": "managed",
                "type": "aws_sns_topic",
                "name": "untouched",
                "change": {
                    "actions": ["no-op"],
                    "before": {"name": "example-untouched", "kms_master_key_id": ""},
                    "after": {"name": "example-untouched", "kms_master_key_id": ""},
                },
            },
            {
                "address": "data.aws_sns_topic.existing",
                "mode": "data",
                "type": "aws_sns_topic",
                "name": "existing",
                "change": {
                    "actions": ["read"],
                    "before": None,
                    "after": {"name": "example-existing", "kms_master_key_id": ""},
                },
            },
        ]
    )
    assert report.findings == []
    assert report.resources_evaluated == 0
    assert report.passed


def test_sns_topic_update_and_replace_classify_persisting_regression_and_remediation() -> None:
    report = _eval(
        [
            {
                # Tags-only update leaves the legacy topic unencrypted
                "address": "aws_sns_topic.legacy",
                "mode": "managed",
                "type": "aws_sns_topic",
                "name": "legacy",
                "change": {
                    "actions": ["update"],
                    "before": {"name": "example-legacy", "kms_master_key_id": "", "tags": None},
                    "after": {
                        "name": "example-legacy",
                        "kms_master_key_id": "",
                        "tags": {"env": "dev"},
                    },
                },
            },
            {
                # Dropping the key removes protection
                "address": "aws_sns_topic.downgraded",
                "mode": "managed",
                "type": "aws_sns_topic",
                "name": "downgraded",
                "change": {
                    "actions": ["update"],
                    "before": {"name": "example-downgraded", "kms_master_key_id": "alias/aws/sns"},
                    "after": {"name": "example-downgraded", "kms_master_key_id": ""},
                },
            },
            {
                # Replaced without a key
                "address": "aws_sns_topic.replaced",
                "mode": "managed",
                "type": "aws_sns_topic",
                "name": "replaced",
                "change": {
                    "actions": ["delete", "create"],
                    "before": {"name": "example-replaced", "kms_master_key_id": ""},
                    "after": {"name": "example-replaced-v2", "kms_master_key_id": None},
                },
            },
            {
                # Adding the key remediates an unencrypted topic
                "address": "aws_sns_topic.remediated",
                "mode": "managed",
                "type": "aws_sns_topic",
                "name": "remediated",
                "change": {
                    "actions": ["update"],
                    "before": {"name": "example-remediated", "kms_master_key_id": ""},
                    "after": {"name": "example-remediated", "kms_master_key_id": "alias/aws/sns"},
                },
            },
        ]
    )
    by_addr = {f.resource_address: f for f in report.findings}
    assert set(by_addr) == {
        "aws_sns_topic.legacy",
        "aws_sns_topic.downgraded",
        "aws_sns_topic.replaced",
    }
    assert by_addr["aws_sns_topic.legacy"].change_status == "persisting"
    assert by_addr["aws_sns_topic.downgraded"].change_status == "regression"
    assert by_addr["aws_sns_topic.replaced"].change_status == "persisting"
    assert all(f.rule_id == "TFPG-SNS-001" for f in report.findings)
