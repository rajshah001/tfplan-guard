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


def test_apigw_tls_policy_update_regression_persisting_and_remediation() -> None:
    report = _eval(
        [
            {
                "address": "aws_api_gateway_domain_name.regressed",
                "mode": "managed",
                "type": "aws_api_gateway_domain_name",
                "name": "regressed",
                "change": {
                    "actions": ["update"],
                    "before": {"security_policy": "TLS_1_2"},
                    "after": {"security_policy": "TLS_1_0"},
                },
            },
            {
                "address": "aws_api_gateway_domain_name.fixed",
                "mode": "managed",
                "type": "aws_api_gateway_domain_name",
                "name": "fixed",
                "change": {
                    "actions": ["update"],
                    "before": {"security_policy": "TLS_1_0"},
                    "after": {"security_policy": "TLS_1_2"},
                },
            },
            {
                "address": "aws_apigatewayv2_domain_name.persisting",
                "mode": "managed",
                "type": "aws_apigatewayv2_domain_name",
                "name": "persisting",
                "change": {
                    "actions": ["update"],
                    "before": {
                        "domain_name_configuration": [{"security_policy": "TLS_1_0"}],
                        "tags": {"Environment": "dev"},
                    },
                    "after": {
                        "domain_name_configuration": [{"security_policy": "TLS_1_0"}],
                        "tags": {"Environment": "prod"},
                    },
                },
            },
            {
                "address": "aws_apigatewayv2_domain_name.fixed",
                "mode": "managed",
                "type": "aws_apigatewayv2_domain_name",
                "name": "fixed",
                "change": {
                    "actions": ["update"],
                    "before": {"domain_name_configuration": [{"security_policy": "TLS_1_0"}]},
                    "after": {"domain_name_configuration": [{"security_policy": "TLS_1_2"}]},
                },
            },
        ]
    )
    assert report.resources_evaluated == 4
    assert {f.rule_id for f in report.findings} == {"TFPG-APIGW-002"}
    assert {f.resource_address: (f.change_status, f.attribute_path) for f in report.findings} == {
        "aws_api_gateway_domain_name.regressed": ("regression", "security_policy"),
        "aws_apigatewayv2_domain_name.persisting": (
            "persisting",
            "domain_name_configuration[0].security_policy",
        ),
    }
