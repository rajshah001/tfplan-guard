"""Rule tests covering every bundled rule's violating and compliant fixtures plus edge cases."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tfplan_guard.config import load_bundled_rules
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.plan import load_plan_text, parse_plan_dict

FIXTURES_DIR = Path(__file__).parent / "fixtures"
RULE_FIXTURES_DIR = FIXTURES_DIR / "rules"

ALL_RULE_IDS = [r.id for r in load_bundled_rules()]


def _make_plan(resource_changes: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    return {"format_version": "1.2", "resource_changes": resource_changes, **extra}


def _create_change(address: str, res_type: str, after: dict[str, Any]) -> dict[str, Any]:
    return {
        "address": address,
        "mode": "managed",
        "type": res_type,
        "name": address.split(".")[-1],
        "change": {"actions": ["create"], "before": None, "after": after},
    }


def _evaluate(plan_dict: dict[str, Any], *, params_override: dict[str, Any] | None = None):
    rules = load_bundled_rules()
    if params_override:
        rules = [
            r.with_overrides(params=params_override[r.id]) if r.id in params_override else r
            for r in rules
        ]
    plan = parse_plan_dict(plan_dict)
    return evaluate_plan(plan, rules)


@pytest.mark.parametrize("rule_id", ALL_RULE_IDS)
def test_rule_violating_fixture_fires_expected_rule(rule_id: str) -> None:
    slug = rule_id.lower().replace("-", "_")
    fixture_path = RULE_FIXTURES_DIR / f"{slug}_violating.json"
    assert fixture_path.exists(), f"Missing fixture: {fixture_path}"

    plan = load_plan_text(fixture_path.read_text(encoding="utf-8"), source=str(fixture_path))
    report = evaluate_plan(plan, load_bundled_rules())

    fired_ids = {f.rule_id for f in report.findings}
    assert fired_ids == {rule_id}, f"Expected only {rule_id}, got {fired_ids}"
    assert not report.passed
    for finding in report.findings:
        assert finding.attribute_path
        assert finding.remediation
        assert finding.resource_address


@pytest.mark.parametrize("rule_id", ALL_RULE_IDS)
def test_rule_compliant_fixture_is_clean(rule_id: str) -> None:
    slug = rule_id.lower().replace("-", "_")
    fixture_path = RULE_FIXTURES_DIR / f"{slug}_compliant.json"
    assert fixture_path.exists(), f"Missing fixture: {fixture_path}"

    plan = load_plan_text(fixture_path.read_text(encoding="utf-8"), source=str(fixture_path))
    report = evaluate_plan(plan, load_bundled_rules())

    assert report.findings == [], f"Unexpected findings for {rule_id}: {report.findings}"
    assert report.passed


def test_combined_violating_fixture_covers_every_rule() -> None:
    plan = load_plan_text(
        (FIXTURES_DIR / "violating.json").read_text(encoding="utf-8"),
        source="tests/fixtures/violating.json",
    )
    report = evaluate_plan(plan, load_bundled_rules())
    fired_ids = {f.rule_id for f in report.findings}
    assert fired_ids == set(ALL_RULE_IDS)
    assert not report.passed


def test_combined_compliant_fixture_has_zero_violations() -> None:
    plan = load_plan_text(
        (FIXTURES_DIR / "compliant.json").read_text(encoding="utf-8"),
        source="tests/fixtures/compliant.json",
    )
    report = evaluate_plan(plan, load_bundled_rules())
    assert report.findings == []
    assert report.passed


def test_s3_pab_linked_via_configuration_references_when_after_bucket_unknown() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_s3_bucket.logs",
                "aws_s3_bucket",
                {
                    "bucket": "example-ref-logs",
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
            ),
            _create_change(
                "aws_s3_bucket_public_access_block.logs",
                "aws_s3_bucket_public_access_block",
                {
                    "bucket": None,
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": True,
                },
            ),
        ],
        configuration={
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket_public_access_block.logs",
                        "expressions": {
                            "bucket": {
                                "references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]
                            }
                        },
                    }
                ]
            }
        },
    )
    report = _evaluate(plan_dict)
    assert report.findings == []


def test_s3_pab_partial_flags_reports_exact_failing_attribute() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_s3_bucket_public_access_block.partial",
                "aws_s3_bucket_public_access_block",
                {
                    "bucket": "example-partial",
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": False,
                },
            )
        ]
    )
    report = _evaluate(plan_dict)
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "TFPG-S3-001"
    assert report.findings[0].attribute_path == "restrict_public_buckets"


def test_s3_acl_all_users_grant_uri_triggers_rule() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_s3_bucket_acl.grant_public",
                "aws_s3_bucket_acl",
                {
                    "bucket": "example-grants",
                    "access_control_policy": [
                        {
                            "grant": [
                                {
                                    "grantee": [
                                        {
                                            "type": "Group",
                                            "uri": "http://acs.amazonaws.com/groups/global/AllUsers",
                                        }
                                    ],
                                    "permission": "READ",
                                }
                            ]
                        }
                    ],
                },
            )
        ]
    )
    report = _evaluate(plan_dict)
    assert [f.rule_id for f in report.findings] == ["TFPG-S3-002"]
    assert report.findings[0].attribute_path == "access_control_policy.grant"


def test_s3_policy_scoped_by_org_id_is_compliant() -> None:
    policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::example-org/*",
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example123"}},
                }
            ],
        }
    )
    report = _evaluate(
        _make_plan(
            [_create_change("aws_s3_bucket_policy.org", "aws_s3_bucket_policy", {"policy": policy})]
        )
    )
    assert report.findings == []


def test_security_group_variants_and_port_allowlist_edge_cases() -> None:
    # Port range 80-443 includes non-allowlisted ports 81..442 -> must violate
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_security_group.range_bad",
                "aws_security_group",
                {
                    "ingress": [
                        {
                            "from_port": 80,
                            "to_port": 443,
                            "protocol": "tcp",
                            "cidr_blocks": ["0.0.0.0/0"],
                        }
                    ]
                },
            ),
            _create_change(
                "aws_security_group_rule.egress_ok",
                "aws_security_group_rule",
                {
                    "type": "egress",
                    "from_port": 0,
                    "to_port": 0,
                    "protocol": "-1",
                    "cidr_blocks": ["0.0.0.0/0"],
                },
            ),
            _create_change(
                "aws_security_group_rule.ingress_pg",
                "aws_security_group_rule",
                {
                    "type": "ingress",
                    "from_port": 5432,
                    "to_port": 5432,
                    "protocol": "tcp",
                    "ipv6_cidr_blocks": ["::/0"],
                },
            ),
            _create_change(
                "aws_vpc_security_group_ingress_rule.all_proto",
                "aws_vpc_security_group_ingress_rule",
                {
                    "ip_protocol": "-1",
                    "cidr_ipv4": "0.0.0.0/0",
                },
            ),
        ]
    )
    report = _evaluate(plan_dict)
    by_addr = {f.resource_address: f for f in report.findings}
    assert set(by_addr) == {
        "aws_security_group.range_bad",
        "aws_security_group_rule.ingress_pg",
        "aws_vpc_security_group_ingress_rule.all_proto",
    }
    assert by_addr["aws_security_group_rule.ingress_pg"].attribute_path == "ipv6_cidr_blocks"
    assert by_addr["aws_vpc_security_group_ingress_rule.all_proto"].attribute_path == "cidr_ipv4"


def test_security_group_custom_allowed_ports_blocks_port_80() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_security_group.http",
                "aws_security_group",
                {
                    "ingress": [
                        {
                            "from_port": 80,
                            "to_port": 80,
                            "protocol": "tcp",
                            "cidr_blocks": ["0.0.0.0/0"],
                        }
                    ]
                },
            )
        ]
    )
    assert _evaluate(plan_dict).findings == []
    restricted = _evaluate(plan_dict, params_override={"TFPG-NET-001": {"allowed_ports": [443]}})
    assert [f.rule_id for f in restricted.findings] == ["TFPG-NET-001"]


def test_ec2_imds_disabled_is_compliant_and_missing_block_violates() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_instance.disabled_imds",
                "aws_instance",
                {"metadata_options": [{"http_endpoint": "disabled"}]},
            ),
            _create_change("aws_instance.missing_opts", "aws_instance", {}),
        ]
    )
    report = _evaluate(plan_dict)
    assert [f.resource_address for f in report.findings] == ["aws_instance.missing_opts"]


def test_efs_mount_target_unknown_filesystem_or_config_ref() -> None:
    # Mount target referencing unknown FS ID not present in plan -> fails
    unknown_mt = _make_plan(
        [
            _create_change(
                "aws_efs_mount_target.orphan",
                "aws_efs_mount_target",
                {"file_system_id": "fs-unknown", "subnet_id": "subnet-1"},
            )
        ]
    )
    report = _evaluate(unknown_mt)
    assert [f.rule_id for f in report.findings] == ["TFPG-EFS-001"]
    assert report.findings[0].attribute_path == "file_system_id"

    # Mount target linked to encrypted FS via configuration references (unknown ID at plan time)
    ref_ok = _make_plan(
        [
            _create_change("aws_efs_file_system.enc", "aws_efs_file_system", {"encrypted": True}),
            _create_change(
                "aws_efs_mount_target.enc_a",
                "aws_efs_mount_target",
                {"file_system_id": None, "subnet_id": "subnet-1"},
            ),
        ],
        configuration={
            "root_module": {
                "resources": [
                    {
                        "address": "aws_efs_mount_target.enc_a",
                        "expressions": {
                            "file_system_id": {
                                "references": [
                                    "aws_efs_file_system.enc.id",
                                    "aws_efs_file_system.enc",
                                ]
                            }
                        },
                    }
                ]
            }
        },
    )
    assert _evaluate(ref_ok).findings == []


def test_iam_policy_variants_inline_role_policy_and_deny_statement() -> None:
    wildcard_role_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["*:*"], "Resource": ["*"]}],
        }
    )
    deny_wildcard = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
        }
    )
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_iam_role_policy.admin_inline",
                "aws_iam_role_policy",
                {"policy": wildcard_role_policy},
            ),
            _create_change("aws_iam_policy.deny_all", "aws_iam_policy", {"policy": deny_wildcard}),
        ]
    )
    report = _evaluate(plan_dict)
    assert [f.resource_address for f in report.findings] == ["aws_iam_role_policy.admin_inline"]


def test_github_actions_oidc_trust_scope_edge_cases() -> None:
    github = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
    eks = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
    sub_key = "token.actions.githubusercontent.com:sub"
    aud_key = "token.actions.githubusercontent.com:aud"

    def stmt(principal: Any, **extra: Any) -> dict[str, Any]:
        return {
            "Effect": "Allow",
            "Principal": principal,
            "Action": "sts:AssumeRoleWithWebIdentity",
            **extra,
        }

    def role(address: str, statement: dict[str, Any] | list[dict[str, Any]]) -> dict[str, Any]:
        policy = {"Version": "2012-10-17", "Statement": statement}
        return _create_change(
            address,
            "aws_iam_role",
            {"name": address.split(".")[-1], "assume_role_policy": json.dumps(policy)},
        )

    plan_dict = _make_plan(
        [
            # Compliant: exact subject pins one repository/ref
            role(
                "aws_iam_role.pinned_repo",
                stmt(
                    {"Federated": github},
                    Condition={
                        "StringEquals": {
                            sub_key: "repo:org/repo:ref:refs/heads/main",
                            aud_key: "sts.amazonaws.com",
                        }
                    },
                ),
            ),
            # Compliant: bare-host principal with a list of exact subjects
            role(
                "aws_iam_role.pinned_list",
                stmt(
                    {"Federated": "token.actions.githubusercontent.com"},
                    Condition={
                        "StringEquals": {
                            sub_key: [
                                "repo:org/repo:environment:prod",
                                "repo:org/other:ref:refs/tags/v1",
                            ]
                        }
                    },
                ),
            ),
            # Violating: no Condition at all
            role("aws_iam_role.no_condition", stmt({"Federated": github})),
            # Violating: Condition scoped only by audience
            role(
                "aws_iam_role.aud_only",
                stmt(
                    {"Federated": github},
                    Condition={"StringEquals": {aud_key: "sts.amazonaws.com"}},
                ),
            ),
            # Violating: wildcard subject
            role(
                "aws_iam_role.org_wildcard",
                stmt({"Federated": github}, Condition={"StringLike": {sub_key: "repo:org/*"}}),
            ),
            # Violating: wildcard among exact subjects
            role(
                "aws_iam_role.mixed_wildcard",
                stmt(
                    {"Federated": github},
                    Condition={
                        "StringLike": {sub_key: ["repo:org/repo:ref:refs/heads/main", "repo:org/*"]}
                    },
                ),
            ),
            # Violating: GitHub is one of several trusted providers
            role("aws_iam_role.mixed_providers", stmt({"Federated": [github, eks]})),
            # Violating: every statement is checked, not just the first
            role(
                "aws_iam_role.second_statement_unscoped",
                [
                    stmt(
                        {"Federated": github},
                        Condition={"StringEquals": {sub_key: "repo:org/repo:ref:refs/heads/main"}},
                    ),
                    stmt({"Federated": github}),
                ],
            ),
            # Compliant: Deny statements are never flagged
            role(
                "aws_iam_role.deny_unscoped",
                {
                    "Effect": "Deny",
                    "Principal": {"Federated": github},
                    "Action": "sts:AssumeRoleWithWebIdentity",
                },
            ),
            # Compliant: other identity providers are out of scope
            role("aws_iam_role.eks_oidc", stmt({"Federated": eks})),
            role("aws_iam_role.google_oidc", stmt({"Federated": "accounts.google.com"})),
            # Compliant: missing, null, and unknown policies cannot be evaluated
            _create_change("aws_iam_role.no_policy", "aws_iam_role", {"name": "no_policy"}),
            _create_change(
                "aws_iam_role.null_policy",
                "aws_iam_role",
                {"name": "null_policy", "assume_role_policy": None},
            ),
            {
                "address": "aws_iam_role.unknown_policy",
                "mode": "managed",
                "type": "aws_iam_role",
                "name": "unknown_policy",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {"name": "unknown_policy", "assume_role_policy": None},
                    "after_unknown": {"assume_role_policy": True},
                },
            },
        ]
    )
    report = _evaluate(plan_dict)
    assert [(f.rule_id, f.resource_address, f.attribute_path) for f in report.findings] == [
        ("TFPG-IAM-003", "aws_iam_role.aud_only", "assume_role_policy"),
        ("TFPG-IAM-003", "aws_iam_role.mixed_providers", "assume_role_policy"),
        ("TFPG-IAM-003", "aws_iam_role.mixed_wildcard", "assume_role_policy"),
        ("TFPG-IAM-003", "aws_iam_role.no_condition", "assume_role_policy"),
        ("TFPG-IAM-003", "aws_iam_role.org_wildcard", "assume_role_policy"),
        ("TFPG-IAM-003", "aws_iam_role.second_statement_unscoped", "assume_role_policy"),
    ]
    assert {f.severity for f in report.findings} == {"high"}
    messages = {f.resource_address: f.message for f in report.findings}
    assert "without a" in messages["aws_iam_role.no_condition"]
    assert "wildcard" in messages["aws_iam_role.org_wildcard"]


def test_eks_missing_vpc_config_and_partial_logs() -> None:
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_eks_cluster.defaults",
                "aws_eks_cluster",
                {"name": "defaults-cluster", "enabled_cluster_log_types": ["authenticator"]},
            )
        ]
    )
    report = _evaluate(plan_dict)
    assert {f.rule_id for f in report.findings} == {"TFPG-EKS-001", "TFPG-EKS-002"}
