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
# The tfpg_ebs_003_* and tfpg_ct_003_* fixtures hold resource_changes entries copied unedited
# from a real `tofu show -json` plan (OpenTofu 1.13.11, hashicorp/aws 6.75.0), so unknown
# values appear only in after_unknown rather than as nulls in change.after.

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
    encrypted_root = {"root_block_device": [{"encrypted": True}]}
    plan_dict = _make_plan(
        [
            _create_change(
                "aws_instance.disabled_imds",
                "aws_instance",
                {"metadata_options": [{"http_endpoint": "disabled"}], **encrypted_root},
            ),
            _create_change("aws_instance.missing_opts", "aws_instance", dict(encrypted_root)),
        ]
    )
    report = _evaluate(plan_dict)
    assert [f.resource_address for f in report.findings] == ["aws_instance.missing_opts"]


_IMDSV2 = [{"http_endpoint": "enabled", "http_tokens": "required"}]


def _instance(
    address: str, after: dict[str, Any], after_unknown: dict[str, Any] | None = None
) -> dict[str, Any]:
    change = _create_change(address, "aws_instance", {"metadata_options": _IMDSV2, **after})
    if after_unknown is not None:
        change["change"]["after_unknown"] = after_unknown
    return change


def test_ebs_instance_block_devices_violate_when_encryption_is_false_or_undeclared() -> None:
    # Plan JSON leaves an unset `encrypted` out of `after` and marks it in `after_unknown`.
    report = _evaluate(
        _make_plan(
            [
                _instance(
                    "aws_instance.explicit_false",
                    {
                        "root_block_device": [{"encrypted": False}],
                        "ebs_block_device": [{"device_name": "/dev/sdf", "encrypted": False}],
                    },
                ),
                _instance(
                    "aws_instance.encryption_unset",
                    {"root_block_device": [{"volume_size": 50}]},
                    {"root_block_device": [{"encrypted": True}]},
                ),
                _instance(
                    "aws_instance.null_encryption", {"root_block_device": [{"encrypted": None}]}
                ),
                _instance("aws_instance.no_block_devices", {}, {"root_block_device": True}),
                _instance(
                    "aws_instance.launch_template",
                    {"launch_template": [{"name": "example", "version": "$Default"}]},
                    {"root_block_device": True},
                ),
                _instance(
                    "aws_instance.mixed",
                    {
                        "root_block_device": [{"encrypted": True}],
                        "ebs_block_device": [
                            {"device_name": "/dev/sdf", "encrypted": True},
                            {"device_name": "/dev/sdg", "encrypted": False},
                            {"device_name": "/dev/sdh"},
                        ],
                    },
                    {"ebs_block_device": [{}, {"encrypted": True}, {"encrypted": True}]},
                ),
            ]
        )
    )
    assert [(f.rule_id, f.severity) for f in report.findings] == [("TFPG-EBS-003", "high")] * 6
    by_addr = {f.resource_address: f for f in report.findings}
    assert by_addr["aws_instance.explicit_false"].attribute_path == "root_block_device.encrypted"
    assert (
        "root_block_device.encrypted is False (expected true); "
        "ebs_block_device[0].encrypted is False (expected true)"
    ) in by_addr["aws_instance.explicit_false"].message
    assert "root_block_device.encrypted is None (expected true)" in (
        by_addr["aws_instance.encryption_unset"].message
    )
    assert "root_block_device.encrypted is None (expected true)" in (
        by_addr["aws_instance.null_encryption"].message
    )
    assert "root_block_device is omitted" in by_addr["aws_instance.no_block_devices"].message
    assert "launch_template" in by_addr["aws_instance.launch_template"].message
    # The first offending device is the attribute path; every offending device is named.
    assert by_addr["aws_instance.mixed"].attribute_path == "ebs_block_device[1].encrypted"
    assert (
        "ebs_block_device[1].encrypted is False (expected true); "
        "ebs_block_device[2].encrypted is None (expected true)"
    ) in by_addr["aws_instance.mixed"].message


def test_ebs_instance_block_devices_pass_when_every_ebs_device_declares_encryption() -> None:
    report = _evaluate(
        _make_plan(
            [
                # Instance-store (ephemeral) volumes cannot be encrypted and are not evaluated.
                _instance(
                    "aws_instance.encrypted",
                    {
                        "root_block_device": [{"encrypted": True}],
                        "ebs_block_device": [{"device_name": "/dev/sdf", "encrypted": True}],
                        "ephemeral_block_device": [{"device_name": "/dev/nvme1n1"}],
                    },
                ),
                _instance("aws_instance.root_only", {"root_block_device": [{"encrypted": True}]}),
            ]
        )
    )
    assert report.findings == []


def test_ebs_instance_block_devices_flag_omitted_false_only_reports_explicit_opt_out() -> None:
    plan_dict = _make_plan(
        [
            _instance(
                "aws_instance.explicit_false",
                {"ebs_block_device": [{"device_name": "/dev/sdf", "encrypted": False}]},
            ),
            _instance(
                "aws_instance.encryption_unset", {"root_block_device": [{"volume_size": 50}]}
            ),
            _instance("aws_instance.no_block_devices", {}),
        ]
    )
    report = _evaluate(plan_dict, params_override={"TFPG-EBS-003": {"flag_omitted": False}})
    assert [(f.resource_address, f.attribute_path) for f in report.findings] == [
        ("aws_instance.explicit_false", "ebs_block_device[0].encrypted")
    ]


def _trail(address: str, after: dict[str, Any], after_unknown: dict[str, Any] | None = None):
    change = _create_change(
        address, "aws_cloudtrail", {"enable_log_file_validation": True, **after}
    )
    if after_unknown is not None:
        change["change"]["after_unknown"] = after_unknown
    return change


def test_cloudtrail_kms_encryption_fails_only_when_the_key_is_known_to_be_missing() -> None:
    report = _evaluate(
        _make_plan(
            [
                _trail("aws_cloudtrail.kms_omitted", {"kms_key_id": None}),
                _trail("aws_cloudtrail.kms_empty", {"kms_key_id": ""}),
                # An attribute missing from change.after counts as unknown only when plan JSON
                # also marks it in change.after_unknown.
                _trail("aws_cloudtrail.absent_without_marker", {}),
                _trail(
                    "aws_cloudtrail.kms_literal",
                    {"kms_key_id": "arn:aws:kms:us-east-1:111122223333:key/01234567-89ab-cdef"},
                ),
                # kms_key_id = aws_kms_key.trail.arn while the key is created in this plan.
                _trail("aws_cloudtrail.kms_same_plan", {}, {"kms_key_id": True}),
            ]
        )
    )
    assert [
        (f.rule_id, f.resource_address, f.severity, f.attribute_path) for f in report.findings
    ] == [
        ("TFPG-CT-003", "aws_cloudtrail.absent_without_marker", "medium", "kms_key_id"),
        ("TFPG-CT-003", "aws_cloudtrail.kms_empty", "medium", "kms_key_id"),
        ("TFPG-CT-003", "aws_cloudtrail.kms_omitted", "medium", "kms_key_id"),
    ]
    assert report.findings[0].message == (
        "CloudTrail kms_key_id is None (expected a customer-managed KMS key ARN, ID, or alias)."
    )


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


@pytest.mark.parametrize(
    ("log_types", "missing"),
    [
        (["api", "audit", "authenticator"], []),
        (["api", "audit", "authenticator", "scheduler"], []),
        (["audit", "authenticator"], ["api"]),
        (["api", "authenticator"], ["audit"]),
        (["api", "audit"], ["authenticator"]),
        # An omitted enabled_cluster_log_types is rendered as a known null by plan JSON.
        (None, ["api", "audit", "authenticator"]),
    ],
)
def test_eks_control_plane_logs_require_api_audit_and_authenticator(
    log_types: list[str] | None, missing: list[str]
) -> None:
    report = _evaluate(
        _make_plan(
            [
                _create_change(
                    "aws_eks_cluster.logs",
                    "aws_eks_cluster",
                    {
                        "vpc_config": [{"endpoint_public_access": False}],
                        "enabled_cluster_log_types": log_types,
                    },
                )
            ]
        )
    )
    if not missing:
        assert report.findings == []
        return
    assert [(f.rule_id, f.attribute_path) for f in report.findings] == [
        ("TFPG-EKS-002", "enabled_cluster_log_types")
    ]
    assert report.findings[0].message.endswith(f"log type(s): {', '.join(missing)}.")
