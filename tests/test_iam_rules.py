"""TFPG-IAM-001 and TFPG-IAM-002: admin wildcards, trust-policy principals, unreadable documents."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from tfplan_guard.cli import main
from tfplan_guard.config import load_bundled_rules
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.models import EvaluationReport
from tfplan_guard.plan import load_plan_text, parse_plan_dict

RULE_FIXTURES_DIR = Path(__file__).parent / "fixtures" / "rules"
POLICY_LOCATIONS = [
    ("aws_iam_policy", "policy"),
    ("aws_iam_role_policy", "policy"),
    ("aws_iam_user_policy", "policy"),
    ("aws_iam_group_policy", "policy"),
    ("aws_iam_role", "assume_role_policy"),
]
_ORG_CONDITION = {"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}}


def _policy(statement: Any) -> str:
    """Serialize a policy document; `statement` is one statement object or a list of them."""
    return json.dumps({"Version": "2012-10-17", "Statement": statement})


def _change(
    address: str,
    resource_type: str,
    after: dict[str, Any],
    *,
    before: dict[str, Any] | None = None,
    actions: tuple[str, ...] = ("create",),
) -> dict[str, Any]:
    return {
        "address": address,
        "mode": "managed",
        "type": resource_type,
        "name": address.split(".")[-1],
        "change": {"actions": list(actions), "before": before, "after": after},
    }


def _evaluate(*changes: dict[str, Any]) -> EvaluationReport:
    plan = parse_plan_dict({"format_version": "1.2", "resource_changes": list(changes)})
    return evaluate_plan(plan, load_bundled_rules())


def _evaluate_fixture(name: str) -> EvaluationReport:
    path = RULE_FIXTURES_DIR / name
    plan = load_plan_text(path.read_text(encoding="utf-8"), source=str(path))
    return evaluate_plan(plan, load_bundled_rules())


def _hits(report: EvaluationReport) -> list[tuple[str, str, str]]:
    return [(f.rule_id, f.resource_address, f.attribute_path) for f in report.findings]


def _role(statement: Any) -> dict[str, Any]:
    return {"assume_role_policy": _policy(statement)}


def test_iam_001_covers_every_policy_bearing_resource_type() -> None:
    rules = {r.id: r for r in load_bundled_rules()}
    assert rules["TFPG-IAM-001"].resource_types == tuple(t for t, _ in POLICY_LOCATIONS)
    assert rules["TFPG-IAM-002"].resource_types == ("aws_iam_role",)


# (a) Effect "Allow" with Action "*" and Resource "*" -> FAIL


@pytest.mark.parametrize("resource_type,attribute", POLICY_LOCATIONS)
@pytest.mark.parametrize(
    "action,resource",
    [
        ("*", "*"),
        (["*:*"], ["*"]),
        ("*", ["arn:aws:s3:::example-bucket/*", "*"]),
        (["s3:GetObject", "*"], "*"),
    ],
    ids=["strings", "lists", "wildcard-in-resource-list", "wildcard-in-action-list"],
)
def test_admin_wildcard_fails_in_every_policy_location(
    resource_type: str, attribute: str, action: Any, resource: Any
) -> None:
    address = f"{resource_type}.admin"
    document = _policy({"Effect": "Allow", "Action": action, "Resource": resource})
    report = _evaluate(_change(address, resource_type, {attribute: document}))
    assert _hits(report) == [("TFPG-IAM-001", address, attribute)]


@pytest.mark.parametrize("shape", ["single-object", "list"])
def test_admin_wildcard_is_found_whatever_the_statement_shape(shape: str) -> None:
    offender = {"Effect": "Allow", "Action": "*", "Resource": "*"}
    scoped = {
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::example-bucket/*",
    }
    document = _policy(offender if shape == "single-object" else [scoped, offender, scoped])
    report = _evaluate(_change("aws_iam_policy.admin", "aws_iam_policy", {"policy": document}))
    assert _hits(report) == [("TFPG-IAM-001", "aws_iam_policy.admin", "policy")]


def test_admin_wildcard_fixture_fails_iam_001_in_every_policy_location() -> None:
    assert _hits(_evaluate_fixture("tfpg_iam_001_violating.json")) == [
        ("TFPG-IAM-001", "aws_iam_group_policy.admin_group", "policy"),
        ("TFPG-IAM-001", "aws_iam_policy.wildcard_admin", "policy"),
        ("TFPG-IAM-001", "aws_iam_role.admin_trust", "assume_role_policy"),
        ("TFPG-IAM-001", "aws_iam_role_policy.admin_inline", "policy"),
        ("TFPG-IAM-001", "aws_iam_user_policy.admin_user", "policy"),
    ]


# (c) Scoped actions/resources or Effect "Deny" -> PASS


@pytest.mark.parametrize(
    "statement",
    [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example-bucket/*"},
        {"Effect": "Allow", "Action": ["s3:ListAllMyBuckets"], "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::example-bucket/*"},
        {"Effect": "Deny", "Action": "*", "Resource": "*"},
        {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::*"},
        {"Action": "*", "Resource": "*"},
    ],
    ids=[
        "scoped",
        "scoped-action-on-all-resources",
        "service-wildcard-on-scoped-resource",
        "deny",
        "partial-resource-wildcard",
        "missing-effect",
    ],
)
def test_scoped_or_non_allow_statements_pass(statement: dict[str, Any]) -> None:
    document = _policy(statement)
    changes = [_change(f"{t}.safe", t, {attr: document}) for t, attr in POLICY_LOCATIONS]
    assert _evaluate(*changes).findings == []


def test_scoped_fixture_is_clean() -> None:
    assert _evaluate_fixture("tfpg_iam_001_compliant.json").findings == []


# (b) Principal "*" without a Condition that restricts the caller -> FAIL


@pytest.mark.parametrize(
    "principal",
    [
        "*",
        {"AWS": "*"},
        {"AWS": ["arn:aws:iam::111122223333:root", "*"]},
        {"Service": "*"},
        {"Federated": "*"},
        ["*"],
    ],
    ids=["string", "aws", "aws-list", "service", "federated", "bare-list"],
)
def test_wildcard_principal_without_condition_fails(principal: Any) -> None:
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    report = _evaluate(_change("aws_iam_role.open", "aws_iam_role", _role(statement)))
    assert _hits(report) == [("TFPG-IAM-002", "aws_iam_role.open", "assume_role_policy")]


@pytest.mark.parametrize(
    "condition",
    [
        {},
        {"Bool": {"aws:SecureTransport": "true"}},
        {"StringEquals": {}},
        {"StringEquals": {"aws:RequestedRegion": "us-east-1"}},
        "aws:PrincipalOrgID",
        {"StringEquals": "aws:PrincipalOrgID"},
    ],
    ids=[
        "empty",
        "unrelated-key",
        "operator-without-keys",
        "missing-operator-values",
        "condition-not-a-mapping",
        "operator-values-not-a-mapping",
    ],
)
def test_wildcard_principal_with_condition_that_does_not_restrict_the_caller_fails(
    condition: Any,
) -> None:
    statement = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "sts:AssumeRole",
        "Condition": condition,
    }
    report = _evaluate(_change("aws_iam_role.open", "aws_iam_role", _role(statement)))
    assert _hits(report) == [("TFPG-IAM-002", "aws_iam_role.open", "assume_role_policy")]


def test_wildcard_principal_is_evaluated_per_statement() -> None:
    scoped = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}}
    offender = {"Effect": "Allow", "Principal": "*"}
    report = _evaluate(
        _change("aws_iam_role.open", "aws_iam_role", _role([scoped, offender, scoped]))
    )
    assert _hits(report) == [("TFPG-IAM-002", "aws_iam_role.open", "assume_role_policy")]


def test_wildcard_principal_fixture_fails_iam_002() -> None:
    report = _evaluate_fixture("tfpg_iam_002_violating.json")
    assert _hits(report) == [
        ("TFPG-IAM-002", "aws_iam_role.mixed_trust", "assume_role_policy"),
        ("TFPG-IAM-002", "aws_iam_role.open_trust", "assume_role_policy"),
        ("TFPG-IAM-002", "aws_iam_role.public_trust", "assume_role_policy"),
        ("TFPG-IAM-002", "aws_iam_role.tls_only_trust", "assume_role_policy"),
    ]


# (d) Principal "*" with aws:PrincipalOrgID (or another scoping key) -> PASS


@pytest.mark.parametrize(
    "key",
    [
        "aws:PrincipalOrgID",
        "aws:PrincipalAccount",
        "aws:SourceAccount",
        "aws:SourceArn",
        "aws:SourceVpc",
        "aws:SourceVpce",
    ],
)
def test_wildcard_principal_restricted_by_a_scoping_condition_passes(key: str) -> None:
    statement = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {key: "trusted"}},
    }
    assert (
        _evaluate(_change("aws_iam_role.scoped", "aws_iam_role", _role(statement))).findings == []
    )


def test_wildcard_principal_condition_keys_are_case_insensitive() -> None:
    statement = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"AWS:PRINCIPALORGID": "o-a1b2c3d4e5"}},
    }
    assert (
        _evaluate(_change("aws_iam_role.scoped", "aws_iam_role", _role(statement))).findings == []
    )


def test_deny_statement_with_wildcard_principal_passes() -> None:
    statement = {"Effect": "Deny", "Principal": "*", "Action": "*", "Resource": "*"}
    assert _evaluate(_change("aws_iam_role.audit", "aws_iam_role", _role(statement))).findings == []


def test_org_scoped_principal_fixture_is_clean() -> None:
    assert _evaluate_fixture("tfpg_iam_002_compliant.json").findings == []


# (e) Malformed or unknown computed policy documents -> skipped without a crash


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "   ",
        "not json",
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}',
        "[]",
        "null",
        '"*"',
        "{}",
        '{"Statement":"Allow"}',
        '{"Statement":[{"Effect":"Allow","Action":{"s3":"*"},"Resource":"*"}]}',
        42,
        "[" * 100_000 + "]" * 100_000,
    ],
    ids=[
        "null",
        "empty",
        "whitespace",
        "not-json",
        "truncated-admin-grant",
        "json-array",
        "json-null",
        "json-string",
        "object-without-statements",
        "statement-not-an-object",
        "action-not-a-string-or-list",
        "not-a-string",
        "decoder-overflow",
    ],
)
def test_unreadable_policy_document_is_skipped(raw: Any) -> None:
    changes = [_change(f"{t}.opaque", t, {attr: raw}) for t, attr in POLICY_LOCATIONS]
    assert _evaluate(*changes).findings == []


def test_documents_unknown_at_plan_time_are_skipped() -> None:
    report = _evaluate_fixture("tfpg_iam_unevaluable_policies.json")
    assert report.findings == []
    assert report.resources_evaluated == 6


# Updates compare the trust policy before and after the change.


_ADMIN_TRUST = {
    "Effect": "Allow",
    "Principal": {"Service": "ec2.amazonaws.com"},
    "Action": "*",
    "Resource": "*",
}
_SCOPED_TRUST = {
    "Effect": "Allow",
    "Principal": {"Service": "ec2.amazonaws.com"},
    "Action": "sts:AssumeRole",
}


def test_widening_a_trust_policy_to_admin_wildcard_is_a_regression() -> None:
    def update(before: dict[str, Any], after: dict[str, Any]) -> list[tuple[str, str]]:
        change = _change(
            "aws_iam_role.app", "aws_iam_role", after, before=before, actions=("update",)
        )
        return [(f.rule_id, f.change_status) for f in _evaluate(change).findings]

    assert update(_role(_SCOPED_TRUST), _role(_ADMIN_TRUST)) == [("TFPG-IAM-001", "regression")]
    assert update(_role(_ADMIN_TRUST), _role(_ADMIN_TRUST)) == [("TFPG-IAM-001", "persisting")]
    assert update(_role(_ADMIN_TRUST), _role(_SCOPED_TRUST)) == []


_PUBLIC_TRUST = {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}
_ORG_TRUST = {**_PUBLIC_TRUST, "Condition": _ORG_CONDITION}


def test_scoping_an_existing_wildcard_trust_policy_passes() -> None:
    def update(before: dict[str, Any], after: dict[str, Any]) -> list[tuple[str, str]]:
        change = _change(
            "aws_iam_role.app", "aws_iam_role", after, before=before, actions=("update",)
        )
        return [(f.rule_id, f.change_status) for f in _evaluate(change).findings]

    assert update(_role(_ORG_TRUST), _role(_PUBLIC_TRUST)) == [("TFPG-IAM-002", "regression")]
    assert update(_role(_PUBLIC_TRUST), _role(_PUBLIC_TRUST)) == [("TFPG-IAM-002", "persisting")]
    assert update(_role(_PUBLIC_TRUST), _role(_ORG_TRUST)) == []


@pytest.mark.parametrize(
    "fixture,exit_code",
    [
        ("tfpg_iam_001_violating.json", 1),
        ("tfpg_iam_002_violating.json", 1),
        ("tfpg_iam_001_compliant.json", 0),
        ("tfpg_iam_002_compliant.json", 0),
        ("tfpg_iam_unevaluable_policies.json", 0),
    ],
)
def test_cli_exit_codes_for_iam_fixtures(fixture: str, exit_code: int) -> None:
    out, err = io.StringIO(), io.StringIO()
    assert main([str(RULE_FIXTURES_DIR / fixture)], stdout=out, stderr=err) == exit_code
    assert err.getvalue() == ""
