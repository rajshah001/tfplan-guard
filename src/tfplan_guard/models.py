"""Core data models and exception hierarchy for tfplan-guard."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from typing import Any

SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SARIF_LEVEL: dict[str, str] = {
    "low": "note",
    "medium": "warning",
    "high": "error",
    "critical": "error",
}

SARIF_SECURITY_SEVERITY: dict[str, str] = {
    "low": "3.0",
    "medium": "5.0",
    "high": "7.5",
    "critical": "9.0",
}


class TfplanGuardError(Exception):
    """Base exception for usage, config, or parsing failures (exit code 2)."""


class PlanParseError(TfplanGuardError):
    """Raised when Terraform/OpenTofu plan JSON cannot be parsed or validated."""


class ConfigError(TfplanGuardError):
    """Raised when rules or user configuration YAML is invalid."""


class YamlParseError(ConfigError):
    """Raised when YAML content has invalid syntax."""


class IgnoreValidationError(ConfigError):
    """Raised when an ignore exception is malformed, missing owner/expiry, or expired."""


@dataclass(frozen=True)
class Rule:
    """Declarative rule loaded from bundled YAML plus optional user overrides."""

    id: str
    name: str
    title: str
    severity: str
    resource_types: tuple[str, ...]
    attribute_path: str
    predicate: str
    remediation: str
    enabled: bool = True
    params: dict[str, Any] = field(default_factory=dict)

    def with_overrides(
        self,
        *,
        severity: str | None = None,
        enabled: bool | None = None,
        params: dict[str, Any] | None = None,
    ) -> Rule:
        merged_params = dict(self.params)
        if params:
            merged_params.update(params)
        return Rule(
            id=self.id,
            name=self.name,
            title=self.title,
            severity=severity if severity is not None else self.severity,
            resource_types=self.resource_types,
            attribute_path=self.attribute_path,
            predicate=self.predicate,
            remediation=self.remediation,
            enabled=enabled if enabled is not None else self.enabled,
            params=merged_params,
        )


@dataclass(frozen=True)
class IgnoreEntry:
    """Validated, time-bound, owner-attributed exception for a resource/rule pair.

    A config-file entry whose ``resource_address`` contains ``*`` is an address pattern
    where ``*`` matches any run of characters and every other character is literal.
    ``--ignore`` CLI entries always match their address literally.
    """

    resource_address: str
    rule_id: str
    owner: str
    expires: date
    reason: str = ""
    source: str = "cli"

    @property
    def is_pattern(self) -> bool:
        return self.source.startswith("config") and "*" in self.resource_address

    def matches(self, resource_address: str, rule_id: str) -> bool:
        """Whether this entry covers a finding with the given resource address and rule ID."""
        if self.rule_id != rule_id:
            return False
        if not self.is_pattern:
            return self.resource_address == resource_address
        regex = ".*".join(re.escape(part) for part in self.resource_address.split("*"))
        return re.fullmatch(regex, resource_address) is not None


@dataclass(frozen=True)
class PredicateViolation:
    """Result returned by a rule predicate when a resource state is non-compliant."""

    attribute_path: str
    message: str


@dataclass(frozen=True)
class Finding:
    """A policy violation detected on a planned Terraform/OpenTofu resource change."""

    rule_id: str
    title: str
    severity: str
    resource_address: str
    resource_type: str
    attribute_path: str
    remediation: str
    message: str
    actions: tuple[str, ...]
    change_status: str  # "created" | "regression" | "persisting"
    ignored_by: IgnoreEntry | None = None


@dataclass
class EvaluationReport:
    """Complete evaluation outcome for a plan."""

    findings: list[Finding]
    ignored_findings: list[Finding]
    resources_evaluated: int
    fail_on: str
    plan_source: str
    rules_catalog: list[Rule]

    @property
    def failing_findings(self) -> list[Finding]:
        threshold = SEVERITY_RANK[self.fail_on]
        return [f for f in self.findings if SEVERITY_RANK[f.severity] >= threshold]

    @property
    def passed(self) -> bool:
        return len(self.failing_findings) == 0
