"""tfplan-guard: Pre-merge security guardrail for Terraform and OpenTofu plans."""

from tfplan_guard.cli import __version__, main
from tfplan_guard.config import load_bundled_rules, parse_cli_ignore, resolve_configuration
from tfplan_guard.engine import evaluate_plan
from tfplan_guard.formatters import render_json, render_markdown, render_sarif, render_table
from tfplan_guard.models import (
    ConfigError,
    EvaluationReport,
    Finding,
    IgnoreEntry,
    IgnoreValidationError,
    PlanParseError,
    Rule,
    TfplanGuardError,
    YamlParseError,
)
from tfplan_guard.plan import PlanContext, load_plan_text, parse_plan_dict

__all__ = [
    "ConfigError",
    "EvaluationReport",
    "Finding",
    "IgnoreEntry",
    "IgnoreValidationError",
    "PlanContext",
    "PlanParseError",
    "Rule",
    "TfplanGuardError",
    "YamlParseError",
    "__version__",
    "evaluate_plan",
    "load_bundled_rules",
    "load_plan_text",
    "main",
    "parse_cli_ignore",
    "parse_plan_dict",
    "render_json",
    "render_markdown",
    "render_sarif",
    "render_table",
    "resolve_configuration",
]
