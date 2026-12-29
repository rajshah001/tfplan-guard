"""Rule loading, configuration overrides, and strict ignore exception validation."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any

from tfplan_guard._yaml import safe_load
from tfplan_guard.models import (
    SEVERITIES,
    ConfigError,
    IgnoreEntry,
    IgnoreValidationError,
    Rule,
)

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_VALID_IGNORE_META_KEYS = frozenset({"owner", "expires", "expiry", "reason"})


@dataclass
class UserConfig:
    """Parsed user configuration from --config rules.yaml."""

    fail_on: str | None = None
    rule_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    ignores: list[IgnoreEntry] = field(default_factory=list)


def _today_utc(as_of: date | None = None) -> date:
    if as_of is not None:
        return as_of
    return datetime.now(timezone.utc).date()


def load_bundled_rules() -> list[Rule]:
    """Load the bundled YAML rule definitions shipped inside the package."""
    yaml_text = resources.files("tfplan_guard").joinpath("rules.yaml").read_text(encoding="utf-8")
    raw = safe_load(yaml_text)
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise ConfigError("Bundled rules.yaml must contain a top-level 'rules' list.")

    parsed: list[Rule] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw["rules"]):
        if not isinstance(entry, dict):
            raise ConfigError(f"Bundled rule at index {idx} must be a mapping.")
        rule_id = str(entry.get("id", "")).strip()
        if not rule_id or rule_id in seen_ids:
            raise ConfigError(f"Bundled rule at index {idx} has missing or duplicate id.")
        seen_ids.add(rule_id)

        severity = _validate_severity(entry.get("severity"), context=f"bundled rule {rule_id}")
        raw_types = entry.get("resource_types")
        if isinstance(raw_types, str):
            resource_types = (raw_types,)
        elif (
            isinstance(raw_types, list) and raw_types and all(isinstance(t, str) for t in raw_types)
        ):
            resource_types = tuple(raw_types)
        else:
            raise ConfigError(f"Bundled rule {rule_id} must specify non-empty 'resource_types'.")

        params = entry.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            raise ConfigError(f"Bundled rule {rule_id} 'params' must be a mapping.")

        parsed.append(
            Rule(
                id=rule_id,
                name=str(entry.get("name", rule_id)).strip(),
                title=str(entry.get("title", rule_id)).strip(),
                severity=severity,
                resource_types=resource_types,
                attribute_path=str(entry.get("attribute_path", "")).strip(),
                predicate=str(entry.get("predicate", "")).strip(),
                remediation=str(entry.get("remediation", "")).strip(),
                enabled=bool(entry.get("enabled", True)),
                params=dict(params),
                cwe=_validate_rule_references(entry.get("cwe"), rule_id=rule_id, key="cwe"),
                cis=_validate_rule_references(entry.get("cis"), rule_id=rule_id, key="cis"),
            )
        )
    return parsed


def _validate_rule_references(value: Any, *, rule_id: str, key: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise ConfigError(f"Bundled rule {rule_id} {key!r} must be a list of strings.")


def _validate_severity(value: Any, *, context: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"Invalid severity {value!r} in {context}; expected one of {SEVERITIES}.")
    normalized = value.strip().lower()
    if normalized not in SEVERITIES:
        raise ConfigError(f"Invalid severity {value!r} in {context}; expected one of {SEVERITIES}.")
    return normalized


def _validate_allowed_ports(value: Any, *, context: str) -> list[int]:
    if not isinstance(value, list):
        raise ConfigError(f"'allowed_ports' in {context} must be a list of integers (0-65535).")
    ports: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or not (0 <= item <= 65535):
            raise ConfigError(
                f"Invalid port {item!r} in {context} 'allowed_ports'; expected integer 0-65535."
            )
        ports.append(item)
    return ports


def _parse_and_validate_expiry(raw_expiry: Any, *, context: str, today: date) -> date:
    if raw_expiry is None or (isinstance(raw_expiry, str) and not raw_expiry.strip()):
        raise IgnoreValidationError(
            f"Ignore entry {context} is missing a required 'expires' date (YYYY-MM-DD)."
        )
    if not isinstance(raw_expiry, str):
        raise IgnoreValidationError(
            f"Ignore entry {context} has invalid 'expires' value {raw_expiry!r}; "
            "expected ISO date YYYY-MM-DD."
        )
    text = raw_expiry.strip()
    if not _ISO_DATE_RE.match(text):
        raise IgnoreValidationError(
            f"Ignore entry {context} has malformed 'expires' date {text!r}; "
            "expected ISO format YYYY-MM-DD."
        )
    try:
        parsed = date.fromisoformat(text)
    except ValueError as exc:
        raise IgnoreValidationError(
            f"Ignore entry {context} has invalid calendar date {text!r}: {exc}"
        ) from exc
    if parsed < today:
        raise IgnoreValidationError(
            f"Ignore entry {context} expired on {parsed.isoformat()} "
            f"(current date: {today.isoformat()})."
        )
    return parsed


def _validate_ignore_fields(
    *,
    resource_address: Any,
    rule_id: Any,
    owner: Any,
    expires: Any,
    reason: Any,
    known_rule_ids: set[str],
    today: date,
    source: str,
) -> IgnoreEntry:
    addr = str(resource_address).strip() if isinstance(resource_address, str) else ""
    rid = str(rule_id).strip().upper() if isinstance(rule_id, str) else ""
    context = f"{addr or '<missing-resource>'}={rid or '<missing-rule>'}"

    if not addr:
        raise IgnoreValidationError(f"Ignore entry ({source}) is missing a resource address.")
    if not rid:
        raise IgnoreValidationError(f"Ignore entry {context} ({source}) is missing a rule ID.")
    if rid not in known_rule_ids:
        raise IgnoreValidationError(
            f"Ignore entry {context} ({source}) references unknown rule ID {rid!r}."
        )
    if not isinstance(owner, str) or not owner.strip():
        raise IgnoreValidationError(
            f"Ignore entry {context} ({source}) is missing a required 'owner'."
        )
    expiry_date = _parse_and_validate_expiry(expires, context=f"{context} ({source})", today=today)
    reason_str = str(reason).strip() if reason is not None else ""

    return IgnoreEntry(
        resource_address=addr,
        rule_id=rid,
        owner=owner.strip(),
        expires=expiry_date,
        reason=reason_str,
        source=source,
    )


def parse_cli_ignore(
    spec: str,
    *,
    known_rule_ids: set[str],
    as_of: date | None = None,
) -> IgnoreEntry:
    """Parse and validate a CLI --ignore specification.

    Expected format:
        resource_address=rule_id,owner=<owner>,expires=YYYY-MM-DD[,reason=<text>]
    Semicolons (;) are also accepted as metadata delimiters.
    """
    raw = spec.strip()
    if not raw:
        raise IgnoreValidationError("Empty --ignore specification.")

    # Split metadata segments starting at , or ; followed by a known metadata key.
    # This preserves commas inside Terraform map keys like aws_s3_bucket.x["a,b"]=TFPG-S3-001.
    parts = re.split(r"[,;]\s*(?=(?:owner|expires|expiry|reason)\s*=)", raw)
    target = parts[0].strip()
    if "=" not in target:
        raise IgnoreValidationError(
            f"Invalid --ignore format {spec!r}; expected "
            "'resource_address=rule_id,owner=<owner>,expires=YYYY-MM-DD'."
        )

    resource_address, rule_id = target.rsplit("=", 1)
    meta: dict[str, str] = {}
    for segment in parts[1:]:
        seg = segment.strip()
        if not seg:
            continue
        if "=" not in seg:
            raise IgnoreValidationError(
                f"Malformed metadata segment {seg!r} in --ignore {spec!r}; expected key=value."
            )
        key, val = seg.split("=", 1)
        norm_key = key.strip().lower()
        if norm_key not in _VALID_IGNORE_META_KEYS:
            raise IgnoreValidationError(
                f"Unknown metadata key {key!r} in --ignore {spec!r}; "
                f"expected one of {sorted(_VALID_IGNORE_META_KEYS)}."
            )
        meta[norm_key] = val.strip()

    today = _today_utc(as_of)
    return _validate_ignore_fields(
        resource_address=resource_address,
        rule_id=rule_id,
        owner=meta.get("owner"),
        expires=meta.get("expires") or meta.get("expiry"),
        reason=meta.get("reason", ""),
        known_rule_ids=known_rule_ids,
        today=today,
        source="cli",
    )


def load_user_config(
    path: Path,
    *,
    known_rule_ids: set[str],
    as_of: date | None = None,
) -> UserConfig:
    """Load and validate a user --config YAML file."""
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(
            f"Config file {path} is not valid UTF-8 text: {exc}. "
            "Provide a UTF-8 YAML configuration file."
        ) from exc
    except OSError as exc:
        raise ConfigError(f"Unable to read config file {path}: {exc}") from exc

    raw = safe_load(text)
    if raw is None:
        return UserConfig()
    if not isinstance(raw, dict):
        raise ConfigError(f"Config file {path} must be a YAML mapping at top level.")

    allowed_top_keys = {"fail_on", "rules", "ignores"}
    unknown_keys = set(raw.keys()) - allowed_top_keys
    if unknown_keys:
        raise ConfigError(
            f"Unknown top-level key(s) in {path}: {', '.join(sorted(map(str, unknown_keys)))}."
        )

    fail_on: str | None = None
    if "fail_on" in raw and raw["fail_on"] is not None:
        fail_on = _validate_severity(raw["fail_on"], context=f"{path} 'fail_on'")

    overrides: dict[str, dict[str, Any]] = {}
    raw_rules = raw.get("rules")
    if raw_rules is not None:
        if not isinstance(raw_rules, dict):
            raise ConfigError(f"'rules' in {path} must be a mapping of rule IDs to overrides.")
        for raw_rid, cfg in raw_rules.items():
            rid = str(raw_rid).strip().upper()
            if rid not in known_rule_ids:
                raise ConfigError(f"Unknown rule ID {raw_rid!r} in {path} 'rules'.")
            if isinstance(cfg, str):
                overrides[rid] = {"severity": _validate_severity(cfg, context=f"{path} rule {rid}")}
            elif isinstance(cfg, dict):
                entry: dict[str, Any] = {}
                allowed_rule_keys = {"severity", "enabled", "allowed_ports", "params"}
                bad_keys = set(cfg.keys()) - allowed_rule_keys
                if bad_keys:
                    raise ConfigError(
                        f"Unknown option(s) for rule {rid} in {path}: "
                        f"{', '.join(sorted(map(str, bad_keys)))}."
                    )
                if "severity" in cfg:
                    entry["severity"] = _validate_severity(
                        cfg["severity"], context=f"{path} rule {rid}"
                    )
                if "enabled" in cfg:
                    if not isinstance(cfg["enabled"], bool):
                        raise ConfigError(f"'enabled' for rule {rid} in {path} must be a boolean.")
                    entry["enabled"] = cfg["enabled"]
                params: dict[str, Any] = {}
                if "params" in cfg:
                    if not isinstance(cfg["params"], dict):
                        raise ConfigError(f"'params' for rule {rid} in {path} must be a mapping.")
                    params.update(cfg["params"])
                if "allowed_ports" in cfg:
                    params["allowed_ports"] = cfg["allowed_ports"]
                if "allowed_ports" in params:
                    params["allowed_ports"] = _validate_allowed_ports(
                        params["allowed_ports"], context=f"{path} rule {rid}"
                    )
                if params:
                    entry["params"] = params
                overrides[rid] = entry
            else:
                raise ConfigError(
                    f"Override for rule {rid} in {path} must be a severity string or mapping."
                )

    today = _today_utc(as_of)
    ignores: list[IgnoreEntry] = []
    raw_ignores = raw.get("ignores")
    if raw_ignores is not None:
        if not isinstance(raw_ignores, list):
            raise ConfigError(f"'ignores' in {path} must be a list of ignore entries.")
        for idx, item in enumerate(raw_ignores):
            if not isinstance(item, dict):
                raise IgnoreValidationError(
                    f"Ignore entry at index {idx} in {path} must be a mapping."
                )
            ignores.append(
                _validate_ignore_fields(
                    resource_address=item.get("resource") or item.get("resource_address"),
                    rule_id=item.get("rule") or item.get("rule_id"),
                    owner=item.get("owner"),
                    expires=item.get("expires") or item.get("expiry"),
                    reason=item.get("reason", ""),
                    known_rule_ids=known_rule_ids,
                    today=today,
                    source=f"config:{path.name}",
                )
            )

    return UserConfig(fail_on=fail_on, rule_overrides=overrides, ignores=ignores)


def resolve_configuration(
    *,
    config_path: Path | None = None,
    cli_fail_on: str | None = None,
    cli_ignores: list[str] | None = None,
    as_of: date | None = None,
) -> tuple[list[Rule], str, dict[tuple[str, str], IgnoreEntry]]:
    """Resolve effective rules, fail_on threshold, and validated ignores.

    Precedence: CLI flags > --config file > bundled defaults.
    """
    bundled = load_bundled_rules()
    known_ids = {r.id for r in bundled}

    user_cfg = (
        load_user_config(config_path, known_rule_ids=known_ids, as_of=as_of)
        if config_path is not None
        else UserConfig()
    )

    effective_rules: list[Rule] = []
    for rule in bundled:
        override = user_cfg.rule_overrides.get(rule.id)
        if override:
            effective_rules.append(
                rule.with_overrides(
                    severity=override.get("severity"),
                    enabled=override.get("enabled"),
                    params=override.get("params"),
                )
            )
        else:
            effective_rules.append(rule)

    if cli_fail_on is not None:
        fail_on = _validate_severity(cli_fail_on, context="--fail-on")
    elif user_cfg.fail_on is not None:
        fail_on = user_cfg.fail_on
    else:
        fail_on = "low"

    ignore_map: dict[tuple[str, str], IgnoreEntry] = {}
    for entry in user_cfg.ignores:
        ignore_map[(entry.resource_address, entry.rule_id)] = entry

    for spec in cli_ignores or []:
        entry = parse_cli_ignore(spec, known_rule_ids=known_ids, as_of=as_of)
        ignore_map[(entry.resource_address, entry.rule_id)] = entry

    return effective_rules, fail_on, ignore_map
