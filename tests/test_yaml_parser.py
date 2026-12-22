"""Tests for the zero-dependency YAML subset parser."""

from __future__ import annotations

import pytest

from tfplan_guard._yaml import safe_load
from tfplan_guard.models import YamlParseError


def test_parses_nested_mappings_sequences_flow_and_scalars() -> None:
    doc = """
# Top-level comment
fail_on: high  # inline comment
enabled: true
disabled: false
empty_val: ~
count: 42
ratio: 3.5
expiry: 2027-06-01
quoted_hash: "keep # inside string"
single_escaped: 'it''s: fine # here'
flow_list: [80, 443, "8080"]
flow_map: {severity: critical, enabled: true}
flush_list:
- one
- two
items:
  - name: first
    ports: [22, 3389]
    notes: >-
      Folded block
      across lines.
  - name: second
    script: |-
      line 1 # not a comment
      line 2
"""
    parsed = safe_load(doc)
    assert parsed["fail_on"] == "high"
    assert parsed["enabled"] is True
    assert parsed["disabled"] is False
    assert parsed["empty_val"] is None
    assert parsed["count"] == 42
    assert parsed["ratio"] == 3.5
    assert parsed["expiry"] == "2027-06-01"
    assert parsed["quoted_hash"] == "keep # inside string"
    assert parsed["single_escaped"] == "it's: fine # here"
    assert parsed["flow_list"] == [80, 443, "8080"]
    assert parsed["flow_map"] == {"severity": "critical", "enabled": True}
    assert parsed["flush_list"] == ["one", "two"]
    assert parsed["items"][0]["notes"] == "Folded block across lines."
    assert parsed["items"][1]["script"] == "line 1 # not a comment\nline 2"


def test_parses_json_and_empty_documents() -> None:
    assert safe_load("") is None
    assert safe_load("   # only comment\n") is None
    assert safe_load('{"fail_on": "high", "rules": {"TFPG-CT-001": "critical"}}') == {
        "fail_on": "high",
        "rules": {"TFPG-CT-001": "critical"},
    }


def test_keeps_apostrophes_literal_in_plain_keys_and_values() -> None:
    parsed = safe_load(
        "title: Don't allow public ACLs # note\n"
        "owner's_rule: yes\n"
        "it's: 1\n"
        "escaped: 'Don''t # keep' # gone\n"
        'double: "a # b" # c\n'
        "flow: [\"a # b\", 'c # d'] # e\n"
        "items:\n"
        "  - it's: fine # ok\n"
        "  - name: John's # ok\n"
    )
    assert parsed == {
        "title": "Don't allow public ACLs",
        "owner's_rule": "yes",
        "it's": 1,
        "escaped": "Don't # keep",
        "double": "a # b",
        "flow": ["a # b", "c # d"],
        "items": [{"it's": "fine"}, {"name": "John's"}],
    }


def test_quotes_still_delimit_strings_at_token_starts() -> None:
    parsed = safe_load(
        '"quoted key": value # comment\n'
        "empty: '' # comment\n"
        "singles: ['', \"x\"] # comment\n"
        'flow_map: {"a": 1} # comment\n'
        'json_style: {"a":"b # c"} # comment\n'
        "doubled: 'a''' # comment\n"
        'escaped: "it\'s \\"q\\" # here" # gone\n'
        'mixed: it\'s "q" # here\n'
        "reason: the 'owner's exception # temp\n"
        "priority: 'the team'' #1 priority' # later\n"
    )
    assert parsed == {
        "quoted key": "value",
        "empty": "",
        "singles": ["", "x"],
        "flow_map": {"a": 1},
        "json_style": {"a": "b # c"},
        "doubled": "a'",
        "escaped": 'it\'s "q" # here',
        "mixed": 'it\'s "q"',
        "reason": "the 'owner's exception",
        "priority": "the team' #1 priority",
    }


@pytest.mark.parametrize(
    "bad_yaml",
    [
        "\tbad_tab: true\n",
        'unclosed: "hello\n',
        "unclosed_single: 'hello\n",
        "it's: 'unterminated\n",
        "bad_flow: [1, 2\n",
        "bad_map: {a: 1\n",
        "a: 1\n  bad_indent: 2\n",
        "a: {[1]: 2}\n",
        "a: {{x: 1}: 2}\n",
        "a:\n  [1]: 2\n",
        "a:\n  {x: 1}: 2\n",
        "- [1]: 2\n",
        "- {x: 1}: 2\n",
        "# comment\n[1]: 2\n",
    ],
)
def test_rejects_malformed_yaml(bad_yaml: str) -> None:
    with pytest.raises(YamlParseError):
        safe_load(bad_yaml)


@pytest.mark.parametrize(
    "unhashable_yaml",
    [
        "a: {[1]: 2}\n",
        "a: {{x: 1}: 2}\n",
        "a:\n  [1, 2]: value\n",
        "a:\n  {k: v}: value\n",
        "- [1]: 2\n",
        "- {k: v}: 2\n",
    ],
)
def test_unhashable_mapping_keys_raise_yaml_parse_error(unhashable_yaml: str) -> None:
    with pytest.raises(YamlParseError, match="unhashable mapping key"):
        safe_load(unhashable_yaml)
