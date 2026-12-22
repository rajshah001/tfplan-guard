"""Zero-dependency strict YAML subset parser for bundled rules and user config."""

from __future__ import annotations

import json
import re
from typing import Any

from tfplan_guard.models import YamlParseError

_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_BLOCK_SCALAR_RE = re.compile(r"^([|>])([-+])?$")


def safe_load(text: str) -> Any:
    """Parse a YAML document using only the Python standard library.

    Supports block mappings, block sequences, flow sequences/mappings, single- and
    double-quoted strings, literal/folded block scalars (|, |-, |+, >, >-, >+),
    booleans, numbers, nulls, comments, and JSON documents. ISO dates remain strings.
    """
    stripped_doc = text.lstrip()
    if not stripped_doc:
        return None
    if stripped_doc[0] in "{[":
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise YamlParseError(f"Invalid JSON/YAML document: {exc}") from exc

    raw_lines = [(idx + 1, line.rstrip("\r")) for idx, line in enumerate(text.splitlines())]
    parser = _YamlParser(raw_lines)
    return parser.parse()


def _strip_inline_comment(text: str) -> str:
    """Strip an unquoted '#' comment from a single YAML line."""
    length = len(text)
    idx = 0
    while idx < length:
        ch = text[idx]
        if ch in "'\"" and _opens_quote(text, idx):
            idx = _closing_quote(text, idx) + 1
            continue
        if ch == "#" and (idx == 0 or text[idx - 1].isspace()):
            return text[:idx].rstrip()
        idx += 1
    return text.rstrip()


def _find_mapping_colon(text: str) -> int:
    """Find the index of the first unquoted ':' followed by whitespace or EOL."""
    depth = 0
    length = len(text)
    idx = 0
    while idx < length:
        ch = text[idx]
        if ch in "'\"" and _opens_quote(text, idx):
            idx = _closing_quote(text, idx) + 1
            continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0 and (idx + 1 == length or text[idx + 1].isspace()):
            return idx
        idx += 1
    return -1


def _opens_quote(text: str, idx: int) -> bool:
    """Return True if the quote at text[idx] starts a string.

    A string opens at line start or just after whitespace, `,`, `[`, `{` or `:`,
    so an apostrophe inside a plain scalar such as `Don't` is literal.
    """
    return idx == 0 or text[idx - 1].isspace() or text[idx - 1] in ",[{:"


def _closing_quote(text: str, start: int) -> int:
    """Return the index of the quote closing the string opened at text[start].

    An unterminated string runs to the end of the line.
    """
    quote = text[start]
    escaped = False
    length = len(text)
    idx = start + 1
    while idx < length:
        ch = text[idx]
        if escaped:
            escaped = False
        elif quote == '"' and ch == "\\":
            escaped = True
        elif ch == quote:
            if quote == "'" and idx + 1 < length and text[idx + 1] == "'":
                idx += 1  # '' is an escaped apostrophe
            else:
                return idx
        idx += 1
    return length - 1


def _validate_mapping_key(key: Any, line_no: int) -> None:
    """Ensure a parsed YAML mapping key is hashable."""
    try:
        hash(key)
    except TypeError as exc:
        raise YamlParseError(
            f"Line {line_no}: unhashable mapping key of type {type(key).__name__}"
        ) from exc


def _parse_scalar(raw: str, line_no: int) -> Any:
    """Parse a scalar or flow collection token."""
    token = raw.strip()
    if not token:
        return None

    if token[0] == '"':
        if len(token) < 2 or token[-1] != '"':
            raise YamlParseError(f"Line {line_no}: unterminated double-quoted string")
        try:
            return json.loads(token)
        except json.JSONDecodeError as exc:
            raise YamlParseError(f"Line {line_no}: invalid double-quoted string: {exc}") from exc

    if token[0] == "'":
        if len(token) < 2 or token[-1] != "'":
            raise YamlParseError(f"Line {line_no}: unterminated single-quoted string")
        inner = token[1:-1]
        # Verify any internal single quote is doubled ('')
        idx = 0
        out: list[str] = []
        while idx < len(inner):
            if inner[idx] == "'":
                if idx + 1 < len(inner) and inner[idx + 1] == "'":
                    out.append("'")
                    idx += 2
                else:
                    raise YamlParseError(f"Line {line_no}: unescaped single quote in string")
            else:
                out.append(inner[idx])
                idx += 1
        return "".join(out)

    if token[0] in "[{":
        value, pos = _FlowParser(token, line_no).parse_value()
        if token[pos:].strip():
            raise YamlParseError(
                f"Line {line_no}: unexpected trailing content after flow collection"
            )
        return value

    if token in ("null", "Null", "NULL", "~"):
        return None
    if token in ("true", "True", "TRUE"):
        return True
    if token in ("false", "False", "FALSE"):
        return False
    if _INT_RE.match(token):
        return int(token)
    if _FLOAT_RE.match(token):
        return float(token)
    return token


class _FlowParser:
    """Recursive descent parser for YAML flow sequences [...] and mappings {...}."""

    def __init__(self, text: str, line_no: int) -> None:
        self.text = text
        self.line_no = line_no
        self.pos = 0
        self.length = len(text)

    def _skip_ws(self) -> None:
        while self.pos < self.length and self.text[self.pos].isspace():
            self.pos += 1

    def parse_value(self) -> tuple[Any, int]:
        self._skip_ws()
        if self.pos >= self.length:
            raise YamlParseError(f"Line {self.line_no}: unexpected end of flow value")
        ch = self.text[self.pos]
        if ch == "[":
            val = self._parse_list()
        elif ch == "{":
            val = self._parse_dict()
        elif ch == '"':
            val = self._parse_double_quoted()
        elif ch == "'":
            val = self._parse_single_quoted()
        else:
            val = self._parse_plain_scalar()
        return val, self.pos

    def _parse_list(self) -> list[Any]:
        self.pos += 1  # consume '['
        items: list[Any] = []
        self._skip_ws()
        if self.pos < self.length and self.text[self.pos] == "]":
            self.pos += 1
            return items
        while True:
            val, _ = self.parse_value()
            items.append(val)
            self._skip_ws()
            if self.pos >= self.length:
                raise YamlParseError(f"Line {self.line_no}: unclosed flow sequence '['")
            ch = self.text[self.pos]
            if ch == ",":
                self.pos += 1
                self._skip_ws()
                if self.pos < self.length and self.text[self.pos] == "]":
                    self.pos += 1
                    return items
            elif ch == "]":
                self.pos += 1
                return items
            else:
                raise YamlParseError(
                    f"Line {self.line_no}: expected ',' or ']' in flow sequence, got {ch!r}"
                )

    def _parse_dict(self) -> dict[Any, Any]:
        self.pos += 1  # consume '{'
        result: dict[Any, Any] = {}
        self._skip_ws()
        if self.pos < self.length and self.text[self.pos] == "}":
            self.pos += 1
            return result
        while True:
            key, _ = self.parse_value()
            self._skip_ws()
            if self.pos >= self.length or self.text[self.pos] != ":":
                raise YamlParseError(f"Line {self.line_no}: expected ':' in flow mapping")
            _validate_mapping_key(key, self.line_no)
            self.pos += 1
            val, _ = self.parse_value()
            result[key] = val
            self._skip_ws()
            if self.pos >= self.length:
                raise YamlParseError(f"Line {self.line_no}: unclosed flow mapping '{{'")
            ch = self.text[self.pos]
            if ch == ",":
                self.pos += 1
                self._skip_ws()
                if self.pos < self.length and self.text[self.pos] == "}":
                    self.pos += 1
                    return result
            elif ch == "}":
                self.pos += 1
                return result
            else:
                raise YamlParseError(
                    f"Line {self.line_no}: expected ',' or '}}' in flow mapping, got {ch!r}"
                )

    def _parse_double_quoted(self) -> str:
        start = self.pos
        self.pos += 1
        escaped = False
        while self.pos < self.length:
            ch = self.text[self.pos]
            self.pos += 1
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                token = self.text[start : self.pos]
                try:
                    return str(json.loads(token))
                except json.JSONDecodeError as exc:
                    raise YamlParseError(
                        f"Line {self.line_no}: invalid double-quoted string: {exc}"
                    ) from exc
        raise YamlParseError(f"Line {self.line_no}: unterminated double-quoted string")

    def _parse_single_quoted(self) -> str:
        self.pos += 1
        chars: list[str] = []
        while self.pos < self.length:
            ch = self.text[self.pos]
            if ch == "'":
                if self.pos + 1 < self.length and self.text[self.pos + 1] == "'":
                    chars.append("'")
                    self.pos += 2
                else:
                    self.pos += 1
                    return "".join(chars)
            else:
                chars.append(ch)
                self.pos += 1
        raise YamlParseError(f"Line {self.line_no}: unterminated single-quoted string")

    def _parse_plain_scalar(self) -> Any:
        start = self.pos
        while self.pos < self.length:
            ch = self.text[self.pos]
            if ch in ",]}":
                break
            if ch == ":" and (self.pos + 1 == self.length or self.text[self.pos + 1].isspace()):
                break
            self.pos += 1
        raw = self.text[start : self.pos].strip()
        return _parse_scalar(raw, self.line_no)


class _YamlParser:
    """Indentation-driven recursive parser for block YAML structures."""

    def __init__(self, lines: list[tuple[int, str]]) -> None:
        self.lines = lines
        self.idx = 0
        self.total = len(lines)

    def _peek_significant(self) -> tuple[int, int, str] | None:
        """Advance past empty/comment lines and document markers; return (line_no, indent, text)."""
        while self.idx < self.total:
            line_no, raw = self.lines[self.idx]
            indent = self._count_indent(raw, line_no)
            cleaned = _strip_inline_comment(raw[indent:])
            if not cleaned or cleaned in ("---", "..."):
                self.idx += 1
                continue
            return (line_no, indent, cleaned)
        return None

    @staticmethod
    def _count_indent(raw: str, line_no: int) -> int:
        count = 0
        for ch in raw:
            if ch == " ":
                count += 1
            elif ch == "\t":
                raise YamlParseError(f"Line {line_no}: tabs are not allowed for YAML indentation")
            else:
                break
        return count

    def parse(self) -> Any:
        first = self._peek_significant()
        if first is None:
            return None
        _, indent, _ = first
        value = self._parse_node(indent)
        remaining = self._peek_significant()
        if remaining is not None:
            raise YamlParseError(
                f"Line {remaining[0]}: unexpected content at indentation {remaining[1]}"
            )
        return value

    def _parse_node(self, expected_indent: int) -> Any:
        peek = self._peek_significant()
        if peek is None:
            return None
        line_no, indent, content = peek
        if indent < expected_indent:
            return None
        if content == "-" or content.startswith("- "):
            return self._parse_sequence(indent)
        if _find_mapping_colon(content) != -1:
            return self._parse_mapping(indent)
        self.idx += 1
        return _parse_scalar(content, line_no)

    def _parse_sequence(self, seq_indent: int) -> list[Any]:
        items: list[Any] = []
        while True:
            peek = self._peek_significant()
            if peek is None:
                break
            line_no, indent, content = peek
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise YamlParseError(
                    f"Line {line_no}: unexpected indentation {indent} in sequence "
                    f"(expected {seq_indent})"
                )
            if not (content == "-" or content.startswith("- ")):
                break

            self.idx += 1
            rest = content[1:].lstrip(" ")
            if not rest:
                next_peek = self._peek_significant()
                if next_peek is not None and next_peek[1] > seq_indent:
                    items.append(self._parse_node(next_peek[1]))
                else:
                    items.append(None)
                continue

            block_match = _BLOCK_SCALAR_RE.match(rest)
            if block_match:
                items.append(
                    self._parse_block_scalar(seq_indent, block_match.group(1), block_match.group(2))
                )
                continue

            colon_idx = _find_mapping_colon(rest)
            if colon_idx != -1:
                # Mapping starting inline on the sequence item line: "- key: val"
                raw_line = self.lines[self.idx - 1][1]
                dash_pos = raw_line.index("-", seq_indent)
                after_dash = raw_line[dash_pos + 1 :]
                spaces_after_dash = len(after_dash) - len(after_dash.lstrip(" "))
                item_indent = dash_pos + 1 + spaces_after_dash
                key_raw = rest[:colon_idx].strip()
                val_raw = rest[colon_idx + 1 :].strip()
                if not key_raw:
                    raise YamlParseError(f"Line {line_no}: empty mapping key")
                first_key = _parse_scalar(key_raw, line_no)
                _validate_mapping_key(first_key, line_no)
                first_val = self._parse_mapping_value(val_raw, item_indent, line_no)
                mapping: dict[Any, Any] = {first_key: first_val}
                items.append(self._parse_mapping(item_indent, existing=mapping))
                continue

            items.append(_parse_scalar(rest, line_no))
        return items

    def _parse_mapping(
        self,
        map_indent: int,
        existing: dict[Any, Any] | None = None,
    ) -> dict[Any, Any]:
        mapping: dict[Any, Any] = existing if existing is not None else {}
        while True:
            peek = self._peek_significant()
            if peek is None:
                break
            line_no, indent, content = peek
            if indent < map_indent:
                break
            if indent > map_indent:
                raise YamlParseError(
                    f"Line {line_no}: unexpected indentation {indent} in mapping "
                    f"(expected {map_indent})"
                )
            if content == "-" or content.startswith("- "):
                break

            colon_idx = _find_mapping_colon(content)
            if colon_idx == -1:
                raise YamlParseError(f"Line {line_no}: expected 'key: value' mapping entry")

            self.idx += 1
            key_raw = content[:colon_idx].strip()
            val_raw = content[colon_idx + 1 :].strip()
            if not key_raw:
                raise YamlParseError(f"Line {line_no}: empty mapping key")
            key = _parse_scalar(key_raw, line_no)
            _validate_mapping_key(key, line_no)
            mapping[key] = self._parse_mapping_value(val_raw, map_indent, line_no)
        return mapping

    def _parse_mapping_value(self, val_raw: str, key_indent: int, line_no: int) -> Any:
        if not val_raw:
            next_peek = self._peek_significant()
            if next_peek is None:
                return None
            _, next_indent, next_content = next_peek
            if next_indent > key_indent:
                return self._parse_node(next_indent)
            if next_indent == key_indent and (next_content == "-" or next_content.startswith("- ")):
                return self._parse_sequence(next_indent)
            return None

        block_match = _BLOCK_SCALAR_RE.match(val_raw)
        if block_match:
            return self._parse_block_scalar(key_indent, block_match.group(1), block_match.group(2))

        return _parse_scalar(val_raw, line_no)

    def _parse_block_scalar(self, parent_indent: int, style: str, chomp: str | None) -> str:
        collected: list[str] = []
        block_indent: int | None = None

        while self.idx < self.total:
            line_no, raw = self.lines[self.idx]
            if not raw.strip():
                collected.append("")
                self.idx += 1
                continue
            indent = self._count_indent(raw, line_no)
            if indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = indent
            elif indent < block_indent:
                break
            collected.append(raw[block_indent:])
            self.idx += 1

        trailing_blanks = 0
        while collected and collected[-1] == "":
            collected.pop()
            trailing_blanks += 1

        if style == "|":
            body = "\n".join(collected)
        else:
            # Folded style '>': single newlines between non-empty lines fold to spaces,
            # blank lines become paragraph breaks.
            parts: list[str] = []
            for idx, line in enumerate(collected):
                if idx == 0:
                    parts.append(line)
                elif line == "":
                    parts.append("\n")
                elif collected[idx - 1] == "":
                    parts.append(line)
                else:
                    parts.append(" " + line)
            body = "".join(parts)

        if not collected:
            return "\n" * trailing_blanks if chomp == "+" else ""
        if chomp == "-":
            return body
        if chomp == "+":
            return body + "\n" * (trailing_blanks + 1)
        return body + "\n"
