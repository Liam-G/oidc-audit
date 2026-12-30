"""Zero-dependency structured JSON/YAML loader (uses PyYAML when installed, else stdlib subset)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .json_file import ConfigurationError, decode_json, load_text_file

INTEGER = re.compile(r"[-+]?(?:0|[1-9][0-9]*)")
FLOAT = re.compile(r"(?:[-+]?[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][-+][0-9]+)?")
# Written like a number, but YAML versions disagree on its value or on whether it is one:
# 010, 0x1F, 1_000, 1:30, 1e9, -.5, .inf
AMBIGUOUS_NUMBER = re.compile(
    r"[-+]?(?:0[0-9_]+|0[xXoObB][0-9A-Fa-f_]+|(?=[0-9_.]*[0-9])[0-9.]*_[0-9_.]*(?:[eE][-+]?[0-9]+)?"
    r"|[0-9][0-9_]*(?::[0-9]{1,2})+(?:\.[0-9_]*)?|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)[eE][-+]?[0-9]+|\.[0-9]+"
    r"|\.(?:inf|Inf|INF|nan|NaN|NAN))"
)
DOUBLE_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
SINGLE_QUOTED = re.compile(r"'(?:[^']|'')*'")


def _outside_quotes(text: str) -> Iterator[tuple[int, str]]:
    """Yield the characters outside quoted scalars. A quote inside a word is plain text."""
    quote = ""
    skip = False
    previous = " "
    for index, char in enumerate(text):
        if skip:
            skip = False
        elif quote:
            if char == "\\" and quote == '"':
                skip = True
            elif char == quote:
                if quote == "'" and text[index + 1 : index + 2] == "'":
                    skip = True
                else:
                    quote = ""
        elif char in "'\"" and (previous.isspace() or previous in "[{,:"):
            quote = char
        else:
            yield index, char
        previous = char


def _strip_comment(line: str) -> str:
    for index, char in _outside_quotes(line):
        if char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index].rstrip()
    return line.rstrip()


def _split_key_value(text: str) -> tuple[str, str] | None:
    if text[:1] in {"[", "{"}:
        return None
    for index, char in _outside_quotes(text):
        after = text[index + 1 :]
        # {"key":"value"} needs no space after a quoted key.
        quoted_key = text[0] in "'\"" and text[index - 1] == text[0]
        if char == ":" and (not after or after[0].isspace() or quoted_key):
            return str(_parse_scalar(text[:index].strip())), after.strip()
    return None


def _split_flow_items(text: str) -> list[str]:
    items: list[str] = []
    start = 0
    depth = 0
    for index, char in _outside_quotes(text):
        if char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
            if depth < 0:
                break
        elif char == "," and depth == 0:
            items.append(text[start:index].strip())
            start = index + 1
    if depth != 0:
        raise ConfigurationError("unbalanced brackets")
    tail = text[start:].strip()
    if tail:
        items.append(tail)
    if not all(items):
        raise ConfigurationError("empty item in a collection")
    return items


def _parse_flow_item(token: str) -> Any:
    pair = _split_key_value(token)
    return _parse_scalar(token) if pair is None else {pair[0]: _parse_scalar(pair[1])}


def _parse_scalar(token: str) -> Any:
    """Parse one value. Syntax outside the subset raises instead of becoming a string."""
    if not token or token in {"null", "Null", "NULL", "~"}:
        return None
    if token in {"true", "True", "TRUE"}:
        return True
    if token in {"false", "False", "FALSE"}:
        return False
    if token[0] == '"':
        if DOUBLE_QUOTED.fullmatch(token) is None:
            raise ConfigurationError("unsupported double-quoted string")
        return decode_json(token, "unsupported double-quoted string")
    if token[0] == "'":
        if SINGLE_QUOTED.fullmatch(token) is None:
            raise ConfigurationError("unsupported single-quoted string")
        return token[1:-1].replace("''", "'")
    if token[0] in "[{":
        if token[-1] != {"[": "]", "{": "}"}[token[0]]:
            raise ConfigurationError("unsupported multi-line collection")
        items = _split_flow_items(token[1:-1].strip())
        if token[0] == "[":
            return [_parse_flow_item(item) for item in items]
        result: dict[str, Any] = {}
        for item in items:
            pair = _split_key_value(item)
            if pair is None:
                raise ConfigurationError("invalid inline mapping entry")
            _add_key(result, pair[0], _parse_scalar(pair[1]))
        return result
    if token[0] in "&*!|>%`" or token.startswith(("- ", "? ")):
        raise ConfigurationError("unsupported syntax")
    if INTEGER.fullmatch(token) and len(token) < 1000:
        return int(token)
    if FLOAT.fullmatch(token):
        return float(token)
    if INTEGER.fullmatch(token) or AMBIGUOUS_NUMBER.fullmatch(token):
        raise ConfigurationError("unsupported number; quote it if it is text")
    return token


def _add_key(mapping: dict[str, Any], key: str, value: Any) -> None:
    if key in mapping:
        raise ConfigurationError("duplicate key")
    mapping[key] = value


def _parse_yaml_subset(raw: str) -> Any:
    # Errors name the line, never its content: it may hold a secret.
    line = [0]
    try:
        return _parse_lines(raw, line)
    except (ConfigurationError, RecursionError) as exc:
        reason = "nested too deeply" if isinstance(exc, RecursionError) else exc
        raise ConfigurationError(
            f"invalid YAML at line {line[0]}: {reason} "
            "(install PyYAML, the oidc-audit[yaml] extra, for full YAML support)"
        ) from exc


def _parse_lines(raw: str, line: list[int]) -> Any:
    lines: list[tuple[int, str]] = []
    numbers: list[int] = []
    for number, raw_line in enumerate(raw.splitlines(), start=1):
        line[0] = number
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ConfigurationError("tabs are not allowed for indentation")
        cleaned = _strip_comment(raw_line)
        stripped = cleaned.strip()
        if stripped.startswith("--- ") or (stripped == "---" and lines):
            raise ConfigurationError("only one document per file is supported")
        if not stripped or stripped in {"---", "..."}:
            continue
        lines.append((len(cleaned) - len(cleaned.lstrip(" ")), stripped))
        numbers.append(number)
    if not lines:
        return {}

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        indent, text = lines[index]
        if text.startswith("- ") or text == "-":
            return parse_sequence(index, indent)
        return parse_mapping(index, indent)

    def parse_sequence(index: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while index < len(lines):
            line[0] = numbers[index]
            indent, text = lines[index]
            if indent < seq_indent:
                break
            if indent != seq_indent or not (text.startswith("- ") or text == "-"):
                break
            rest = text[1:].strip()
            index += 1
            if not rest:
                if index < len(lines) and lines[index][0] > seq_indent:
                    value, index = parse_block(index, lines[index][0])
                    items.append(value)
                else:
                    items.append(None)
                continue
            pair = _split_key_value(rest)
            if pair is not None:
                entry: dict[str, Any] = {}
                key, val_str = pair
                item_indent = seq_indent + 2
                if val_str:
                    entry[key] = _parse_scalar(val_str)
                elif index < len(lines) and lines[index][0] > item_indent:
                    entry[key], index = parse_block(index, lines[index][0])
                elif (
                    index < len(lines)
                    and lines[index][0] == item_indent
                    and (lines[index][1].startswith("- ") or lines[index][1] == "-")
                ):
                    entry[key], index = parse_sequence(index, item_indent)
                else:
                    entry[key] = None
                if index < len(lines) and lines[index][0] >= item_indent:
                    more, index = parse_mapping(index, lines[index][0])
                    for more_key, more_value in more.items():
                        _add_key(entry, more_key, more_value)
                items.append(entry)
            else:
                items.append(_parse_scalar(rest))
        return items, index

    def parse_mapping(index: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while index < len(lines):
            line[0] = numbers[index]
            indent, text = lines[index]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise ConfigurationError("invalid indentation")
            if text.startswith("- ") or text == "-":
                break
            pair = _split_key_value(text)
            if pair is None:
                raise ConfigurationError("invalid mapping entry")
            key, val_str = pair
            index += 1
            value: Any = None
            if val_str:
                value = _parse_scalar(val_str)
            elif index < len(lines) and lines[index][0] > map_indent:
                value, index = parse_block(index, lines[index][0])
            elif (
                index < len(lines)
                and lines[index][0] == map_indent
                and (lines[index][1].startswith("- ") or lines[index][1] == "-")
            ):
                value, index = parse_sequence(index, map_indent)
            _add_key(mapping, key, value)
        return mapping, index

    value, end_index = parse_block(0, lines[0][0])
    if end_index != len(lines):
        line[0] = numbers[end_index]
        raise ConfigurationError("unexpected content")
    return value


def load_structured_file(path: Path) -> Any:
    """Load a JSON or YAML file using stdlib (or PyYAML if optionally installed)."""
    raw = load_text_file(path)
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore[import-untyped, unused-ignore]
        except ImportError:
            try:
                return _parse_yaml_subset(raw)
            except ConfigurationError as exc:
                raise ConfigurationError(f"{path}: {exc}") from exc
        try:
            return yaml.safe_load(raw)
        except yaml.MarkedYAMLError as exc:
            # str(exc) quotes the line, which may hold a secret.
            mark = exc.problem_mark
            where = f" at line {mark.line + 1}" if mark is not None else ""
            raise ConfigurationError(f"invalid YAML in {path}{where}: {exc.problem}") from None
        except (yaml.YAMLError, ValueError, RecursionError) as exc:
            raise ConfigurationError(f"invalid YAML in {path}: {type(exc).__name__}") from None
    return decode_json(raw, f"invalid JSON in {path}")
