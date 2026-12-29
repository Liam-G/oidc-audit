"""Zero-dependency structured JSON/YAML loader (uses PyYAML when installed, else stdlib subset)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .json_file import ConfigurationError, load_text_file


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\" and in_double:
            escaped = True
            continue
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif char == "#" and not in_single and not in_double:
            if index == 0 or line[index - 1].isspace():
                return line[:index].rstrip()
    return line.rstrip()


def _split_key_value(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
            continue
        if char == "\\" and in_double:
            escaped = True
            continue
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif char == ":" and not in_single and not in_double:
            after = text[index + 1 :]
            if not after or after[0].isspace():
                key = _parse_scalar(text[:index].strip())
                if not isinstance(key, str):
                    key = str(key)
                return key, after.strip()
    return None


def _split_flow_items(text: str) -> list[str]:
    items: list[str] = []
    current: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\" and in_double:
            current.append(char)
            escaped = True
            continue
        if char == "'" and not in_double:
            in_single = not in_single
            current.append(char)
        elif char == '"' and not in_single:
            in_double = not in_double
            current.append(char)
        elif not in_single and not in_double:
            if char in "[{":
                depth += 1
                current.append(char)
            elif char in "]}":
                depth -= 1
                current.append(char)
            elif char == "," and depth == 0:
                items.append("".join(current).strip())
                current = []
            else:
                current.append(char)
        else:
            current.append(char)
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return items


def _parse_scalar(token: str) -> Any:
    if not token or token in {"null", "Null", "NULL", "~"}:
        return None
    if token in {"true", "True", "TRUE"}:
        return True
    if token in {"false", "False", "FALSE"}:
        return False
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        try:
            return json.loads(token)
        except json.JSONDecodeError as exc:
            raise ConfigurationError(f"invalid YAML double-quoted string: {exc}") from exc
    if len(token) >= 2 and token[0] == "'" and token[-1] == "'":
        return token[1:-1].replace("''", "'")
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_flow_items(inner)]
    if token.startswith("{") and token.endswith("}"):
        inner = token[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _split_flow_items(inner):
            pair = _split_key_value(item)
            if pair is None:
                raise ConfigurationError(f"invalid YAML inline mapping entry: {item}")
            result[pair[0]] = _parse_scalar(pair[1])
        return result
    try:
        return int(token)
    except ValueError:
        pass
    try:
        return float(token)
    except ValueError:
        return token


def _parse_yaml_subset(raw: str) -> Any:
    lines: list[tuple[int, str]] = []
    for raw_line in raw.splitlines():
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ConfigurationError("invalid YAML: tabs are not allowed for indentation")
        cleaned = _strip_comment(raw_line)
        stripped = cleaned.strip()
        if not stripped or stripped in {"---", "..."}:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, stripped))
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
                    entry.update(more)
                items.append(entry)
            else:
                items.append(_parse_scalar(rest))
        return items, index

    def parse_mapping(index: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while index < len(lines):
            indent, text = lines[index]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise ConfigurationError(f"invalid YAML indentation near: {text}")
            if text.startswith("- ") or text == "-":
                break
            pair = _split_key_value(text)
            if pair is None:
                raise ConfigurationError(f"invalid YAML mapping entry: {text}")
            key, val_str = pair
            index += 1
            if val_str:
                mapping[key] = _parse_scalar(val_str)
            elif index < len(lines) and lines[index][0] > map_indent:
                mapping[key], index = parse_block(index, lines[index][0])
            elif (
                index < len(lines)
                and lines[index][0] == map_indent
                and (lines[index][1].startswith("- ") or lines[index][1] == "-")
            ):
                mapping[key], index = parse_sequence(index, map_indent)
            else:
                mapping[key] = None
        return mapping, index

    value, end_index = parse_block(0, lines[0][0])
    if end_index != len(lines):
        raise ConfigurationError(f"unexpected trailing YAML content near: {lines[end_index][1]}")
    return value


def load_structured_file(path: Path) -> Any:
    """Load a JSON or YAML file using stdlib (or PyYAML if optionally installed)."""
    raw = load_text_file(path)
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore[import-untyped, unused-ignore]
        except ImportError:
            return _parse_yaml_subset(raw)
        try:
            return yaml.safe_load(raw)
        except Exception as exc:
            raise ConfigurationError(f"invalid YAML in {path}: {exc}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigurationError(f"invalid JSON in {path}: {exc}") from exc
