"""Safe local JSON and text loading."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_INPUT_SIZE = 10 * 1024 * 1024


class ConfigurationError(ValueError):
    """Raised for invalid or unusable audit input."""


def load_text_file(path: Path, *, max_size: int = MAX_INPUT_SIZE) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ConfigurationError(f"cannot read {path}: {exc}") from exc
    if size > max_size:
        raise ConfigurationError(f"input file is larger than 10 MiB: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ConfigurationError(f"cannot read {path}: {exc}") from exc


def decode_json(raw: str | bytes, label: str) -> Any:
    """Parse untrusted JSON; ValueError also covers bad UTF-8 and oversized integers."""
    try:
        return json.loads(raw if isinstance(raw, str) else raw.decode("utf-8"))
    except ValueError as exc:
        raise ConfigurationError(f"{label}: {exc}") from exc
    except RecursionError as exc:
        raise ConfigurationError(f"{label}: nested too deeply") from exc


def load_json_value(path: Path) -> Any:
    return decode_json(load_text_file(path), f"invalid JSON in {path}")


def load_json_object(path: Path) -> dict[str, Any]:
    document = load_json_value(path)
    if not isinstance(document, dict):
        raise ConfigurationError(f"top-level JSON value must be an object: {path}")
    return document
