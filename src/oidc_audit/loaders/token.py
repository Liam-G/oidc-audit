"""Offline stdlib JWT/JWS decoding without signature verification."""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from typing import Any

from .json_file import ConfigurationError


@dataclass(frozen=True)
class ParsedToken:
    header: dict[str, Any]
    payload: dict[str, Any]
    signature_present: bool


def _decode_json_segment(segment: str, name: str) -> dict[str, Any]:
    if not segment:
        raise ConfigurationError(f"invalid JWT: empty {name} segment")
    if any(char.isspace() for char in segment):
        raise ConfigurationError(f"invalid JWT: whitespace in {name} segment")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
        raise ConfigurationError(f"invalid JWT: malformed base64url in {name}") from exc
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"invalid JWT: {name} is not valid UTF-8 JSON") from exc
    if not isinstance(decoded, dict):
        raise ConfigurationError(f"invalid JWT: {name} must be a JSON object")
    return decoded


def parse_jwt(token: str) -> ParsedToken:
    """Decode a compact 3-part JWS without verifying its signature."""
    stripped = token.strip()
    if not stripped:
        raise ConfigurationError("invalid JWT: token is empty")
    parts = stripped.split(".")
    if len(parts) != 3:
        raise ConfigurationError("invalid JWT: expected a compact 3-part JWS (header.payload.sig)")
    header_b64, payload_b64, signature_b64 = parts
    header = _decode_json_segment(header_b64, "header")
    payload = _decode_json_segment(payload_b64, "payload")
    if any(char.isspace() for char in signature_b64):
        raise ConfigurationError("invalid JWT: whitespace in signature segment")
    return ParsedToken(
        header=header,
        payload=payload,
        signature_present=bool(signature_b64),
    )
