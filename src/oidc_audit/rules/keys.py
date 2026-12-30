"""Published JWK Set checks."""

from __future__ import annotations

import base64
import re
from typing import Any

from ..catalog import RULES
from ..loaders import ConfigurationError
from ..models import Finding

PRIVATE_PARAMETERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth"})
STANDARD_CURVES = frozenset({"P-256", "P-384", "P-521"})


BASE64URL = re.compile(r"[A-Za-z0-9_-]+={0,2}")


def _modulus_bits(value: Any) -> int | None:
    if not isinstance(value, str) or BASE64URL.fullmatch(value) is None:
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        return None
    return int.from_bytes(raw, "big").bit_length()


def audit_jwks(document: dict[str, Any], source: str) -> list[Finding]:
    keys = document.get("keys")
    if not isinstance(keys, list):
        raise ConfigurationError(f"{source} is not a JWK Set: it has no keys array")
    findings: list[Finding] = []
    kid_indexes: dict[str, list[int]] = {}
    for index, raw_key in enumerate(keys):
        if not isinstance(raw_key, dict):
            raise ConfigurationError(f"{source}: $.keys[{index}] must be an object")
        key: dict[str, Any] = raw_key
        path = f"$.keys[{index}]"
        if PRIVATE_PARAMETERS.intersection(key):
            findings.append(Finding(RULES["OIDC-KEY-001"], source, path))
        if key.get("kty") == "oct":
            findings.append(Finding(RULES["OIDC-KEY-002"], source, path))
        if key.get("kty") == "RSA":
            bits = _modulus_bits(key.get("n"))
            if bits is None or bits < 2048:
                problem = "cannot be read" if bits is None else f"is {bits} bits"
                findings.append(
                    Finding(
                        RULES["OIDC-KEY-003"],
                        source,
                        f"{path}.n",
                        f"RSA modulus {problem}; minimum is 2048 bits.",
                    )
                )
        curve = key.get("crv")
        if key.get("kty") == "EC" and not (isinstance(curve, str) and curve in STANDARD_CURVES):
            findings.append(Finding(RULES["OIDC-KEY-004"], source, f"{path}.crv"))
        kid = key.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            findings.append(Finding(RULES["OIDC-KEY-005"], source, f"{path}.kid"))
        else:
            kid_indexes.setdefault(kid, []).append(index)
        if not key.get("use") and not key.get("key_ops"):
            findings.append(Finding(RULES["OIDC-KEY-007"], source, f"{path}.use"))
        if not key.get("alg"):
            findings.append(Finding(RULES["OIDC-KEY-008"], source, f"{path}.alg"))
    for indexes in kid_indexes.values():
        if len(indexes) > 1:
            for index in indexes:
                findings.append(Finding(RULES["OIDC-KEY-006"], source, f"$.keys[{index}].kid"))
    return findings
