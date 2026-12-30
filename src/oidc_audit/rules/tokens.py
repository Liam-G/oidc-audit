"""Offline sample JWT / ID-token / access-token checks."""

from __future__ import annotations

from typing import Any

from ..catalog import RULES
from ..loaders.token import ParsedToken
from ..models import Finding

# Far beyond any real date, and small enough for exact float arithmetic.
MAX_TIMESTAMP = 2**53


def _timestamp(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    # The comparison is also false for NaN.
    return value if abs(value) <= MAX_TIMESTAMP else None


def audit_token(
    token: ParsedToken,
    source: str,
    *,
    discovery: dict[str, Any] | None = None,
    expected_issuer: str | None = None,
    max_access_token_lifetime: int = 900,
) -> list[Finding]:
    """Audit a decoded JWT without verifying its signature or emitting raw claim values."""
    findings: list[Finding] = []
    header = token.header
    payload = token.payload

    alg = header.get("alg")
    alg_valid = isinstance(alg, str) and bool(alg.strip()) and alg.strip().lower() != "none"
    if not alg_valid:
        findings.append(
            Finding(
                RULES["OIDC-TOK-001"],
                source,
                "$.header.alg",
                "Token header uses alg=none or omits a signing algorithm.",
            )
        )
    elif not token.signature_present:
        findings.append(
            Finding(
                RULES["OIDC-TOK-001"],
                source,
                "$.signature",
                "Token has an empty JWS signature segment.",
            )
        )

    if alg_valid and isinstance(alg, str) and discovery is not None:
        supported = discovery.get("id_token_signing_alg_values_supported")
        if isinstance(supported, list):
            advertised = [item for item in supported if isinstance(item, str)]
            if advertised and alg not in advertised:
                findings.append(
                    Finding(
                        RULES["OIDC-TOK-002"],
                        source,
                        "$.header.alg",
                        f"Token signing algorithm '{alg}' is not in "
                        "id_token_signing_alg_values_supported.",
                    )
                )

    exp = _timestamp(payload.get("exp"))
    if exp is None:
        findings.append(Finding(RULES["OIDC-TOK-003"], source, "$.payload.exp"))

    iss = payload.get("iss")
    has_iss = isinstance(iss, str) and bool(iss.strip())
    if not has_iss:
        findings.append(Finding(RULES["OIDC-TOK-004"], source, "$.payload.iss"))

    aud = payload.get("aud")
    has_aud = (isinstance(aud, str) and bool(aud.strip())) or (
        isinstance(aud, list) and any(isinstance(item, str) and bool(item.strip()) for item in aud)
    )
    if not has_aud:
        findings.append(Finding(RULES["OIDC-TOK-005"], source, "$.payload.aud"))

    target_issuer = expected_issuer
    if target_issuer is None and discovery is not None and isinstance(discovery.get("issuer"), str):
        target_issuer = discovery["issuer"]
    if has_iss and target_issuer is not None and iss != target_issuer:
        findings.append(Finding(RULES["OIDC-TOK-006"], source, "$.payload.iss"))

    iat = _timestamp(payload.get("iat"))
    if exp is not None and (iat is None or iat >= exp):
        findings.append(Finding(RULES["OIDC-TOK-008"], source, "$.payload.iat"))
    elif exp is not None and iat is not None:
        lifetime = int(exp - iat)
        if lifetime > max_access_token_lifetime:
            findings.append(
                Finding(
                    RULES["OIDC-TOK-007"],
                    source,
                    "$.payload.exp",
                    f"Token lifetime is {lifetime} seconds; "
                    f"configured maximum is {max_access_token_lifetime} seconds.",
                )
            )
    return findings
