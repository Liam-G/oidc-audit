"""Authorization-server and OpenID Provider metadata checks."""

from __future__ import annotations

import re
from typing import Any

from ..catalog import RULES
from ..models import Finding
from ..urls import is_loopback_url, is_secure_url, split_url

ENDPOINT_FIELDS = (
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "registration_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "end_session_endpoint",
    "pushed_authorization_request_endpoint",
    "device_authorization_endpoint",
)

KEYCLOAK_ISSUER_PATH = re.compile(r"/realms/[^/]+/?$")


def _is_keycloak(document: dict[str, Any]) -> bool:
    """Keycloak advertises every grant and response type it supports realm-wide,
    whatever individual clients allow, so those two rules only mean something
    once the realm export is audited."""
    issuer = document.get("issuer")
    parsed = split_url(issuer) if isinstance(issuer, str) else None
    return parsed is not None and bool(KEYCLOAK_ISSUER_PATH.search(parsed.path))


def _strings(value: Any) -> list[str]:
    """A list of strings, also when a single space-separated string was published."""
    if isinstance(value, str):
        return value.split()
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def audit_metadata(
    document: dict[str, Any], source: str, expected_issuer: str | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    issuer = document.get("issuer")
    if expected_issuer is not None and issuer != expected_issuer:
        findings.append(Finding(RULES["OIDC-META-001"], source, "$.issuer"))

    # Loopback HTTP endpoints are only acceptable on a loopback development issuer.
    local_issuer = isinstance(issuer, str) and is_loopback_url(issuer)
    for field in ENDPOINT_FIELDS:
        value = document.get(field)
        if value is None:
            continue
        if not isinstance(value, str):
            problem = f"{field} is not a URL string."
        elif not is_secure_url(value, allow_loopback_http=local_issuer):
            problem = f"{field} is not a valid HTTPS URL."
        else:
            continue
        findings.append(Finding(RULES["OIDC-META-002"], source, f"$.{field}", problem))

    keycloak = _is_keycloak(document)
    response_types = _strings(document.get("response_types_supported"))
    if any("token" in item.split() for item in response_types):
        rule_id = "OIDC-META-010" if keycloak else "OIDC-META-003"
        findings.append(Finding(RULES[rule_id], source, "$.response_types_supported"))

    if "password" in _strings(document.get("grant_types_supported")):
        rule_id = "OIDC-META-011" if keycloak else "OIDC-META-004"
        findings.append(Finding(RULES[rule_id], source, "$.grant_types_supported"))

    pkce = document.get("code_challenge_methods_supported")
    if not isinstance(pkce, list) or "S256" not in pkce:
        findings.append(
            Finding(RULES["OIDC-META-005"], source, "$.code_challenge_methods_supported")
        )

    algorithms = _strings(document.get("id_token_signing_alg_values_supported"))
    if "none" in algorithms:
        findings.append(
            Finding(RULES["OIDC-META-006"], source, "$.id_token_signing_alg_values_supported")
        )
    signed_algorithms = [item for item in algorithms if item != "none"]
    if signed_algorithms and all(item.startswith("HS") for item in signed_algorithms):
        findings.append(
            Finding(RULES["OIDC-META-007"], source, "$.id_token_signing_alg_values_supported")
        )

    if not document.get("pushed_authorization_request_endpoint"):
        findings.append(
            Finding(RULES["OIDC-META-008"], source, "$.pushed_authorization_request_endpoint")
        )

    jwks_uri = document.get("jwks_uri")
    if not isinstance(jwks_uri, str) or not is_secure_url(
        jwks_uri, allow_loopback_http=local_issuer
    ):
        findings.append(Finding(RULES["OIDC-META-009"], source, "$.jwks_uri"))
    return findings
