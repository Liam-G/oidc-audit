from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from oidc_audit.loaders import ConfigurationError, load_structured_file, parse_jwt
from oidc_audit.rules.clients import audit_auth0, audit_entra, audit_keycloak
from oidc_audit.rules.keys import audit_jwks
from oidc_audit.rules.metadata import audit_metadata
from oidc_audit.rules.tokens import audit_token

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
EXAMPLES = ROOT / "examples"


def load(path: Path) -> dict[str, object]:
    value = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def ids(findings: object) -> set[str]:
    return {finding.rule.id for finding in findings}  # type: ignore[union-attr]


def _make_jwt(header: dict[str, Any], payload: dict[str, Any], signature: str = "sig") -> str:
    def encode(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{encode(header)}.{encode(payload)}.{signature}"


def test_bad_discovery_exercises_every_metadata_rule() -> None:
    findings = audit_metadata(
        load(FIXTURES / "bad-discovery.json"),
        "bad-discovery.json",
        "https://login.example.test/realms/bad",
    )
    assert ids(findings) == {f"OIDC-META-{number:03}" for number in range(1, 10)}
    # A remote issuer gets no loopback exemption: both HTTP endpoints are reported.
    assert sum(item.rule.id == "OIDC-META-002" for item in findings) == 2


def test_good_discovery_is_clean() -> None:
    findings = audit_metadata(
        load(FIXTURES / "good-discovery.json"),
        "good-discovery.json",
        "https://login.example.test/realms/good",
    )
    assert findings == []


def test_bad_jwks_exercises_every_key_rule() -> None:
    findings = audit_jwks(load(FIXTURES / "bad-jwks.json"), "bad-jwks.json")
    assert ids(findings) == {f"OIDC-KEY-{number:03}" for number in range(1, 9)}
    assert sum(item.rule.id == "OIDC-KEY-006" for item in findings) == 2


def test_good_jwks_is_clean() -> None:
    assert audit_jwks(load(FIXTURES / "good-jwks.json"), "good-jwks.json") == []


def test_bad_realm_exercises_every_client_rule_without_secret_values() -> None:
    realm = load(EXAMPLES / "bad-realm.json")
    findings = audit_keycloak(realm, "bad-realm.json")
    assert ids(findings) == {f"OIDC-CLIENT-{number:03}" for number in range(1, 10)}
    assert "deliberately-redacted" not in repr(findings)


def test_good_realm_is_false_positive_gate() -> None:
    assert audit_keycloak(load(EXAMPLES / "good-realm.json"), "good-realm.json") == []


def test_fresh_keycloak_export_is_clean_by_default() -> None:
    realm = load(FIXTURES / "keycloak-26-fresh.json")
    assert audit_keycloak(realm, "keycloak-26-fresh.json") == []
    assert audit_keycloak(realm, "keycloak-26-fresh.json", include_builtin_clients=True)


def confidential_client(**fields: object) -> dict[str, object]:
    return {"clientId": "custom-client", "publicClient": False, **fields}


@pytest.mark.parametrize(
    "redirect",
    [
        "*",
        "/*",
        "/realms/example/account/*",
        "//external.example.test/*",
        "https://app.example.test/*",
    ],
)
def test_every_wildcard_redirect_is_reported(redirect: str) -> None:
    realm = {
        "clients": [
            confidential_client(rootUrl="https://app.example.test", redirectUris=[redirect])
        ]
    }
    assert ids(audit_keycloak(realm, "wildcard.json")) == {"OIDC-CLIENT-001"}


def test_masked_secret_is_not_secret_material() -> None:
    realm = {"clients": [{**confidential_client(), "secret": "**********"}]}
    assert audit_keycloak(realm, "masked.json") == []
    realm = {"clients": [{**confidential_client(), "secret": "real-value"}]}
    assert ids(audit_keycloak(realm, "unmasked.json")) == {"OIDC-CLIENT-009"}


def test_pkce_applies_only_to_browser_flow_clients() -> None:
    client = {"clientId": "cli-tool", "publicClient": True, "standardFlowEnabled": False}
    realm = {"revokeRefreshToken": True, "clients": [client]}
    assert audit_keycloak(realm, "cli.json") == []
    client["standardFlowEnabled"] = True
    assert ids(audit_keycloak(realm, "browser.json")) == {"OIDC-CLIENT-004"}


def test_keycloak_metadata_reports_realm_wide_capabilities_as_info() -> None:
    document = load(FIXTURES / "good-discovery.json")
    document["response_types_supported"] = ["code", "id_token token"]
    document["grant_types_supported"] = ["authorization_code", "password"]
    findings = audit_metadata(document, "keycloak.json")
    assert ids(findings) == {"OIDC-META-010", "OIDC-META-011"}
    assert all(str(item.rule.severity) == "info" for item in findings)
    document["issuer"] = "https://login.example.test/oauth2"
    assert ids(audit_metadata(document, "generic.json")) == {"OIDC-META-003", "OIDC-META-004"}


def test_loopback_http_jwks_uri_is_accepted_on_a_loopback_issuer() -> None:
    document = load(FIXTURES / "good-discovery.json")
    document["issuer"] = "http://127.0.0.1:8080/realms/good"
    document["jwks_uri"] = "http://127.0.0.1:8080/realms/good/protocol/openid-connect/certs"
    assert audit_metadata(document, "lab.json") == []
    document["jwks_uri"] = "http://login.example.test/certs"
    assert ids(audit_metadata(document, "remote.json")) == {"OIDC-META-009"}


def test_loopback_http_jwks_uri_is_reported_on_a_remote_issuer() -> None:
    document = load(FIXTURES / "good-discovery.json")
    document["jwks_uri"] = "http://127.0.0.1:9000/internal"
    assert ids(audit_metadata(document, "remote.json")) == {"OIDC-META-009"}


@pytest.mark.parametrize(
    ("root_url", "expected"),
    [
        ("http://app.example.test", {"OIDC-CLIENT-002"}),
        ("https://app.example.test", set()),
        ("${authBaseUrl}", set()),
        (None, set()),
    ],
)
def test_relative_redirect_is_checked_against_root_url(
    root_url: str | None, expected: set[str]
) -> None:
    client = confidential_client(redirectUris=["/callback"])
    if root_url is not None:
        client["rootUrl"] = root_url
    assert ids(audit_keycloak({"clients": [client]}, "relative.json")) == expected


def test_auth0_bad_and_good_json_and_yaml_fixtures() -> None:
    bad_json = load_structured_file(EXAMPLES / "bad-auth0.json")
    findings = audit_auth0(bad_json, "bad-auth0.json")
    assert ids(findings) == {f"OIDC-CLIENT-{number:03}" for number in range(1, 10)}
    assert "deliberately-redacted-auth0-secret" not in repr(findings)

    good_json = load_structured_file(EXAMPLES / "good-auth0.json")
    assert audit_auth0(good_json, "good-auth0.json") == []

    bad_yaml = load_structured_file(FIXTURES / "bad-auth0.yaml")
    yaml_findings = audit_auth0(bad_yaml, "bad-auth0.yaml")
    assert ids(yaml_findings) == {f"OIDC-CLIENT-{number:03}" for number in range(1, 10)}
    assert "leaked-yaml-secret-value" not in repr(yaml_findings)

    good_yaml = load_structured_file(FIXTURES / "good-auth0.yaml")
    assert audit_auth0(good_yaml, "good-auth0.yaml") == []


def test_auth0_supports_client_list_single_client_and_edge_cases() -> None:
    single_client = {
        "client_id": "single01",
        "app_type": "spa",
        "oidc_conformant": True,
        "code_challenge_method": "plain",
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code"],
        "callbacks": ["https://app.example.test/cb"],
        "token_lifetime": 3600,
    }
    assert ids(audit_auth0(single_client, "single.json")) == {"OIDC-CLIENT-004", "OIDC-CLIENT-007"}

    client_list = [
        {"global": True, "name": "All Applications", "client_secret": "ignored"},
        {
            "name": "web-no-auth",
            "app_type": "regular_web",
            "token_endpoint_auth_method": "none",
            "client_secret": "@@PLACEHOLDER@@",
        },
    ]
    assert ids(audit_auth0(client_list, "list.json")) == {"OIDC-CLIENT-004"}
    with pytest.raises(ConfigurationError, match="no clients"):
        audit_auth0({"tenant": {"friendly_name": "empty"}}, "empty.json")
    with pytest.raises(ConfigurationError):
        audit_auth0("invalid", "bad.json")


def test_entra_v2_and_v1_bad_and_good_fixtures() -> None:
    bad_v2 = load(EXAMPLES / "bad-entra.json")
    v2_findings = audit_entra(bad_v2, "bad-entra.json")
    assert ids(v2_findings) == {
        "OIDC-CLIENT-001",
        "OIDC-CLIENT-002",
        "OIDC-CLIENT-003",
        "OIDC-CLIENT-005",
        "OIDC-CLIENT-006",
        "OIDC-CLIENT-009",
    }
    assert "deliberately-redacted-entra-secret" not in repr(v2_findings)

    good_v2 = load(EXAMPLES / "good-entra.json")
    assert audit_entra(good_v2, "good-entra.json") == []

    bad_v1 = load(FIXTURES / "bad-entra-v1.json")
    v1_findings = audit_entra(bad_v1, "bad-entra-v1.json")
    assert ids(v1_findings) == {
        "OIDC-CLIENT-001",
        "OIDC-CLIENT-002",
        "OIDC-CLIENT-003",
        "OIDC-CLIENT-005",
        "OIDC-CLIENT-006",
        "OIDC-CLIENT-007",
        "OIDC-CLIENT-009",
    }
    assert "deliberately-redacted-v1-secret" not in repr(v1_findings)

    good_v1 = load(FIXTURES / "good-entra-v1.json")
    assert audit_entra(good_v1, "good-entra-v1.json") == []


def test_entra_supports_graph_wrapper_array_and_legacy_reply_urls() -> None:
    wrapper = {
        "environment": "production",
        "value": [
            {
                "appId": "app-1",
                "replyUrls": ["http://localhost:3000/cb"],
            },
        ],
    }
    assert ids(audit_entra(wrapper, "graph.json")) == {"OIDC-CLIENT-003"}
    assert ids(audit_entra([{"displayName": "arr", "isFallbackPublicClient": True}], "a.json")) == {
        "OIDC-CLIENT-006"
    }
    with pytest.raises(ConfigurationError):
        audit_entra(123, "bad.json")


def test_token_audit_clean_and_all_rules() -> None:
    discovery = load(FIXTURES / "good-discovery.json")
    good_jwt = _make_jwt(
        {"alg": "RS256", "typ": "JWT", "kid": "k1"},
        {
            "iss": "https://login.example.test/realms/good",
            "sub": "user-123",
            "aud": "my-client",
            "iat": 1_700_000_000,
            "exp": 1_700_000_600,
        },
    )
    assert audit_token(parse_jwt(good_jwt), "<cli-token>", discovery=discovery) == []

    # alg=none, missing exp/iss/aud
    unsigned_jwt = _make_jwt({"alg": "none"}, {"sub": "user-123"}, signature="")
    assert ids(audit_token(parse_jwt(unsigned_jwt), "<cli-token>", discovery=discovery)) == {
        "OIDC-TOK-001",
        "OIDC-TOK-003",
        "OIDC-TOK-004",
        "OIDC-TOK-005",
    }

    # empty signature even with RS256 header
    empty_sig_jwt = _make_jwt(
        {"alg": "RS256"},
        {
            "iss": "https://login.example.test/realms/good",
            "aud": ["api-a"],
            "iat": 100,
            "exp": 400,
        },
        signature="",
    )
    assert ids(audit_token(parse_jwt(empty_sig_jwt), "<cli-token>", discovery=discovery)) == {
        "OIDC-TOK-001"
    }

    # wrong alg, wrong iss, long lifetime
    bad_jwt = _make_jwt(
        {"alg": "HS256"},
        {
            "iss": "https://rogue.example.test/realms/other",
            "aud": "my-client",
            "iat": 1_700_000_000,
            "exp": 1_700_010_000,
        },
    )
    findings = audit_token(
        parse_jwt(bad_jwt),
        "<cli-token>",
        discovery=discovery,
        max_access_token_lifetime=900,
    )
    assert ids(findings) == {"OIDC-TOK-002", "OIDC-TOK-006", "OIDC-TOK-007"}
    assert "rogue.example.test" not in repr(findings)


def test_rule_functions_reject_unrelated_shapes() -> None:
    for audit, document in (
        (audit_jwks, {}),
        (audit_jwks, {"keys": [None]}),
        (audit_keycloak, {}),
        (audit_keycloak, {"clients": [None]}),
    ):
        with pytest.raises(ConfigurationError, match="empty"):
            audit(document, "empty")
    assert audit_metadata({"authorization_endpoint": 42}, "partial")
