"""Inputs that 0.3.0 reported as clean, misread, or crashed on."""

from __future__ import annotations

import base64
import copy
import json
import socket
import ssl
import sys
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from oidc_audit import cli, fetching
from oidc_audit.loaders import ConfigurationError, parse_jwt
from oidc_audit.loaders.yaml_loader import _parse_yaml_subset
from oidc_audit.models import Finding
from oidc_audit.rules.clients import audit_auth0, audit_entra, audit_keycloak
from oidc_audit.rules.keys import audit_jwks
from oidc_audit.rules.metadata import audit_metadata
from oidc_audit.rules.tokens import audit_token

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
EXAMPLES = ROOT / "examples"


def ids(findings: list[Finding]) -> set[str]:
    return {finding.rule.id for finding in findings}


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def jwt(payload: str, header: str = '{"alg":"RS256"}') -> str:
    parts = (header, payload, "signature")
    return ".".join(base64.urlsafe_b64encode(p.encode()).decode().rstrip("=") for p in parts)


@pytest.mark.parametrize("option", ["--keycloak", "--auth0", "--entra", "--jwks"])
@pytest.mark.parametrize("content", ['{"foo": 1}', "{}", '{"clients": {}, "keys": {}}'])
def test_unrelated_file_is_an_error_not_a_clean_result(
    option: str, content: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "input.json"
    path.write_text(content, encoding="utf-8")
    assert cli.run(["lint", option, str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert str(path) in captured.err


def test_diff_rejects_an_unrelated_current_export(tmp_path: Path) -> None:
    other = tmp_path / "other.json"
    other.write_text('{"foo": 1}', encoding="utf-8")
    baseline = str(EXAMPLES / "good-realm.json")
    assert cli.run(["diff", "--baseline", baseline, "--current", str(other)]) == 1


@pytest.mark.parametrize(
    "audit, document",
    [
        (audit_keycloak, {"clients": [None]}),
        (audit_keycloak, {"clients": [{"clientId": "a", "redirectUris": "http://x.test/*"}]}),
        (audit_keycloak, {"clients": [{"clientId": "a", "redirectUris": [{"uri": "x"}]}]}),
        (audit_auth0, [None]),
        (audit_auth0, {"clients": [{"name": "a", "callbacks": "http://x.test/*"}]}),
        (audit_auth0, {"clients": [{"name": "a", "grant_types": "password"}]}),
        (audit_entra, [{"foo": 1}]),
        (audit_entra, {"appId": "a", "web": {"redirectUris": "http://x.test"}}),
        (audit_entra, {"appId": "a", "web": "http://x.test"}),
        (audit_entra, {"appId": "a", "replyUrlsWithType": ["http://x.test"]}),
        (audit_jwks, {"keys": [None]}),
    ],
)
def test_malformed_entries_are_errors(audit: Callable[..., Any], document: Any) -> None:
    with pytest.raises(ConfigurationError, match="input"):
        audit(document, "input")


def test_empty_but_well_formed_exports_are_clean() -> None:
    assert audit_keycloak({"realm": "a", "clients": []}, "input") == []
    assert audit_auth0({"tenant": {"friendly_name": "a"}, "clients": []}, "input") == []
    assert audit_entra({"value": []}, "input") == []
    assert audit_jwks({"keys": []}, "input") == []


@pytest.mark.parametrize(
    "value", [123, ["https://id.test/authorize"], {"url": "x"}, "", "https://["]
)
def test_unusable_endpoints_are_reported(value: Any) -> None:
    document = {**load(FIXTURES / "good-discovery.json"), "authorization_endpoint": value}
    findings = audit_metadata(document, "input")
    assert [(item.rule.id, item.path) for item in findings] == [
        ("OIDC-META-002", "$.authorization_endpoint")
    ]


def test_capabilities_written_as_a_string_are_checked() -> None:
    document = {
        **load(FIXTURES / "good-discovery.json"),
        "grant_types_supported": "authorization_code password",
        "response_types_supported": "token",
        "id_token_signing_alg_values_supported": "none",
    }
    # The fixture is a Keycloak issuer, where the first two are informational.
    expected = {"OIDC-META-010", "OIDC-META-011", "OIDC-META-006"}
    assert expected <= ids(audit_metadata(document, "input"))


@pytest.mark.parametrize("exp", ["1e400", "-1e400", "NaN", "Infinity", "1" + "0" * 400, "true"])
def test_token_without_a_usable_expiry(exp: str) -> None:
    token = parse_jwt(jwt(f'{{"iss":"https://id.test","aud":"a","iat":1.5,"exp":{exp}}}'))
    assert ids(audit_token(token, "input")) == {"OIDC-TOK-003"}


@pytest.mark.parametrize("iat", ['"iat":2000,', "", '"iat":"1000",', '"iat":1e400,'])
def test_token_lifetime_that_cannot_be_checked_is_reported(iat: str) -> None:
    token = parse_jwt(jwt(f'{{"iss":"https://id.test","aud":"a",{iat}"exp":1500}}'))
    assert ids(audit_token(token, "input")) == {"OIDC-TOK-008"}


@pytest.mark.parametrize("content", ["[" * 200_000, "1" * 6000, '{"clients":' * 100_000])
@pytest.mark.parametrize("suffix", [".json", ".yaml"])
def test_hostile_json_is_a_clean_error(
    content: str, suffix: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / f"input{suffix}"
    path.write_text(content, encoding="utf-8")
    for option in ("--auth0", "--entra", "--keycloak", "--jwks", "--discovery"):
        assert cli.run(["lint", option, str(path)]) == 1
    assert capsys.readouterr().err.count("oidc-audit: error:") == 5
    with pytest.raises(ConfigurationError):
        parse_jwt(jwt(content))


def test_rsa_modulus_that_cannot_be_read() -> None:
    key = {"kty": "RSA", "kid": "a", "use": "sig", "alg": "RS256", "e": "AQAB"}
    for modulus in ({"n": "!!!!"}, {"n": 5}, {}):
        (finding,) = audit_jwks({"keys": [{**key, **modulus}]}, "input")
        assert finding.rule.id == "OIDC-KEY-003"
        assert "0 bits" not in str(finding.message)
        assert "cannot be read" in str(finding.message)


def test_redirect_uri_that_cannot_be_parsed_is_reported() -> None:
    realm = load(EXAMPLES / "good-realm.json")
    realm["clients"][0]["redirectUris"] = ["http://[::1", "http://x.test/cb"]
    findings = audit_keycloak(realm, "input")
    assert [item.path for item in findings if item.rule.id == "OIDC-CLIENT-002"] == [
        "$.clients[0].redirectUris[0]",
        "$.clients[0].redirectUris[1]",
    ]


LIFETIMES: tuple[tuple[Callable[[Any], Any], Callable[..., Any]], ...] = (
    (lambda value: {"accessTokenLifespan": value, "clients": [{"clientId": "a"}]}, audit_keycloak),
    (
        lambda value: {
            "clients": [{"clientId": "a", "attributes": {"access.token.lifespan": value}}]
        },
        audit_keycloak,
    ),
    (lambda value: [{"name": "a", "token_lifetime": value}], audit_auth0),
    (
        lambda value: [{"name": "a", "jwt_configuration": {"lifetime_in_seconds": value}}],
        audit_auth0,
    ),
    (lambda value: {"resourceServers": [{"name": "a", "token_lifetime": value}]}, audit_auth0),
    (lambda value: {"appId": "a", "accessTokenLifetime": value}, audit_entra),
)


@pytest.mark.parametrize("build, audit", LIFETIMES)
def test_no_lifetime_goes_unchecked(build: Callable[[Any], Any], audit: Callable[..., Any]) -> None:
    for value in (86400, 86400.0, "86400", "9" * 19, "9" * 5000, float("inf"), "1.00:00:00"):
        assert "OIDC-CLIENT-007" in ids(audit(build(value), "input")), str(value)[:30]
    for value in (300, "300", "", None):
        assert "OIDC-CLIENT-007" not in ids(audit(build(value), "input")), value
    for value in ("1_000_000", "0x1F4240", "24h", "\u0661\u0662", True, [], float("nan"), -2, "-2"):
        with pytest.raises(ConfigurationError, match="number of seconds"):
            audit(build(value), "input")
    for value in (-1, -1.0, "-1"):
        if audit is audit_keycloak:  # valid until the session ends, 10 hours by default
            assert "OIDC-CLIENT-007" in ids(audit(build(value), "input")), value
        else:
            with pytest.raises(ConfigurationError, match="number of seconds"):
                audit(build(value), "input")


@pytest.mark.parametrize(
    "realm, attributes, expected",
    [
        ({}, {}, 36000),
        ({"ssoSessionMaxLifespan": 0}, {}, 36000),
        ({"ssoSessionMaxLifespan": 7200}, {}, 7200),
        ({"ssoSessionMaxLifespan": 600}, {}, None),
        ({"ssoSessionMaxLifespan": 600, "ssoSessionMaxLifespanRememberMe": 86400}, {}, 86400),
        ({"clientSessionMaxLifespan": 1800}, {}, 1800),
        ({"clientSessionMaxLifespan": 1800}, {"client.session.max.lifespan": "3600"}, 3600),
        ({"clientSessionMaxLifespan": 1800}, {"client.session.max.lifespan": "-1"}, 1800),
        ({"ssoSessionMaxLifespan": 7200}, {"client.session.max.lifespan": "86400"}, 7200),
    ],
)
def test_keycloak_token_that_lasts_as_long_as_the_session(
    realm: dict[str, Any], attributes: dict[str, Any], expected: int | None
) -> None:
    client = {"clientId": "a", "attributes": attributes}
    findings = audit_keycloak({"accessTokenLifespan": -1, **realm, "clients": [client]}, "input")
    details = [item.message for item in findings if item.rule.id == "OIDC-CLIENT-007"]
    assert len(details) == (expected is not None)
    assert all(f"lifetime is {expected} seconds" in str(detail) for detail in details)


REPLACEMENTS: tuple[Any, ...] = (
    *(None, True, 7, float("inf"), "x", "http://["),
    *([], [1], [[]], {}, {"a": 1}),
)


def _mutations(node: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    if path:
        yield path
    items: Any = ()
    if isinstance(node, dict):
        items = node.items()
    elif isinstance(node, list):
        items = enumerate(node)
    for key, value in items:
        yield from _mutations(value, (*path, key))


@pytest.mark.parametrize(
    "audit, path",
    [
        (audit_keycloak, EXAMPLES / "bad-realm.json"),
        (audit_auth0, EXAMPLES / "bad-auth0.json"),
        (audit_entra, EXAMPLES / "bad-entra.json"),
        (audit_entra, FIXTURES / "bad-entra-v1.json"),
        (audit_jwks, FIXTURES / "bad-jwks.json"),
        (audit_metadata, FIXTURES / "bad-discovery.json"),
    ],
)
def test_no_wrong_type_causes_a_traceback(audit: Callable[..., Any], path: Path) -> None:
    original = load(path)
    for target in _mutations(original):
        for replacement in REPLACEMENTS:
            document = copy.deepcopy(original)
            parent = document
            for key in target[:-1]:
                parent = parent[key]
            parent[target[-1]] = replacement
            try:
                audit(document, "input")
            except ConfigurationError:
                pass


@pytest.mark.parametrize(
    "text, expected",
    [
        (
            'clients:\n  - {name: "a, b", callbacks: ["http://x.test/*"]}',
            {"clients": [{"name": "a, b", "callbacks": ["http://x.test/*"]}]},
        ),
        (
            '- {"name":"a","callbacks":["http://x.test/*"]}',
            [{"name": "a", "callbacks": ["http://x.test/*"]}],
        ),
        ("- [a, b]\n- 'c: d'", [["a", "b"], "c: d"]),
        ("name: Liam's app # note", {"name": "Liam's app"}),
        (
            "callbacks: [http://x.test/it's, http://y.test/*]",
            {"callbacks": ["http://x.test/it's", "http://y.test/*"]},
        ),
        ("---\na: 1\n", {"a": 1}),
        ("secret: @@SECRET@@", {"secret": "@@SECRET@@"}),
        ("a: 0\nb: -12\nc: 1.5", {"a": 0, "b": -12, "c": 1.5}),
        *(
            (f"a: {text}", {"a": text})
            for text in ("10.0.0.1", "1.2.3", "2024-01-01", "client_1", "1a_b", "e10", "0abc")
        ),
    ],
)
def test_yaml_subset_reads(text: str, expected: Any) -> None:
    assert _parse_yaml_subset(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "a: [b,",
        "a: {b: c",
        'a: "b',
        "a: 'b",
        "a: 'b' c",
        "a: |\n  b",
        "a: >-\n  b",
        "a: &anchor b",
        "a: *anchor",
        "a: !!str b",
        "a: 1\n---\na: 2",
        "a: 1\na: 2",
        *(f"a: {number}" for number in ("1_000_000", "0x1F4240", "010", "1:30:00", ".inf", "1e9")),
        "a: " + "9" * 2000,
    ],
)
def test_yaml_subset_refuses_what_it_cannot_read(text: str) -> None:
    with pytest.raises(ConfigurationError, match=r"oidc-audit\[yaml\]"):
        _parse_yaml_subset(text)


@pytest.mark.parametrize("unit", ["1", "_", ".", "1_", "1.", ":1", "0", "-"])
def test_long_yaml_scalars_are_read_in_linear_time(unit: str) -> None:
    started = time.process_time()
    try:
        _parse_yaml_subset("a: " + unit * 100_000 + "x")
    except ConfigurationError:
        pass
    assert time.process_time() - started < 5


@pytest.mark.parametrize("parser", ["pyyaml", "subset"])
def test_yaml_errors_name_the_line_but_not_its_content(
    parser: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if parser == "pyyaml":
        pytest.importorskip("yaml")
    else:
        monkeypatch.setitem(sys.modules, "yaml", None)
    path = tmp_path / "tenant.yaml"
    for value in ('"hunter2secret', "'hunter2secret' x", "[hunter2secret", "&a hunter2secret: :"):
        path.write_text(f"clients:\n  - name: a\n    client_secret: {value}\n", encoding="utf-8")
        assert cli.run(["lint", "--auth0", str(path)]) == 1
        error = capsys.readouterr().err
        assert "line" in error and str(path) in error
        assert "client_secret" not in error
        assert "hunter2secret" not in error


@pytest.mark.parametrize("timeout", ["nan", "inf", "0", "1e300"])
def test_unusable_timeout_is_a_clean_error(timeout: str) -> None:
    assert cli.run(["lint", "--issuer", "https://id.test", "--timeout", timeout]) == 1


def _addrinfo(address: str) -> list[tuple[Any, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))]


def test_connection_uses_the_address_that_was_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    """A second DNS answer must not redirect the request to a private address."""
    answers = [_addrinfo("93.184.216.34"), _addrinfo("169.254.169.254")]
    monkeypatch.setattr(fetching.socket, "getaddrinfo", lambda *a, **kw: answers.pop(0))
    connected: list[tuple[str, int]] = []

    def refuse(address: tuple[str, int], *args: Any, **kwargs: Any) -> Any:
        connected.append(address)
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(fetching.socket, "create_connection", refuse)
    with pytest.raises(ConfigurationError, match="unable to fetch"):
        fetching.fetch_json("https://rebind.test/config")
    assert connected == [("93.184.216.34", 443)]


def test_pinned_request_keeps_the_host_name(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.headers.get("Host"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.handle_request)
    thread.start()
    try:
        port = server.server_port
        status, _, body = fetching._request_once(f"http://id.test:{port}/x", 5.0, ("127.0.0.1",))
    finally:
        thread.join(5)
        server.server_close()
    assert (status, body, seen) == (200, b"{}", [f"id.test:{port}"])


def test_pinned_tls_is_verified_against_the_host_name(monkeypatch: pytest.MonkeyPatch) -> None:
    names: list[str] = []

    class Context(ssl.SSLContext):
        def __new__(cls) -> Context:
            return super().__new__(cls, ssl.PROTOCOL_TLS_CLIENT)

        def wrap_socket(self, sock: Any, server_hostname: str, **_: Any) -> Any:  # type: ignore[override]
            names.append(server_hostname)
            raise OSError("stop here")

    class Socket:
        def close(self) -> None:
            names.append("closed")

    monkeypatch.setattr(fetching.ssl, "create_default_context", Context)
    monkeypatch.setattr(fetching.socket, "create_connection", lambda *a, **kw: Socket())
    with pytest.raises(ConfigurationError, match="stop here"):
        fetching._request_once("https://id.test/x", 5.0, ("93.184.216.34",))
    assert names == ["id.test", "closed"]


@pytest.mark.parametrize("address", ["64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1"])
def test_private_addresses_inside_ipv6_are_restricted(
    address: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fetching.socket, "getaddrinfo", lambda *a, **kw: _addrinfo(address))
    with pytest.raises(ConfigurationError, match="restricted IP"):
        fetching.fetch_json("https://id.test/config")


def test_invalid_port_is_a_clean_error() -> None:
    with pytest.raises(ConfigurationError, match="port"):
        fetching.fetch_json("https://id.test:99999/config")


@pytest.mark.parametrize("arguments", [[], ["--nope"], ["lint", "--nope"], ["diff"], ["nope"]])
def test_usage_errors_do_not_look_like_findings(arguments: list[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        cli.run(arguments)
    assert stopped.value.code == 1
