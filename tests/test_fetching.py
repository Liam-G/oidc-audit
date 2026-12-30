from __future__ import annotations

import http.client
import json
import socket
from typing import Any

import pytest

from oidc_audit import fetching
from oidc_audit.loaders import ConfigurationError


def _fake_addrinfo(ip: str, port: int = 443) -> list[tuple[Any, ...]]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr: tuple[Any, ...] = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]


@pytest.fixture(autouse=True)
def _default_public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent any live DNS lookup in unit tests; default to a public IP."""

    def fake_getaddrinfo(
        host: str, port: Any, *_args: Any, **_kwargs: Any
    ) -> list[tuple[Any, ...]]:
        if host in {"localhost", "127.0.0.1"}:
            return _fake_addrinfo("127.0.0.1", int(port or 80))
        if host == "::1":
            return _fake_addrinfo("::1", int(port or 80))
        return _fake_addrinfo("93.184.216.34", int(port or 443))

    monkeypatch.setattr(fetching.socket, "getaddrinfo", fake_getaddrinfo)


def test_fetch_json_follows_bounded_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = iter(
        [
            (302, {"location": "/metadata"}, b""),
            (200, {"content-type": "application/json"}, b'{"issuer":"https://id.test"}'),
        ]
    )
    calls: list[tuple[str, float]] = []

    def fake_request(
        url: str, timeout: float, addresses: tuple[str, ...] = ()
    ) -> tuple[int, dict[str, str], bytes]:
        calls.append((url, timeout))
        return next(responses)

    monkeypatch.setattr(fetching, "_request_once", fake_request)
    final_url, document = fetching.fetch_json("https://id.test/start", timeout=4.0)
    assert final_url == "https://id.test/metadata"
    assert document == {"issuer": "https://id.test"}
    assert calls == [("https://id.test/start", 4.0), ("https://id.test/metadata", 4.0)]


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("ftp://id.test/config", "absolute HTTP"),
        ("https://user:pass@id.test/config", "credentials"),
        ("http://id.test/config", "plain HTTP"),
    ],
)
def test_fetch_json_rejects_unsafe_urls(url: str, message: str) -> None:
    with pytest.raises(ConfigurationError, match=message):
        fetching.fetch_json(url)


def test_loopback_http_is_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        fetching,
        "_request_once",
        lambda url, timeout, addresses=(): (200, {}, b"{}"),
    )
    assert fetching.fetch_json("http://127.0.0.1:8080/config")[1] == {}
    assert fetching.fetch_json("http://localhost:8080/config")[1] == {}


@pytest.mark.parametrize(
    ("response", "message"),
    [
        ((404, {}, b"{}"), "HTTP 404"),
        ((302, {}, b""), "no Location"),
        ((200, {}, b"not-json"), "invalid JSON"),
        ((200, {}, b"[]"), "must be an object"),
    ],
)
def test_fetch_json_reports_bad_responses(
    monkeypatch: pytest.MonkeyPatch,
    response: tuple[int, dict[str, str], bytes],
    message: str,
) -> None:
    monkeypatch.setattr(fetching, "_request_once", lambda url, timeout, addresses=(): response)
    with pytest.raises(ConfigurationError, match=message):
        fetching.fetch_json("https://id.test/config")


def test_fetch_json_rejects_too_many_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        fetching,
        "_request_once",
        lambda url, timeout, addresses=(): (302, {"location": "/again"}, b""),
    )
    with pytest.raises(ConfigurationError, match="too many redirects"):
        fetching.fetch_json("https://id.test/start")


def test_fetch_json_rejects_https_downgrade(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        fetching,
        "_request_once",
        lambda url, timeout, addresses=(): (302, {"location": "http://localhost/config"}, b""),
    )
    with pytest.raises(ConfigurationError, match="must not redirect"):
        fetching.fetch_json("https://id.test/start")


def test_fetch_issuer_gets_discovery_then_jwks(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_fetch(
        url: str, *, timeout: float, allow_private_ips: bool | None = None
    ) -> tuple[str, dict[str, Any]]:
        calls.append(url)
        assert allow_private_ips is False
        if url.endswith("openid-configuration"):
            return url, {"issuer": "https://id.test/realm", "jwks_uri": "https://keys.test/jwks"}
        return url, {"keys": []}

    monkeypatch.setattr(fetching, "fetch_json", fake_fetch)
    documents = fetching.fetch_issuer("https://id.test/realm", timeout=3.0)
    assert documents.jwks == {"keys": []}
    assert calls == [
        "https://id.test/realm/.well-known/openid-configuration",
        "https://keys.test/jwks",
    ]


def test_fetch_issuer_does_not_fetch_missing_or_insecure_jwks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    documents = [
        {"issuer": "https://id.test"},
        {"issuer": "https://id.test", "jwks_uri": "http://keys.test/jwks"},
    ]

    def fake_fetch(
        url: str, *, timeout: float, allow_private_ips: bool | None = None
    ) -> tuple[str, dict[str, Any]]:
        return url, documents.pop(0)

    monkeypatch.setattr(fetching, "fetch_json", fake_fetch)
    assert fetching.fetch_issuer("https://id.test").jwks_url is None
    insecure = fetching.fetch_issuer("https://id.test")
    assert insecure.jwks_url == "http://keys.test/jwks"
    assert insecure.jwks is None


def test_issuer_rejects_query_or_fragment() -> None:
    for issuer in ("https://id.test?tenant=x", "https://id.test#fragment"):
        with pytest.raises(ConfigurationError):
            fetching.fetch_issuer(issuer)


def test_loopback_issuer_fetches_its_http_jwks(monkeypatch: pytest.MonkeyPatch) -> None:
    issuer = "http://127.0.0.1:8080/realms/good-realm"
    jwks_uri = f"{issuer}/protocol/openid-connect/certs"
    responses = {
        f"{issuer}/.well-known/openid-configuration": {"issuer": issuer, "jwks_uri": jwks_uri},
        jwks_uri: {"keys": []},
    }
    monkeypatch.setattr(
        fetching,
        "_request_once",
        lambda url, timeout, addresses=(): (200, {}, json.dumps(responses[url]).encode()),
    )
    documents = fetching.fetch_issuer(issuer)
    assert documents.jwks_url == jwks_uri
    assert documents.jwks == {"keys": []}


def test_remote_issuer_cannot_point_jwks_fetch_at_loopback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    issuer = "https://login.example.test/realms/main"
    requested: list[str] = []

    def fake_request(
        url: str, timeout: float, addresses: tuple[str, ...] = ()
    ) -> tuple[int, dict[str, str], bytes]:
        requested.append(url)
        document = {"issuer": issuer, "jwks_uri": "http://127.0.0.1:9000/internal"}
        return 200, {}, json.dumps(document).encode()

    monkeypatch.setattr(fetching, "_request_once", fake_request)
    documents = fetching.fetch_issuer(issuer)
    assert requested == [f"{issuer}/.well-known/openid-configuration"]
    assert documents.jwks is None


@pytest.mark.parametrize(
    "restricted_ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.10",
        "169.254.169.254",
        "224.0.0.1",
        "0.0.0.0",  # noqa: S104
        "100.64.0.1",
        "::1",
        "fc00::1",
        "fe80::1%eth0",
        "ff02::1",
        "::",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_ssrf_blocks_restricted_ips_on_remote_fetch(
    monkeypatch: pytest.MonkeyPatch, restricted_ip: str
) -> None:
    monkeypatch.setattr(
        fetching.socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: _fake_addrinfo(restricted_ip, int(port or 443)),
    )
    with pytest.raises(ConfigurationError, match="restricted IP"):
        fetching.fetch_json("https://evil.example.test/config")


def test_ssrf_blocks_discovery_redirect_and_https_jwks_to_private_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def dns_lookup(host: str, port: Any, *a: Any, **kw: Any) -> list[tuple[Any, ...]]:
        if host == "login.example.test":
            return _fake_addrinfo("93.184.216.34", int(port or 443))
        if host == "metadata.internal":
            return _fake_addrinfo("169.254.169.254", int(port or 443))
        return _fake_addrinfo("127.0.0.1", int(port or 443))

    monkeypatch.setattr(fetching.socket, "getaddrinfo", dns_lookup)

    # 1. Discovery redirects over HTTPS to cloud metadata IP
    monkeypatch.setattr(
        fetching,
        "_request_once",
        lambda url, timeout, addresses=(): (
            302,
            {"location": "https://metadata.internal/latest"},
            b"",
        ),
    )
    with pytest.raises(ConfigurationError, match="restricted IP"):
        fetching.fetch_issuer("https://login.example.test/realms/main")

    # 2. Discovery returns an HTTPS jwks_uri pointing to loopback/private IP
    issuer = "https://login.example.test/realms/main"
    requested: list[str] = []

    def fake_jwks_ssrf(
        url: str, timeout: float, addresses: tuple[str, ...] = ()
    ) -> tuple[int, dict[str, str], bytes]:
        requested.append(url)
        doc = {"issuer": issuer, "jwks_uri": "https://127.0.0.1:8443/internal-jwks"}
        return 200, {}, json.dumps(doc).encode()

    monkeypatch.setattr(fetching, "_request_once", fake_jwks_ssrf)
    with pytest.raises(ConfigurationError, match="restricted IP"):
        fetching.fetch_issuer(issuer)
    assert requested == [f"{issuer}/.well-known/openid-configuration"]

    # 3. Discovery returns an HTTPS jwks_uri that redirects to private IP
    def fake_jwks_redirect_ssrf(
        url: str, timeout: float, addresses: tuple[str, ...] = ()
    ) -> tuple[int, dict[str, str], bytes]:
        if url.endswith("openid-configuration"):
            doc = {"issuer": issuer, "jwks_uri": "https://login.example.test/jwks"}
            return 200, {}, json.dumps(doc).encode()
        return 302, {"location": "https://metadata.internal/secret"}, b""

    monkeypatch.setattr(fetching, "_request_once", fake_jwks_redirect_ssrf)
    with pytest.raises(ConfigurationError, match="restricted IP"):
        fetching.fetch_issuer(issuer)


def test_allow_private_ips_permits_private_network_issuer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        fetching.socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: _fake_addrinfo("10.20.30.40", int(port or 443)),
    )
    issuer = "https://sso.internal.corp/realms/main"
    jwks_uri = "https://sso.internal.corp/realms/main/certs"
    responses = {
        f"{issuer}/.well-known/openid-configuration": {"issuer": issuer, "jwks_uri": jwks_uri},
        jwks_uri: {"keys": []},
    }
    monkeypatch.setattr(
        fetching,
        "_request_once",
        lambda url, timeout, addresses=(): (200, {}, json.dumps(responses[url]).encode()),
    )
    with pytest.raises(ConfigurationError, match="restricted IP"):
        fetching.fetch_issuer(issuer)
    docs = fetching.fetch_issuer(issuer, allow_private_ips=True)
    assert docs.jwks == {"keys": []}


def test_validate_resolved_ips_handles_dns_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        fetching.socket,
        "getaddrinfo",
        lambda *a, **kw: (_ for _ in ()).throw(socket.gaierror("Name or service not known")),
    )
    with pytest.raises(ConfigurationError, match="unable to resolve host"):
        fetching.fetch_json("https://nonexistent.example.test/config")

    monkeypatch.setattr(fetching.socket, "getaddrinfo", lambda *a, **kw: [])
    with pytest.raises(ConfigurationError, match="resolved to no addresses"):
        fetching.fetch_json("https://empty.example.test/config")

    monkeypatch.setattr(
        fetching.socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 443))],
    )
    with pytest.raises(ConfigurationError, match="invalid IP address"):
        fetching.fetch_json("https://weird.example.test/config")

    with pytest.raises(ConfigurationError, match="must contain a hostname"):
        fetching._validate_resolved_ips("https:///no-host", allow_private_ips=False)


class _FakeHTTPResponse:
    def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
        self.status = status
        self._headers = headers
        self._body = body

    def getheaders(self) -> list[tuple[str, str]]:
        return self._headers

    def read(self, amount: int) -> bytes:
        return self._body[:amount]


class _FakeConnection:
    def __init__(
        self,
        response: _FakeHTTPResponse | None = None,
        error: Exception | None = None,
    ) -> None:
        self._response = response
        self._error = error
        self.closed = False
        self.requests: list[tuple[str, str, dict[str, str]]] = []

    def request(self, method: str, target: str, headers: dict[str, str]) -> None:
        self.requests.append((method, target, headers))
        if self._error is not None:
            raise self._error

    def getresponse(self) -> _FakeHTTPResponse:
        assert self._response is not None
        return self._response

    def close(self) -> None:
        self.closed = True


def test_request_once_https_and_http_connections(monkeypatch: pytest.MonkeyPatch) -> None:
    https_conn = _FakeConnection(
        _FakeHTTPResponse(200, [("Content-Type", "application/json")], b'{"ok":true}')
    )
    http_conn = _FakeConnection(_FakeHTTPResponse(200, [], b"{}"))

    monkeypatch.setattr(
        fetching.http.client,
        "HTTPSConnection",
        lambda host, port=None, timeout=None, context=None: https_conn,
    )
    monkeypatch.setattr(
        fetching.http.client,
        "HTTPConnection",
        lambda host, port=None, timeout=None: http_conn,
    )

    status, headers, body = fetching._request_once("https://id.test/path?v=1", 5.0)
    assert status == 200
    assert headers == {"content-type": "application/json"}
    assert body == b'{"ok":true}'
    assert https_conn.closed is True
    assert https_conn.requests[0][0] == "GET"
    assert https_conn.requests[0][1] == "/path?v=1"

    status2, _, body2 = fetching._request_once("http://127.0.0.1:8080", 5.0)
    assert status2 == 200
    assert body2 == b"{}"
    assert http_conn.closed is True
    assert http_conn.requests[0][1] == "/"


def test_request_once_enforces_size_limits_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ConfigurationError, match="must contain a hostname"):
        fetching._request_once("https:///missing-host", 5.0)

    too_large_header = _FakeConnection(
        _FakeHTTPResponse(200, [("Content-Length", str(fetching.MAX_RESPONSE_SIZE + 1))], b"")
    )
    monkeypatch.setattr(
        fetching.http.client,
        "HTTPSConnection",
        lambda *a, **kw: too_large_header,
    )
    with pytest.raises(ConfigurationError, match="larger than"):
        fetching._request_once("https://id.test/big", 5.0)
    assert too_large_header.closed is True

    too_large_body = _FakeConnection(
        _FakeHTTPResponse(200, [], b"x" * (fetching.MAX_RESPONSE_SIZE + 2))
    )
    monkeypatch.setattr(
        fetching.http.client,
        "HTTPSConnection",
        lambda *a, **kw: too_large_body,
    )
    with pytest.raises(ConfigurationError, match="larger than"):
        fetching._request_once("https://id.test/stream-big", 5.0)
    assert too_large_body.closed is True

    net_error = _FakeConnection(error=http.client.RemoteDisconnected("closed"))
    monkeypatch.setattr(
        fetching.http.client,
        "HTTPSConnection",
        lambda *a, **kw: net_error,
    )
    with pytest.raises(ConfigurationError, match="unable to fetch"):
        fetching._request_once("https://id.test/fail", 5.0)
    assert net_error.closed is True
