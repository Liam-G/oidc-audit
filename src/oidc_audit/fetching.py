"""Bounded, GET-only fetching for issuer metadata and public keys."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

from . import __version__
from .loaders import ConfigurationError, decode_json
from .urls import is_loopback, is_loopback_url, is_restricted_ip, is_secure_url

MAX_RESPONSE_SIZE = 2 * 1024 * 1024
MAX_REDIRECTS = 3


@dataclass(frozen=True)
class IssuerDocuments:
    issuer: str
    discovery_url: str
    discovery: dict[str, Any]
    jwks_url: str | None
    jwks: dict[str, Any] | None


def _validate_url(url: str, *, issuer: bool = False) -> str:
    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError as exc:
        raise ConfigurationError(f"invalid URL: {str(exc).lower()}") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigurationError("URL must be an absolute HTTP(S) URL")
    if parsed.username or parsed.password or parsed.fragment:
        raise ConfigurationError("URL must not contain credentials or a fragment")
    if issuer and parsed.query:
        raise ConfigurationError("issuer URL must not contain a query")
    if parsed.scheme == "http" and not is_loopback(parsed.hostname):
        raise ConfigurationError("plain HTTP fetching is limited to loopback issuers")
    return url


def _validate_resolved_ips(url: str, *, allow_private_ips: bool) -> tuple[str, ...]:
    """Resolve and check the host, returning the only addresses the request may use.

    Resolving again while connecting would let a hostile DNS server answer with a
    public address here and a private one there. Empty when any address is allowed.
    """
    if allow_private_ips:
        return ()
    parsed = urlsplit(url)
    host = parsed.hostname
    if host is None:
        raise ConfigurationError("URL must contain a hostname")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addrinfo = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ConfigurationError(f"unable to resolve host {host}: {exc}") from exc
    if not addrinfo:
        raise ConfigurationError(f"host {host} resolved to no addresses")
    addresses: list[str] = []
    for info in addrinfo:
        raw_address = str(info[4][0]).split("%", 1)[0]
        try:
            address = ipaddress.ip_address(raw_address)
        except ValueError as exc:
            raise ConfigurationError(f"invalid IP address resolved for {host}") from exc
        if is_restricted_ip(address):
            raise ConfigurationError(
                f"refusing to fetch restricted IP address for {host}; "
                "use --allow-private-ips for private networks"
            )
        addresses.append(raw_address)
    return tuple(dict.fromkeys(addresses))


def _connect(addresses: tuple[str, ...], port: int, timeout: float) -> socket.socket:
    error: OSError | None = None
    for address in addresses:
        try:
            return socket.create_connection((address, port), timeout)
        except OSError as exc:
            error = exc
    raise error or OSError("no address to connect to")


def _request_once(
    url: str, timeout: float, addresses: tuple[str, ...] = ()
) -> tuple[int, dict[str, str], bytes]:
    parsed = urlsplit(url)
    host = parsed.hostname
    if host is None:
        raise ConfigurationError("URL must contain a hostname")
    port = parsed.port
    context = ssl.create_default_context() if parsed.scheme == "https" else None
    if context is not None:
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port=port, timeout=timeout, context=context
        )
    else:
        connection = http.client.HTTPConnection(host, port=port, timeout=timeout)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    try:
        if addresses:
            # Use a checked address; Host and the TLS certificate still follow the name.
            connection.sock = _connect(addresses, port or (443 if context else 80), timeout)
            if context is not None:
                connection.sock = context.wrap_socket(connection.sock, server_hostname=host)
        connection.request(
            "GET",
            target,
            headers={
                "Accept": "application/json",
                "User-Agent": f"oidc-audit/{__version__} (+read-only-metadata-fetch)",
            },
        )
        response = connection.getresponse()
        headers = {name.lower(): value for name, value in response.getheaders()}
        declared = headers.get("content-length")
        if declared is not None and int(declared) > MAX_RESPONSE_SIZE:
            raise ConfigurationError(f"remote response is larger than {MAX_RESPONSE_SIZE} bytes")
        body = response.read(MAX_RESPONSE_SIZE + 1)
        if len(body) > MAX_RESPONSE_SIZE:
            raise ConfigurationError(f"remote response is larger than {MAX_RESPONSE_SIZE} bytes")
        return response.status, headers, body
    except ConfigurationError:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise ConfigurationError(f"unable to fetch {url}: {exc}") from exc
    finally:
        connection.close()


def fetch_json(
    url: str,
    *,
    timeout: float = 10.0,
    allow_private_ips: bool | None = None,
) -> tuple[str, dict[str, Any]]:
    current = _validate_url(url)
    allow_private = is_loopback_url(current) if allow_private_ips is None else allow_private_ips
    for redirect_count in range(MAX_REDIRECTS + 1):
        addresses = _validate_resolved_ips(current, allow_private_ips=allow_private)
        status, headers, body = _request_once(current, timeout, addresses)
        if status in {301, 302, 303, 307, 308}:
            location = headers.get("location")
            if location is None:
                raise ConfigurationError(f"redirect from {current} has no Location header")
            if redirect_count == MAX_REDIRECTS:
                raise ConfigurationError(f"too many redirects while fetching {url}")
            redirected = _validate_url(urljoin(current, location))
            if urlsplit(current).scheme == "https" and urlsplit(redirected).scheme != "https":
                raise ConfigurationError("HTTPS fetch must not redirect to plain HTTP")
            current = redirected
            continue
        if status != 200:
            raise ConfigurationError(f"GET {current} returned HTTP {status}")
        document = decode_json(body, f"invalid JSON returned by {current}")
        if not isinstance(document, dict):
            raise ConfigurationError(f"top-level JSON value from {current} must be an object")
        return current, document
    raise ConfigurationError(f"too many redirects while fetching {url}")


def fetch_issuer(
    issuer: str,
    *,
    timeout: float = 10.0,
    allow_private_ips: bool = False,
) -> IssuerDocuments:
    _validate_url(issuer, issuer=True)
    local_issuer = is_loopback_url(issuer)
    allow_private = allow_private_ips or local_issuer
    discovery_url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    final_discovery_url, discovery = fetch_json(
        discovery_url, timeout=timeout, allow_private_ips=allow_private
    )
    raw_jwks_url = discovery.get("jwks_uri")
    if not isinstance(raw_jwks_url, str):
        return IssuerDocuments(issuer, final_discovery_url, discovery, None, None)
    # Plain HTTP to loopback is for local labs only: a remote issuer must not be
    # able to point the fetcher at services on the machine running the audit.
    if not is_secure_url(raw_jwks_url, allow_loopback_http=local_issuer):
        return IssuerDocuments(issuer, final_discovery_url, discovery, raw_jwks_url, None)
    final_jwks_url, jwks = fetch_json(
        raw_jwks_url, timeout=timeout, allow_private_ips=allow_private
    )
    return IssuerDocuments(issuer, final_discovery_url, discovery, final_jwks_url, jwks)
