"""URL and IP helpers shared by the rules and the fetcher."""

from __future__ import annotations

import ipaddress
from urllib.parse import SplitResult, urlsplit


def split_url(url: str) -> SplitResult | None:
    """urlsplit that returns None for a URL it cannot parse, such as ``http://[``."""
    try:
        return urlsplit(url)
    except ValueError:
        return None


def is_loopback(hostname: str | None) -> bool:
    if hostname is None:
        return False
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def is_loopback_url(url: str) -> bool:
    parsed = split_url(url)
    return parsed is not None and is_loopback(parsed.hostname)


def is_secure_url(url: str, *, allow_loopback_http: bool = True) -> bool:
    """HTTPS, or plain HTTP to a loopback development host when that is allowed."""
    parsed = split_url(url)
    if parsed is None or not parsed.hostname:
        return False
    if parsed.scheme == "https":
        return True
    return allow_loopback_http and parsed.scheme == "http" and is_loopback(parsed.hostname)


NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")


def _embedded_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 address that an IPv4-mapped, 6to4, or NAT64 address leads to."""
    if address in NAT64_PREFIX:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return address.ipv4_mapped or address.sixtofour


def is_restricted_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True for loopback, private, link-local, multicast, unspecified, or reserved IPs."""
    if isinstance(address, ipaddress.IPv6Address):
        address = _embedded_ipv4(address) or address
    return (
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
        or not address.is_global
    )
