from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit


class ScopeError(ValueError):
    """Raised when a target is not eligible for an authorized assessment."""


def _host_matches(host: str, allowed_hosts: set[str]) -> bool:
    host = host.rstrip(".").lower()
    for entry in allowed_hosts:
        rule = entry.rstrip(".").lower()
        if rule.startswith("*."):
            suffix = rule[1:]
            if host.endswith(suffix) and host != suffix[1:]:
                return True
        elif host == rule:
            return True
    return False


def validate_target(url: str, allowed_hosts: set[str], *, authorized: bool) -> str:
    """Validate a URL against explicit authorization and an exact host allowlist.

    This is an input-level guard only. The HTTP transport must independently
    resolve and reject non-global addresses, pin/revalidate destinations, and
    repeat policy checks after every redirect to prevent DNS-rebinding/SSRF.
    """
    if not authorized:
        raise ScopeError("Explicit authorization is required")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ScopeError("Malformed target URL") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ScopeError("Only HTTP and HTTPS targets are allowed")
    if not host or parsed.username is not None or parsed.password is not None:
        raise ScopeError("Target must have a hostname and no embedded credentials")
    host = host.rstrip(".").lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise ScopeError("Private, loopback, and reserved IP targets are not allowed")
    if address is None and (host == "localhost" or ".localhost" in host or not _host_matches(host, allowed_hosts)):
        raise ScopeError("Target hostname is not in the authorized allowlist")
    if port is not None and not 1 <= port <= 65535:
        raise ScopeError("Invalid target port")
    return parsed.geturl()
