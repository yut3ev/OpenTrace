"""Anti-SSRF (Server-Side Request Forgery) protection utilities and hardened client factory."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import time
import urllib.parse
from typing import Any

import httpx

from opentrace.core.errors import ValidationError

BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.google",
    "metadata.aws",
    "instance-data",
    "169.254.169.254",
    "metadata",
    "kubernetes.default",
    "kubernetes",
}

BLOCKED_SUFFIXES = (
    ".internal",
    ".local",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
)

MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MB maximum response size to prevent DoS


def is_safe_target_host(hostname: str) -> bool:
    """Check if a hostname or IP address resolves to a safe, non-internal destination."""
    lower_host = hostname.strip().lower()
    if lower_host in BLOCKED_HOSTNAMES or any(lower_host.endswith(s) for s in BLOCKED_SUFFIXES):
        return False

    try:
        ip = ipaddress.ip_address(lower_host)
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        # Not a raw IP literal; check bounded DNS safety cache before blocking lookup
        now = time.monotonic()
        cached = _DNS_SAFETY_CACHE.get(lower_host)
        if cached is not None and (now - cached[1]) < _DNS_CACHE_TTL_SECONDS:
            return cached[0]
        try:
            addr_info = socket.getaddrinfo(lower_host, None)
            safe = True
            for item in addr_info:
                sockaddr = item[4]
                ip_str = sockaddr[0]
                resolved_ip = ipaddress.ip_address(ip_str)
                if (
                    resolved_ip.is_private
                    or resolved_ip.is_loopback
                    or resolved_ip.is_link_local
                    or resolved_ip.is_multicast
                    or resolved_ip.is_reserved
                    or resolved_ip.is_unspecified
                ):
                    safe = False
                    break
            if len(_DNS_SAFETY_CACHE) >= _DNS_CACHE_MAX_SIZE:
                _DNS_SAFETY_CACHE.clear()
            _DNS_SAFETY_CACHE[lower_host] = (safe, now)
            return safe
        except socket.gaierror:
            # If host cannot be resolved, allow module request to handle standard DNS resolution error
            return True


def validate_safe_url(url: str) -> None:
    """Validate that a URL is safe to fetch and does not target internal or restricted networks."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except Exception as exc:
        raise ValidationError(f"Invalid URL structure: {exc}") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValidationError(
            f"Prohibited URL scheme '{parsed.scheme}'. Only http and https are permitted."
        )

    if not parsed.hostname:
        raise ValidationError("URL must include a valid hostname.")

    if not is_safe_target_host(parsed.hostname):
        raise ValidationError(
            f"Destination host '{parsed.hostname}' is prohibited (SSRF protection)."
        )


_DNS_SAFETY_CACHE: dict[str, tuple[bool, float]] = {}
_DNS_CACHE_TTL_SECONDS = 60.0
_DNS_CACHE_MAX_SIZE = 4096


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


async def is_safe_target_host_async(hostname: str) -> bool:
    """Non-blocking async SSRF host check using loop.getaddrinfo and bounded TTL cache."""
    lower_host = hostname.strip().lower()
    if lower_host in BLOCKED_HOSTNAMES or any(lower_host.endswith(s) for s in BLOCKED_SUFFIXES):
        return False

    try:
        ip = ipaddress.ip_address(lower_host)
        return not _is_disallowed_ip(ip)
    except ValueError:
        pass

    now = time.monotonic()
    cached = _DNS_SAFETY_CACHE.get(lower_host)
    if cached is not None and (now - cached[1]) < _DNS_CACHE_TTL_SECONDS:
        return cached[0]

    try:
        loop = asyncio.get_running_loop()
        addr_info = await asyncio.wait_for(
            loop.getaddrinfo(lower_host, None),
            timeout=3.0,
        )
        safe = True
        for item in addr_info:
            ip_str = str(item[4][0])
            resolved_ip = ipaddress.ip_address(ip_str)
            if _is_disallowed_ip(resolved_ip):
                safe = False
                break
    except (TimeoutError, OSError, ValueError):
        # Unresolvable/slow DNS falls through to httpx's own connect timeout without stalling the loop
        safe = True

    if len(_DNS_SAFETY_CACHE) >= _DNS_CACHE_MAX_SIZE:
        _DNS_SAFETY_CACHE.clear()
    _DNS_SAFETY_CACHE[lower_host] = (safe, now)
    return safe


async def validate_safe_url_async(url: str) -> None:
    """Non-blocking async validation that a URL is safe to fetch."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except Exception as exc:
        raise ValidationError(f"Invalid URL structure: {exc}") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValidationError(
            f"Prohibited URL scheme '{parsed.scheme}'. Only http and https are permitted."
        )

    if not parsed.hostname:
        raise ValidationError("URL must include a valid hostname.")

    if not await is_safe_target_host_async(parsed.hostname):
        raise ValidationError(
            f"Destination host '{parsed.hostname}' is prohibited (SSRF protection)."
        )


async def ssrf_request_hook(request: httpx.Request) -> None:
    """Event hook executed by httpx before sending initial request and before every redirect hop."""
    await validate_safe_url_async(str(request.url))


async def ssrf_response_hook(response: httpx.Response) -> None:
    """Event hook enforcing response size limits to protect against memory exhaustion."""
    content_length = response.headers.get("Content-Length")
    if content_length:
        try:
            if int(content_length) > MAX_RESPONSE_BYTES:
                raise ValidationError(
                    f"Remote response exceeded maximum permitted size limit ({MAX_RESPONSE_BYTES} bytes)."
                )
        except ValueError:
            pass


_DEFAULT_SSL_CONTEXT: ssl.SSLContext | None = None


def _get_ssl_context() -> ssl.SSLContext:
    global _DEFAULT_SSL_CONTEXT
    if _DEFAULT_SSL_CONTEXT is None:
        _DEFAULT_SSL_CONTEXT = ssl.create_default_context()
    return _DEFAULT_SSL_CONTEXT


def create_safe_client(
    timeout: float | httpx.Timeout | None = None,
    follow_redirects: bool = True,
    headers: dict[str, str] | None = None,
    **kwargs: Any,
) -> httpx.AsyncClient:
    """Create an httpx.AsyncClient pre-configured with anti-SSRF redirect and size validation."""
    if timeout is None:
        timeout = httpx.Timeout(10.0, connect=4.0)

    if "verify" not in kwargs:
        kwargs["verify"] = _get_ssl_context()

    hooks = kwargs.pop("event_hooks", {})
    req_hooks = list(hooks.get("request", []))
    resp_hooks = list(hooks.get("response", []))

    if ssrf_request_hook not in req_hooks:
        req_hooks.append(ssrf_request_hook)
    if ssrf_response_hook not in resp_hooks:
        resp_hooks.append(ssrf_response_hook)

    event_hooks = {"request": req_hooks, "response": resp_hooks}

    return httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=follow_redirects,
        headers=headers,
        event_hooks=event_hooks,
        **kwargs,
    )
