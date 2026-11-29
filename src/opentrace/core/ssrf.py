"""Anti-SSRF (Server-Side Request Forgery) protection utilities and hardened client factory."""

from __future__ import annotations

import ipaddress
import socket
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
        # Not a raw IP literal; resolve host safely
        try:
            addr_info = socket.getaddrinfo(lower_host, None)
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
                    return False
            return True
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


async def ssrf_request_hook(request: httpx.Request) -> None:
    """Event hook executed by httpx before sending initial request and before every redirect hop."""
    validate_safe_url(str(request.url))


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


def create_safe_client(
    timeout: float | httpx.Timeout | None = None,
    follow_redirects: bool = True,
    headers: dict[str, str] | None = None,
    **kwargs: Any,
) -> httpx.AsyncClient:
    """Create an httpx.AsyncClient pre-configured with anti-SSRF redirect and size validation."""
    if timeout is None:
        timeout = httpx.Timeout(10.0, connect=4.0)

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
