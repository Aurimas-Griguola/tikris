"""SSRF protection: strict URL validation, DNS IP filtering, DNS pinning, and response caps."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx


class SSRFSafeError(ValueError):
    """Raised when a target URL or resolved destination violates SSRF security rules."""


class ResponseTooLargeError(SSRFSafeError):
    """Raised when an upstream response exceeds max_response_bytes."""


_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
)

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)


_IPV4_COMPATIBLE_V6_NET = ipaddress.IPv6Network("::/96")
_NAT64_WELL_KNOWN_V6_NET = ipaddress.IPv6Network("64:ff9b::/96")
_CARRIER_GRADE_NAT_V4_NET = ipaddress.IPv4Network("100.64.0.0/10")


def _normalize_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254) for uniform checks."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True iff the IP is strictly publicly routable under Tikris SSRF policy."""
    effective = _normalize_ip(ip)

    if isinstance(effective, ipaddress.IPv6Address):
        # Block deprecated IPv4-compatible IPv6 (::/96, e.g. ::127.0.0.1) and NAT64 well-known
        # prefix (64:ff9b::/96), plus any 6to4 / Teredo tunnel wrapping a non-public IPv4.
        if effective in _IPV4_COMPATIBLE_V6_NET or effective in _NAT64_WELL_KNOWN_V6_NET:
            return False
        if effective.sixtofour is not None and not _is_public_ip(effective.sixtofour):
            return False
        if effective.teredo is not None:
            server_ip, client_ip = effective.teredo
            if not _is_public_ip(server_ip) or not _is_public_ip(client_ip):
                return False
    elif effective in _CARRIER_GRADE_NAT_V4_NET:
        return False

    if (
        effective.is_link_local
        or effective.is_multicast
        or effective.is_unspecified
        or effective.is_reserved
        or effective.is_private
        or effective.is_loopback
    ):
        return False

    return bool(effective.is_global)


def is_ip_allowed(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_local: bool = False,
) -> bool:
    """Return True iff the resolved IP is permitted under Tikris SSRF policy."""
    if not allow_local:
        return _is_public_ip(ip)

    effective = _normalize_ip(ip)

    # Even in local dev mode, always block link-local (cloud metadata 169.254.169.254 / fe80::),
    # multicast, unspecified (0.0.0.0 / ::), reserved, and deprecated ::/96 IPv4-compatible IPv6
    # (except canonical IPv6 loopback ::1).
    if (
        effective.is_link_local
        or effective.is_multicast
        or effective.is_unspecified
        or effective.is_reserved
    ):
        return False

    if (
        isinstance(effective, ipaddress.IPv6Address)
        and effective in _IPV4_COMPATIBLE_V6_NET
        and not effective.is_loopback
    ):
        return False

    return bool(effective.is_loopback or effective.is_private or _is_public_ip(effective))


def extract_domain(url: str) -> str:
    """Extract lowercase hostname from an external URL without performing DNS lookup."""
    parsed = urlsplit(url.strip())
    hostname = parsed.hostname
    if not hostname:
        raise SSRFSafeError("Target URL must include a valid hostname.")
    return hostname.rstrip(".").lower()


def validate_external_url(url: str, *, allow_local: bool = False) -> tuple[str, str]:
    """Validate URL scheme/host and resolve DNS to reject all non-global IP addresses.

    Returns ``(normalized_url, resolved_ip)``.
    """
    raw = url.strip()
    if not raw:
        raise SSRFSafeError("Target URL must not be empty.")

    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    allowed_schemes = ("https", "http") if allow_local else ("https",)
    if scheme not in allowed_schemes:
        if not allow_local and scheme == "http":
            raise SSRFSafeError("Only HTTPS target URLs are permitted (HTTP is blocked).")
        raise SSRFSafeError(f"Unsupported URL scheme '{scheme or 'empty'}'. HTTPS is required.")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFSafeError("Embedded credentials in target URL are not permitted.")

    hostname = parsed.hostname
    if not hostname:
        raise SSRFSafeError("Target URL must include a valid hostname.")

    normalized_host = hostname.rstrip(".").lower()
    if not normalized_host:
        raise SSRFSafeError("Target URL must include a valid hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFSafeError("Target URL contains an invalid port.") from exc

    if not allow_local and port is not None and port != 443:
        raise SSRFSafeError(
            f"External HTTPS targets must use standard port 443 (port {port} is blocked)."
        )

    if not allow_local and (
        normalized_host in _BLOCKED_HOSTNAMES
        or any(normalized_host.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES)
    ):
        raise SSRFSafeError(f"Target hostname '{normalized_host}' is blocked by SSRF policy.")

    resolved_ips: list[str] = []

    # Check if hostname is already an IP literal before DNS resolution.
    try:
        literal_ip = ipaddress.ip_address(normalized_host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not is_ip_allowed(literal_ip, allow_local=allow_local):
            raise SSRFSafeError(
                f"Target IP address '{literal_ip}' is non-global and blocked by SSRF policy."
            )
        resolved_ips.append(str(_normalize_ip(literal_ip)))
    else:
        resolve_port = port or (443 if scheme == "https" else 80)
        try:
            addr_infos = socket.getaddrinfo(
                normalized_host,
                resolve_port,
                type=socket.SOCK_STREAM,
            )
        except OSError as exc:
            raise SSRFSafeError(
                f"Could not resolve target hostname '{normalized_host}': {exc}"
            ) from exc

        if not addr_infos:
            raise SSRFSafeError(f"Hostname '{normalized_host}' resolved to no IP addresses.")

        for info in addr_infos:
            sockaddr = info[4]
            ip_str = str(sockaddr[0])
            try:
                resolved_ip = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise SSRFSafeError(
                    f"Hostname '{normalized_host}' resolved to invalid IP '{ip_str}'."
                ) from exc

            if not is_ip_allowed(resolved_ip, allow_local=allow_local):
                raise SSRFSafeError(
                    f"Hostname '{normalized_host}' resolved to blocked non-global IP "
                    f"'{resolved_ip}'."
                )
            norm_ip_str = str(_normalize_ip(resolved_ip))
            if norm_ip_str not in resolved_ips:
                resolved_ips.append(norm_ip_str)

    # Rebuild canonical URL preserving path/query and stripping fragment.
    host_for_netloc = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    default_port = 443 if scheme == "https" else 80
    netloc = (
        f"{host_for_netloc}:{port}"
        if port is not None and port != default_port
        else host_for_netloc
    )
    normalized_url = urlunsplit((scheme, netloc, parsed.path or "", parsed.query, ""))
    return normalized_url, resolved_ips[0]


async def validate_external_url_async(
    url: str,
    *,
    allow_local: bool = False,
) -> tuple[str, str]:
    """Validate URL & resolve DNS on a worker thread so the asyncio event loop never blocks."""
    return await asyncio.to_thread(validate_external_url, url, allow_local=allow_local)


class _BoundedAsyncByteStream(httpx.AsyncByteStream):
    """Wraps an httpx AsyncByteStream and aborts if total bytes exceed max_bytes."""

    def __init__(self, stream: httpx.AsyncByteStream, *, max_bytes: int) -> None:
        self._stream = stream
        self._max_bytes = max_bytes

    async def __aiter__(self) -> AsyncIterator[bytes]:
        total = 0
        async for chunk in self._stream:
            total += len(chunk)
            if total > self._max_bytes:
                await self._stream.aclose()
                raise ResponseTooLargeError(
                    f"Upstream response exceeded maximum allowed size of {self._max_bytes} bytes."
                )
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class SSRFSafeTransport(httpx.AsyncBaseTransport):
    """DNS-pinned AsyncBaseTransport blocking non-global IPs and oversized responses."""

    def __init__(
        self,
        *,
        allow_local: bool = False,
        max_response_bytes: int = 32_768,
        inner: httpx.AsyncHTTPTransport | None = None,
    ) -> None:
        self._allow_local = allow_local
        self._max_response_bytes = max_response_bytes
        self._inner = inner or httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raw_url = str(request.url)
        _, resolved_ip = await validate_external_url_async(
            raw_url,
            allow_local=self._allow_local,
        )

        original_host = request.url.host
        original_netloc = request.url.netloc.decode("ascii")

        headers = httpx.Headers(request.headers)
        if "host" not in headers:
            headers["host"] = original_netloc

        extensions: dict[str, Any] = dict(request.extensions)
        if request.url.scheme == "https" and original_host:
            extensions["sni_hostname"] = original_host

        pinned_url = request.url.copy_with(host=resolved_ip)
        pinned_request = httpx.Request(
            method=request.method,
            url=pinned_url,
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )

        response = await self._inner.handle_async_request(pinned_request)

        content_length_raw = response.headers.get("content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw.strip())
            except ValueError:
                content_length = 0
            if content_length > self._max_response_bytes:
                await response.aclose()
                raise ResponseTooLargeError(
                    f"Upstream Content-Length ({content_length} bytes) exceeds maximum allowed "
                    f"size of {self._max_response_bytes} bytes."
                )

        if not isinstance(response.stream, httpx.AsyncByteStream):
            await response.aclose()
            raise SSRFSafeError("Unexpected synchronous response stream in async transport.")

        bounded_stream = _BoundedAsyncByteStream(
            response.stream,
            max_bytes=self._max_response_bytes,
        )
        return httpx.Response(
            status_code=response.status_code,
            headers=response.headers,
            stream=bounded_stream,
            extensions=response.extensions,
            request=request,
        )

    async def aclose(self) -> None:
        await self._inner.aclose()


def create_ssrf_safe_client(
    timeout: float,
    *,
    allow_local: bool = False,
    max_response_bytes: int = 32_768,
) -> httpx.AsyncClient:
    """Create an httpx.AsyncClient with DNS-pinned SSRF protection and no redirects."""
    transport = SSRFSafeTransport(
        allow_local=allow_local,
        max_response_bytes=max_response_bytes,
    )
    return httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(timeout),
        follow_redirects=False,
    )
