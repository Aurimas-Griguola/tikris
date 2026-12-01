"""30-second domain and webhook ownership challenge generator & verifier."""

from __future__ import annotations

import asyncio
import secrets
import socket
import struct
from collections.abc import Awaitable, Callable
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from app.schemas import (
    VerificationChallengeResponse,
    VerificationCheckResponse,
    VerificationMethod,
)
from app.security.ssrf import (
    SSRFSafeError,
    create_ssrf_safe_client,
    extract_domain,
    validate_external_url,
    validate_external_url_async,
)

TxtResolver = Callable[[str, float], Awaitable[list[str]]]


def canonical_webhook_scope(endpoint_url: str) -> str:
    """Normalize an endpoint URL into an exact webhook scope key ``scheme://host:port/path``.

    Binds ``webhook_header`` verification strictly to a single path so proving control of one
    webhook path on a multi-tenant host (e.g. Zapier/n8n/Make) never authorizes other paths.
    """
    parsed = urlsplit(endpoint_url.strip())
    scheme = (parsed.scheme or "https").lower()
    hostname = parsed.hostname
    if not hostname:
        raise SSRFSafeError("Target URL must include a valid hostname.")
    normalized_host = hostname.rstrip(".").lower()
    if not normalized_host:
        raise SSRFSafeError("Target URL must include a valid hostname.")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFSafeError("Target URL contains an invalid port.") from exc

    host_part = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    path = parsed.path or "/"
    return f"{scheme}://{host_part}:{port}{path}"


def verification_scope_for_method(endpoint_url: str, method: VerificationMethod) -> str:
    """Return the exact verification scope key for the chosen proof method."""
    if method == "webhook_header":
        return canonical_webhook_scope(endpoint_url)
    return extract_domain(endpoint_url)


def generate_verification_token() -> str:
    """Generate a cryptographically random domain verification token."""
    return f"tikris-verify-{secrets.token_hex(16)}"


def _challenge_from_normalized_url(
    normalized_url: str,
    *,
    token: str,
    expires_at: datetime,
) -> VerificationChallengeResponse:
    parsed = urlsplit(normalized_url)
    domain = extract_domain(normalized_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    return VerificationChallengeResponse(
        domain=domain,
        token=token,
        dns_txt_host=f"_tikris.{domain}",
        dns_txt_value=token,
        well_known_url=f"{origin}/.well-known/tikris-verify.txt",
        meta_tag=f'<meta name="tikris-verify" content="{token}">',
        webhook_header=(
            f"X-Tikris-Challenge: {token} -> echo in X-Tikris-Verify header or "
            f'JSON {{"challenge": "{token}"}}'
        ),
        expires_at=expires_at,
    )


def build_challenge_response(
    endpoint_url: str,
    *,
    token: str,
    expires_at: datetime,
    allow_local: bool = False,
) -> VerificationChallengeResponse:
    """Validate target URL and construct clear ownership verification instructions."""
    normalized_url, _ = validate_external_url(endpoint_url, allow_local=allow_local)
    return _challenge_from_normalized_url(
        normalized_url,
        token=token,
        expires_at=expires_at,
    )


async def build_challenge_response_async(
    endpoint_url: str,
    *,
    token: str,
    expires_at: datetime,
    allow_local: bool = False,
) -> tuple[VerificationChallengeResponse, str]:
    """Async variant returning ``(challenge_response, normalized_url)`` without blocking DNS."""
    normalized_url, _ = await validate_external_url_async(endpoint_url, allow_local=allow_local)
    challenge = _challenge_from_normalized_url(
        normalized_url,
        token=token,
        expires_at=expires_at,
    )
    return challenge, normalized_url


class _TikrisMetaParser(HTMLParser):
    """Minimal safe HTML parser that extracts <meta name='tikris-verify' content='...'>."""

    def __init__(self) -> None:
        super().__init__()
        self.contents: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "meta":
            return
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        if attr_map.get("name", "").lower() == "tikris-verify":
            content = attr_map.get("content", "")
            if content:
                self.contents.append(content)


def _read_system_nameservers() -> list[str]:
    """Read configured DNS nameserver IPs from /etc/resolv.conf."""
    resolv_path = Path("/etc/resolv.conf")
    if not resolv_path.is_file():
        return []
    servers: list[str] = []
    try:
        for line in resolv_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if len(parts) >= 2 and parts[0].lower() == "nameserver":
                servers.append(parts[1])
    except OSError:
        return []
    return servers


def _encode_dns_name(hostname: str) -> bytes:
    labels = [label for label in hostname.strip(".").split(".") if label]
    encoded = bytearray()
    for label in labels:
        raw_label = label.encode("idna")
        if len(raw_label) > 63:
            raise ValueError("DNS label exceeds 63 bytes.")
        encoded.append(len(raw_label))
        encoded.extend(raw_label)
    encoded.append(0)
    return bytes(encoded)


def _skip_dns_name(packet: bytes, offset: int) -> int:
    """Advance offset past a compressed or uncompressed DNS name."""
    length = len(packet)
    visited = 0
    while offset < length and visited < 128:
        visited += 1
        label_len = packet[offset]
        if label_len == 0:
            return offset + 1
        if (label_len & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + label_len
    return length


def _parse_dns_txt_response(packet: bytes, expected_txid: int) -> list[str]:
    """Parse RFC 1035 TXT records from a raw DNS UDP response."""
    if len(packet) < 12:
        return []
    txid, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        return []

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset) + 4
        if offset > len(packet):
            return []

    records: list[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata_end = offset + rdlength
        if rdata_end > len(packet):
            break
        if rtype == 16:  # TXT
            chunks: list[str] = []
            cursor = offset
            while cursor < rdata_end:
                txt_len = packet[cursor]
                cursor += 1
                chunk_end = min(cursor + txt_len, rdata_end)
                chunks.append(packet[cursor:chunk_end].decode("utf-8", errors="ignore"))
                cursor = chunk_end
            records.append("".join(chunks))
        offset = rdata_end
    return records


def _query_dns_txt_sync(hostname: str, timeout: float) -> list[str]:
    """Send a minimal RFC 1035 UDP TXT query to local system resolvers."""
    nameservers = _read_system_nameservers()
    if not nameservers:
        return []

    txid = secrets.randbelow(65536)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(hostname) + struct.pack("!HH", 16, 1)  # QTYPE=TXT, QCLASS=IN
    query = header + question

    for server in nameservers[:3]:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(query, (server, 53))
            response, _ = sock.recvfrom(4096)
            return _parse_dns_txt_response(response, txid)
        except OSError:
            continue
        finally:
            sock.close()
    return []


async def default_txt_resolver(hostname: str, request_timeout: float = 5.0) -> list[str]:
    """Resolve TXT records asynchronously using stdlib UDP sockets."""
    return await asyncio.to_thread(_query_dns_txt_sync, hostname, request_timeout)


async def verify_domain_ownership(
    endpoint_url: str,
    token: str,
    method: VerificationMethod,
    *,
    allow_local: bool = False,
    request_timeout: float = 10.0,
    max_response_bytes: int = 32_768,
    http_client: httpx.AsyncClient | None = None,
    txt_resolver: TxtResolver | None = None,
) -> VerificationCheckResponse:
    """Verify domain or webhook ownership via one of the four supported proof methods."""
    normalized_url, _ = await validate_external_url_async(endpoint_url, allow_local=allow_local)
    parsed = urlsplit(normalized_url)
    domain = extract_domain(normalized_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    webhook_scope = canonical_webhook_scope(normalized_url)

    if method == "dns_txt":
        txt_host = f"_tikris.{domain}"
        resolver = txt_resolver or default_txt_resolver
        try:
            records = await resolver(txt_host, min(request_timeout, 5.0))
        except Exception as exc:
            return VerificationCheckResponse(
                verified=False,
                domain=domain,
                method=method,
                detail=f"DNS TXT lookup failed for {txt_host}: {exc}",
            )
        if any(token in rec for rec in records):
            return VerificationCheckResponse(
                verified=True,
                domain=domain,
                method=method,
                detail=f"Verified TXT record on {txt_host}.",
            )
        return VerificationCheckResponse(
            verified=False,
            domain=domain,
            method=method,
            detail=f"Token not found in TXT records for {txt_host}.",
        )

    # HTTP-based methods: well_known, meta_tag, webhook_header
    effective_max_bytes = (
        max(max_response_bytes, 131_072) if method == "meta_tag" else max_response_bytes
    )
    owns_client = http_client is None
    client = http_client or create_ssrf_safe_client(
        timeout=request_timeout,
        allow_local=allow_local,
        max_response_bytes=effective_max_bytes,
    )

    try:
        if method == "well_known":
            target = f"{origin}/.well-known/tikris-verify.txt"
            resp = await client.get(target)
            if resp.status_code != 200:
                return VerificationCheckResponse(
                    verified=False,
                    domain=domain,
                    method=method,
                    detail=f"Expected HTTP 200 from {target}, got {resp.status_code}.",
                )
            if token in resp.text:
                return VerificationCheckResponse(
                    verified=True,
                    domain=domain,
                    method=method,
                    detail=f"Verified token at {target}.",
                )
            return VerificationCheckResponse(
                verified=False,
                domain=domain,
                method=method,
                detail=f"Verification token not found in {target}.",
            )

        if method == "meta_tag":
            target = f"{origin}/"
            resp = await client.get(target)
            if resp.status_code != 200:
                return VerificationCheckResponse(
                    verified=False,
                    domain=domain,
                    method=method,
                    detail=f"Expected HTTP 200 from {target}, got {resp.status_code}.",
                )
            parser = _TikrisMetaParser()
            parser.feed(resp.text)
            if any(content == token for content in parser.contents):
                return VerificationCheckResponse(
                    verified=True,
                    domain=domain,
                    method=method,
                    detail=f"Verified <meta name=\"tikris-verify\"> tag on {target}.",
                )
            return VerificationCheckResponse(
                verified=False,
                domain=domain,
                method=method,
                detail=(
                    f'Meta tag <meta name="tikris-verify" content="{token}"> '
                    f"not found on {target}."
                ),
            )

        # webhook_header
        resp = await client.post(
            normalized_url,
            headers={
                "X-Tikris-Challenge": token,
                "Content-Type": "application/json",
            },
            json={"tikris_verification": True, "challenge": token},
        )
        if not (200 <= resp.status_code < 300):
            return VerificationCheckResponse(
                verified=False,
                domain=domain,
                method=method,
                detail=f"Webhook verification probe returned HTTP {resp.status_code}.",
            )

        header_echo = resp.headers.get("X-Tikris-Verify", "").strip()
        if header_echo == token:
            return VerificationCheckResponse(
                verified=True,
                domain=domain,
                method=method,
                detail=f"Verified via X-Tikris-Verify response header for {webhook_scope}.",
            )

        try:
            payload = resp.json()
        except ValueError:
            payload = None

        if isinstance(payload, dict) and payload.get("challenge") == token:
            return VerificationCheckResponse(
                verified=True,
                domain=domain,
                method=method,
                detail=f'Verified via JSON {{"challenge": "..."}} response for {webhook_scope}.',
            )

        return VerificationCheckResponse(
            verified=False,
            domain=domain,
            method=method,
            detail=(
                "Endpoint did not echo token in X-Tikris-Verify response header or "
                'JSON {"challenge": "<token>"} body.'
            ),
        )
    except SSRFSafeError:
        raise
    except httpx.HTTPError as exc:
        return VerificationCheckResponse(
            verified=False,
            domain=domain,
            method=method,
            detail=f"Network error during verification: {exc}",
        )
    finally:
        if owns_client:
            await client.aclose()
