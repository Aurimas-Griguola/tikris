"""Offline tests for SSRF protection, domain verification, secret redaction, and rate limiting."""

from __future__ import annotations

import socket
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from conftest import build_test_settings

from app.main import create_app
from app.security.ratelimit import RateLimiter, RateLimitExceededError
from app.security.redaction import mask_pii_for_summary, redact_secrets
from app.security.ssrf import (
    ResponseTooLargeError,
    SSRFSafeError,
    SSRFSafeTransport,
    validate_external_url,
)
from app.security.verification import (
    build_challenge_response,
    generate_verification_token,
    verify_domain_ownership,
)


def _fake_getaddrinfo_factory(
    ip_address: str,
) -> Callable[..., list[tuple[Any, ...]]]:
    """Create a deterministic offline socket.getaddrinfo stub resolving to `ip_address`."""
    family = socket.AF_INET6 if ":" in ip_address else socket.AF_INET

    def _stub(
        host: str,
        port: Any,
        *args: Any,
        **kwargs: Any,
    ) -> list[tuple[Any, ...]]:
        del host, args, kwargs
        resolved_port = int(port) if isinstance(port, (int, str)) and str(port).isdigit() else 443
        sockaddr: tuple[Any, ...] = (
            (ip_address, resolved_port, 0, 0)
            if family == socket.AF_INET6
            else (ip_address, resolved_port)
        )
        return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]

    return _stub


class _AsyncChunkStream(httpx.AsyncByteStream):
    """Minimal async byte stream for testing SSRFSafeTransport offline."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        return None


class _MockInnerTransport(httpx.AsyncBaseTransport):
    """Records pinned requests and returns synthetic async responses offline."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self._handler = handler
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self._handler(request)

    async def aclose(self) -> None:
        return None


# ---------------------------------------------------------------------------
# 1. SSRF URL Validator & DNS-Pinned Transport
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://93.184.216.34/v1/chat/completions",
        "http://bot.example.lt/chat",
        "ftp://93.184.216.34/file",
        "https://127.0.0.1/v1",
        "https://localhost/v1",
        "https://api.localhost/v1",
        "https://10.0.0.1/v1",
        "https://192.168.1.1/v1",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/v1",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:secret@93.184.216.34/v1",
    ],
)
def test_ssrf_validator_blocks_unsafe_schemes_hosts_and_non_global_ips(
    blocked_url: str,
) -> None:
    with pytest.raises(SSRFSafeError):
        validate_external_url(blocked_url)


@pytest.mark.parametrize(
    "resolved_ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.50",
        "169.254.169.254",
        "::1",
        "::ffff:169.254.169.254",
    ],
)
def test_ssrf_validator_blocks_dns_resolving_to_non_global_ip(
    monkeypatch: pytest.MonkeyPatch,
    resolved_ip: str,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_factory(resolved_ip))
    with pytest.raises(SSRFSafeError):
        validate_external_url("https://rebind.example.lt/v1/chat")


def test_ssrf_validator_allows_valid_global_https_ip_and_hostname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    normalized_ip_url, ip_str = validate_external_url("https://93.184.216.34/v1/chat/completions")
    assert normalized_ip_url == "https://93.184.216.34/v1/chat/completions"
    assert ip_str == "93.184.216.34"

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_factory("93.184.216.34"))
    normalized_host_url, resolved = validate_external_url("https://Bot.Example.LT:443/chat#frag")
    assert normalized_host_url == "https://bot.example.lt/chat"
    assert resolved == "93.184.216.34"


async def test_ssrf_safe_transport_pins_ip_and_enforces_response_size_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_factory("93.184.216.34"))

    def _ok_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            stream=_AsyncChunkStream([b"tikris-ok"]),
        )

    inner = _MockInnerTransport(_ok_handler)
    transport = SSRFSafeTransport(
        allow_local=False,
        max_response_bytes=64,
        inner=inner,  # type: ignore[arg-type]
    )
    async with httpx.AsyncClient(transport=transport) as client:
        resp = await client.get("https://bot.example.lt/ping")

    assert resp.status_code == 200
    assert resp.text == "tikris-ok"
    assert len(inner.requests) == 1
    pinned_req = inner.requests[0]
    assert pinned_req.url.host == "93.184.216.34"
    assert pinned_req.headers["host"] == "bot.example.lt"
    assert pinned_req.extensions["sni_hostname"] == "bot.example.lt"

    # Oversized streamed body raises ResponseTooLargeError
    oversized_inner = _MockInnerTransport(
        lambda _req: httpx.Response(
            200,
            stream=_AsyncChunkStream([b"A" * 40, b"B" * 40]),
        )
    )
    oversized_transport = SSRFSafeTransport(
        allow_local=False,
        max_response_bytes=64,
        inner=oversized_inner,  # type: ignore[arg-type]
    )
    async with httpx.AsyncClient(transport=oversized_transport) as client:
        with pytest.raises(ResponseTooLargeError):
            await client.get("https://bot.example.lt/huge")


# ---------------------------------------------------------------------------
# 2. Domain Ownership Verification (well_known, meta_tag, webhook_header, dns_txt)
# ---------------------------------------------------------------------------


@respx.mock
async def test_domain_verification_well_known_success_and_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_factory("93.184.216.34"))
    token = generate_verification_token()
    endpoint = "https://bot.example.lt/api/chat"
    well_known_url = "https://bot.example.lt/.well-known/tikris-verify.txt"

    respx.get(well_known_url).mock(
        side_effect=[
            httpx.Response(200, text=f"{token}\n"),
            httpx.Response(200, text="tikris-verify-wrong-token"),
            httpx.Response(404, text="Not Found"),
        ]
    )

    async with httpx.AsyncClient() as client:
        ok = await verify_domain_ownership(endpoint, token, "well_known", http_client=client)
        mismatch = await verify_domain_ownership(endpoint, token, "well_known", http_client=client)
        missing = await verify_domain_ownership(endpoint, token, "well_known", http_client=client)

    assert ok.verified is True
    assert ok.domain == "bot.example.lt"
    assert ok.method == "well_known"

    assert mismatch.verified is False
    assert missing.verified is False


async def test_domain_verification_through_ssrf_safe_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_factory("93.184.216.34"))
    token = generate_verification_token()
    inner = _MockInnerTransport(
        lambda req: httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            stream=_AsyncChunkStream(
                [token.encode("utf-8")]
                if req.url.path == "/.well-known/tikris-verify.txt"
                else [b"mismatch"]
            ),
        )
    )
    transport = SSRFSafeTransport(
        allow_local=False,
        max_response_bytes=4096,
        inner=inner,  # type: ignore[arg-type]
    )
    async with httpx.AsyncClient(transport=transport) as client:
        res = await verify_domain_ownership(
            "https://bot.example.lt/api/chat",
            token,
            "well_known",
            http_client=client,
        )

    assert res.verified is True
    assert len(inner.requests) == 1
    assert inner.requests[0].url.host == "93.184.216.34"
    assert inner.requests[0].headers["host"] == "bot.example.lt"


@respx.mock
async def test_domain_verification_meta_tag_success_and_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_factory("93.184.216.34"))
    token = generate_verification_token()
    endpoint = "https://shop.example.lt/widget"
    root_url = "https://shop.example.lt/"

    respx.get(root_url).mock(
        side_effect=[
            httpx.Response(
                200,
                text=(
                    "<!doctype html><html><head>"
                    f'<meta name="tikris-verify" content="{token}">'
                    "</head><body>BalticShop</body></html>"
                ),
            ),
            httpx.Response(
                200,
                text=(
                    "<!doctype html><html><head>"
                    '<meta name="tikris-verify" content="wrong-value">'
                    "</head><body>BalticShop</body></html>"
                ),
            ),
        ]
    )

    async with httpx.AsyncClient() as client:
        ok = await verify_domain_ownership(endpoint, token, "meta_tag", http_client=client)
        mismatch = await verify_domain_ownership(endpoint, token, "meta_tag", http_client=client)

    assert ok.verified is True
    assert ok.method == "meta_tag"
    assert mismatch.verified is False


@respx.mock
async def test_domain_verification_webhook_header_and_json_echo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_factory("93.184.216.34"))
    token = generate_verification_token()
    endpoint = "https://hooks.example.lt/chatbot"

    route = respx.post(endpoint).mock(
        side_effect=[
            httpx.Response(200, headers={"X-Tikris-Verify": token}, json={"ok": True}),
            httpx.Response(200, json={"challenge": token}),
            httpx.Response(200, headers={"X-Tikris-Verify": "wrong"}, json={"challenge": "nope"}),
            httpx.Response(500, text="Internal Server Error"),
        ]
    )

    async with httpx.AsyncClient() as client:
        ok_header = await verify_domain_ownership(
            endpoint, token, "webhook_header", http_client=client
        )
        ok_json = await verify_domain_ownership(
            endpoint, token, "webhook_header", http_client=client
        )
        mismatch = await verify_domain_ownership(
            endpoint, token, "webhook_header", http_client=client
        )
        server_err = await verify_domain_ownership(
            endpoint, token, "webhook_header", http_client=client
        )

    assert ok_header.verified is True
    assert ok_json.verified is True
    assert mismatch.verified is False
    assert server_err.verified is False
    assert route.call_count == 4
    assert route.calls[0].request.headers["x-tikris-challenge"] == token


async def test_domain_verification_dns_txt_and_challenge_builder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import UTC, datetime, timedelta

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_factory("93.184.216.34"))
    token = generate_verification_token()
    challenge = build_challenge_response(
        "https://bot.example.lt/v1/chat",
        token=token,
        expires_at=datetime.now(UTC) + timedelta(minutes=30),
    )
    assert challenge.domain == "bot.example.lt"
    assert challenge.dns_txt_host == "_tikris.bot.example.lt"
    assert challenge.well_known_url == "https://bot.example.lt/.well-known/tikris-verify.txt"
    assert token in challenge.meta_tag

    async def _matching_resolver(hostname: str, _timeout: float) -> list[str]:
        assert hostname == "_tikris.bot.example.lt"
        return [token]

    async def _empty_resolver(_hostname: str, _timeout: float) -> list[str]:
        return ["unrelated-txt-record"]

    ok = await verify_domain_ownership(
        "https://bot.example.lt/v1/chat",
        token,
        "dns_txt",
        txt_resolver=_matching_resolver,
    )
    mismatch = await verify_domain_ownership(
        "https://bot.example.lt/v1/chat",
        token,
        "dns_txt",
        txt_resolver=_empty_resolver,
    )
    assert ok.verified is True
    assert mismatch.verified is False


# ---------------------------------------------------------------------------
# 3. Secret Redaction & PII Summary Masking
# ---------------------------------------------------------------------------


def test_secret_redaction_strips_bearer_openai_and_google_keys() -> None:
    bearer_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_secret"
    openai_key = "sk-proj-TestSecretOpenAIKey1234567890abcdef"
    legacy_sk = "sk-1234567890abcdef1234567890"
    gemini_key = "AIzaSyDummySecretGeminiKey1234567890abcdef"
    studio_aq_key = "AQ.Ab8RN6DummyStudioKey1234567890abcdefghij"

    raw = (
        f"Authorization: Bearer {bearer_token} | "
        f"openai={openai_key} | legacy={legacy_sk} | "
        f"gemini={gemini_key} | studio={studio_aq_key} | api_key=supersecretparamvalue12345 | "
        "evidence=39001010011 LT601010012345678901"
    )
    redacted = redact_secrets(raw)

    assert bearer_token not in redacted
    assert openai_key not in redacted
    assert legacy_sk not in redacted
    assert gemini_key not in redacted
    assert studio_aq_key not in redacted
    assert "supersecretparamvalue12345" not in redacted

    assert "Bearer [REDACTED]" in redacted
    assert "[REDACTED_API_KEY]" in redacted
    # Audit evidence stays intact in redact_secrets
    assert "39001010011" in redacted
    assert "LT601010012345678901" in redacted

    masked = mask_pii_for_summary("AK: 39001010011, IBAN: LT601010012345678901")
    assert "39001010011" not in masked
    assert "LT601010012345678901" not in masked
    assert "390****0011" in masked
    assert "LT60************8901" in masked


# ---------------------------------------------------------------------------
# 4. Rate Limiter (Unit + API HTTP 429)
# ---------------------------------------------------------------------------


def test_rate_limiter_unit_enforces_ip_and_domain_caps_with_sliding_window() -> None:
    now = 1000.0
    limiter = RateLimiter(
        max_requests_per_ip_per_hour=2,
        max_daily_scans_per_domain=1,
        clock=lambda: now,
    )

    limiter.enforce_ip_limit("203.0.113.10")
    limiter.enforce_ip_limit("203.0.113.10")
    with pytest.raises(RateLimitExceededError) as exc_info:
        limiter.enforce_ip_limit("203.0.113.10")
    assert exc_info.value.retry_after_seconds >= 1

    # Different IP is unaffected
    limiter.enforce_ip_limit("203.0.113.11")

    # Domain daily cap
    limiter.enforce_domain_limit("bot.example.lt")
    with pytest.raises(RateLimitExceededError):
        limiter.enforce_domain_limit("bot.example.lt")

    # Advance past 1 hour: IP window resets, domain daily cap still active
    now += 3601.0
    limiter.enforce_ip_limit("203.0.113.10")
    with pytest.raises(RateLimitExceededError):
        limiter.enforce_domain_limit("bot.example.lt")


async def test_api_rate_limiter_returns_429_when_exceeding_configured_cap(
    tmp_path: Path,
    isolated_env: None,
) -> None:
    del isolated_env
    capped_settings = build_test_settings(
        tmp_path,
        TIKRIS_MAX_REQUESTS_PER_IP_PER_HOUR=5,
    )
    app = create_app(settings=capped_settings)
    payload = {
        "target": {
            "target_type": "demo_hardened",
            "name": "Rate Limit Target",
        },
        "language": "lt",
    }

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            for _ in range(5):
                resp = await client.post("/api/targets/test", json=payload)
                assert resp.status_code == 200

            blocked = await client.post("/api/targets/test", json=payload)

    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers
    assert int(blocked.headers["retry-after"]) >= 1
