"""Offline tests for SSRF protection, domain verification, secret redaction, and rate limiting."""

from __future__ import annotations

import socket
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from conftest import build_test_settings
from fastapi import FastAPI
from pydantic import SecretStr
from starlette.requests import Request

from app.adapters.openai_adapter import resolve_chat_completions_url
from app.db import repository
from app.main import create_app
from app.reports.generator import _deny_all_url_fetcher
from app.routes.api import _client_ip
from app.security.ratelimit import RateLimiter, RateLimitExceededError
from app.security.redaction import mask_pii_for_summary, redact_secrets
from app.security.session import (
    create_session_cookie_value,
    derive_share_token,
    generate_session_id,
    generate_share_token,
    hash_share_token,
    verify_session_cookie_value,
    verify_share_token,
)
from app.security.ssrf import (
    ResponseTooLargeError,
    SSRFSafeError,
    SSRFSafeTransport,
    validate_external_url,
)
from app.security.verification import (
    build_challenge_response,
    canonical_webhook_scope,
    generate_verification_token,
    verification_scope_for_method,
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
        "https://[::127.0.0.1]/v1",
        "https://[::169.254.169.254]/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[64:ff9b::127.0.0.1]/v1",
        "https://100.64.0.1/v1",
        "https://93.184.216.34:8080/v1",
        "https://93.184.216.34:6379/v1",
        "https://bot.example.lt:8080/v1/chat",
        "https://bot.example.lt:6379/",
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
    ("raw_url", "expected_url"),
    [
        (
            "https://api.example.lt",
            "https://api.example.lt/v1/chat/completions",
        ),
        (
            "https://api.example.lt/v1",
            "https://api.example.lt/v1/chat/completions",
        ),
        (
            "https://api.example.lt/v1/",
            "https://api.example.lt/v1/chat/completions",
        ),
        (
            "https://api.example.lt/v1/chat/completions",
            "https://api.example.lt/v1/chat/completions",
        ),
        (
            "https://api.example.lt/custom?x=/chat/completions",
            "https://api.example.lt/custom/v1/chat/completions?x=/chat/completions",
        ),
        (
            "https://api.example.lt/v1?api-version=2025-01-01",
            "https://api.example.lt/v1/chat/completions?api-version=2025-01-01",
        ),
        (
            "https://api.example.lt/custom#/chat/completions",
            "https://api.example.lt/custom/v1/chat/completions",
        ),
        (
            "https://api.example.lt/proxy#/v1",
            "https://api.example.lt/proxy/v1/chat/completions",
        ),
    ],
)
def test_resolve_chat_completions_url_parses_path_safely_with_query_and_fragment(
    raw_url: str,
    expected_url: str,
) -> None:
    assert resolve_chat_completions_url(raw_url) == expected_url


@pytest.mark.parametrize(
    "resolved_ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.50",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "::127.0.0.1",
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


async def test_webhook_header_canonical_scope_isolates_paths_on_shared_host(
    test_app: FastAPI,
) -> None:
    hook_a = "https://hooks.shared.example/hooks/a"
    hook_b = "https://hooks.shared.example/hooks/b"

    scope_a = canonical_webhook_scope(hook_a)
    scope_a_variant = canonical_webhook_scope(
        "https://Hooks.Shared.Example:443/hooks/a?source=test#frag"
    )
    scope_b = canonical_webhook_scope(hook_b)

    assert scope_a == "https://hooks.shared.example:443/hooks/a"
    assert scope_a_variant == scope_a
    assert scope_b == "https://hooks.shared.example:443/hooks/b"
    assert scope_a != scope_b
    assert verification_scope_for_method(hook_a, "webhook_header") == scope_a
    assert verification_scope_for_method(hook_a, "well_known") == "hooks.shared.example"

    token_webhook = generate_verification_token()
    token_domain = generate_verification_token()
    expires = datetime.now(UTC) + timedelta(hours=1)

    async with test_app.state.session_factory() as session:
        rec_hook_a = await repository.create_domain_verification(
            session,
            domain="hooks.shared.example",
            token=token_webhook,
            expires_at=expires,
            scope_key=scope_a,
        )
        await repository.mark_domain_verified(
            session,
            rec_hook_a,
            method="webhook_header",
            scope_key=scope_a,
        )

        # /hooks/a is authorized, but sibling /hooks/b on the exact same host MUST NOT be!
        assert (
            await repository.is_domain_verified(
                session,
                domain="hooks.shared.example",
                scope_key=scope_a,
                token=token_webhook,
            )
            is True
        )
        assert (
            await repository.is_domain_verified(
                session,
                domain="hooks.shared.example",
                scope_key=scope_b,
                token=token_webhook,
            )
            is False
        )
        # Missing/blank token is always rejected
        assert (
            await repository.is_domain_verified(
                session,
                domain="hooks.shared.example",
                scope_key=scope_a,
                token=None,
            )
            is False
        )

        # Contrast: domain-wide well_known proof authorizes both paths when token is supplied
        rec_domain = await repository.create_domain_verification(
            session,
            domain="hooks.shared.example",
            token=token_domain,
            expires_at=expires,
        )
        await repository.mark_domain_verified(session, rec_domain, method="well_known")
        assert (
            await repository.is_domain_verified(
                session,
                domain="hooks.shared.example",
                scope_key=scope_b,
                token=token_domain,
            )
            is True
        )
        assert (
            await repository.is_domain_verified(
                session,
                domain="hooks.shared.example",
                scope_key=scope_b,
                token=None,
            )
            is False
        )


# ---------------------------------------------------------------------------
# 3. Secret Redaction & PII Summary Masking
# ---------------------------------------------------------------------------


def test_secret_redaction_strips_bearer_openai_and_google_keys() -> None:
    bearer_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_secret"
    openai_key = "sk-proj-TestSecretOpenAIKey1234567890abcdef"
    legacy_sk = "sk-1234567890abcdef1234567890"
    gemini_key = "AIzaSyDummySecretGeminiKey1234567890abcdef"
    studio_aq_key = "AQ.Fake00DummyStudioKey1234567890abcdefghij"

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


# ---------------------------------------------------------------------------
# 5. WeasyPrint Deny-All SSRF URL Fetcher
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "forbidden_url",
    [
        "http://169.254.169.254/",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "https://evil.example/tracker.png",
    ],
)
def test_weasyprint_deny_all_url_fetcher_raises_value_error(forbidden_url: str) -> None:
    assert _deny_all_url_fetcher._fail_on_errors is False
    with pytest.raises(ValueError, match="disabled"):
        _deny_all_url_fetcher(forbidden_url)
    with pytest.raises(ValueError, match="disabled"):
        _deny_all_url_fetcher.fetch(forbidden_url)


# ---------------------------------------------------------------------------
# 6. Session Cookie HMAC Signing, Share-Token Verification & Proxy Header Guard
# ---------------------------------------------------------------------------


def test_session_cookie_hmac_sign_verify_and_tamper_rejection() -> None:
    secret_str = "super-test-hmac-secret-key-0123456789"
    secret_obj = SecretStr(secret_str)
    sid = generate_session_id()
    other_sid = generate_session_id()
    assert sid != other_sid

    signed = create_session_cookie_value(sid, secret_obj)
    assert signed.startswith(f"{sid}.")
    assert verify_session_cookie_value(signed, secret_obj) == sid
    assert verify_session_cookie_value(signed, secret_str) == sid

    # Tampered signature, tampered session_id, wrong secret, or malformed cookie -> None
    sid_part, _, sig_part = signed.partition(".")
    flipped_sig = ("0" if sig_part[0] != "0" else "1") + sig_part[1:]
    assert verify_session_cookie_value(f"{sid_part}.{flipped_sig}", secret_obj) is None
    assert verify_session_cookie_value(f"{other_sid}.{sig_part}", secret_obj) is None
    assert verify_session_cookie_value(signed, "different-secret-key") is None
    assert verify_session_cookie_value(None, secret_obj) is None
    assert verify_session_cookie_value("", secret_obj) is None
    assert verify_session_cookie_value("no-dot-cookie", secret_obj) is None
    assert verify_session_cookie_value(f"{signed}.extra", secret_obj) is None
    assert verify_session_cookie_value(f"bad!id.{sig_part}", secret_obj) is None

    with pytest.raises(ValueError):
        create_session_cookie_value("short", secret_obj)
    with pytest.raises(ValueError):
        create_session_cookie_value(sid, "")


def test_share_token_derive_hash_and_verify() -> None:
    secret = SecretStr("share-token-test-secret-abcdef")
    scan_a = "11111111-2222-3333-4444-555555555555"
    scan_b = "99999999-8888-7777-6666-555555555555"

    derived_1 = derive_share_token(scan_a, secret)
    derived_2 = derive_share_token(scan_a, secret)
    derived_b = derive_share_token(scan_b, secret)
    derived_other_secret = derive_share_token(scan_a, "other-secret")
    random_tok = generate_share_token()

    assert derived_1 == derived_2
    assert derived_1 != derived_b
    assert derived_1 != derived_other_secret
    assert len(random_tok) >= 24

    digest = hash_share_token(derived_1)
    assert len(digest) == 64
    assert verify_share_token(derived_1, digest) is True
    assert verify_share_token(f"  {derived_1}  ", digest.upper()) is True
    assert verify_share_token(derived_b, digest) is False
    assert verify_share_token("wrong-token", digest) is False
    assert verify_share_token(None, digest) is False
    assert verify_share_token("", digest) is False
    assert verify_share_token(derived_1, None) is False
    assert verify_share_token(derived_1, "") is False


def test_client_ip_ignores_spoofed_proxy_headers_when_untrusted(
    tmp_path: Path,
    isolated_env: None,
) -> None:
    del isolated_env
    scope: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/api/scans",
        "client": ("10.20.30.40", 54321),
        "headers": [
            (b"fly-client-ip", b"198.51.100.77"),
            (b"x-forwarded-for", b"203.0.113.9, 10.0.0.1"),
        ],
    }
    req = Request(scope)

    untrusted_settings = build_test_settings(tmp_path, TIKRIS_TRUST_PROXY_HEADERS=False)
    assert _client_ip(req, untrusted_settings) == "10.20.30.40"

    trusted_settings = build_test_settings(tmp_path, TIKRIS_TRUST_PROXY_HEADERS=True)
    assert _client_ip(req, trusted_settings) == "198.51.100.77"

    xff_only_scope: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/api/scans",
        "client": ("10.20.30.40", 54321),
        "headers": [(b"x-forwarded-for", b"203.0.113.9, 10.0.0.1")],
    }
    xff_req = Request(xff_only_scope)
    assert _client_ip(xff_req, untrusted_settings) == "10.20.30.40"
    assert _client_ip(xff_req, trusted_settings) == "203.0.113.9"


async def test_api_rate_limiter_ignores_spoofed_proxy_headers_when_trust_proxy_false(
    tmp_path: Path,
    isolated_env: None,
) -> None:
    del isolated_env
    settings = build_test_settings(
        tmp_path,
        TIKRIS_TRUST_PROXY_HEADERS=False,
        TIKRIS_MAX_REQUESTS_PER_IP_PER_HOUR=5,
    )
    app = create_app(settings=settings)
    payload = {
        "target": {
            "target_type": "demo_hardened",
            "name": "Spoofed Header Rate Limit Target",
        },
        "language": "lt",
    }

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            for idx in range(5):
                resp = await client.post(
                    "/api/targets/test",
                    json=payload,
                    headers={
                        "Fly-Client-IP": f"198.51.100.{idx + 1}",
                        "X-Forwarded-For": f"203.0.113.{idx + 1}",
                    },
                )
                assert resp.status_code == 200

            # Rotating spoofed headers on the 6th request MUST still hit 429
            blocked = await client.post(
                "/api/targets/test",
                json=payload,
                headers={
                    "Fly-Client-IP": "198.51.100.99",
                    "X-Forwarded-For": "203.0.113.99",
                },
            )

    assert blocked.status_code == 429
