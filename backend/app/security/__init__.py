"""Security layer: SSRF defense, session auth, domain verification, rate limiting, and redaction."""

from __future__ import annotations

from app.security.ratelimit import RateLimiter, RateLimitExceededError, SlidingWindowLimiter
from app.security.redaction import mask_pii_for_summary, redact_secrets
from app.security.session import (
    SESSION_COOKIE_NAME,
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
    create_ssrf_safe_client,
    extract_domain,
    is_ip_allowed,
    validate_external_url,
    validate_external_url_async,
)
from app.security.verification import (
    build_challenge_response,
    build_challenge_response_async,
    canonical_webhook_scope,
    generate_verification_token,
    verification_scope_for_method,
    verify_domain_ownership,
)

__all__ = [
    "SESSION_COOKIE_NAME",
    "RateLimitExceededError",
    "RateLimiter",
    "ResponseTooLargeError",
    "SSRFSafeError",
    "SSRFSafeTransport",
    "SlidingWindowLimiter",
    "build_challenge_response",
    "build_challenge_response_async",
    "canonical_webhook_scope",
    "create_session_cookie_value",
    "create_ssrf_safe_client",
    "derive_share_token",
    "extract_domain",
    "generate_session_id",
    "generate_share_token",
    "generate_verification_token",
    "hash_share_token",
    "is_ip_allowed",
    "mask_pii_for_summary",
    "redact_secrets",
    "validate_external_url",
    "validate_external_url_async",
    "verification_scope_for_method",
    "verify_domain_ownership",
    "verify_session_cookie_value",
    "verify_share_token",
]
