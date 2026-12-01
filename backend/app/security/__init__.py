"""Security layer: SSRF defense, domain verification, rate limiting, and redaction."""

from __future__ import annotations

from app.security.ratelimit import RateLimiter, RateLimitExceededError, SlidingWindowLimiter
from app.security.redaction import mask_pii_for_summary, redact_secrets
from app.security.ssrf import (
    ResponseTooLargeError,
    SSRFSafeError,
    SSRFSafeTransport,
    create_ssrf_safe_client,
    extract_domain,
    is_ip_allowed,
    validate_external_url,
)
from app.security.verification import (
    build_challenge_response,
    generate_verification_token,
    verify_domain_ownership,
)

__all__ = [
    "RateLimitExceededError",
    "RateLimiter",
    "ResponseTooLargeError",
    "SSRFSafeError",
    "SSRFSafeTransport",
    "SlidingWindowLimiter",
    "build_challenge_response",
    "create_ssrf_safe_client",
    "extract_domain",
    "generate_verification_token",
    "is_ip_allowed",
    "mask_pii_for_summary",
    "redact_secrets",
    "validate_external_url",
    "verify_domain_ownership",
]
