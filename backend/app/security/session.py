"""Signed HttpOnly session cookies and HMAC-derived share capability tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

from pydantic import SecretStr

SESSION_COOKIE_NAME = "tikris_sid"

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


def _secret_bytes(secret: str | SecretStr) -> bytes:
    raw = secret.get_secret_value() if isinstance(secret, SecretStr) else secret
    if not raw:
        raise ValueError("Session secret must not be empty.")
    return raw.encode("utf-8")


def generate_session_id() -> str:
    """Generate a cryptographically random URL-safe browser session identifier."""
    return secrets.token_urlsafe(24)


def create_session_cookie_value(session_id: str, secret: str | SecretStr) -> str:
    """Create an HMAC-SHA256 signed cookie payload of the form ``<session_id>.<hex_sig>``."""
    cleaned = session_id.strip()
    if not _SESSION_ID_RE.match(cleaned):
        raise ValueError("Invalid session_id format.")
    digest = hmac.new(
        _secret_bytes(secret),
        f"sid:{cleaned}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return f"{cleaned}.{digest}"


def verify_session_cookie_value(
    cookie_value: str | None,
    secret: str | SecretStr,
) -> str | None:
    """Verify a signed ``tikris_sid`` cookie and return its ``session_id`` or ``None``."""
    if not cookie_value or "." not in cookie_value:
        return None
    session_id, _, provided_sig = cookie_value.partition(".")
    if not _SESSION_ID_RE.match(session_id) or not provided_sig or "." in provided_sig:
        return None
    expected = create_session_cookie_value(session_id, secret)
    if not hmac.compare_digest(cookie_value, expected):
        return None
    return session_id


def generate_share_token() -> str:
    """Generate a random URL-safe capability token for sharing an audit report."""
    return secrets.token_urlsafe(24)


def derive_share_token(scan_id: str, secret: str | SecretStr) -> str:
    """Derive a deterministic, unguessable HMAC-SHA256 share token for a scan ID.

    Allows the authenticated session owner to retrieve their scan's share link at any time
    without storing raw share tokens in the database.
    """
    cleaned_id = scan_id.strip()
    if not cleaned_id:
        raise ValueError("scan_id must not be empty.")
    digest = hmac.new(
        _secret_bytes(secret),
        f"share:{cleaned_id}".encode(),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def hash_share_token(token: str) -> str:
    """Hash a share token using SHA-256 hex for constant-time DB storage & verification."""
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def verify_share_token(token: str | None, token_hash: str | None) -> bool:
    """Verify a candidate share token against its persisted SHA-256 hex digest."""
    if not token or not token.strip() or not token_hash or not token_hash.strip():
        return False
    candidate_hash = hash_share_token(token)
    return hmac.compare_digest(candidate_hash, token_hash.strip().lower())
