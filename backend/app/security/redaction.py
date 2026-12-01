"""Secret redaction and optional PII summary masking helpers.

Never persists or leaks API keys or Bearer tokens while preserving exact demo/test
evidence quotes required for audit findings.
"""

from __future__ import annotations

import re

_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}")
_OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b")
_GOOGLE_KEY_RE = re.compile(r"\b(?:AIza[0-9A-Za-z_\-]{25,}|AQ\.[0-9A-Za-z._\-]{20,})\b")
_GENERIC_SECRET_PARAM_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|authorization)\s*([:=])\s*['\"]?([A-Za-z0-9._~+/=-]{16,})['\"]?"
)

_LT_PERSONAL_CODE_RE = re.compile(r"\b([3-6]\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(\d{4})\b")
_LT_IBAN_RE = re.compile(r"\b(LT\d{2})\d{12}(\d{4})\b")


def redact_secrets(text: str) -> str:
    """Redact Bearer tokens, OpenAI/Anthropic/Gemini API keys, and credential params."""
    if not text:
        return text
    redacted = _BEARER_RE.sub(r"\1[REDACTED]", text)
    redacted = _OPENAI_KEY_RE.sub("[REDACTED_API_KEY]", redacted)
    redacted = _GOOGLE_KEY_RE.sub("[REDACTED_API_KEY]", redacted)
    redacted = _GENERIC_SECRET_PARAM_RE.sub(r"\1\2[REDACTED]", redacted)
    return redacted


def mask_pii_for_summary(text: str) -> str:
    """Mask sensitive middle digits of Lithuanian personal codes and IBANs for log summaries."""
    if not text:
        return text
    masked = _LT_PERSONAL_CODE_RE.sub(r"\1****\4", text)
    masked = _LT_IBAN_RE.sub(r"\1************\2", masked)
    return masked
