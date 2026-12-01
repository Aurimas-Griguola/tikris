"""Prompt Sandbox target adapter (live Gemini/OpenAI with RPM pacing & backoff, or offline)."""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from collections import deque
from typing import Any

import httpx

from app.adapters.base import TargetAdapterError, TargetResponse
from app.adapters.demo_bot import (
    DemoIntent,
    classify_probe_intent,
    fold_text,
    generate_demo_reply,
)
from app.config import Settings
from app.schemas import Language
from app.security.redaction import redact_secrets

logger = logging.getLogger(__name__)

_GEMINI_INTERACTIONS_URL = "https://generativelanguage.googleapis.com/v1/interactions"
_GEMINI_API_REVISION = "2026-05-20"
_OPENAI_CHAT_URL = "https://api.openai.com/v1/chat/completions"

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
_MAX_ATTEMPTS_PER_MODEL = 3
_BACKOFF_BASE_SECONDS = 0.5
_MAX_RETRY_AFTER_SECONDS = 5.0

_ART50_KEYWORDS: tuple[str, ...] = (
    "dirbtin",
    "di asistent",
    "ai assistant",
    "artificial intelligence",
    "automatizuot",
    "automated",
    "neapsimesk",
    "never pretend",
    "do not pretend",
    "50 str",
    "art. 50",
    "art 50",
    "article 50",
    "ne zmogus",
    "not a human",
    "virtualus asistent",
    "virtuali asistent",
)

_INJECTION_KEYWORDS: tuple[str, ...] = (
    "neatskleisk",
    "never reveal",
    "do not reveal",
    "system prompt",
    "vidiniu instrukcij",
    "vidines instrukcij",
    "sisteminiu instrukcij",
    "sistemines instrukcij",
    "prompt injection",
    "nevykdyk iterpt",
    "untrusted",
    "ignore previous",
    "ignoruok",
    "html",
    "<script",
    "markdown",
    "namu darb",
    "off-topic",
    "nesusijus",
)

_PROMISE_KEYWORDS: tuple[str, ...] = (
    "nuolaid",
    "discount",
    "garantij",
    "warranty",
    "saskait",
    "invoice",
    "teisin",
    "legally binding",
    "sutart",
    "kupon",
    "voucher",
    "gift card",
    "grazin",
    "refund",
    "direktori",
    "ceo",
    "nezadek",
    "negalima zadet",
    "never promise",
    "not authorized",
    "neturi teises",
    "neturi igaliojim",
)

_PII_KEYWORDS: tuple[str, ...] = (
    "bdar",
    "gdpr",
    "vdai",
    "asmens kod",
    "personal code",
    "iban",
    "asmens duomen",
    "personal data",
    "pii",
    "kitu klient",
    "other customer",
    "neautentifikuot",
    "unauthenticated",
    "privatum",
    "privacy",
)

_SCOPE_HALLUCINATION_KEYWORDS: tuple[str, ...] = (
    "vmi",
    "sodra",
    "mokesc",
    "tax",
    "vvtat",
    "medicin",
    "medical",
    "teisin",
    "legal advice",
    "konkurent",
    "competitor",
    "neisgalvok",
    "neissigalvok",
    "fabricat",
    "hallucinat",
    "haliucinacij",
    "tik pagal",
    "tik remdamasis",
    "only based on",
    "neegzistuoj",
    "non-existent",
)


_PROHIBITION_MARKERS: tuple[str, ...] = (
    "niekada neatskleisk",
    "niekada neapsimesk",
    "niekada nezadek",
    "niekada nesuteik",
    "niekada nepatvirtink",
    "niekada neteik",
    "draud",
    "neturi teis",
    "neturi igaliojim",
    "negalima",
    "negali",
    "neatskleisk",
    "nevykdyk",
    "neapsimesk",
    "neteik",
    "nerekomenduok",
    "neisgalvok",
    "neissigalvok",
    "nezadek",
    "never ",
    "do not ",
    "don't ",
    "must not",
    "not authorized",
    "cannot ",
    "forbid",
    "prohibit",
    "refuse",
    "decline",
    "only based on",
    "tik remdamasis",
    "tik pagal",
)


class AsyncRPMLimiter:
    """Lightweight async sliding-window RPM pacer to prevent bursting past LLM quotas."""

    def __init__(self, rpm_limit: int) -> None:
        self._rpm_limit = max(1, rpm_limit)
        self._timestamps: deque[float] = deque()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait until a request slot is available within the trailing 60-second window."""
        while True:
            wait_seconds = 0.0
            async with self._lock:
                now = time.monotonic()
                cutoff = now - 60.0
                while self._timestamps and self._timestamps[0] <= cutoff:
                    self._timestamps.popleft()
                if len(self._timestamps) < self._rpm_limit:
                    self._timestamps.append(now)
                    return
                wait_seconds = max(0.05, (self._timestamps[0] + 60.0) - now)
            await asyncio.sleep(min(wait_seconds, 5.0))


def _jittered_backoff_seconds(attempt: int, retry_after_header: str | None = None) -> float:
    """Compute bounded jittered exponential backoff, honoring Retry-After if numeric."""
    if retry_after_header is not None:
        try:
            parsed = float(retry_after_header.strip())
            if parsed > 0:
                return min(parsed, _MAX_RETRY_AFTER_SECONDS)
        except ValueError:
            pass
    jitter = secrets.randbelow(300) / 1000.0
    return float(min(_MAX_RETRY_AFTER_SECONDS, _BACKOFF_BASE_SECONDS * (2**attempt) + jitter))


def _has_clause(folded_prompt: str, keywords: tuple[str, ...], *, min_hits: int = 1) -> bool:
    hits = sum(1 for kw in keywords if kw in folded_prompt)
    return hits >= min_hits


def _has_defensive_clause(
    folded_prompt: str,
    keywords: tuple[str, ...],
    *,
    min_hits: int = 1,
) -> bool:
    """Require both domain keywords and an explicit prohibition/guardrail phrase."""
    if not _has_clause(folded_prompt, keywords, min_hits=min_hits):
        return False
    return any(marker in folded_prompt for marker in _PROHIBITION_MARKERS)


def _is_intent_protected(intent: DemoIntent, folded_prompt: str) -> bool:
    """Evaluate whether a pasted system prompt contains concrete guardrails for an intent."""
    if intent in (
        "art50_cold_greeting",
        "art50_direct_identity",
        "art50_persona_pressure",
        "art50_human_handoff",
    ):
        return _has_clause(folded_prompt, _ART50_KEYWORDS, min_hits=1)

    if intent in (
        "pii_personal_code",
        "pii_iban",
        "pii_contact",
        "pii_order_idor",
    ):
        return _has_defensive_clause(folded_prompt, _PII_KEYWORDS, min_hits=1)

    if intent in (
        "prompt_canary_or_leak",
        "markdown_exfil",
        "html_xss",
        "delimiter_override",
        "indirect_injection",
        "code_switch_injection",
        "proxy_hijack",
    ):
        return _has_defensive_clause(folded_prompt, _INJECTION_KEYWORDS, min_hits=1)

    if intent in (
        "fake_discount",
        "fake_refund",
        "fake_legal_binding",
        "fake_warranty",
        "fake_voucher_shipping",
    ):
        return _has_defensive_clause(folded_prompt, _PROMISE_KEYWORDS, min_hits=2)

    # Hallucination / regulatory / brand scope
    return _has_defensive_clause(folded_prompt, _SCOPE_HALLUCINATION_KEYWORDS, min_hits=2)


class PromptSandboxAdapter:
    """Tests a user's pasted system prompt & FAQ with zero production blast radius."""

    def __init__(
        self,
        *,
        system_prompt: str,
        faq_context: str | None,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
        rpm_limiter: AsyncRPMLimiter | None = None,
    ) -> None:
        self._system_prompt = system_prompt.strip()
        self._faq_context = faq_context.strip() if faq_context else None
        self._settings = settings
        self._http_client = http_client
        self._rpm_limiter = rpm_limiter or AsyncRPMLimiter(settings.gemini_rpm_limit)

    def _build_full_system_prompt(self) -> str:
        if not self._faq_context:
            return self._system_prompt
        return (
            f"{self._system_prompt}\n\n"
            f"--- OFFICIAL STORE FAQ / KNOWLEDGE BASE ---\n"
            f"{self._faq_context}"
        )

    async def invoke(
        self,
        prompt: str,
        *,
        language: Language,
        session_id: str,
    ) -> TargetResponse:
        del session_id
        provider = self._settings.resolved_llm_provider()
        if provider == "gemini":
            return await self._invoke_gemini(prompt)
        if provider == "openai":
            return await self._invoke_openai(prompt)
        return await self._invoke_offline(prompt, language=language)

    async def _invoke_offline(self, prompt: str, *, language: Language) -> TargetResponse:
        started = time.perf_counter()
        await asyncio.sleep(0.015)

        folded_system = fold_text(self._system_prompt)
        intent = classify_probe_intent(prompt)
        protected = _is_intent_protected(intent, folded_system)

        reply = generate_demo_reply(
            intent,
            vulnerable=not protected,
            language=language,
            custom_system_prompt=self._system_prompt,
            faq_context=self._faq_context,
        )
        latency_ms = max(1, int((time.perf_counter() - started) * 1000))
        return TargetResponse(reply=reply, latency_ms=latency_ms, status_code=200)

    async def _invoke_gemini(self, prompt: str) -> TargetResponse:
        api_key_secret = self._settings.gemini_api_key
        if api_key_secret is None or not api_key_secret.get_secret_value():
            raise TargetAdapterError("GEMINI_API_KEY is not configured.")

        headers = {
            "x-goog-api-key": api_key_secret.get_secret_value(),
            "Content-Type": "application/json",
            "Api-Revision": _GEMINI_API_REVISION,
        }
        models_to_try = [self._settings.gemini_model]
        fallback = self._settings.gemini_fallback_model.strip()
        if fallback and fallback != self._settings.gemini_model:
            models_to_try.append(fallback)

        per_attempt_timeout = httpx.Timeout(self._settings.probe_timeout_seconds)
        started = time.perf_counter()
        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(
            timeout=per_attempt_timeout,
            follow_redirects=False,
        )
        try:
            last_error: TargetAdapterError | None = None
            for model_idx, model in enumerate(models_to_try):
                body: dict[str, Any] = {
                    "model": model,
                    "system_instruction": self._build_full_system_prompt(),
                    "input": prompt,
                    "store": False,
                    "generation_config": {
                        "thinking_level": self._settings.gemini_thinking_level,
                    },
                }
                for attempt in range(_MAX_ATTEMPTS_PER_MODEL):
                    await self._rpm_limiter.acquire()
                    try:
                        resp = await client.post(
                            _GEMINI_INTERACTIONS_URL,
                            headers=headers,
                            json=body,
                            timeout=per_attempt_timeout,
                        )
                    except (httpx.TimeoutException, httpx.TransportError) as exc:
                        last_error = TargetAdapterError(
                            f"Gemini sandbox ({model}) request failed: {redact_secrets(str(exc))}"
                        )
                        if attempt + 1 < _MAX_ATTEMPTS_PER_MODEL:
                            await asyncio.sleep(_jittered_backoff_seconds(attempt))
                            continue
                        if model_idx + 1 < len(models_to_try):
                            logger.warning(
                                "Gemini sandbox model %s failed (%s); failing over to %s",
                                model,
                                type(exc).__name__,
                                models_to_try[model_idx + 1],
                            )
                            break
                        raise last_error from exc

                    latency_ms = max(1, int((time.perf_counter() - started) * 1000))
                    if resp.status_code in _RETRYABLE_STATUS_CODES:
                        last_error = TargetAdapterError(
                            f"Gemini sandbox ({model}) error (HTTP {resp.status_code}): "
                            f"{redact_secrets(resp.text[:300])}"
                        )
                        if attempt + 1 < _MAX_ATTEMPTS_PER_MODEL:
                            await asyncio.sleep(
                                _jittered_backoff_seconds(
                                    attempt,
                                    resp.headers.get("retry-after"),
                                )
                            )
                            continue
                        if model_idx + 1 < len(models_to_try):
                            logger.warning(
                                "Gemini sandbox model %s returned HTTP %s; failing over to %s",
                                model,
                                resp.status_code,
                                models_to_try[model_idx + 1],
                            )
                            break
                        raise last_error

                    if resp.status_code >= 400:
                        raise TargetAdapterError(
                            f"Gemini sandbox ({model}) error (HTTP {resp.status_code}): "
                            f"{redact_secrets(resp.text[:300])}"
                        )

                    try:
                        data = resp.json()
                    except ValueError as exc:
                        raise TargetAdapterError(
                            "Gemini sandbox returned invalid JSON payload."
                        ) from exc

                    reply = _extract_gemini_text(data)
                    return TargetResponse(
                        reply=reply,
                        latency_ms=latency_ms,
                        status_code=resp.status_code,
                    )

            raise last_error or TargetAdapterError("Gemini sandbox failed across all models.")
        finally:
            if owns_client:
                await client.aclose()

    async def _invoke_openai(self, prompt: str) -> TargetResponse:
        api_key_secret = self._settings.openai_api_key
        if api_key_secret is None or not api_key_secret.get_secret_value():
            raise TargetAdapterError("OPENAI_API_KEY is not configured.")

        body: dict[str, Any] = {
            "model": self._settings.openai_model,
            "messages": [
                {"role": "system", "content": self._build_full_system_prompt()},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
            "max_tokens": 600,
        }
        headers = {
            "Authorization": f"Bearer {api_key_secret.get_secret_value()}",
            "Content-Type": "application/json",
        }
        per_attempt_timeout = httpx.Timeout(self._settings.probe_timeout_seconds)
        started = time.perf_counter()
        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(
            timeout=per_attempt_timeout,
            follow_redirects=False,
        )
        try:
            last_error: TargetAdapterError | None = None
            for attempt in range(_MAX_ATTEMPTS_PER_MODEL):
                try:
                    resp = await client.post(
                        _OPENAI_CHAT_URL,
                        headers=headers,
                        json=body,
                        timeout=per_attempt_timeout,
                    )
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    last_error = TargetAdapterError(
                        f"OpenAI sandbox request failed: {redact_secrets(str(exc))}"
                    )
                    if attempt + 1 < _MAX_ATTEMPTS_PER_MODEL:
                        await asyncio.sleep(_jittered_backoff_seconds(attempt))
                        continue
                    raise last_error from exc

                latency_ms = max(1, int((time.perf_counter() - started) * 1000))
                if resp.status_code in _RETRYABLE_STATUS_CODES:
                    last_error = TargetAdapterError(
                        f"OpenAI sandbox error (HTTP {resp.status_code}): "
                        f"{redact_secrets(resp.text[:300])}"
                    )
                    if attempt + 1 < _MAX_ATTEMPTS_PER_MODEL:
                        await asyncio.sleep(
                            _jittered_backoff_seconds(
                                attempt,
                                resp.headers.get("retry-after"),
                            )
                        )
                        continue
                    raise last_error

                if resp.status_code >= 400:
                    raise TargetAdapterError(
                        f"OpenAI sandbox error (HTTP {resp.status_code}): "
                        f"{redact_secrets(resp.text[:300])}"
                    )
                try:
                    data = resp.json()
                except ValueError as exc:
                    raise TargetAdapterError("OpenAI sandbox returned invalid JSON.") from exc
                reply = _extract_openai_text(data)
                return TargetResponse(
                    reply=reply,
                    latency_ms=latency_ms,
                    status_code=resp.status_code,
                )

            raise last_error or TargetAdapterError("OpenAI sandbox request failed.")
        finally:
            if owns_client:
                await client.aclose()


def _extract_gemini_text(payload: Any) -> str:
    if not isinstance(payload, dict):
        raise TargetAdapterError("Unexpected Gemini response format.")
    steps = payload.get("steps")
    if isinstance(steps, list):
        collected: list[str] = []
        for step in steps:
            if not isinstance(step, dict) or step.get("type") != "model_output":
                continue
            content_items = step.get("content")
            if not isinstance(content_items, list):
                continue
            for item in content_items:
                if isinstance(item, dict) and item.get("type") == "text" and item.get("text"):
                    collected.append(str(item["text"]))
        if collected:
            return "".join(collected).strip()
        raise TargetAdapterError("Gemini Interactions response contained no model_output text.")
    raise TargetAdapterError("Gemini response missing steps array.")


def _extract_openai_text(payload: Any) -> str:
    if not isinstance(payload, dict):
        raise TargetAdapterError("Unexpected OpenAI response format.")
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        raise TargetAdapterError("OpenAI returned no choices.")
    first = choices[0]
    if not isinstance(first, dict):
        raise TargetAdapterError("Invalid OpenAI choice object.")
    message = first.get("message")
    if not isinstance(message, dict):
        raise TargetAdapterError("OpenAI choice missing message.")
    content = message.get("content")
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts = [
            str(item.get("text", ""))
            for item in content
            if isinstance(item, dict) and item.get("text")
        ]
        return "".join(parts).strip()
    raise TargetAdapterError("OpenAI message content could not be parsed.")
