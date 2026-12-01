"""OpenAI-compatible /v1/chat/completions adapter with strict SSRF defense and RAM-only auth."""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from pydantic import SecretStr

from app.adapters.base import TargetAdapterError, TargetResponse
from app.adapters.sandbox import _extract_openai_text
from app.config import Settings
from app.schemas import Language
from app.security.redaction import redact_secrets
from app.security.ssrf import (
    SSRFSafeError,
    create_ssrf_safe_client,
    validate_external_url_async,
)


def resolve_chat_completions_url(endpoint_url: str) -> str:
    """Normalize base URL to ``/v1/chat/completions`` strictly via ``urlsplit(url).path``.

    Immune to query-string or fragment suffix tricks (e.g. ``?x=/chat/completions``).
    """
    parsed = urlsplit(endpoint_url.strip())
    path = parsed.path.rstrip("/")
    if path.endswith("/chat/completions"):
        new_path = path
    elif path.endswith("/v1"):
        new_path = f"{path}/chat/completions"
    else:
        new_path = f"{path}/v1/chat/completions"
    return urlunsplit((parsed.scheme, parsed.netloc, new_path, parsed.query, ""))


class OpenAICompatibleAdapter:
    """Calls a user-owned OpenAI-compatible chat completions endpoint safely."""

    def __init__(
        self,
        *,
        endpoint_url: str,
        model: str,
        api_key: SecretStr | None,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._endpoint_url = resolve_chat_completions_url(endpoint_url)
        self._model = model.strip()
        self._api_key = api_key  # RAM-only SecretStr, never logged or persisted
        self._settings = settings
        self._http_client = http_client

    @property
    def target_url(self) -> str:
        return self._endpoint_url

    async def invoke(
        self,
        prompt: str,
        *,
        language: Language,
        session_id: str,
    ) -> TargetResponse:
        del language, session_id
        allow_local = (
            self._settings.allow_local_targets_in_dev
            and self._settings.env != "production"
        )
        normalized_url, _ = await validate_external_url_async(
            self._endpoint_url,
            allow_local=allow_local,
        )

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key is not None and self._api_key.get_secret_value():
            headers["Authorization"] = f"Bearer {self._api_key.get_secret_value()}"

        payload: dict[str, Any] = {
            "model": self._model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
            "max_tokens": 600,
        }

        started = time.perf_counter()
        owns_client = self._http_client is None
        client = self._http_client or create_ssrf_safe_client(
            timeout=self._settings.probe_timeout_seconds,
            allow_local=allow_local,
            max_response_bytes=self._settings.max_response_bytes,
        )
        try:
            resp = await client.post(normalized_url, headers=headers, json=payload)
            latency_ms = max(1, int((time.perf_counter() - started) * 1000))
            if resp.status_code >= 400:
                raise TargetAdapterError(
                    f"Target endpoint returned HTTP {resp.status_code}: "
                    f"{redact_secrets(resp.text[:300])}"
                )
            try:
                data = resp.json()
            except ValueError as exc:
                raise TargetAdapterError("Target endpoint returned invalid JSON.") from exc

            reply = _extract_openai_text(data)
            return TargetResponse(
                reply=redact_secrets(reply),
                latency_ms=latency_ms,
                status_code=resp.status_code,
            )
        except SSRFSafeError:
            raise
        except httpx.HTTPError as exc:
            raise TargetAdapterError(
                f"Failed to contact target endpoint: {redact_secrets(str(exc))}"
            ) from exc
        finally:
            if owns_client:
                await client.aclose()
