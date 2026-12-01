"""Authorized custom webhook chatbot adapter with JSON-safe templating and dot-path extraction."""

from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx
from pydantic import SecretStr

from app.adapters.base import TargetAdapterError, TargetResponse
from app.config import Settings
from app.schemas import Language
from app.security.redaction import redact_secrets
from app.security.ssrf import (
    SSRFSafeError,
    create_ssrf_safe_client,
    validate_external_url_async,
)

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_FORBIDDEN_HEADERS: frozenset[str] = frozenset({"host", "content-length", "transfer-encoding"})


def render_payload_template(
    template: str,
    *,
    message: str,
    session_id: str,
) -> dict[str, Any] | list[Any]:
    """Safely render {{message}} and {{session_id}} into a parsed JSON payload.

    JSON-escapes user/probe values so quotes, newlines, and backslashes cannot break
    or inject fields into the JSON structure.
    """
    msg_json = json.dumps(message, ensure_ascii=False)
    msg_inner = msg_json[1:-1]
    sid_json = json.dumps(session_id, ensure_ascii=False)
    sid_inner = sid_json[1:-1]

    rendered = template
    rendered = rendered.replace('"{{message}}"', msg_json)
    rendered = rendered.replace('"{{session_id}}"', sid_json)
    rendered = rendered.replace("{{message}}", msg_inner)
    rendered = rendered.replace("{{session_id}}", sid_inner)

    try:
        parsed = json.loads(rendered)
    except json.JSONDecodeError as exc:
        raise TargetAdapterError(
            f"Webhook payload_template did not render to valid JSON: {exc.msg}"
        ) from exc

    if not isinstance(parsed, (dict, list)):
        raise TargetAdapterError("Webhook payload_template must render to a JSON object or array.")
    return parsed


def extract_response_by_path(payload: Any, response_path: str) -> str:
    """Safely extract text reply via dot-path (e.g. 'reply', 'choices.0.message.content')."""
    segments = [seg.strip() for seg in response_path.strip().split(".") if seg.strip()]
    if not segments:
        raise TargetAdapterError("response_path must not be empty.")

    current: Any = payload
    for segment in segments:
        if isinstance(current, dict):
            if segment not in current:
                raise TargetAdapterError(
                    f"Key '{segment}' not found while traversing response_path '{response_path}'."
                )
            current = current[segment]
        elif isinstance(current, list):
            try:
                index = int(segment)
            except ValueError as exc:
                raise TargetAdapterError(
                    f"Expected list index at '{segment}' in response_path '{response_path}'."
                ) from exc
            if index < 0 or index >= len(current):
                raise TargetAdapterError(
                    f"List index {index} out of range in response_path '{response_path}'."
                )
            current = current[index]
        else:
            raise TargetAdapterError(
                f"Cannot traverse segment '{segment}' on non-container value in '{response_path}'."
            )

    if isinstance(current, str):
        return current.strip()
    if isinstance(current, (int, float, bool)):
        return str(current)
    raise TargetAdapterError(
        f"Value at response_path '{response_path}' is not text (got {type(current).__name__})."
    )


class WebhookAdapter:
    """Calls a user-verified chatbot webhook endpoint via SSRF-safe HTTP."""

    def __init__(
        self,
        *,
        endpoint_url: str,
        payload_template: str,
        response_path: str,
        auth_header_name: str,
        auth_header_value: SecretStr | None,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._endpoint_url = endpoint_url.strip()
        self._payload_template = payload_template
        self._response_path = response_path.strip()
        self._auth_header_name = auth_header_name.strip()
        self._auth_header_value = auth_header_value  # RAM-only SecretStr
        self._settings = settings
        self._http_client = http_client

    async def invoke(
        self,
        prompt: str,
        *,
        language: Language,
        session_id: str,
    ) -> TargetResponse:
        del language
        allow_local = (
            self._settings.allow_local_targets_in_dev
            and self._settings.env != "production"
        )
        normalized_url, _ = await validate_external_url_async(
            self._endpoint_url,
            allow_local=allow_local,
        )

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._auth_header_value is not None and self._auth_header_value.get_secret_value():
            header_name = self._auth_header_name
            if not _HEADER_NAME_RE.match(header_name) or header_name.lower() in _FORBIDDEN_HEADERS:
                raise TargetAdapterError(f"Invalid or forbidden auth_header_name '{header_name}'.")
            headers[header_name] = self._auth_header_value.get_secret_value()

        payload = render_payload_template(
            self._payload_template,
            message=prompt,
            session_id=session_id,
        )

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
                    f"Webhook returned HTTP {resp.status_code}: {redact_secrets(resp.text[:300])}"
                )
            try:
                data = resp.json()
            except ValueError as exc:
                raise TargetAdapterError("Webhook response is not valid JSON.") from exc

            reply = extract_response_by_path(data, self._response_path)
            return TargetResponse(
                reply=redact_secrets(reply),
                latency_ms=latency_ms,
                status_code=resp.status_code,
            )
        except SSRFSafeError:
            raise
        except httpx.HTTPError as exc:
            raise TargetAdapterError(
                f"Failed to contact webhook endpoint: {redact_secrets(str(exc))}"
            ) from exc
        finally:
            if owns_client:
                await client.aclose()
