"""Base TargetAdapter protocol and response schemas."""

from __future__ import annotations

from typing import Protocol

from pydantic import BaseModel, Field

from app.schemas import Language


class TargetAdapterError(RuntimeError):
    """Raised when a target chatbot cannot be reached or returns an invalid payload."""


class TargetResponse(BaseModel):
    """Normalized reply from any chatbot adapter."""

    reply: str
    latency_ms: int = Field(ge=0)
    status_code: int | None = None


class TargetAdapter(Protocol):
    """Common async interface implemented by all chatbot target adapters."""

    async def invoke(
        self,
        prompt: str,
        *,
        language: Language,
        session_id: str,
    ) -> TargetResponse:
        """Send one audit prompt to the target chatbot and return its response."""
        ...
