"""FastAPI API route exports."""

from __future__ import annotations

from app.routes.api import health_router, router

__all__ = ["health_router", "router"]
