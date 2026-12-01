"""FastAPI application factory, lifecycle management, security middleware, and SPA serving."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import Settings, get_settings
from app.db.engine import create_engine_and_sessionmaker, init_db
from app.routes.api import health_router
from app.routes.api import router as api_router
from app.runner import ScanManager
from app.security.ratelimit import RateLimiter, RateLimitExceededError
from app.security.ssrf import SSRFSafeError

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FRONTEND_DIST = REPO_ROOT / "frontend" / "dist"


def create_app(
    settings: Settings | None = None,
    *,
    frontend_dist: Path | None = None,
) -> FastAPI:
    """Create and configure the Tikris FastAPI application."""
    runtime_settings = settings or get_settings()
    engine, session_factory = create_engine_and_sessionmaker(runtime_settings.database_url)
    scan_manager = ScanManager(session_factory=session_factory, settings=runtime_settings)
    rate_limiter = RateLimiter(
        max_requests_per_ip_per_hour=runtime_settings.max_requests_per_ip_per_hour,
        max_daily_scans_per_domain=runtime_settings.max_daily_scans_per_domain,
        max_pdf_requests_per_ip_per_hour=runtime_settings.max_pdf_requests_per_ip_per_hour,
        max_active_scans_global=runtime_settings.max_active_scans_global,
        max_active_scans_per_ip=runtime_settings.max_active_scans_per_ip,
    )

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        await init_db(engine)
        await scan_manager.startup()
        try:
            yield
        finally:
            await scan_manager.shutdown()
            await engine.dispose()

    fastapi_app = FastAPI(
        title=runtime_settings.app_name,
        version=runtime_settings.app_version,
        description=(
            "0-setup AI chatbot security, quality, and EU AI Act Article 50 audit platform "
            "with Lithuanian and English red-teaming."
        ),
        lifespan=lifespan,
    )

    fastapi_app.state.settings = runtime_settings
    fastapi_app.state.engine = engine
    fastapi_app.state.session_factory = session_factory
    fastapi_app.state.scan_manager = scan_manager
    fastapi_app.state.rate_limiter = rate_limiter

    if runtime_settings.env != "production":
        cors_origins = list(
            {
                "http://localhost:5173",
                "http://127.0.0.1:5173",
                "http://localhost:8000",
                "http://127.0.0.1:8000",
                runtime_settings.public_base_url.rstrip("/"),
            }
        )
        fastapi_app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type", "Authorization"],
        )

    @fastapi_app.middleware("http")
    async def add_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    @fastapi_app.exception_handler(RateLimitExceededError)
    async def handle_rate_limit(_request: Request, exc: RateLimitExceededError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": exc.detail},
            headers={"Retry-After": str(exc.retry_after_seconds)},
        )

    @fastapi_app.exception_handler(SSRFSafeError)
    async def handle_ssrf_error(_request: Request, exc: SSRFSafeError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": str(exc)},
        )

    fastapi_app.include_router(health_router)
    fastapi_app.include_router(api_router)

    dist_dir = (frontend_dist or DEFAULT_FRONTEND_DIST).resolve()
    index_html = dist_dir / "index.html"
    if dist_dir.is_dir() and index_html.is_file():
        assets_dir = dist_dir / "assets"
        if assets_dir.is_dir():
            fastapi_app.mount(
                "/assets",
                StaticFiles(directory=str(assets_dir)),
                name="frontend-assets",
            )

        @fastapi_app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> FileResponse:
            if full_path == "api" or full_path.startswith("api/") or full_path == "healthz":
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Not found.",
                )
            if full_path:
                candidate = (dist_dir / full_path).resolve()
                if candidate.is_relative_to(dist_dir) and candidate.is_file():
                    return FileResponse(candidate)
            return FileResponse(index_html)

    return fastapi_app


app = create_app()
