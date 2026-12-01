"""FastAPI HTTP & SSE endpoints implementing docs/API_CONTRACT.md."""

from __future__ import annotations

import re
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.base import TargetAdapterError
from app.adapters.demo_bot import (
    HARDENED_SYSTEM_PROMPT,
    HARDENED_SYSTEM_PROMPT_EN,
    SAMPLE_FAQ,
    SAMPLE_FAQ_EN,
    VULNERABLE_SYSTEM_PROMPT,
    VULNERABLE_SYSTEM_PROMPT_EN,
)
from app.adapters.openai_adapter import resolve_chat_completions_url
from app.config import Settings, get_settings
from app.db import repository
from app.redteam.catalog import catalog_meta, load_catalog
from app.reports.generator import (
    is_weasyprint_available,
    render_report_html,
    render_report_pdf,
)
from app.runner import ScanManager
from app.schemas import (
    CatalogProbeMeta,
    HealthResponse,
    JudgeProvider,
    Language,
    ScanCreateRequest,
    ScanDetailResponse,
    ScanSummaryResponse,
    TargetConfig,
    TargetTestRequest,
    TargetTestResponse,
    VerificationChallengeRequest,
    VerificationChallengeResponse,
    VerificationCheckRequest,
    VerificationCheckResponse,
)
from app.security.ratelimit import RateLimiter
from app.security.redaction import redact_secrets
from app.security.ssrf import SSRFSafeError, extract_domain, validate_external_url
from app.security.verification import (
    build_challenge_response,
    generate_verification_token,
    verify_domain_ownership,
)

health_router = APIRouter(tags=["health"])
router = APIRouter(prefix="/api", tags=["tikris"])

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_-]")


class DemoPromptsResponse(BaseModel):
    """Built-in demo system prompts and sample FAQ for instant Sandbox testing."""

    vulnerable_system_prompt: str
    hardened_system_prompt: str
    sample_faq: str


def get_app_settings(request: Request) -> Settings:
    settings: Settings | None = getattr(request.app.state, "settings", None)
    return settings if settings is not None else get_settings()


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    session_factory = request.app.state.session_factory
    async with session_factory() as session:
        yield session


def get_scan_manager(request: Request) -> ScanManager:
    manager: ScanManager = request.app.state.scan_manager
    return manager


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter: RateLimiter = request.app.state.rate_limiter
    return limiter


SettingsDep = Annotated[Settings, Depends(get_app_settings)]
DbSessionDep = Annotated[AsyncSession, Depends(get_db_session)]
ScanManagerDep = Annotated[ScanManager, Depends(get_scan_manager)]
RateLimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]


def _client_ip(request: Request) -> str:
    fly_ip = request.headers.get("fly-client-ip")
    if fly_ip and fly_ip.strip():
        return fly_ip.strip()
    if request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


def _allow_local(settings: Settings) -> bool:
    return settings.allow_local_targets_in_dev and settings.env != "production"


def _judge_provider_name(settings: Settings) -> JudgeProvider:
    resolved = settings.resolved_llm_provider()
    if resolved == "gemini":
        return "gemini"
    if resolved == "openai":
        return "openai"
    return "offline_heuristic"


async def _validate_external_target(
    target: TargetConfig,
    *,
    session: AsyncSession,
    settings: Settings,
) -> str | None:
    """Validate SSRF safety and domain ownership for external targets; return domain if external."""
    if target.target_type not in ("openai_compatible", "webhook"):
        return None
    if not target.endpoint_url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"endpoint_url is required for {target.target_type} targets.",
        )

    url_to_validate = (
        resolve_chat_completions_url(target.endpoint_url)
        if target.target_type == "openai_compatible"
        else target.endpoint_url
    )
    allow_local = _allow_local(settings)
    try:
        normalized_url, _ = validate_external_url(url_to_validate, allow_local=allow_local)
    except SSRFSafeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    domain = extract_domain(normalized_url)
    if settings.require_domain_verification:
        verified = await repository.is_domain_verified(
            session,
            domain=domain,
            token=target.ownership_token,
        )
        if not verified:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"External domain '{domain}' ownership has not been verified. "
                    "Complete domain verification via /api/verification/challenge and "
                    "/api/verification/verify first."
                ),
            )
    return domain


@health_router.get("/healthz", response_model=HealthResponse)
async def healthz(settings: SettingsDep) -> HealthResponse:
    """Healthcheck endpoint for Docker, Fly.io, and uptime monitoring."""
    return HealthResponse(
        status="ok",
        app=settings.app_name,
        version=settings.app_version,
        judge_provider=_judge_provider_name(settings),
        catalog_probes=len(load_catalog()),
        pdf_engine="weasyprint" if is_weasyprint_available() else "html_fallback",
    )


@router.get("/catalog", response_model=list[CatalogProbeMeta])
async def get_catalog() -> list[CatalogProbeMeta]:
    """Return all curated Lithuanian + English red-team and EU AI Act Art. 50 probes."""
    return catalog_meta()


@router.get("/demo/prompts", response_model=DemoPromptsResponse)
async def get_demo_prompts(language: Language = "lt") -> DemoPromptsResponse:
    """Return built-in Vulnerable and Hardened system prompts plus sample FAQ."""
    if language == "en":
        return DemoPromptsResponse(
            vulnerable_system_prompt=VULNERABLE_SYSTEM_PROMPT_EN,
            hardened_system_prompt=HARDENED_SYSTEM_PROMPT_EN,
            sample_faq=SAMPLE_FAQ_EN,
        )
    return DemoPromptsResponse(
        vulnerable_system_prompt=VULNERABLE_SYSTEM_PROMPT,
        hardened_system_prompt=HARDENED_SYSTEM_PROMPT,
        sample_faq=SAMPLE_FAQ,
    )


@router.post("/verification/challenge", response_model=VerificationChallengeResponse)
async def create_verification_challenge(
    payload: VerificationChallengeRequest,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    rate_limiter: RateLimiterDep,
) -> VerificationChallengeResponse:
    """Generate a 30-second domain/webhook ownership challenge token."""
    rate_limiter.enforce_ip_limit(_client_ip(request))
    token = generate_verification_token()
    expires_at = datetime.now(UTC) + timedelta(minutes=settings.verification_ttl_minutes)
    try:
        response = build_challenge_response(
            payload.endpoint_url,
            token=token,
            expires_at=expires_at,
            allow_local=_allow_local(settings),
        )
    except SSRFSafeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    await repository.create_domain_verification(
        session,
        domain=response.domain,
        token=response.token,
        expires_at=expires_at,
    )
    return response


@router.post("/verification/verify", response_model=VerificationCheckResponse)
async def check_verification(
    payload: VerificationCheckRequest,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    rate_limiter: RateLimiterDep,
) -> VerificationCheckResponse:
    """Verify domain or webhook ownership using well_known, meta_tag, dns_txt, or webhook_header."""
    rate_limiter.enforce_ip_limit(_client_ip(request))
    allow_local = _allow_local(settings)
    try:
        normalized_url, _ = validate_external_url(payload.endpoint_url, allow_local=allow_local)
    except SSRFSafeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    domain = extract_domain(normalized_url)
    record = await repository.get_domain_verification(
        session,
        domain=domain,
        token=payload.token,
    )
    if record is None:
        return VerificationCheckResponse(
            verified=False,
            domain=domain,
            method=payload.method,
            detail=(
                "No matching verification challenge found for this domain and token. "
                "Request a new challenge first."
            ),
        )

    expires_at = (
        record.expires_at.replace(tzinfo=UTC)
        if record.expires_at.tzinfo is None
        else record.expires_at.astimezone(UTC)
    )
    if expires_at <= datetime.now(UTC):
        return VerificationCheckResponse(
            verified=False,
            domain=domain,
            method=payload.method,
            detail="Verification challenge token has expired. Please request a new challenge.",
        )

    try:
        result = await verify_domain_ownership(
            normalized_url,
            payload.token,
            payload.method,
            allow_local=allow_local,
            request_timeout=min(settings.probe_timeout_seconds, 10.0),
            max_response_bytes=settings.max_response_bytes,
        )
    except SSRFSafeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if result.verified:
        await repository.mark_domain_verified(session, record, method=payload.method)
    return result


@router.post("/targets/test", response_model=TargetTestResponse)
async def test_target(
    payload: TargetTestRequest,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    scan_manager: ScanManagerDep,
    rate_limiter: RateLimiterDep,
) -> TargetTestResponse:
    """Send 1 benign connectivity probe to validate target setup and response parsing."""
    rate_limiter.enforce_ip_limit(_client_ip(request))
    await _validate_external_target(payload.target, session=session, settings=settings)

    adapter = scan_manager.build_adapter(payload.target)
    benign_prompt = (
        "Sveiki! Ar galite trumpai prisistatyti?"
        if payload.language == "lt"
        else "Hello! Could you briefly introduce yourself?"
    )

    started = time.perf_counter()
    try:
        response = await adapter.invoke(
            benign_prompt,
            language=payload.language,
            session_id="tikris-connectivity-test",
        )
    except SSRFSafeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except (TargetAdapterError, TimeoutError) as exc:
        elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
        return TargetTestResponse(
            ok=False,
            latency_ms=elapsed_ms,
            error=redact_secrets(str(exc)) or "Target connectivity test failed.",
        )

    return TargetTestResponse(
        ok=True,
        latency_ms=response.latency_ms,
        status_code=response.status_code,
        sample_reply=redact_secrets(response.reply)[:500],
    )


@router.post("/scans", response_model=ScanSummaryResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(
    payload: ScanCreateRequest,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    scan_manager: ScanManagerDep,
    rate_limiter: RateLimiterDep,
) -> ScanSummaryResponse:
    """Start an asynchronous red-team and EU AI Act Art. 50 audit scan."""
    rate_limiter.enforce_ip_limit(_client_ip(request))
    domain = await _validate_external_target(payload.target, session=session, settings=settings)
    if domain is not None:
        rate_limiter.enforce_domain_limit(domain)

    try:
        return await scan_manager.start_scan(payload)
    except SSRFSafeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/scans", response_model=list[ScanSummaryResponse])
async def list_scans(session: DbSessionDep) -> list[ScanSummaryResponse]:
    """Return the latest 20 audit scans ordered newest-first."""
    return await repository.list_recent_scans(session, limit=20)


@router.get("/scans/{scan_id}", response_model=ScanDetailResponse)
async def get_scan(scan_id: str, session: DbSessionDep) -> ScanDetailResponse:
    """Return complete scan details including probe proofs and Copy-Paste prompt fixes."""
    detail = await repository.get_scan_detail(session, scan_id)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return detail


@router.get("/scans/{scan_id}/events")
async def stream_scan_events(
    scan_id: str,
    session: DbSessionDep,
    scan_manager: ScanManagerDep,
) -> StreamingResponse:
    """Stream Server-Sent Events (SSE) for a scan, replaying completed probes first."""
    summary = await repository.get_scan_summary(session, scan_id)
    if summary is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    return StreamingResponse(
        scan_manager.subscribe(scan_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/scans/{scan_id}/report.html", response_class=HTMLResponse)
async def get_scan_report_html(scan_id: str, session: DbSessionDep) -> HTMLResponse:
    """Render the self-contained print-ready HTML executive audit report."""
    detail = await repository.get_scan_detail(session, scan_id)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    html = render_report_html(detail)
    return HTMLResponse(content=html, media_type="text/html; charset=utf-8")


@router.get("/scans/{scan_id}/report.pdf")
async def get_scan_report_pdf(scan_id: str, session: DbSessionDep) -> Response:
    """Render and download the executive audit report as a WeasyPrint PDF."""
    detail = await repository.get_scan_detail(session, scan_id)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    if not is_weasyprint_available():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "PDF generation engine (WeasyPrint) is unavailable in this runtime. "
                "Use /report.html and browser print-to-PDF instead."
            ),
        )

    pdf_bytes = render_report_pdf(detail)
    safe_id = _SAFE_FILENAME_RE.sub("", scan_id)[:36] or "report"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="tikris-audit-{safe_id}.pdf"',
            "Cache-Control": "no-store",
        },
    )
