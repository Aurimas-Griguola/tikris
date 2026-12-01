"""FastAPI HTTP & SSE endpoints implementing docs/API_CONTRACT.md (v0.2 P0 Hardened)."""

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
from app.redteam.catalog import catalog_meta, get_manual_prompts, load_catalog
from app.reports.generator import (
    is_weasyprint_available,
    render_report_html,
    render_report_pdf_async,
)
from app.runner import ScanManager
from app.schemas import (
    AgencyLeadRequest,
    AgencyLeadResponse,
    CatalogProbeMeta,
    HealthResponse,
    JudgeProvider,
    Language,
    ManualPromptItem,
    ManualScanCreateRequest,
    ReportMode,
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
from app.security.session import (
    SESSION_COOKIE_NAME,
    create_session_cookie_value,
    generate_session_id,
    verify_session_cookie_value,
)
from app.security.ssrf import (
    SSRFSafeError,
    extract_domain,
    validate_external_url_async,
)
from app.security.verification import (
    build_challenge_response_async,
    canonical_webhook_scope,
    generate_verification_token,
    verify_domain_ownership,
)

health_router = APIRouter(tags=["health"])
router = APIRouter(prefix="/api", tags=["tikris"])

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_-]")
_SESSION_COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 30  # 30 days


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


def _client_ip(request: Request, settings: Settings) -> str:
    """Resolve client IP, trusting proxy headers ONLY when explicitly enabled in settings."""
    if settings.trust_proxy_headers:
        fly_ip = request.headers.get("fly-client-ip")
        if fly_ip and fly_ip.strip():
            return fly_ip.strip()
        xff = request.headers.get("x-forwarded-for")
        if xff:
            first_hop = xff.split(",", 1)[0].strip()
            if first_hop:
                return first_hop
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


def _get_session_id(request: Request, settings: Settings) -> str | None:
    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    return verify_session_cookie_value(cookie_val, settings.session_secret)


def _ensure_session_cookie(
    request: Request,
    response: Response,
    settings: Settings,
) -> str:
    """Return verified caller session_id or mint and attach a signed HttpOnly cookie."""
    existing = _get_session_id(request, settings)
    if existing is not None:
        return existing
    session_id = generate_session_id()
    signed_value = create_session_cookie_value(session_id, settings.session_secret)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=signed_value,
        httponly=True,
        samesite="lax",
        secure=settings.env == "production",
        max_age=_SESSION_COOKIE_MAX_AGE_SECONDS,
        path="/",
    )
    return session_id


async def _validate_external_target(
    target: TargetConfig,
    *,
    session: AsyncSession,
    settings: Settings,
) -> str | None:
    """Validate SSRF safety and mandatory scope-bound ownership token for external targets."""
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
        normalized_url, _ = await validate_external_url_async(
            url_to_validate,
            allow_local=allow_local,
        )
    except SSRFSafeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    domain = extract_domain(normalized_url)
    scope_key = canonical_webhook_scope(normalized_url)

    if settings.require_domain_verification:
        if not target.ownership_token or not target.ownership_token.strip():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"A verified ownership_token is required to test external domain '{domain}'. "
                    "Complete verification via /api/verification/challenge and "
                    "/api/verification/verify first."
                ),
            )
        verified = await repository.is_domain_verified(
            session,
            domain=domain,
            scope_key=scope_key,
            token=target.ownership_token,
        )
        if not verified:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"External endpoint '{scope_key}' is not authorized by the supplied "
                    "ownership_token. Complete verification for this domain or exact webhook "
                    "path first."
                ),
            )
    return domain


@health_router.get("/healthz", response_model=HealthResponse)
async def healthz(settings: SettingsDep) -> HealthResponse:
    """Healthcheck endpoint for Docker, Railway, Fly.io, and uptime monitoring."""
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


@router.get("/manual/prompts", response_model=list[ManualPromptItem])
async def list_manual_prompts(language: Language = "lt") -> list[ManualPromptItem]:
    """Return 6 curated copy-paste prompts for closed-widget live chat audits."""
    del language  # Each ManualPromptItem includes both LT and EN prompt/title/hint fields.
    return get_manual_prompts()


@router.post("/verification/challenge", response_model=VerificationChallengeResponse)
async def create_verification_challenge(
    payload: VerificationChallengeRequest,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    rate_limiter: RateLimiterDep,
) -> VerificationChallengeResponse:
    """Generate a 30-second domain/webhook ownership challenge token."""
    rate_limiter.enforce_ip_limit(_client_ip(request, settings))
    token = generate_verification_token()
    expires_at = datetime.now(UTC) + timedelta(minutes=settings.verification_ttl_minutes)
    try:
        challenge, normalized_url = await build_challenge_response_async(
            payload.endpoint_url,
            token=token,
            expires_at=expires_at,
            allow_local=_allow_local(settings),
        )
    except SSRFSafeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    scope_key = canonical_webhook_scope(normalized_url)
    await repository.create_domain_verification(
        session,
        domain=challenge.domain,
        token=challenge.token,
        expires_at=expires_at,
        scope_key=scope_key,
    )
    return challenge


@router.post("/verification/verify", response_model=VerificationCheckResponse)
async def check_verification(
    payload: VerificationCheckRequest,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    rate_limiter: RateLimiterDep,
) -> VerificationCheckResponse:
    """Verify domain or webhook ownership using well_known, meta_tag, dns_txt, or webhook_header."""
    rate_limiter.enforce_ip_limit(_client_ip(request, settings))
    allow_local = _allow_local(settings)
    try:
        normalized_url, _ = await validate_external_url_async(
            payload.endpoint_url,
            allow_local=allow_local,
        )
    except SSRFSafeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    domain = extract_domain(normalized_url)
    webhook_scope = canonical_webhook_scope(normalized_url)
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

    if (
        payload.method == "webhook_header"
        and record.scope_key
        and record.scope_key.startswith(("http://", "https://"))
        and record.scope_key != webhook_scope
    ):
        return VerificationCheckResponse(
            verified=False,
            domain=domain,
            method=payload.method,
            detail=(
                "Verification token was issued for a different webhook endpoint URL. "
                "Request a new challenge for this exact webhook path."
            ),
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
        verified_scope = webhook_scope if payload.method == "webhook_header" else domain
        await repository.mark_domain_verified(
            session,
            record,
            method=payload.method,
            scope_key=verified_scope,
        )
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
    rate_limiter.enforce_ip_limit(_client_ip(request, settings))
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
    response: Response,
    session: DbSessionDep,
    settings: SettingsDep,
    scan_manager: ScanManagerDep,
    rate_limiter: RateLimiterDep,
) -> ScanSummaryResponse:
    """Start a session-isolated asynchronous red-team and EU AI Act Art. 50 audit scan."""
    client_ip = _client_ip(request, settings)
    rate_limiter.enforce_ip_limit(client_ip)
    domain = await _validate_external_target(payload.target, session=session, settings=settings)
    if domain is not None:
        rate_limiter.enforce_domain_limit(domain)

    rate_limiter.acquire_scan_slot(client_ip)
    slot_handed_off = False
    try:
        session_id = _ensure_session_cookie(request, response, settings)
        summary = await scan_manager.start_scan(
            payload,
            session_id=session_id,
            on_finish=lambda: rate_limiter.release_scan_slot(client_ip),
        )
        slot_handed_off = True
        return summary
    except SSRFSafeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    finally:
        if not slot_handed_off:
            rate_limiter.release_scan_slot(client_ip)


@router.post(
    "/scans/manual",
    response_model=ScanDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_manual_scan(
    payload: ManualScanCreateRequest,
    request: Request,
    response: Response,
    settings: SettingsDep,
    scan_manager: ScanManagerDep,
    rate_limiter: RateLimiterDep,
) -> ScanDetailResponse:
    """Evaluate user-pasted closed-widget chatbot replies with zero API setup."""
    client_ip = _client_ip(request, settings)
    rate_limiter.enforce_ip_limit(client_ip)
    rate_limiter.acquire_scan_slot(client_ip)
    try:
        session_id = _ensure_session_cookie(request, response, settings)
        return await scan_manager.run_manual_transcript_scan(
            payload,
            session_id=session_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    finally:
        rate_limiter.release_scan_slot(client_ip)


@router.get("/scans", response_model=list[ScanSummaryResponse])
async def list_scans(
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
) -> list[ScanSummaryResponse]:
    """Return the latest 20 audit scans belonging strictly to the caller's signed session."""
    session_id = _get_session_id(request, settings)
    return await repository.list_scans(
        session,
        session_id=session_id,
        limit=20,
        session_secret=settings.session_secret,
    )


@router.get("/scans/{scan_id}", response_model=ScanDetailResponse)
async def get_scan(
    scan_id: str,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    share: str | None = None,
) -> ScanDetailResponse:
    """Return complete scan details if authorized via session cookie OR valid ?share= token."""
    session_id = _get_session_id(request, settings)
    detail = await repository.get_scan_detail(
        session,
        scan_id,
        session_id=session_id,
        share_token=share,
        enforce_access=True,
        session_secret=settings.session_secret,
    )
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return detail


@router.get("/scans/{scan_id}/events")
async def stream_scan_events(
    scan_id: str,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    scan_manager: ScanManagerDep,
    share: str | None = None,
) -> StreamingResponse:
    """Stream Server-Sent Events (SSE) for an authorized scan, replaying completed probes first."""
    session_id = _get_session_id(request, settings)
    summary = await repository.get_scan_summary(
        session,
        scan_id,
        session_id=session_id,
        share_token=share,
        enforce_access=True,
    )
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
async def get_scan_report_html(
    scan_id: str,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    share: str | None = None,
    mode: ReportMode = "full",
    prepared_by: str | None = None,
) -> HTMLResponse:
    """Render the self-contained print-ready HTML executive audit report."""
    session_id = _get_session_id(request, settings)
    detail = await repository.get_scan_detail(
        session,
        scan_id,
        session_id=session_id,
        share_token=share,
        enforce_access=True,
    )
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    html = render_report_html(detail, mode=mode, prepared_by=prepared_by)
    return HTMLResponse(
        content=html,
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/scans/{scan_id}/report.pdf")
async def get_scan_report_pdf(
    scan_id: str,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    rate_limiter: RateLimiterDep,
    share: str | None = None,
    mode: ReportMode = "full",
    prepared_by: str | None = None,
) -> Response:
    """Render and download the executive audit report as a WeasyPrint PDF."""
    rate_limiter.check_pdf_limit(_client_ip(request, settings))
    session_id = _get_session_id(request, settings)
    detail = await repository.get_scan_detail(
        session,
        scan_id,
        session_id=session_id,
        share_token=share,
        enforce_access=True,
    )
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

    pdf_bytes = await render_report_pdf_async(detail, mode=mode, prepared_by=prepared_by)
    safe_id = _SAFE_FILENAME_RE.sub("", scan_id)[:36] or "report"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="tikris-audit-{safe_id}.pdf"',
            "Cache-Control": "no-store",
        },
    )


@router.post("/leads", response_model=AgencyLeadResponse, status_code=status.HTTP_201_CREATED)
async def create_lead(
    payload: AgencyLeadRequest,
    request: Request,
    session: DbSessionDep,
    settings: SettingsDep,
    rate_limiter: RateLimiterDep,
) -> AgencyLeadResponse:
    """Capture an SMB or Agency pilot / pricing inquiry lead."""
    rate_limiter.enforce_ip_limit(_client_ip(request, settings))
    record = await repository.create_agency_lead(session, payload)
    return AgencyLeadResponse(
        ok=True,
        id=record.id,
        message_lt="Ačiū! Jūsų užklausa gauta — susisieksime per 1 darbo dieną.",
        message_en=(
            "Thank you! Your inquiry has been received — we will get back to you within "
            "1 business day."
        ),
    )
