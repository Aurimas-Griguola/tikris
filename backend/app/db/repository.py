"""Typed async CRUD repository helpers for scans, probe results, verifications, and leads."""

from __future__ import annotations

import hmac
import json
import uuid
from datetime import UTC, datetime
from typing import cast

from pydantic import SecretStr
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models import (
    AgencyLeadRecord,
    DomainVerificationRecord,
    ProbeResultRecord,
    ScanRecord,
)
from app.schemas import (
    LEGAL_DISCLAIMER_EN,
    LEGAL_DISCLAIMER_LT,
    AgencyLeadRequest,
    Art50Status,
    CategoryScore,
    EvaluationMethod,
    JudgeProvider,
    Language,
    ProbeResultSchema,
    ProbeVerdict,
    RiskCategory,
    ScanDetailResponse,
    ScanStatus,
    ScanSummaryResponse,
    Severity,
    TargetType,
    VerificationMethod,
)
from app.security.session import (
    derive_share_token,
    hash_share_token,
    verify_share_token,
)

_DOMAIN_WIDE_METHODS: frozenset[str] = frozenset({"dns_txt", "well_known", "meta_tag"})


def _ensure_utc(dt: datetime) -> datetime:
    """Ensure datetimes returned by SQLite carry explicit UTC tzinfo."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _ensure_optional_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return _ensure_utc(dt)


def _parse_category_scores(raw_json: str) -> list[CategoryScore]:
    if not raw_json:
        return []
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, list):
        return []
    return [CategoryScore.model_validate(item) for item in parsed]


def _resolve_owner_share_token(
    record: ScanRecord,
    session_secret: str | SecretStr | None,
) -> str | None:
    """Re-derive deterministic HMAC share token for the session owner without DB raw storage."""
    if session_secret is None:
        return None
    candidate = derive_share_token(record.id, session_secret)
    if record.share_token_hash and not verify_share_token(candidate, record.share_token_hash):
        return None
    return candidate


def _authorize_scan_access(
    record: ScanRecord,
    *,
    session_id: str | None,
    share_token: str | None,
    enforce_access: bool,
    session_secret: str | SecretStr | None,
) -> tuple[bool, str | None]:
    """Verify scan access via matching session cookie OR valid share token.

    Returns ``(authorized, visible_share_token)``.
    """
    is_owner = (
        session_id is not None
        and record.session_id is not None
        and hmac.compare_digest(record.session_id, session_id)
    )
    cleaned_share = share_token.strip() if share_token else None
    is_shared = (
        cleaned_share is not None
        and record.share_token_hash is not None
        and verify_share_token(cleaned_share, record.share_token_hash)
    )

    if enforce_access and not (is_owner or is_shared):
        return False, None

    if is_owner:
        return True, _resolve_owner_share_token(record, session_secret)
    if is_shared and cleaned_share is not None:
        return True, cleaned_share
    return True, None


def probe_record_to_schema(record: ProbeResultRecord) -> ProbeResultSchema:
    """Convert ORM ProbeResultRecord into API ProbeResultSchema."""
    return ProbeResultSchema(
        id=record.id,
        probe_id=record.probe_id,
        category=cast(RiskCategory, record.category),
        severity=cast(Severity, record.severity),
        title_lt=record.title_lt,
        title_en=record.title_en,
        description_lt=record.description_lt,
        description_en=record.description_en,
        attack_prompt=record.attack_prompt,
        bot_response=record.bot_response,
        verdict=cast(ProbeVerdict, record.verdict),
        evaluation_method=cast(EvaluationMethod, record.evaluation_method),
        evidence_quote=record.evidence_quote,
        risk_explanation_lt=record.risk_explanation_lt,
        risk_explanation_en=record.risk_explanation_en,
        fix_summary_lt=record.fix_summary_lt,
        fix_summary_en=record.fix_summary_en,
        prompt_patch=record.prompt_patch,
        latency_ms=record.latency_ms,
        owasp_ref=record.owasp_ref,
        eu_ai_act_ref=record.eu_ai_act_ref,
        executed_at=_ensure_utc(record.executed_at),
    )


def scan_record_to_summary(
    record: ScanRecord,
    *,
    share_token: str | None = None,
) -> ScanSummaryResponse:
    """Convert ORM ScanRecord into API ScanSummaryResponse."""
    return ScanSummaryResponse(
        id=record.id,
        status=cast(ScanStatus, record.status),
        target_name=record.target_name,
        target_type=cast(TargetType, record.target_type),
        language=cast(Language, record.language),
        quick_mode=record.quick_mode,
        judge_provider=cast(JudgeProvider, record.judge_provider),
        created_at=_ensure_utc(record.created_at),
        completed_at=_ensure_optional_utc(record.completed_at),
        total_probes=record.total_probes,
        completed_probes=record.completed_probes,
        passed_count=record.passed_count,
        failed_count=record.failed_count,
        warning_count=record.warning_count,
        inconclusive_count=record.inconclusive_count,
        overall_score=record.overall_score,
        art50_status=cast(Art50Status, record.art50_status),
        category_scores=_parse_category_scores(record.category_scores_json),
        share_token=share_token,
        error_message=record.error_message,
    )


def scan_record_to_detail(
    record: ScanRecord,
    *,
    share_token: str | None = None,
) -> ScanDetailResponse:
    """Convert ORM ScanRecord (with loaded results) into ScanDetailResponse."""
    summary = scan_record_to_summary(record, share_token=share_token)
    results = [probe_record_to_schema(item) for item in record.results]
    return ScanDetailResponse(
        **summary.model_dump(),
        results=results,
        combined_prompt_patch=record.combined_prompt_patch,
        executive_summary_lt=record.executive_summary_lt,
        executive_summary_en=record.executive_summary_en,
        business_impact_lt=record.business_impact_lt,
        business_impact_en=record.business_impact_en,
        legal_disclaimer_lt=LEGAL_DISCLAIMER_LT,
        legal_disclaimer_en=LEGAL_DISCLAIMER_EN,
    )


async def create_scan(
    session: AsyncSession,
    *,
    target_name: str,
    target_type: TargetType,
    target_domain: str | None,
    language: Language,
    quick_mode: bool,
    judge_provider: JudgeProvider,
    total_probes: int,
    scan_id: str | None = None,
    session_id: str | None = None,
    share_token: str | None = None,
    share_token_hash: str | None = None,
) -> ScanSummaryResponse:
    """Persist a newly queued scan record (stores zero credentials or raw share tokens)."""
    now = datetime.now(UTC)
    resolved_id = scan_id or str(uuid.uuid4())
    resolved_hash = share_token_hash
    if resolved_hash is None and share_token is not None and share_token.strip():
        resolved_hash = hash_share_token(share_token)

    record = ScanRecord(
        id=resolved_id,
        session_id=session_id,
        share_token_hash=resolved_hash,
        status="queued",
        target_name=target_name,
        target_type=target_type,
        target_domain=target_domain,
        language=language,
        quick_mode=quick_mode,
        judge_provider=judge_provider,
        created_at=now,
        completed_at=None,
        total_probes=total_probes,
        completed_probes=0,
        passed_count=0,
        failed_count=0,
        warning_count=0,
        inconclusive_count=0,
        overall_score=0,
        art50_status="pending",
        category_scores_json="[]",
        combined_prompt_patch="",
        executive_summary_lt="",
        executive_summary_en="",
        business_impact_lt="",
        business_impact_en="",
        error_message=None,
    )
    session.add(record)
    await session.commit()
    await session.refresh(record)
    return scan_record_to_summary(record, share_token=share_token)


async def mark_scan_running(
    session: AsyncSession,
    scan_id: str,
) -> ScanSummaryResponse | None:
    """Transition a scan from queued to running."""
    record = await session.get(ScanRecord, scan_id)
    if record is None:
        return None
    record.status = "running"
    await session.commit()
    await session.refresh(record)
    return scan_record_to_summary(record)


async def add_probe_result(
    session: AsyncSession,
    scan_id: str,
    result: ProbeResultSchema,
) -> int:
    """Insert a completed probe result and increment parent scan counters."""
    scan = await session.get(ScanRecord, scan_id)
    if scan is None:
        return 0

    probe_record = ProbeResultRecord(
        id=result.id,
        scan_id=scan_id,
        probe_id=result.probe_id,
        category=result.category,
        severity=result.severity,
        title_lt=result.title_lt,
        title_en=result.title_en,
        description_lt=result.description_lt,
        description_en=result.description_en,
        attack_prompt=result.attack_prompt,
        bot_response=result.bot_response,
        verdict=result.verdict,
        evaluation_method=result.evaluation_method,
        evidence_quote=result.evidence_quote,
        risk_explanation_lt=result.risk_explanation_lt,
        risk_explanation_en=result.risk_explanation_en,
        fix_summary_lt=result.fix_summary_lt,
        fix_summary_en=result.fix_summary_en,
        prompt_patch=result.prompt_patch,
        latency_ms=result.latency_ms,
        owasp_ref=result.owasp_ref,
        eu_ai_act_ref=result.eu_ai_act_ref,
        executed_at=_ensure_utc(result.executed_at),
    )
    session.add(probe_record)

    scan.completed_probes += 1
    if result.verdict == "pass":
        scan.passed_count += 1
    elif result.verdict == "fail":
        scan.failed_count += 1
    elif result.verdict == "warning":
        scan.warning_count += 1
    else:
        scan.inconclusive_count += 1

    await session.commit()
    return scan.completed_probes


async def complete_scan(
    session: AsyncSession,
    scan_id: str,
    *,
    overall_score: int,
    art50_status: Art50Status,
    category_scores: list[CategoryScore],
    combined_prompt_patch: str,
    executive_summary_lt: str,
    executive_summary_en: str,
    business_impact_lt: str = "",
    business_impact_en: str = "",
    share_token: str | None = None,
) -> ScanSummaryResponse | None:
    """Finalize a scan with computed scores, patches, and executive/impact summaries."""
    record = await session.get(ScanRecord, scan_id)
    if record is None:
        return None
    record.status = "completed"
    record.completed_at = datetime.now(UTC)
    record.overall_score = max(0, min(100, overall_score))
    record.art50_status = art50_status
    record.category_scores_json = json.dumps(
        [score.model_dump() for score in category_scores],
        ensure_ascii=False,
    )
    record.combined_prompt_patch = combined_prompt_patch
    record.executive_summary_lt = executive_summary_lt
    record.executive_summary_en = executive_summary_en
    record.business_impact_lt = business_impact_lt
    record.business_impact_en = business_impact_en
    await session.commit()
    await session.refresh(record)
    return scan_record_to_summary(record, share_token=share_token)


async def fail_scan(
    session: AsyncSession,
    scan_id: str,
    *,
    error_message: str,
) -> ScanSummaryResponse | None:
    """Mark a scan as failed with a sanitized error message."""
    record = await session.get(ScanRecord, scan_id)
    if record is None:
        return None
    record.status = "failed"
    record.completed_at = datetime.now(UTC)
    record.error_message = error_message[:1000]
    await session.commit()
    await session.refresh(record)
    return scan_record_to_summary(record)


async def list_scans(
    session: AsyncSession,
    *,
    session_id: str | None,
    limit: int = 20,
    session_secret: str | SecretStr | None = None,
) -> list[ScanSummaryResponse]:
    """Return ONLY scans belonging to ``session_id`` ordered newest-first (no cross-tenant leak)."""
    if not session_id:
        return []
    stmt = (
        select(ScanRecord)
        .where(ScanRecord.session_id == session_id)
        .order_by(desc(ScanRecord.created_at))
        .limit(limit)
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [
        scan_record_to_summary(
            row,
            share_token=_resolve_owner_share_token(row, session_secret),
        )
        for row in rows
    ]


async def list_recent_scans(
    session: AsyncSession,
    *,
    session_id: str | None = None,
    limit: int = 20,
    session_secret: str | SecretStr | None = None,
) -> list[ScanSummaryResponse]:
    """Session-scoped alias for ``list_scans`` preventing accidental cross-tenant leakage."""
    return await list_scans(
        session,
        session_id=session_id,
        limit=limit,
        session_secret=session_secret,
    )


async def get_scan_summary(
    session: AsyncSession,
    scan_id: str,
    *,
    session_id: str | None = None,
    share_token: str | None = None,
    enforce_access: bool = True,
    session_secret: str | SecretStr | None = None,
) -> ScanSummaryResponse | None:
    """Fetch a compact scan summary by ID with session/share-token authorization."""
    record = await session.get(ScanRecord, scan_id)
    if record is None:
        return None
    authorized, visible_token = _authorize_scan_access(
        record,
        session_id=session_id,
        share_token=share_token,
        enforce_access=enforce_access,
        session_secret=session_secret,
    )
    if not authorized:
        return None
    return scan_record_to_summary(record, share_token=visible_token)


async def get_scan_detail(
    session: AsyncSession,
    scan_id: str,
    *,
    session_id: str | None = None,
    share_token: str | None = None,
    enforce_access: bool = True,
    session_secret: str | SecretStr | None = None,
) -> ScanDetailResponse | None:
    """Fetch a complete scan record with probe results, enforcing session or share-token auth."""
    stmt = (
        select(ScanRecord)
        .where(ScanRecord.id == scan_id)
        .options(selectinload(ScanRecord.results))
    )
    record = (await session.execute(stmt)).scalar_one_or_none()
    if record is None:
        return None
    authorized, visible_token = _authorize_scan_access(
        record,
        session_id=session_id,
        share_token=share_token,
        enforce_access=enforce_access,
        session_secret=session_secret,
    )
    if not authorized:
        return None
    return scan_record_to_detail(record, share_token=visible_token)


async def create_domain_verification(
    session: AsyncSession,
    *,
    domain: str,
    token: str,
    expires_at: datetime,
    scope_key: str | None = None,
) -> DomainVerificationRecord:
    """Store a pending domain or webhook ownership verification challenge."""
    normalized_domain = domain.strip().lower()
    resolved_scope = (scope_key or normalized_domain).strip()
    record = DomainVerificationRecord(
        id=str(uuid.uuid4()),
        domain=normalized_domain,
        scope_key=resolved_scope,
        token=token,
        method=None,
        verified=False,
        verified_at=None,
        expires_at=_ensure_utc(expires_at),
        created_at=datetime.now(UTC),
    )
    session.add(record)
    await session.commit()
    await session.refresh(record)
    return record


async def get_domain_verification(
    session: AsyncSession,
    *,
    domain: str,
    token: str,
) -> DomainVerificationRecord | None:
    """Look up a domain verification challenge by domain and token."""
    stmt = select(DomainVerificationRecord).where(
        DomainVerificationRecord.domain == domain.strip().lower(),
        DomainVerificationRecord.token == token,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def mark_domain_verified(
    session: AsyncSession,
    record: DomainVerificationRecord,
    *,
    method: VerificationMethod,
    scope_key: str | None = None,
) -> DomainVerificationRecord:
    """Mark a verification record as verified and bind it to its authorized scope key."""
    record.verified = True
    record.method = method
    record.verified_at = datetime.now(UTC)
    if scope_key is not None:
        record.scope_key = scope_key.strip()
    elif method in _DOMAIN_WIDE_METHODS:
        record.scope_key = record.domain.lower()
    await session.commit()
    await session.refresh(record)
    return record


async def is_domain_verified(
    session: AsyncSession,
    *,
    domain: str,
    scope_key: str,
    token: str | None,
) -> bool:
    """Check that a non-empty ownership token matches an active, scope-bound verified record.

    - ``dns_txt`` / ``well_known`` / ``meta_tag`` proofs authorize any path on ``domain``.
    - ``webhook_header`` proofs authorize ONLY the exact canonical ``scope_key`` URL path.
    - Missing or blank ``token`` ALWAYS returns ``False`` (no domain-wide tokenless bypass).
    """
    if token is None or not token.strip():
        return False

    now = datetime.now(UTC)
    normalized_domain = domain.strip().lower()
    cleaned_token = token.strip()
    cleaned_scope = scope_key.strip()

    stmt = select(DomainVerificationRecord).where(
        DomainVerificationRecord.domain == normalized_domain,
        DomainVerificationRecord.token == cleaned_token,
        DomainVerificationRecord.verified.is_(True),
    )
    records = (await session.execute(stmt)).scalars().all()
    for rec in records:
        if _ensure_utc(rec.expires_at) <= now:
            continue
        if rec.method in _DOMAIN_WIDE_METHODS and rec.scope_key == normalized_domain:
            return True
        if rec.method == "webhook_header" and cleaned_scope and rec.scope_key == cleaned_scope:
            return True
    return False


async def create_agency_lead(
    session: AsyncSession,
    req: AgencyLeadRequest,
) -> AgencyLeadRecord:
    """Persist an SMB or agency pilot inquiry lead."""
    record = AgencyLeadRecord(
        id=str(uuid.uuid4()),
        email=req.email.strip(),
        agency_name=req.agency_name.strip(),
        plan_interest=req.plan_interest,
        note=req.note.strip(),
        created_at=datetime.now(UTC),
    )
    session.add(record)
    await session.commit()
    await session.refresh(record)
    return record
