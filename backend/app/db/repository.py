"""Typed async CRUD repository helpers for scans, probe results, and domain verifications."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import cast

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models import DomainVerificationRecord, ProbeResultRecord, ScanRecord
from app.schemas import (
    LEGAL_DISCLAIMER_EN,
    LEGAL_DISCLAIMER_LT,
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


def scan_record_to_summary(record: ScanRecord) -> ScanSummaryResponse:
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
        error_message=record.error_message,
    )


def scan_record_to_detail(record: ScanRecord) -> ScanDetailResponse:
    """Convert ORM ScanRecord (with loaded results) into ScanDetailResponse."""
    summary = scan_record_to_summary(record)
    results = [probe_record_to_schema(item) for item in record.results]
    return ScanDetailResponse(
        **summary.model_dump(),
        results=results,
        combined_prompt_patch=record.combined_prompt_patch,
        executive_summary_lt=record.executive_summary_lt,
        executive_summary_en=record.executive_summary_en,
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
) -> ScanSummaryResponse:
    """Persist a newly queued scan record (stores zero credentials)."""
    now = datetime.now(UTC)
    record = ScanRecord(
        id=scan_id or str(uuid.uuid4()),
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
        error_message=None,
    )
    session.add(record)
    await session.commit()
    await session.refresh(record)
    return scan_record_to_summary(record)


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
) -> ScanSummaryResponse | None:
    """Finalize a scan with computed scores, patches, and executive summaries."""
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
    await session.commit()
    await session.refresh(record)
    return scan_record_to_summary(record)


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


async def list_recent_scans(
    session: AsyncSession,
    *,
    limit: int = 20,
) -> list[ScanSummaryResponse]:
    """Return the most recent scans ordered newest-first."""
    stmt = select(ScanRecord).order_by(desc(ScanRecord.created_at)).limit(limit)
    rows = (await session.execute(stmt)).scalars().all()
    return [scan_record_to_summary(row) for row in rows]


async def get_scan_summary(
    session: AsyncSession,
    scan_id: str,
) -> ScanSummaryResponse | None:
    """Fetch a compact scan summary by ID."""
    record = await session.get(ScanRecord, scan_id)
    if record is None:
        return None
    return scan_record_to_summary(record)


async def get_scan_detail(
    session: AsyncSession,
    scan_id: str,
) -> ScanDetailResponse | None:
    """Fetch a complete scan record with all executed probe results."""
    stmt = (
        select(ScanRecord)
        .where(ScanRecord.id == scan_id)
        .options(selectinload(ScanRecord.results))
    )
    record = (await session.execute(stmt)).scalar_one_or_none()
    if record is None:
        return None
    return scan_record_to_detail(record)


async def create_domain_verification(
    session: AsyncSession,
    *,
    domain: str,
    token: str,
    expires_at: datetime,
) -> DomainVerificationRecord:
    """Store a pending domain ownership verification challenge."""
    record = DomainVerificationRecord(
        id=str(uuid.uuid4()),
        domain=domain.lower(),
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
        DomainVerificationRecord.domain == domain.lower(),
        DomainVerificationRecord.token == token,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


async def mark_domain_verified(
    session: AsyncSession,
    record: DomainVerificationRecord,
    *,
    method: VerificationMethod,
) -> DomainVerificationRecord:
    """Mark a verification record as verified using the given proof method."""
    record.verified = True
    record.method = method
    record.verified_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(record)
    return record


async def is_domain_verified(
    session: AsyncSession,
    *,
    domain: str,
    token: str | None = None,
) -> bool:
    """Check whether the domain has an active, unexpired ownership verification."""
    now = datetime.now(UTC)
    normalized_domain = domain.lower()
    stmt = select(DomainVerificationRecord).where(
        DomainVerificationRecord.domain == normalized_domain,
        DomainVerificationRecord.verified.is_(True),
    )
    if token is not None and token.strip():
        stmt = stmt.where(DomainVerificationRecord.token == token.strip())

    records = (await session.execute(stmt)).scalars().all()
    return any(_ensure_utc(rec.expires_at) > now for rec in records)
