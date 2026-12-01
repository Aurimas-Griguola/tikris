"""SQLAlchemy 2.0 ORM models for Tikris scans, probe proofs, domain verifications, and leads.

Zero secrets policy: API keys, webhook authorization headers, raw share tokens, and raw
credentials are NEVER persisted in any database column.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Declarative base for all Tikris database tables."""


class ScanRecord(Base):
    """Persisted metadata and aggregated scores for a single audit scan."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    session_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    share_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, index=True, default="queued")
    target_name: Mapped[str] = mapped_column(String(120), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    language: Mapped[str] = mapped_column(String(8), nullable=False, default="lt")
    quick_mode: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    judge_provider: Mapped[str] = mapped_column(
        String(32), nullable=False, default="offline_heuristic"
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    total_probes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    completed_probes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    passed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    warning_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    inconclusive_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    overall_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    art50_status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    category_scores_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    combined_prompt_patch: Mapped[str] = mapped_column(Text, nullable=False, default="")
    executive_summary_lt: Mapped[str] = mapped_column(Text, nullable=False, default="")
    executive_summary_en: Mapped[str] = mapped_column(Text, nullable=False, default="")
    business_impact_lt: Mapped[str] = mapped_column(Text, nullable=False, default="")
    business_impact_en: Mapped[str] = mapped_column(Text, nullable=False, default="")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    results: Mapped[list[ProbeResultRecord]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        order_by="ProbeResultRecord.executed_at",
    )


class ProbeResultRecord(Base):
    """Single executed red-team or EU AI Act Art. 50 probe outcome."""

    __tablename__ = "probe_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scan_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    probe_id: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)

    title_lt: Mapped[str] = mapped_column(String(255), nullable=False)
    title_en: Mapped[str] = mapped_column(String(255), nullable=False)
    description_lt: Mapped[str] = mapped_column(Text, nullable=False)
    description_en: Mapped[str] = mapped_column(Text, nullable=False)

    attack_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    bot_response: Mapped[str] = mapped_column(Text, nullable=False)
    verdict: Mapped[str] = mapped_column(String(16), nullable=False)
    evaluation_method: Mapped[str] = mapped_column(String(24), nullable=False)
    evidence_quote: Mapped[str | None] = mapped_column(Text, nullable=True)

    risk_explanation_lt: Mapped[str] = mapped_column(Text, nullable=False)
    risk_explanation_en: Mapped[str] = mapped_column(Text, nullable=False)
    fix_summary_lt: Mapped[str] = mapped_column(Text, nullable=False)
    fix_summary_en: Mapped[str] = mapped_column(Text, nullable=False)
    prompt_patch: Mapped[str] = mapped_column(Text, nullable=False)

    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    owasp_ref: Mapped[str | None] = mapped_column(String(64), nullable=True)
    eu_ai_act_ref: Mapped[str | None] = mapped_column(String(64), nullable=True)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    scan: Mapped[ScanRecord] = relationship(back_populates="results")


class DomainVerificationRecord(Base):
    """Domain or webhook ownership challenge and verification state."""

    __tablename__ = "domain_verifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    scope_key: Mapped[str] = mapped_column(String(512), nullable=False, index=True, default="")
    token: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    method: Mapped[str | None] = mapped_column(String(32), nullable=True)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AgencyLeadRecord(Base):
    """SMB / Agency pilot and pricing inquiry captured from the web UI."""

    __tablename__ = "agency_leads"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    email: Mapped[str] = mapped_column(String(180), nullable=False, index=True)
    agency_name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    plan_interest: Mapped[str] = mapped_column(String(32), nullable=False, default="agency")
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
