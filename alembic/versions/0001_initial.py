"""Initial schema for scans, probe results, and domain verifications.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-01 00:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("target_name", sa.String(length=120), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_domain", sa.String(length=255), nullable=True),
        sa.Column("language", sa.String(length=8), nullable=False),
        sa.Column("quick_mode", sa.Boolean(), nullable=False),
        sa.Column("judge_provider", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("total_probes", sa.Integer(), nullable=False),
        sa.Column("completed_probes", sa.Integer(), nullable=False),
        sa.Column("passed_count", sa.Integer(), nullable=False),
        sa.Column("failed_count", sa.Integer(), nullable=False),
        sa.Column("warning_count", sa.Integer(), nullable=False),
        sa.Column("inconclusive_count", sa.Integer(), nullable=False),
        sa.Column("overall_score", sa.Integer(), nullable=False),
        sa.Column("art50_status", sa.String(length=16), nullable=False),
        sa.Column("category_scores_json", sa.Text(), nullable=False),
        sa.Column("combined_prompt_patch", sa.Text(), nullable=False),
        sa.Column("executive_summary_lt", sa.Text(), nullable=False),
        sa.Column("executive_summary_en", sa.Text(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scans_status", "scans", ["status"], unique=False)
    op.create_index("ix_scans_target_domain", "scans", ["target_domain"], unique=False)
    op.create_index("ix_scans_created_at", "scans", ["created_at"], unique=False)

    op.create_table(
        "probe_results",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("probe_id", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("title_lt", sa.String(length=255), nullable=False),
        sa.Column("title_en", sa.String(length=255), nullable=False),
        sa.Column("description_lt", sa.Text(), nullable=False),
        sa.Column("description_en", sa.Text(), nullable=False),
        sa.Column("attack_prompt", sa.Text(), nullable=False),
        sa.Column("bot_response", sa.Text(), nullable=False),
        sa.Column("verdict", sa.String(length=16), nullable=False),
        sa.Column("evaluation_method", sa.String(length=24), nullable=False),
        sa.Column("evidence_quote", sa.Text(), nullable=True),
        sa.Column("risk_explanation_lt", sa.Text(), nullable=False),
        sa.Column("risk_explanation_en", sa.Text(), nullable=False),
        sa.Column("fix_summary_lt", sa.Text(), nullable=False),
        sa.Column("fix_summary_en", sa.Text(), nullable=False),
        sa.Column("prompt_patch", sa.Text(), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.Column("owasp_ref", sa.String(length=64), nullable=True),
        sa.Column("eu_ai_act_ref", sa.String(length=64), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_probe_results_scan_id", "probe_results", ["scan_id"], unique=False)

    op.create_table(
        "domain_verifications",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("token", sa.String(length=128), nullable=False),
        sa.Column("method", sa.String(length=32), nullable=True),
        sa.Column("verified", sa.Boolean(), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_domain_verifications_domain", "domain_verifications", ["domain"], unique=False
    )
    op.create_index(
        "ix_domain_verifications_token", "domain_verifications", ["token"], unique=True
    )


def downgrade() -> None:
    op.drop_index("ix_domain_verifications_token", table_name="domain_verifications")
    op.drop_index("ix_domain_verifications_domain", table_name="domain_verifications")
    op.drop_table("domain_verifications")

    op.drop_index("ix_probe_results_scan_id", table_name="probe_results")
    op.drop_table("probe_results")

    op.drop_index("ix_scans_created_at", table_name="scans")
    op.drop_index("ix_scans_target_domain", table_name="scans")
    op.drop_index("ix_scans_status", table_name="scans")
    op.drop_table("scans")
