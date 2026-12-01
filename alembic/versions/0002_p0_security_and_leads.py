"""Add session isolation, share token hashes, business impact, webhook scope, and agency leads.

Revision ID: 0002_p0_security_and_leads
Revises: 0001_initial
Create Date: 2026-12-01 12:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_p0_security_and_leads"
down_revision: str | Sequence[str] | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("scans") as batch_op:
        batch_op.add_column(sa.Column("session_id", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("share_token_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column(
                "business_impact_lt",
                sa.Text(),
                nullable=False,
                server_default=sa.text("''"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "business_impact_en",
                sa.Text(),
                nullable=False,
                server_default=sa.text("''"),
            )
        )
        batch_op.create_index("ix_scans_session_id", ["session_id"], unique=False)
        batch_op.create_index("ix_scans_share_token_hash", ["share_token_hash"], unique=False)

    with op.batch_alter_table("domain_verifications") as batch_op:
        batch_op.add_column(
            sa.Column(
                "scope_key",
                sa.String(length=512),
                nullable=False,
                server_default=sa.text("''"),
            )
        )
        batch_op.create_index("ix_domain_verifications_scope_key", ["scope_key"], unique=False)

    op.execute(
        sa.text(
            "UPDATE domain_verifications SET scope_key = domain "
            "WHERE scope_key = '' AND method IN ('dns_txt', 'well_known', 'meta_tag')"
        )
    )

    op.create_table(
        "agency_leads",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("email", sa.String(length=180), nullable=False),
        sa.Column(
            "agency_name",
            sa.String(length=120),
            nullable=False,
            server_default=sa.text("''"),
        ),
        sa.Column(
            "plan_interest",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'agency'"),
        ),
        sa.Column("note", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_agency_leads_email", "agency_leads", ["email"], unique=False)
    op.create_index("ix_agency_leads_created_at", "agency_leads", ["created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_agency_leads_created_at", table_name="agency_leads")
    op.drop_index("ix_agency_leads_email", table_name="agency_leads")
    op.drop_table("agency_leads")

    with op.batch_alter_table("domain_verifications") as batch_op:
        batch_op.drop_index("ix_domain_verifications_scope_key")
        batch_op.drop_column("scope_key")

    with op.batch_alter_table("scans") as batch_op:
        batch_op.drop_index("ix_scans_share_token_hash")
        batch_op.drop_index("ix_scans_session_id")
        batch_op.drop_column("business_impact_en")
        batch_op.drop_column("business_impact_lt")
        batch_op.drop_column("share_token_hash")
        batch_op.drop_column("session_id")
