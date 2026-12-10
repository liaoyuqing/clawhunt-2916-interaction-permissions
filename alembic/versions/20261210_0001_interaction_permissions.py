"""Interaction records and revisions.

Revision ID: 20261210_0001
Revises:
Create Date: 2026-12-10
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20261210_0001"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "crm_int"
KINDS = ("call", "visit", "meeting", "email", "wechat", "other")
KIND_SQL = "kind IN (" + ", ".join(f"'{kind}'" for kind in KINDS) + ")"


def upgrade() -> None:
    op.execute(f"CREATE SCHEMA IF NOT EXISTS {SCHEMA}")
    op.create_table(
        "interaction",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("contact_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("subject", sa.String(length=200), nullable=False),
        sa.Column("minutes", sa.Text(), nullable=False),
        sa.Column("owner_user_id", sa.Uuid(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.Uuid(), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(KIND_SQL, name="ck_interaction_kind"),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_interaction_org_site_occurred",
        "interaction",
        ["org_id", "site_id", "occurred_at"],
        schema=SCHEMA,
    )
    op.create_index(
        "ix_interaction_org_contact", "interaction", ["org_id", "contact_id"], schema=SCHEMA
    )
    op.create_index(
        "ix_interaction_org_owner", "interaction", ["org_id", "owner_user_id"], schema=SCHEMA
    )
    op.create_table(
        "interaction_revision",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "interaction_id",
            sa.Uuid(),
            sa.ForeignKey(f"{SCHEMA}.interaction.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.Uuid(), nullable=False),
        sa.Column("actor_kind", sa.String(length=16), nullable=False),
        sa.Column(
            "changed_fields",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("snapshot", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_interaction_revision_interaction",
        "interaction_revision",
        ["interaction_id", "occurred_at"],
        schema=SCHEMA,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_interaction_revision_interaction",
        table_name="interaction_revision",
        schema=SCHEMA,
    )
    op.drop_table("interaction_revision", schema=SCHEMA)
    op.drop_index("ix_interaction_org_owner", table_name="interaction", schema=SCHEMA)
    op.drop_index("ix_interaction_org_contact", table_name="interaction", schema=SCHEMA)
    op.drop_index("ix_interaction_org_site_occurred", table_name="interaction", schema=SCHEMA)
    op.drop_table("interaction", schema=SCHEMA)
    op.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")
