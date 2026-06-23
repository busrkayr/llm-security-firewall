"""Initial schema — audit_logs ve detector_stats tabloları.

Revision ID: 0001_initial
Revises:
Create Date: 2025-01-01 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # audit_logs 
    op.create_table(
        "audit_logs",
        sa.Column("id",               sa.String(36),   nullable=False),
        sa.Column("request_id",       sa.String(32),   nullable=False),
        sa.Column("verdict",          sa.String(10),   nullable=False),
        sa.Column("risk_score",       sa.Float(),      nullable=False),
        sa.Column("risk_level",       sa.String(10),   nullable=False),
        sa.Column("threat_categories",sa.Text(),       nullable=False),
        sa.Column("owasp_ids",        sa.Text(),       nullable=False),
        sa.Column("detectors_used",   sa.Text(),       nullable=False),
        sa.Column("input_length",     sa.Integer(),    nullable=False),
        sa.Column("context",          sa.String(1000), nullable=False),
        sa.Column("client_ip",        sa.String(45),   nullable=True),
        sa.Column("api_key_hint",     sa.String(16),   nullable=True),
        sa.Column("latency_ms",       sa.Float(),      nullable=False),
        sa.Column("created_at",       sa.DateTime(timezone=True), nullable=False),
        sa.Column("raw_metadata",     sa.Text(),       nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_request_id",     "audit_logs", ["request_id"])
    op.create_index("ix_audit_verdict",        "audit_logs", ["verdict"])
    op.create_index("ix_audit_created_at",     "audit_logs", ["created_at"])
    op.create_index("ix_audit_verdict_created","audit_logs", ["verdict", "created_at"])
    op.create_index("ix_audit_risk_score",     "audit_logs", ["risk_score"])
    op.create_index("ix_audit_client_ip",      "audit_logs", ["client_ip"])

    # detector_stats 
    op.create_table(
        "detector_stats",
        sa.Column("id",             sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("detector",       sa.String(30), nullable=False),
        sa.Column("date",           sa.String(10), nullable=False),
        sa.Column("call_count",     sa.Integer(),  nullable=False, server_default="0"),
        sa.Column("error_count",    sa.Integer(),  nullable=False, server_default="0"),
        sa.Column("block_count",    sa.Integer(),  nullable=False, server_default="0"),
        sa.Column("avg_latency_ms", sa.Float(),    nullable=False, server_default="0"),
        sa.Column("avg_risk_score", sa.Float(),    nullable=False, server_default="0"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_stat_detector_date",
        "detector_stats",
        ["detector", "date"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_table("detector_stats")
    op.drop_table("audit_logs")