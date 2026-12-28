"""Add cascading incident correlation columns on incidents.

Revision ID: 0002_correlation_metadata
Revises: 0001_initial_schema
Create Date: 2026-12-28
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_correlation_metadata"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("incidents", sa.Column("parent_incident_id", sa.String(64), nullable=True))
    op.add_column("incidents", sa.Column("correlation_group_id", sa.String(64), nullable=True))
    op.add_column("incidents", sa.Column("correlation_reason", sa.Text(), nullable=True))
    op.create_index("ix_incidents_parent_incident_id", "incidents", ["parent_incident_id"])
    op.create_index("ix_incidents_correlation_group_id", "incidents", ["correlation_group_id"])


def downgrade() -> None:
    op.drop_index("ix_incidents_correlation_group_id", table_name="incidents")
    op.drop_index("ix_incidents_parent_incident_id", table_name="incidents")
    op.drop_column("incidents", "correlation_reason")
    op.drop_column("incidents", "correlation_group_id")
    op.drop_column("incidents", "parent_incident_id")
