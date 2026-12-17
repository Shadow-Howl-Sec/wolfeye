"""Track provider-specific enrichment freshness.

Revision ID: 7c1d9a8b2f3e
Revises: 5ae848aace1b
Create Date: 2026-12-17 12:45:00
"""

from alembic import op
import sqlalchemy as sa


revision = "7c1d9a8b2f3e"
down_revision = "5ae848aace1b"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("enrichment", sa.Column("vt_updated_at", sa.DateTime(timezone=True)))
    op.add_column(
        "enrichment",
        sa.Column("abuseipdb_updated_at", sa.DateTime(timezone=True)),
    )
    op.add_column(
        "enrichment",
        sa.Column("shodan_updated_at", sa.DateTime(timezone=True)),
    )


def downgrade():
    op.drop_column("enrichment", "shodan_updated_at")
    op.drop_column("enrichment", "abuseipdb_updated_at")
    op.drop_column("enrichment", "vt_updated_at")
