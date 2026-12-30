"""Drop rotatable from tokens; attestation decides rotation now."""

import sqlalchemy as sa

from alembic import op

revision = "c3e1f0a9d2b4"
down_revision = "2aada8f7b0f1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_column("token", "rotatable")


def downgrade() -> None:
    op.add_column(
        "token",
        sa.Column("rotatable", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
