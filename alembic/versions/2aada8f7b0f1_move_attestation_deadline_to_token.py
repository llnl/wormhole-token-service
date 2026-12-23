"""Move attestation deadlines onto top-level tokens."""

import sqlalchemy as sa
from alembic import op

revision = "2aada8f7b0f1"
down_revision = "bd9d5d4cb2c8"
branch_labels = None
depends_on = None

constraint_name = "ck_token_attested_until_parent"


def upgrade() -> None:
    op.add_column("token", sa.Column("attested_until", sa.DateTime()))
    op.add_column("token", sa.Column("last_attested_at", sa.DateTime()))
    op.execute("UPDATE token SET attested_until = exp WHERE parent_id IS NULL")
    op.create_check_constraint(
        constraint_name, "token", "(parent_id IS NULL) = (attested_until IS NOT NULL)"
    )
    op.drop_table("token_attestation")


def downgrade() -> None:
    op.drop_constraint(constraint_name, "token", type_="check")
    op.drop_column("token", "last_attested_at")
    op.drop_column("token", "attested_until")
    # The schema can be restored, but not the discarded consent records.
    op.create_table(
        "token_attestation",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "token_id",
            sa.String(36),
            sa.ForeignKey("token.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("attested_by", sa.String(32), nullable=False),
        sa.Column("attested_at", sa.DateTime(), nullable=False),
        sa.Column("rotated_at", sa.DateTime()),
        sa.UniqueConstraint("token_id", name="uq_token_attestation_token_id"),
    )
