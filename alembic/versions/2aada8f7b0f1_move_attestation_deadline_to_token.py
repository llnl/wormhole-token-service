"""Add attestation timestamps to tokens."""

import sqlalchemy as sa
from alembic import op

from token_service.config import settings
from token_service.store.orm import PendulumDateTime

revision = "2aada8f7b0f1"
down_revision = "bc91b45c54bf"
branch_labels = None
depends_on = None

constraint_name = "ck_token_attested_until_parent"


def upgrade() -> None:
    op.add_column("token", sa.Column("attested_until", PendulumDateTime()))
    op.add_column("token", sa.Column("last_attested_at", PendulumDateTime()))
    op.execute(
        sa.text(
            "UPDATE token SET attested_until = LEAST(exp, "
            "(CURRENT_TIMESTAMP AT TIME ZONE 'UTC') + make_interval(days => :period)) "
            "WHERE parent_id IS NULL"
        ).bindparams(period=settings.TOKEN.attestation.period_days)
    )
    op.create_check_constraint(
        constraint_name, "token", "(parent_id IS NULL) = (attested_until IS NOT NULL)"
    )


def downgrade() -> None:
    op.drop_constraint(constraint_name, "token", type_="check")
    op.drop_column("token", "last_attested_at")
    op.drop_column("token", "attested_until")
