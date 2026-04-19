"""Store replayable dead-letter payloads and align lesson activity defaults."""

import sqlalchemy as sa
from alembic import op

revision = "0003_failed_alerts"
down_revision = "0002_production"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from data.postgres.models import FailedAlert

    bind = op.get_bind()
    FailedAlert.__table__.create(bind, checkfirst=True)
    columns = {column["name"] for column in sa.inspect(bind).get_columns("lessons")}
    if "is_active" not in columns:
        op.add_column("lessons", sa.Column("is_active", sa.Boolean, server_default=sa.true(), nullable=False))
    for table in ("incidents", "lessons", "analyst_feedback"):
        op.alter_column(table, "created_at", server_default=sa.func.now())


def downgrade() -> None:
    from data.postgres.models import FailedAlert

    FailedAlert.__table__.drop(op.get_bind(), checkfirst=True)
