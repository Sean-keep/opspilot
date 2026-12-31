"""Environment deployment mutex as a database constraint.

* ``ops_deployments.active_environment_id`` — generated STORED column:
  ``environment_id`` while the deployment is PENDING/RUNNING, NULL once
  terminal. A unique key on it makes "one live deployment per
  environment" a database fact instead of a check-then-insert race
  (NULLs never collide, so terminal history stays unlimited).

The precheck refuses to run when duplicate active rows already exist:
that state means two deployments may have raced on one environment, and
silently picking a winner would hide it. The operator settles the
duplicates (cancel/finish all but one) and re-runs the migration.

Revision ID: 0010_active_deployment_mutex
Revises: 0009_remaining_p1
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "0010_active_deployment_mutex"
down_revision: str | None = "0009_remaining_p1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BIGINT_UNSIGNED = mysql.BIGINT(unsigned=True)

_ACTIVE_EXPR = (
    "CASE WHEN status IN ('PENDING', 'RUNNING') "
    "THEN environment_id ELSE NULL END"
)


def _assert_no_duplicate_active(bind: Any) -> None:
    """Expose pre-existing duplicate active deployments; never auto-fix."""
    rows = bind.execute(
        sa.text(
            "SELECT environment_id, COUNT(*) AS c FROM ops_deployments "
            "WHERE status IN ('PENDING', 'RUNNING') "
            "GROUP BY environment_id HAVING COUNT(*) > 1"
        )
    ).fetchall()
    if rows:
        detail = ", ".join(
            f"environment {row[0]}: {row[1]} active deployments" for row in rows
        )
        raise RuntimeError(
            "cannot add the active-deployment mutex: duplicate live "
            f"deployments already exist ({detail}). Settle all but one "
            "per environment (cancel or finish them), then re-run "
            "alembic upgrade head."
        )


def upgrade() -> None:
    _assert_no_duplicate_active(op.get_bind())
    op.add_column(
        "ops_deployments",
        sa.Column(
            "active_environment_id",
            BIGINT_UNSIGNED,
            sa.Computed(_ACTIVE_EXPR, persisted=True),
            nullable=True,
        ),
    )
    op.create_unique_constraint(
        "uq_ops_deployments_active_environment",
        "ops_deployments",
        ["active_environment_id"],
    )


def downgrade() -> None:
    op.drop_constraint(
        "uq_ops_deployments_active_environment",
        "ops_deployments",
        type_="unique",
    )
    op.drop_column("ops_deployments", "active_environment_id")
