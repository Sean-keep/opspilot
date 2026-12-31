"""Remaining P1: config_ref ownership + ops result retry/log size.

* ``ops_credentials.owner_user_id`` / ``config_ref_user_ids`` — per-bundle
  ownership and grants for ``config_ref``. Existing rows stay ownerless
  (NULL): only a privileged holder (``credential.delete``, admin by
  default) may use, grant, or reclassify them until claimed. No backfill
  guesswork — attributing a bundle to the wrong user would be worse.
* ``ops_action_results``: drop the unique key on ``task_id`` (a retried
  job re-executes and upserts; the unique key collided after the action
  had already run) and widen ``output`` TEXT -> MEDIUMTEXT (log cap is
  256KB, TEXT holds 64KB).

Revision ID: 0009_remaining_p1
Revises: 0008_ops_actions
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "0009_remaining_p1"
down_revision: str | None = "0008_ops_actions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BIGINT_UNSIGNED = mysql.BIGINT(unsigned=True)


def upgrade() -> None:
    op.add_column(
        "ops_credentials",
        sa.Column("owner_user_id", BIGINT_UNSIGNED, nullable=True),
    )
    op.add_column(
        "ops_credentials",
        sa.Column("config_ref_user_ids", mysql.JSON(), nullable=True),
    )
    op.create_foreign_key(
        "fk_ops_credentials_owner",
        "ops_credentials",
        "ops_users",
        ["owner_user_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_ops_credentials_owner_user_id", "ops_credentials", ["owner_user_id"]
    )
    op.drop_constraint(
        "uq_ops_action_results_task", "ops_action_results", type_="unique"
    )
    op.alter_column(
        "ops_action_results",
        "output",
        existing_type=mysql.TEXT(),
        type_=mysql.MEDIUMTEXT(),
        existing_nullable=False,
    )


def downgrade() -> None:
    # Shrinking output back to TEXT truncates logs over 64KB; restoring
    # the unique key fails if a retried job left duplicate task rows
    # (worker upserts, so normally at most one).
    op.alter_column(
        "ops_action_results",
        "output",
        existing_type=mysql.MEDIUMTEXT(),
        type_=mysql.TEXT(),
        existing_nullable=False,
    )
    op.create_unique_constraint(
        "uq_ops_action_results_task", "ops_action_results", ["task_id"]
    )
    op.drop_index("ix_ops_credentials_owner_user_id", table_name="ops_credentials")
    op.drop_constraint(
        "fk_ops_credentials_owner", "ops_credentials", type_="foreignkey"
    )
    op.drop_column("ops_credentials", "config_ref_user_ids")
    op.drop_column("ops_credentials", "owner_user_id")
