"""Ops management (运维管理) actions: operate/logs job results.

Table added:

* ``ops_action_results`` — one row per ``ops.action`` / ``ops.logs`` job,
  written by the worker. Log output is stored here (byte-capped) and
  served only to ``ops.logs`` holders; it is deliberately *not* written
  to the task engine's steps/logs, which ``task.read`` (viewer) can read.

Conventions match revisions ``0001``-``0007``: InnoDB, utf8mb4, BIGINT
UNSIGNED keys, DATETIME(3) timestamps written in UTC. No data migration
and no destructive DDL. Safe to run twice — Alembic records the revision.

Note for existing deployments: the new ``ops.operate`` / ``ops.logs``
permissions reach existing roles only after re-running
``scripts/bootstrap.py``, which additively attaches DEFAULT_ROLES grants
(operator gains both; viewer gains neither). Until then the new
endpoints answer 403 for everyone except a fresh admin role — failing
closed, never open.

Revision ID: 0008_ops_actions
Revises: 0007_ops_management
Create Date: 2026-12-31
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "0008_ops_actions"
down_revision: str | None = "0007_ops_management"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BIGINT_UNSIGNED = mysql.BIGINT(unsigned=True)
DATETIME3 = mysql.DATETIME(fsp=3)


def upgrade() -> None:
    op.create_table(
        "ops_action_results",
        sa.Column("id", BIGINT_UNSIGNED, autoincrement=True, nullable=False),
        sa.Column("server_id", BIGINT_UNSIGNED, nullable=False),
        # Orchestrator task that ran the job; one job, one result.
        # SET NULL: the record outlives task cleanup.
        sa.Column("task_id", BIGINT_UNSIGNED, nullable=True),
        # Closed set: action | logs. Decides which permission reads the row.
        sa.Column("kind", sa.String(32), nullable=False),
        # Effective source/name operated on (python -> its systemd unit).
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("raw_name", sa.String(512), nullable=False),
        # restart | stop | disable | enable | logs
        sa.Column("action", sa.String(32), nullable=False),
        # Closed set: success | failure | denied.
        sa.Column("status", sa.String(32), nullable=False, server_default="success"),
        # Human outcome incl. redacted remote stderr on failure.
        # No server_default: MySQL rejects bare defaults on TEXT.
        sa.Column("detail", sa.Text(), nullable=False),
        # Log text (kind=logs), byte-capped in shared.ops_actions.
        sa.Column("output", sa.Text(), nullable=False),
        sa.Column("truncated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("lines_returned", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("actor_name", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", DATETIME3, nullable=False),
        sa.Column("updated_at", DATETIME3, nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_ops_action_results"),
        sa.UniqueConstraint("task_id", name="uq_ops_action_results_task"),
        sa.ForeignKeyConstraint(
            ["server_id"], ["ops_servers.id"],
            name="fk_ops_action_results_server", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"], ["ops_tasks.id"],
            name="fk_ops_action_results_task", ondelete="SET NULL",
        ),
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_0900_ai_ci",
        mysql_engine="InnoDB",
    )
    op.create_index(
        "ix_ops_action_results_server_id", "ops_action_results", ["server_id"]
    )
    op.create_index(
        "ix_ops_action_results_task_id", "ops_action_results", ["task_id"]
    )
    op.create_index(
        "ix_ops_action_results_server_created",
        "ops_action_results",
        ["server_id", "created_at"],
    )


def downgrade() -> None:
    # The FK indexes cannot be dropped individually while the constraints
    # exist (MySQL 1553); dropping the table takes them with it.
    op.drop_index("ix_ops_action_results_server_created", table_name="ops_action_results")
    op.drop_table("ops_action_results")
