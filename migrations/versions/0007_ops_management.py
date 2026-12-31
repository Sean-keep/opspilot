"""Ops management (运维管理) read-only discovery: snapshots and renames.

Tables added:

* ``ops_task_snapshots`` — one row per ``ops.discover`` collection round:
  the normalised systemd/Supervisor/cron/Python item list as JSON, plus
  per-source degradation notes. Failed rounds are rows too
  (``status='failed'``) so the UI can distinguish "never collected" from
  "last attempt failed, showing stale data".
* ``ops_task_names`` — the display-name registry, unique on
  ``(server_id, source, raw_name)``. Restoring a default name deletes the
  row; nothing here touches host configuration.

Conventions match revisions ``0001``-``0006``: InnoDB, utf8mb4, BIGINT
UNSIGNED keys, DATETIME(3) timestamps written in UTC. No data migration
and no destructive DDL. Safe to run twice — Alembic records the revision.

Note for existing deployments: the new ``ops.read`` / ``ops.refresh`` /
``ops.rename`` permissions reach existing roles only after re-running
``scripts/bootstrap.py``, which additively attaches DEFAULT_ROLES grants.

Revision ID: 0007_ops_management
Revises: 0006_task_idempotency_nullable
Create Date: 2026-12-31
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "0007_ops_management"
down_revision: str | None = "0006_task_idempotency_nullable"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BIGINT_UNSIGNED = mysql.BIGINT(unsigned=True)
DATETIME3 = mysql.DATETIME(fsp=3)


def upgrade() -> None:
    op.create_table(
        "ops_task_snapshots",
        sa.Column("id", BIGINT_UNSIGNED, autoincrement=True, nullable=False),
        sa.Column("server_id", BIGINT_UNSIGNED, nullable=False),
        # Task that produced the snapshot; history outlives the task row.
        sa.Column("task_id", BIGINT_UNSIGNED, nullable=True),
        sa.Column("collected_at", DATETIME3, nullable=False),
        # Closed set: ok / partial / failed.
        sa.Column("status", sa.String(32), nullable=False, server_default="ok"),
        # {"items": [...], "errors": {...}}. Item detail may carry full
        # command lines; the API masks them by permission on the way out.
        sa.Column("payload_json", mysql.JSON(), nullable=True),
        # No server_default: MySQL rejects bare defaults on TEXT. The ORM
        # default and the worker's explicit insert both supply ''.
        sa.Column("error_detail", sa.Text(), nullable=False),
        sa.Column("created_at", DATETIME3, nullable=False),
        sa.Column("updated_at", DATETIME3, nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_ops_task_snapshots"),
        sa.ForeignKeyConstraint(
            ["server_id"], ["ops_servers.id"],
            name="fk_ops_task_snapshots_server", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"], ["ops_tasks.id"],
            name="fk_ops_task_snapshots_task", ondelete="SET NULL",
        ),
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_0900_ai_ci",
        mysql_engine="InnoDB",
    )
    op.create_index(
        "ix_ops_task_snapshots_server_id", "ops_task_snapshots", ["server_id"]
    )
    op.create_index(
        "ix_ops_task_snapshots_task_id", "ops_task_snapshots", ["task_id"]
    )
    op.create_index(
        "ix_ops_task_snapshots_server_collected",
        "ops_task_snapshots",
        ["server_id", "collected_at"],
    )

    op.create_table(
        "ops_task_names",
        sa.Column("id", BIGINT_UNSIGNED, autoincrement=True, nullable=False),
        sa.Column("server_id", BIGINT_UNSIGNED, nullable=False),
        # Closed set: systemd / supervisor / cron / python.
        sa.Column("source", sa.String(32), nullable=False),
        # Unit id / program name / cron schedule+script+hash / script path.
        sa.Column("raw_name", sa.String(512), nullable=False),
        sa.Column("custom_name", sa.String(128), nullable=False),
        sa.Column("updated_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", DATETIME3, nullable=False),
        sa.Column("updated_at", DATETIME3, nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_ops_task_names"),
        sa.UniqueConstraint(
            "server_id", "source", "raw_name", name="uq_ops_task_names_identity"
        ),
        sa.ForeignKeyConstraint(
            ["server_id"], ["ops_servers.id"],
            name="fk_ops_task_names_server", ondelete="CASCADE",
        ),
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_0900_ai_ci",
        mysql_engine="InnoDB",
    )
    op.create_index("ix_ops_task_names_server_id", "ops_task_names", ["server_id"])


def downgrade() -> None:
    op.drop_index("ix_ops_task_names_server_id", table_name="ops_task_names")
    op.drop_table("ops_task_names")
    op.drop_index(
        "ix_ops_task_snapshots_server_collected", table_name="ops_task_snapshots"
    )
    op.drop_index("ix_ops_task_snapshots_task_id", table_name="ops_task_snapshots")
    op.drop_index("ix_ops_task_snapshots_server_id", table_name="ops_task_snapshots")
    op.drop_table("ops_task_snapshots")
