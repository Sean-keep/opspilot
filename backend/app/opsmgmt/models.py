"""Ops-management (运维管理) tables: snapshots, display names, action results.

Three tables, deliberately separate concerns:

* ``ops_task_snapshots`` — append-only output of one ``ops.discover``
  collection round. The worker writes these with raw SQL (the ORM models
  live in the API package, same as ``ops_server_facts``); the API reads the
  latest good one. A failed round is also a row (``status='failed'``,
  empty payload, ``error_detail`` set) so "the last attempt failed" is a
  fact the UI can show instead of silently serving stale data as fresh.
* ``ops_task_names`` — the rename registry. Keyed by
  ``(server_id, source, raw_name)`` so a custom name survives recollection
  and host-side restarts. Restoring the default name deletes the row;
  there is no empty-string state to interpret.
* ``ops_action_results`` — the outcome of one ``ops.action`` / ``ops.logs``
  job, written by the worker. Log output lives here and *only* here: the
  task engine's steps/logs are readable by ``task.read`` holders (viewer
  included), so putting log text there would hand it to exactly the role
  ``ops.logs`` exists to exclude. The API serves a result row only to
  ``ops.operate`` / ``ops.logs`` holders, matching the job kind.

There is still no delete-configuration path anywhere in this module.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import Boolean, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.mysql import JSON, MEDIUMTEXT
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import (
    Base,
    BigIntPk,
    Name,
    ShortStatus,
    TimestampMixin,
    UTCDateTime,
)

# Snapshot outcome. "partial" means collection ran but at least one source
# was unavailable (no Supervisor, no systemd, ...); the payload's ``errors``
# map says which. "failed" means nothing was collected at all.
SNAPSHOT_OK = "ok"
SNAPSHOT_PARTIAL = "partial"
SNAPSHOT_FAILED = "failed"
SNAPSHOT_STATUSES = (SNAPSHOT_OK, SNAPSHOT_PARTIAL, SNAPSHOT_FAILED)

# Discovered-task sources; mirrors shared.ops_discovery.OPS_SOURCES.
OPS_SOURCE_SYSTEMD = "systemd"
OPS_SOURCE_SUPERVISOR = "supervisor"
OPS_SOURCE_CRON = "cron"
OPS_SOURCE_PYTHON = "python"
OPS_SOURCES = (
    OPS_SOURCE_SYSTEMD,
    OPS_SOURCE_SUPERVISOR,
    OPS_SOURCE_CRON,
    OPS_SOURCE_PYTHON,
)


class OpsTaskSnapshot(Base, TimestampMixin):
    """One ``ops.discover`` collection round against one server."""

    __tablename__ = "ops_task_snapshots"
    __table_args__ = (Index("ix_ops_task_snapshots_server_collected", "server_id", "collected_at"),)

    id: Mapped[int] = mapped_column(BigIntPk, primary_key=True, autoincrement=True)
    server_id: Mapped[int] = mapped_column(
        BigIntPk, ForeignKey("ops_servers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The task that produced this snapshot. SET NULL: history outlives the
    # task row, same reasoning as deployments.
    task_id: Mapped[int | None] = mapped_column(
        BigIntPk, ForeignKey("ops_tasks.id", ondelete="SET NULL"), nullable=True, index=True
    )
    collected_at: Mapped[dt.datetime] = mapped_column(UTCDateTime, nullable=False)
    status: Mapped[str] = mapped_column(ShortStatus, nullable=False, default=SNAPSHOT_OK)
    # {"items": [...], "errors": {source: message}}. Item detail may carry
    # full command lines — stored server-side only; the API masks them by
    # permission on the way out (see service.list_tasks).
    payload_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    error_detail: Mapped[str] = mapped_column(Text, nullable=False, default="")


class OpsTaskName(Base, TimestampMixin):
    """Operator-chosen display name for one discovered task."""

    __tablename__ = "ops_task_names"
    __table_args__ = (
        UniqueConstraint("server_id", "source", "raw_name", name="uq_ops_task_names_identity"),
    )

    id: Mapped[int] = mapped_column(BigIntPk, primary_key=True, autoincrement=True)
    server_id: Mapped[int] = mapped_column(
        BigIntPk, ForeignKey("ops_servers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source: Mapped[str] = mapped_column(ShortStatus, nullable=False)
    # Unit id / program name / "[user] */5 * * * * sync.py#<hash>" / script path.
    raw_name: Mapped[str] = mapped_column(String(512), nullable=False)
    custom_name: Mapped[str] = mapped_column(Name, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")


# Action/log job outcome."denied" is a policy refusal at execution time
# (e.g. the worker's critical list disagrees with the API's allowlist);
# "failure" is a command that ran and did not achieve the intent.
RESULT_SUCCESS = "success"
RESULT_FAILURE = "failure"
RESULT_DENIED = "denied"


class OpsActionResult(Base, TimestampMixin):
    """Outcome of one ``ops.action`` / ``ops.logs`` job (worker-written)."""

    __tablename__ = "ops_action_results"
    __table_args__ = (
        Index("ix_ops_action_results_server_created", "server_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigIntPk, primary_key=True, autoincrement=True)
    server_id: Mapped[int] = mapped_column(
        BigIntPk, ForeignKey("ops_servers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The orchestrator task that ran the job. NOT unique: a retried job
    # re-executes and upserts its result (worker deletes the prior row);
    # a unique key made retry collide after the action already ran —
    # action done, audit unwritten, task falsely failed.
    # SET NULL so the record outlives task cleanup.
    task_id: Mapped[int | None] = mapped_column(
        BigIntPk,
        ForeignKey("ops_tasks.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    # action | logs — decides which permission may read this row.
    kind: Mapped[str] = mapped_column(ShortStatus, nullable=False)
    # Effective source/name actually operated on (a Python task records
    # the systemd unit it resolved to).
    source: Mapped[str] = mapped_column(ShortStatus, nullable=False)
    raw_name: Mapped[str] = mapped_column(String(512), nullable=False)
    # restart/stop/disable/enable, or "logs".
    action: Mapped[str] = mapped_column(ShortStatus, nullable=False)
    status: Mapped[str] = mapped_column(ShortStatus, nullable=False, default=RESULT_SUCCESS)
    # Human outcome, including remote stderr on failure (redacted, capped).
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # Log text for kind=logs, byte-capped by shared.ops_actions. Never
    # copied into task steps/logs (task.read would leak it to viewer).
    # MEDIUMTEXT: log cap is 256KB (shared.ops_actions), TEXT is 64KB —
    # a full log page used to fail the whole job on insert.
    output: Mapped[str] = mapped_column(
        MEDIUMTEXT().with_variant(Text, "sqlite"), nullable=False, default=""
    )
    truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    lines_returned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    actor_name: Mapped[str] = mapped_column(String(64), nullable=False, default="")
