"""Ops-management (运维管理) tables: discovery snapshots and display names.

Two tables, deliberately separate concerns:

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

Nothing here can start, stop, or delete a host task. This stage is
read-only discovery plus display names.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.dialects.mysql import JSON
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
