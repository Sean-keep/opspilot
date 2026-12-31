"""Ops-management reads and renames.

The list endpoint is a merge of three things, all server-side:

* the latest good discovery snapshot (``ok``/``partial``) for the server,
* the rename registry for that server,
* the caller's right to see full command lines.

A newer *failed* snapshot never replaces the list — it is reported
alongside it (``last_attempt_*``) so the UI can warn that what is on
screen is stale instead of presenting it as current.

Command masking: ``detail.command`` holds a full cron / python / systemd
command line, which can carry paths, arguments and occasionally secrets
that redaction did not recognise. It is returned only to operator-level
callers (``ops.refresh`` or ``ops.rename``); a viewer with ``ops.read``
gets the task, its schedule and its status, but not the command.

Operate/logs target resolution also lives here: the frontend passes back
only the opaque ``ops_task_id`` from the list, and
:meth:`OpsMgmtService.resolve_task` finds the real unit/program in this
server's latest good snapshot. A name that is not in the snapshot —
forged, stale, or from another server — resolves to nothing.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from typing import Any

from shared.ops_actions import capabilities_for, make_ops_task_id
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.audit.service import RESULT_SUCCESS, write_audit
from backend.app.core.errors import Conflict, NotFound
from backend.app.core.settings import get_settings
from backend.app.db.base import utcnow
from backend.app.inventory.models import Server
from backend.app.opsmgmt.models import (
    OPS_SOURCES,
    SNAPSHOT_FAILED,
    OpsActionResult,
    OpsTaskName,
    OpsTaskSnapshot,
)
from backend.app.opsmgmt.schemas import OpsRenameOut, OpsTaskListOut, OpsTaskOut

_SOURCE_ORDER = {source: index for index, source in enumerate(OPS_SOURCES)}


def merge_items(
    payload_items: list[dict[str, Any]],
    names: dict[tuple[str, str], str],
    *,
    server_id: int = 0,
    source: str | None = None,
    status: str | None = None,
    q: str | None = None,
    can_see_command: bool = False,
    allow_critical: frozenset[str] = frozenset(),
) -> tuple[list[OpsTaskOut], dict[str, Any]]:
    """Snapshot items + rename registry → API items and overview counts.

    Counts describe the whole snapshot (before filters) so the overview
    numbers and type tabs do not jump around while the operator filters.
    """
    by_source: dict[str, int] = {name: 0 for name in OPS_SOURCES}
    by_status: dict[str, int] = {}
    merged: list[OpsTaskOut] = []

    for raw in payload_items:
        item_source = str(raw.get("source") or "")
        raw_name = str(raw.get("raw_name") or "")
        if item_source not in by_source or not raw_name:
            continue
        item_status = str(raw.get("status") or "unknown")
        by_source[item_source] += 1
        by_status[item_status] = by_status.get(item_status, 0) + 1

        custom_name = names.get((item_source, raw_name), "")
        default_name = str(raw.get("default_name") or raw_name)
        detail = dict(raw.get("detail") or {})
        if detail.get("command") and not can_see_command:
            detail["command"] = ""
            detail["command_masked"] = True

        # Capabilities are computed from the *unmasked* detail: a python
        # task's owning unit decides operability, and masking only ever
        # blanks the command line.
        caps = capabilities_for(
            item_source,
            raw_name,
            dict(raw.get("detail") or {}),
            allow_critical=allow_critical,
        )
        merged.append(
            OpsTaskOut(
                ops_task_id=make_ops_task_id(server_id, item_source, raw_name),
                source=item_source,
                raw_name=raw_name,
                name=custom_name or default_name,
                default_name=default_name,
                custom_name=custom_name,
                status=item_status,
                pid=raw.get("pid"),
                uptime_seconds=raw.get("uptime_seconds"),
                next_run_at=raw.get("next_run_at"),
                detail=detail,
                operate_actions=list(caps["operate_actions"]),
                operate_blocked_reason=str(caps["operate_blocked_reason"]),
                logs_available=bool(caps["logs_available"]),
                logs_blocked_reason=str(caps["logs_blocked_reason"]),
                effective_source=str(caps["effective_source"]),
                effective_name=str(caps["effective_name"]),
            )
        )

    counts: dict[str, Any] = {
        "total": len(merged),
        "by_source": by_source,
        "by_status": by_status,
    }

    needle = (q or "").strip().lower()
    filtered = [
        item
        for item in merged
        if (source is None or item.source == source)
        and (status is None or item.status == status)
        and (
            not needle
            or needle in item.name.lower()
            or needle in item.default_name.lower()
            or needle in item.raw_name.lower()
        )
    ]
    filtered.sort(key=lambda i: (_SOURCE_ORDER.get(i.source, 99), i.name.lower()))
    return filtered, counts


class OpsMgmtService:
    def __init__(self, session: Session) -> None:
        self.session = session

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------
    def require_server(self, server_id: int) -> Server:
        row = self.session.get(Server, server_id)
        if row is None:
            raise NotFound(f"server {server_id} not found")
        return row

    def _latest_snapshot(self, server_id: int, *, include_failed: bool) -> OpsTaskSnapshot | None:
        stmt = (
            select(OpsTaskSnapshot)
            .where(OpsTaskSnapshot.server_id == server_id)
            .order_by(OpsTaskSnapshot.collected_at.desc(), OpsTaskSnapshot.id.desc())
            .limit(1)
        )
        if not include_failed:
            stmt = stmt.where(OpsTaskSnapshot.status != SNAPSHOT_FAILED)
        return self.session.scalar(stmt)

    def _names_for(self, server_id: int) -> dict[tuple[str, str], str]:
        rows = self.session.scalars(select(OpsTaskName).where(OpsTaskName.server_id == server_id))
        return {(row.source, row.raw_name): row.custom_name for row in rows}

    def list_tasks(
        self,
        server_id: int,
        *,
        source: str | None = None,
        status: str | None = None,
        q: str | None = None,
        can_see_command: bool = False,
    ) -> OpsTaskListOut:
        self.require_server(server_id)
        snapshot = self._latest_snapshot(server_id, include_failed=False)
        attempt = self._latest_snapshot(server_id, include_failed=True)

        payload = dict(snapshot.payload_json or {}) if snapshot else {}
        payload_items = payload.get("items") or []
        stale = bool(
            snapshot
            and (utcnow() - _aware(snapshot.collected_at)).total_seconds()
            > get_settings().ops_snapshot_max_age_seconds
        )
        items, counts = merge_items(
            [dict(i) for i in payload_items if isinstance(i, dict)],
            self._names_for(server_id),
            server_id=server_id,
            source=source,
            status=status,
            q=q,
            can_see_command=can_see_command,
            allow_critical=get_settings().ops_critical_allowlist(),
        )
        source_errors = {str(k): str(v) for k, v in dict(payload.get("errors") or {}).items()}
        return OpsTaskListOut(
            server_id=server_id,
            collected_at=snapshot.collected_at if snapshot else None,
            snapshot_status=snapshot.status if snapshot else None,
            source_errors=source_errors,
            last_attempt_at=attempt.collected_at if attempt else None,
            last_attempt_status=attempt.status if attempt else None,
            last_attempt_error=attempt.error_detail if attempt else "",
            counts=counts,
            items=items,
            snapshot_id=snapshot.id if snapshot else None,
            snapshot_stale=stale,
        )

    # ------------------------------------------------------------------
    # Rename (display name only — nothing on the host changes)
    # ------------------------------------------------------------------
    def rename(
        self,
        *,
        server_id: int,
        source: str,
        raw_name: str,
        custom_name: str,
        actor_id: int | None,
        actor_name: str,
    ) -> OpsRenameOut:
        self.require_server(server_id)
        row = self.session.scalar(
            select(OpsTaskName).where(
                OpsTaskName.server_id == server_id,
                OpsTaskName.source == source,
                OpsTaskName.raw_name == raw_name,
            )
        )
        if custom_name:
            if row is None:
                row = OpsTaskName(
                    server_id=server_id,
                    source=source,
                    raw_name=raw_name,
                    custom_name=custom_name,
                    updated_by=actor_name,
                )
                self.session.add(row)
            else:
                row.custom_name = custom_name
                row.updated_by = actor_name
        elif row is not None:
            # Empty custom name = restore the default. Deleting the row is
            # the restore; there is no tombstone state.
            self.session.delete(row)
        self.session.flush()

        effective = custom_name or self._default_name_for(server_id, source, raw_name)
        write_audit(
            "ops.rename",
            actor_id=actor_id,
            actor_name=actor_name,
            target_type="ops_task",
            target_id=f"{server_id}:{source}",
            result=RESULT_SUCCESS,
            # raw_name is deliberately not audited: for cron it embeds the
            # full command line.
            snapshot={
                "server_id": server_id,
                "source": source,
                "custom_name": custom_name,
                "restored_default": not custom_name,
            },
        )
        return OpsRenameOut(
            server_id=server_id,
            source=source,
            raw_name=raw_name,
            custom_name=custom_name,
            name=effective,
        )

    # ------------------------------------------------------------------
    # Operate / logs target resolution + results
    # ------------------------------------------------------------------
    def resolve_task(self, server_id: int, ops_task_id: str) -> ResolvedOpsTask | None:
        """Find the discovered task an opaque id refers to, or ``None``.

        Only the latest good snapshot for *this* server is searched: an
        id from another server, an older snapshot, or thin air matches
        nothing, and the caller refuses instead of guessing a target.
        """
        self.require_server(server_id)
        snapshot = self._latest_snapshot(server_id, include_failed=False)
        if snapshot is None:
            return None
        age = (utcnow() - _aware(snapshot.collected_at)).total_seconds()
        max_age = get_settings().ops_snapshot_max_age_seconds
        if age > max_age:
            raise Conflict(
                f"采集结果已过期 ({int(age // 3600)} 小时前, 上限 "
                f"{max_age // 3600} 小时), 请先刷新采集再操作"
            )
        payload = dict(snapshot.payload_json or {})
        resolved = _resolve_in_items(
            server_id,
            list(payload.get("items") or []),
            self._names_for(server_id),
            ops_task_id,
        )
        if resolved is None:
            return None
        return ResolvedOpsTask(
            server_id=resolved.server_id, source=resolved.source,
            raw_name=resolved.raw_name, name=resolved.name,
            detail=resolved.detail, snapshot_id=snapshot.id,
            snapshot_collected_at=snapshot.collected_at,
        )

    def result_for_task(self, task_id: int) -> OpsActionResult | None:
        # Latest row wins: a retry upserts, but never serve a stale
        # pre-retry outcome if rows ever accumulate.
        return self.session.scalar(
            select(OpsActionResult)
            .where(OpsActionResult.task_id == task_id)
            .order_by(OpsActionResult.id.desc())
            .limit(1)
        )

    def _default_name_for(self, server_id: int, source: str, raw_name: str) -> str:
        snapshot = self._latest_snapshot(server_id, include_failed=False)
        payload = dict(snapshot.payload_json or {}) if snapshot else {}
        for raw in payload.get("items") or []:
            if (
                isinstance(raw, dict)
                and raw.get("source") == source
                and raw.get("raw_name") == raw_name
            ):
                return str(raw.get("default_name") or raw_name)
        return raw_name


def _aware(value: dt.datetime) -> dt.datetime:
    return value if value.tzinfo else value.replace(tzinfo=dt.UTC)


@dataclass(frozen=True, slots=True)
class ResolvedOpsTask:
    """A discovered task resolved server-side from its opaque id."""

    server_id: int
    source: str
    raw_name: str
    name: str
    detail: dict[str, Any]
    snapshot_id: int | None = None
    snapshot_collected_at: dt.datetime | None = None


def _resolve_in_items(
    server_id: int,
    payload_items: list[Any],
    names: dict[tuple[str, str], str],
    ops_task_id: str,
) -> ResolvedOpsTask | None:
    for raw in payload_items:
        if not isinstance(raw, dict):
            continue
        source = str(raw.get("source") or "")
        raw_name = str(raw.get("raw_name") or "")
        if source not in OPS_SOURCES or not raw_name:
            continue
        if make_ops_task_id(server_id, source, raw_name) != ops_task_id:
            continue
        custom = names.get((source, raw_name), "")
        return ResolvedOpsTask(
            server_id=server_id,
            source=source,
            raw_name=raw_name,
            name=custom or str(raw.get("default_name") or raw_name),
            detail=dict(raw.get("detail") or {}),
        )
    return None
