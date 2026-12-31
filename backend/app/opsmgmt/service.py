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
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.audit.service import RESULT_SUCCESS, write_audit
from backend.app.core.errors import NotFound
from backend.app.inventory.models import Server
from backend.app.opsmgmt.models import (
    OPS_SOURCES,
    SNAPSHOT_FAILED,
    OpsTaskName,
    OpsTaskSnapshot,
)
from backend.app.opsmgmt.schemas import OpsRenameOut, OpsTaskListOut, OpsTaskOut

_SOURCE_ORDER = {source: index for index, source in enumerate(OPS_SOURCES)}


def merge_items(
    payload_items: list[dict[str, Any]],
    names: dict[tuple[str, str], str],
    *,
    source: str | None = None,
    status: str | None = None,
    q: str | None = None,
    can_see_command: bool = False,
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

        merged.append(
            OpsTaskOut(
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
        items, counts = merge_items(
            [dict(i) for i in payload_items if isinstance(i, dict)],
            self._names_for(server_id),
            source=source,
            status=status,
            q=q,
            can_see_command=can_see_command,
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
