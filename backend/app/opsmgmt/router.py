"""Ops-management (运维管理) API: snapshot, refresh, rename, operate, logs.

The seam is the same as everywhere else: the API validates and enqueues,
the worker opens SSH. Operate/logs therefore return ``202`` with a task
id and the real outcome is read from ``GET /ops/results/{task_id}`` —
queued is never reported as done, and a remote failure comes back as a
failure with the remote stderr, not as success.

Targets are named only by the opaque ``ops_task_id`` from the list; the
unit/program is resolved from this server's latest snapshot and checked
against the critical-service list before anything queues (the worker
re-checks both before executing). There is deliberately no
delete-configuration endpoint and no cron run-now/edit path.

Permission refusals on the operate/logs/result endpoints are audited as
``denied`` — which is why those handlers check the permission themselves
instead of using ``require_permission`` (a dependency 403 would leave no
trail of who tried to stop what).
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import Depends, Query, Response, status
from shared.ops_actions import (
    ACTION_LABELS,
    OpsActionRefused,
    is_critical,
    plan_action,
    resolve_effective,
)

from backend.app.api.routing import AppRouter
from backend.app.audit.service import RESULT_DENIED, RESULT_SUCCESS, write_audit
from backend.app.auth.deps import CurrentUser, DbSession, require_permission
from backend.app.auth.models import User
from backend.app.auth.service import AuthService
from backend.app.core.errors import Conflict, Forbidden, NotFound, ValidationError
from backend.app.core.settings import get_settings
from backend.app.inventory.service import InventoryService
from backend.app.opsmgmt.models import OPS_SOURCES
from backend.app.opsmgmt.schemas import (
    OpsActionRequest,
    OpsJobAccepted,
    OpsLogsRequest,
    OpsRenameOut,
    OpsRenameRequest,
    OpsResultOut,
    OpsTaskListOut,
)
from backend.app.opsmgmt.service import OpsMgmtService, ResolvedOpsTask
from backend.app.orchestrator.schemas import TaskOut
from backend.app.orchestrator.service import TaskService

router = AppRouter(prefix="/ops", tags=["ops-management"])

CanRead = Annotated[User, Depends(require_permission("ops.read"))]
CanRefresh = Annotated[User, Depends(require_permission("ops.refresh"))]
CanRename = Annotated[User, Depends(require_permission("ops.rename"))]


def _service(db: DbSession) -> OpsMgmtService:
    return OpsMgmtService(db)


ServiceDep = Annotated[OpsMgmtService, Depends(_service)]


@router.get("/tasks", response_model=OpsTaskListOut)
def list_ops_tasks(
    user: CanRead,
    service: ServiceDep,
    server_id: int = Query(gt=0),
    source: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    q: str | None = Query(default=None, max_length=128),
) -> OpsTaskListOut:
    """Latest discovery snapshot for one server, merged with renames.

    A viewer (``ops.read`` only) sees names, statuses and schedules but
    not full command lines; operator-level callers do. See the service
    module docstring for the masking rule.
    """
    if source is not None and source not in OPS_SOURCES:
        raise ValidationError(f"source must be one of {list(OPS_SOURCES)}")
    auth = AuthService(service.session)
    can_see_command = any(
        auth.has_permission(user, code)
        for code in ("ops.refresh", "ops.rename", "ops.operate", "ops.logs")
    )
    return service.list_tasks(
        server_id,
        source=source,
        status=status_filter,
        q=q,
        can_see_command=can_see_command,
    )


@router.post(
    "/servers/{server_id}/refresh",
    response_model=TaskOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def refresh_ops_tasks(
    server_id: int,
    response: Response,
    user: CanRefresh,
    service: ServiceDep,
) -> TaskOut:
    """Queue a read-only ``ops.discover`` collection and return its task.

    Same seam as the server check: the API validates preconditions (host
    key verified, usable credential) and enqueues; the worker opens SSH.
    ``202`` because nothing has been collected yet — poll
    ``GET /ops/tasks`` for the new ``collected_at``.
    """
    row = InventoryService(service.session).require_checkable(server_id)
    task, _created = TaskService(service.session).create(
        kind="ops.discover",
        title=f"运维管理采集 {row.name}",
        params={"server_id": row.id, "server_name": row.name},
        server_ids=[row.id],
        actor_id=user.id,
        actor_name=user.username,
    )
    write_audit(
        "ops.refresh",
        actor_id=user.id,
        actor_name=user.username,
        target_type="server",
        target_id=str(row.id),
        result=RESULT_SUCCESS,
        task_id=task.id,
        snapshot={"server_id": row.id, "server_name": row.name},
    )
    response.headers["Location"] = f"/api/v1/tasks/{task.id}"
    return TaskOut(**TaskService(service.session).to_out(task))


@router.put("/tasks/name", response_model=OpsRenameOut)
def rename_ops_task(
    payload: OpsRenameRequest,
    user: CanRename,
    service: ServiceDep,
) -> OpsRenameOut:
    """Set or clear (empty ``custom_name``) a task's display name."""
    return service.rename(
        server_id=payload.server_id,
        source=payload.source,
        raw_name=payload.raw_name,
        custom_name=payload.custom_name,
        actor_id=user.id,
        actor_name=user.username,
    )


# --------------------------------------------------------------------------
# Operate / logs
# --------------------------------------------------------------------------
def _audit_denied(
    action: str,
    user: User,
    *,
    server_id: int | None,
    detail: str,
    snapshot: dict[str, Any] | None = None,
) -> None:
    write_audit(
        action,
        actor_id=user.id,
        actor_name=user.username,
        target_type="ops_task",
        target_id=str(server_id) if server_id is not None else "",
        result=RESULT_DENIED,
        detail=detail[:2000],
        snapshot=snapshot or {},
    )


def _require_ops_permission(
    service: OpsMgmtService,
    user: User,
    code: str,
    *,
    audit_action: str,
    server_id: int | None,
    snapshot: dict[str, Any] | None = None,
) -> None:
    if not AuthService(service.session).has_permission(user, code):
        _audit_denied(
            audit_action,
            user,
            server_id=server_id,
            detail=f"permission {code!r} is required for this operation",
            snapshot=snapshot,
        )
        raise Forbidden(f"permission {code!r} is required for this operation")


def _resolve_or_deny(
    service: OpsMgmtService,
    user: User,
    *,
    audit_action: str,
    server_id: int,
    ops_task_id: str,
) -> ResolvedOpsTask:
    try:
        resolved = service.resolve_task(server_id, ops_task_id)
    except Conflict as exc:
        _audit_denied(
            audit_action, user, server_id=server_id, detail=str(exc),
            snapshot={"server_id": server_id, "ops_task_id": ops_task_id},
        )
        raise
    if resolved is None:
        _audit_denied(
            audit_action,
            user,
            server_id=server_id,
            detail="ops_task_id not found in the latest discovery snapshot",
            snapshot={"server_id": server_id, "ops_task_id": ops_task_id},
        )
        raise NotFound(
            "该任务不在这台服务器最近一次采集结果中 (可能已被移除或采集已过期), 请刷新采集后重试"
        )
    return resolved


def _effective_or_deny(
    user: User,
    resolved: ResolvedOpsTask,
    *,
    audit_action: str,
    action: str,
) -> tuple[str, str]:
    """Resolve + policy-check the target; audit and raise on refusal."""
    snapshot = {
        "server_id": resolved.server_id,
        "source": resolved.source,
        "raw_name": resolved.raw_name,
        "action": action,
    }
    try:
        effective = resolve_effective(resolved.source, resolved.raw_name, resolved.detail)
        if action != "logs":
            # Raises for Supervisor 关闭/启用 and unknown actions.
            plan_action(effective.source, effective.name, action)
            if is_critical(
                effective.name,
                allow_critical=get_settings().ops_critical_allowlist(),
            ):
                raise OpsActionRefused(
                    f"「{effective.name}」在关键服务保护名单内, 默认禁止"
                    f"{ACTION_LABELS.get(action, action)}; 确需操作时由管理员在 "
                    "OPSPILOT_OPS_OPERATE_CRITICAL_ALLOWLIST 中按全名放行后重试",
                    code="critical",
                )
    except OpsActionRefused as exc:
        _audit_denied(
            audit_action,
            user,
            server_id=resolved.server_id,
            detail=str(exc),
            snapshot=snapshot,
        )
        if exc.code == "critical":
            raise Forbidden(str(exc)) from exc
        raise ValidationError(str(exc)) from exc
    return effective.source, effective.name


def _enqueue_ops_job(
    service: OpsMgmtService,
    user: User,
    *,
    kind: str,
    audit_action: str,
    resolved: ResolvedOpsTask,
    effective_source: str,
    effective_name: str,
    action: str,
    extra_params: dict[str, Any],
) -> OpsJobAccepted:
    # Host-key/credential preconditions, synchronously — queueing work
    # that is known to be un-runnable helps nobody.
    row = InventoryService(service.session).require_checkable(resolved.server_id)
    label = ACTION_LABELS.get(action, "日志")
    task, _created = TaskService(service.session).create(
        kind=kind,
        title=f"运维管理{label} {resolved.name} ({row.name})",
        params={
            "server_id": row.id,
            "server_name": row.name,
            "source": resolved.source,
            "raw_name": resolved.raw_name,
            "display_name": resolved.name,
            "effective_source": effective_source,
            "effective_name": effective_name,
            "action": action,
            "actor_id": user.id,
            "actor_name": user.username,
            "snapshot_id": resolved.snapshot_id,
            "snapshot_collected_at": (
                resolved.snapshot_collected_at.isoformat()
                if resolved.snapshot_collected_at else None
            ),
            **extra_params,
        },
        server_ids=[row.id],
        actor_id=user.id,
        actor_name=user.username,
    )
    write_audit(
        audit_action,
        actor_id=user.id,
        actor_name=user.username,
        target_type="ops_task",
        target_id=str(row.id),
        result=RESULT_SUCCESS,
        detail="queued",
        task_id=task.id,
        snapshot={
            "server_id": row.id,
            "server_name": row.name,
            "source": resolved.source,
            "raw_name": resolved.raw_name,
            "effective_source": effective_source,
            "effective_name": effective_name,
            "action": action,
        },
    )
    return OpsJobAccepted(
        task_id=task.id,
        kind=kind,
        server_id=row.id,
        source=resolved.source,
        raw_name=resolved.raw_name,
        action=action,
    )


@router.post(
    "/actions",
    response_model=OpsJobAccepted,
    status_code=status.HTTP_202_ACCEPTED,
)
def operate_ops_task(
    payload: OpsActionRequest,
    response: Response,
    user: CurrentUser,
    service: ServiceDep,
) -> OpsJobAccepted:
    """Queue a restart/stop/disable/enable for one discovered task.

    ``202`` means queued, not done: poll ``GET /ops/results/{task_id}``
    for the verified outcome. Critical services, cron entries, unmanaged
    Python processes and Supervisor 关闭/启用 are refused here (and
    audited) before anything queues.
    """
    _require_ops_permission(
        service,
        user,
        "ops.operate",
        audit_action="ops.operate",
        server_id=payload.server_id,
        snapshot={"server_id": payload.server_id, "action": payload.action},
    )
    resolved = _resolve_or_deny(
        service,
        user,
        audit_action="ops.operate",
        server_id=payload.server_id,
        ops_task_id=payload.ops_task_id,
    )
    effective_source, effective_name = _effective_or_deny(
        user, resolved, audit_action="ops.operate", action=payload.action
    )
    accepted = _enqueue_ops_job(
        service,
        user,
        kind="ops.action",
        audit_action="ops.operate",
        resolved=resolved,
        effective_source=effective_source,
        effective_name=effective_name,
        action=payload.action,
        extra_params={},
    )
    response.headers["Location"] = f"/api/v1/ops/results/{accepted.task_id}"
    return accepted


@router.post(
    "/logs",
    response_model=OpsJobAccepted,
    status_code=status.HTTP_202_ACCEPTED,
)
def request_ops_logs(
    payload: OpsLogsRequest,
    response: Response,
    user: CurrentUser,
    service: ServiceDep,
) -> OpsJobAccepted:
    """Queue one bounded log-tail page for one discovered task."""
    _require_ops_permission(
        service,
        user,
        "ops.logs",
        audit_action="ops.logs",
        server_id=payload.server_id,
        snapshot={"server_id": payload.server_id, "action": "logs"},
    )
    resolved = _resolve_or_deny(
        service,
        user,
        audit_action="ops.logs",
        server_id=payload.server_id,
        ops_task_id=payload.ops_task_id,
    )
    effective_source, effective_name = _effective_or_deny(
        user, resolved, audit_action="ops.logs", action="logs"
    )
    accepted = _enqueue_ops_job(
        service,
        user,
        kind="ops.logs",
        audit_action="ops.logs",
        resolved=resolved,
        effective_source=effective_source,
        effective_name=effective_name,
        action="logs",
        extra_params={
            "lines": payload.lines,
            "offset": payload.offset,
            "stream": payload.stream,
        },
    )
    response.headers["Location"] = f"/api/v1/ops/results/{accepted.task_id}"
    return accepted


@router.get("/results/{task_id}", response_model=OpsResultOut)
def get_ops_result(
    task_id: int,
    user: CurrentUser,
    service: ServiceDep,
) -> OpsResultOut:
    """Outcome of one operate/logs job, gated by the job's permission.

    A viewer with ``task.read`` can see that a task exists in the task
    centre, but the result — above all log output — is served only to
    ``ops.operate`` / ``ops.logs`` holders matching the job kind.
    """
    task = TaskService(service.session).get(task_id)
    if task.kind not in ("ops.action", "ops.logs"):
        raise NotFound(f"task {task_id} is not an ops operate/logs job")
    code = "ops.operate" if task.kind == "ops.action" else "ops.logs"
    audit_action = code
    params = dict(task.params_json or {})
    _require_ops_permission(
        service,
        user,
        code,
        audit_action=audit_action,
        server_id=params.get("server_id"),
        snapshot={"task_id": task_id, "action": params.get("action", "")},
    )
    result = service.result_for_task(task_id)
    if result is None:
        # No result row yet: queued/running/cancelled, derived from the
        # task itself. Never invent an outcome.
        task_status = str(task.status).lower()
        if task_status in ("failed", "success", "partial_success"):
            # Terminal without a result row means the worker died before
            # recording one. Say so; do not leave the UI polling forever
            # and do not call it success.
            return OpsResultOut(
                task_id=task_id,
                kind=task.kind,
                status="failure",
                server_id=params.get("server_id"),
                source=str(params.get("source", "")),
                raw_name=str(params.get("raw_name", "")),
                action=str(params.get("action", "")),
                detail="任务已结束但没有结果记录 (Worker 可能在记录前退出), 请到任务中心查看并重试",
            )
        status_text = (
            "cancelled"
            if task_status in ("cancelled", "cancelling")
            else "running"
            if task_status in ("running", "executing", "verifying")
            else "queued"
        )
        return OpsResultOut(
            task_id=task_id,
            kind=task.kind,
            status=status_text,
            server_id=params.get("server_id"),
            source=str(params.get("source", "")),
            raw_name=str(params.get("raw_name", "")),
            action=str(params.get("action", "")),
            detail="等待 Worker 执行…" if status_text != "cancelled" else "任务已取消, 未执行",
        )
    return OpsResultOut(
        task_id=task_id,
        kind=task.kind,
        status=result.status,
        server_id=result.server_id,
        source=result.source,
        raw_name=result.raw_name,
        action=result.action,
        detail=result.detail,
        output=result.output,
        truncated=result.truncated,
        lines_returned=result.lines_returned,
    )
