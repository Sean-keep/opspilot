"""Ops-management (运维管理) API: read the snapshot, refresh it, rename.

Read-only by design. There is deliberately no start/stop/restart, no log
endpoint and no delete-configuration endpoint here — those change host
state and belong to a later stage with its own permissions. The only
write paths are enqueueing a discovery collection (which itself only
reads the host) and editing a display name in our own database.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Query, Response, status

from backend.app.api.routing import AppRouter
from backend.app.audit.service import RESULT_SUCCESS, write_audit
from backend.app.auth.deps import DbSession, require_permission
from backend.app.auth.models import User
from backend.app.auth.service import AuthService
from backend.app.core.errors import ValidationError
from backend.app.inventory.service import InventoryService
from backend.app.opsmgmt.models import OPS_SOURCES
from backend.app.opsmgmt.schemas import OpsRenameOut, OpsRenameRequest, OpsTaskListOut
from backend.app.opsmgmt.service import OpsMgmtService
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
    can_see_command = auth.has_permission(user, "ops.refresh") or auth.has_permission(
        user, "ops.rename"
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
