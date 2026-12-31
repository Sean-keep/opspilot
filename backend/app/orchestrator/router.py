"""Task API: submit, observe, stop, retry, and rule on UNKNOWN runs.

Plus the SSE stream at ``/tasks/{id}/events``. ``EventSource`` cannot set an
``Authorization`` header, so the client first mints a 60-second, single-task,
single-use ticket (``POST /tasks/{id}/events/ticket``, header-authenticated)
and passes only that in the query string — never the access token, which
proxy access logs would otherwise record verbatim.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
from collections.abc import AsyncIterator
from typing import Annotated, Any

from fastapi import Depends, Header, Query, Request, Response
from fastapi.responses import StreamingResponse
from shared.redaction import redact, redact_text
from shared.task_protocol import TaskLog, is_run_terminal, is_task_terminal
from sqlalchemy import select

from backend.app.api.routing import AppRouter
from backend.app.auth.deps import DbSession, require_permission
from backend.app.auth.models import USER_ACTIVE, User
from backend.app.auth.service import AuthService
from backend.app.catalog.service import (
    CatalogService,
    InvalidTransition,
    TemplateConflict,
)
from backend.app.core.errors import Conflict, Forbidden, NotFound, Unauthenticated, ValidationError
from backend.app.core.security import (
    SSE_TICKET_TTL_SECONDS,
    create_sse_ticket,
    decode_sse_ticket,
)
from backend.app.credentials.service import CredentialService
from backend.app.deployments.schemas import DeployCreate, RollbackCreate
from backend.app.deployments.service import DeploymentService
from backend.app.inventory.models import SERVER_ACTIVE, Server
from backend.app.inventory.service import InventoryService
from backend.app.orchestrator.schemas import (
    RunResolveOut,
    RunResolveRequest,
    TaskCancelRequest,
    TaskCreate,
    TaskDetailOut,
    TaskLogOut,
    TaskLogPage,
    TaskOut,
    TaskRetryRequest,
    TaskRunOut,
)
from backend.app.orchestrator.service import TaskService

router = AppRouter(prefix="/tasks", tags=["tasks"])

CanRead = Annotated[User, Depends(require_permission("task.read"))]
CanCreate = Annotated[User, Depends(require_permission("task.create"))]
CanCancel = Annotated[User, Depends(require_permission("task.cancel"))]
CanRetry = Annotated[User, Depends(require_permission("task.retry"))]
CanResolve = Annotated[User, Depends(require_permission("task.resolve"))]


def _service(db: DbSession) -> TaskService:
    return TaskService(db)


ServiceDep = Annotated[TaskService, Depends(_service)]


def _task_detail(service: TaskService, task_id: int) -> TaskDetailOut:
    task = service.get(task_id)
    out = service.to_out(task)
    return TaskDetailOut(
        **out,
        runs=[TaskRunOut(**service.run_to_out(r)) for r in service.runs_for(task_id)],
    )


# --------------------------------------------------------------------------
#: The permission each kind needs *on top of* ``task.create``. The generic
#: endpoint used to check only ``task.create`` and pass ``params`` through
#: verbatim, so a role holding nothing else could submit a self-authored
#: template body or a hand-built deploy — every dedicated gate decorative.
KIND_PERMISSIONS: dict[str, str] = {
    "server.check": "server.check",
    "template.apply": "template.apply",
    "app.deploy": "deployment.create",
    "app.rollback": "deployment.rollback",
    # Discovery only reads the host, but it still runs commands on it and
    # stores full command lines server-side. A viewer holding ops.read +
    # task.create must not be able to trigger a collection.
    "ops.discover": "ops.refresh",
    # NOTE: ops.action / ops.logs are intentionally absent. They are
    # enqueued only by the ops-management router, which resolves the
    # target from the discovery snapshot and applies the critical-service
    # list; accepting them here would let a caller name a unit directly
    # in params and skip both checks.
}

#: Categories whose templates reconfigure a shared service; mirrors
#: ``backend.app.catalog.router.MIDDLEWARE_CATEGORIES``.
_MIDDLEWARE_CATEGORIES = frozenset({"middleware", "database"})


def _require_kind_permission(service: TaskService, user: User, kind: str) -> None:
    permission = KIND_PERMISSIONS.get(kind)
    if permission is None:
        raise ValidationError(
            f"unsupported task kind {kind!r}; accepted kinds are {sorted(KIND_PERMISSIONS)}"
        )
    if not AuthService(service.session).has_permission(user, permission):
        raise Forbidden(f"submitting a {kind!r} task needs {permission!r}")


#: Replaying a task (retry, or resolve with any verdict) re-executes or
#: rules on the original work, so it needs the same dedicated permission
#: submitting that kind needed — ``task.retry``/``task.resolve`` alone
#: must not replay someone else's middleware template, deployment, or
#: ops operate job. Unlike submission, ops.action/ops.logs *are*
#: replayable kinds here, gated by ops.operate/ops.logs respectively.
REPLAY_PERMISSIONS: dict[str, str] = {
    **KIND_PERMISSIONS,
    "ops.action": "ops.operate",
    "ops.logs": "ops.logs",
}


def _require_replay_permission(service: TaskService, user: User, task: Any) -> None:
    """Gate retry/resolve on the task kind's dedicated permission.

    Ownership is not a substitute: the original requester whose
    ``template.apply``/``middleware.install`` was revoked must not replay
    their own old task either, and a colleague holding the dedicated
    permission may still retry after a shift handover. A template in a
    middleware category needs ``middleware.install`` on top, exactly as
    at submit time, and a ``config_ref`` carried by the task is
    re-validated so an old task cannot keep borrowing a bundle that has
    since been retired or was never an env_file bundle.
    """
    permission = REPLAY_PERMISSIONS.get(task.kind)
    if permission is None:
        raise Forbidden(f"replaying a {task.kind!r} task is not permitted")
    auth = AuthService(service.session)
    if not auth.has_permission(user, permission):
        raise Forbidden(f"replaying a {task.kind!r} task needs {permission!r}")
    if task.kind == "template.apply":
        params = dict(task.params_json or {})
        template_ref = params.get("template") or {}
        name = template_ref.get("name") if isinstance(template_ref, dict) else None
        template = CatalogService(service.session).get_by_name(name) if name else None
        # Unknown template: fail closed — the worker re-verifies the
        # body against the catalog anyway, so it could not run.
        if (template is None or template.category in _MIDDLEWARE_CATEGORIES) and (
            not auth.has_permission(user, "middleware.install")
        ):
            raise Forbidden(
                "replaying this template.apply task needs "
                "'middleware.install' as well as 'template.apply'"
            )
    params = dict(task.params_json or {})
    if params.get("config_ref"):
        # Replay is a fresh borrow: the replayer must own / be granted the
        # bundle (or be privileged), not merely hold task.retry.
        CredentialService(service.session).require_config_ref(
            str(params.get("config_ref") or ""), actor_id=user.id,
            actor_permissions=auth.permissions_for(user),
        )


def _require_active_targets(service: TaskService, server_ids: list[int]) -> None:
    """Every target must exist and be active — checked before anything queues."""
    for server_id in dict.fromkeys(server_ids):
        row = service.session.get(Server, server_id)
        if row is None:
            raise NotFound(f"server {server_id} not found")
        if row.status != SERVER_ACTIVE:
            raise ValidationError(f"server {server_id} is {row.status}, not active")


def _reject_unknown_params(kind: str, params: dict[str, Any], allowed: set[str]) -> None:
    unknown = sorted(set(params) - allowed)
    if unknown:
        raise ValidationError(
            f"{kind} params may only carry {sorted(allowed)}; refused {unknown}. "
            "Executable bodies are rebuilt server-side, never accepted from the caller."
        )


@router.post("", response_model=TaskOut, status_code=201)
def create_task(
    payload: TaskCreate,
    user: CanCreate,
    service: ServiceDep,
    response: Response,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> TaskOut:
    """Submit work to one or more servers.

    ``task.create`` is necessary but not sufficient: each kind also needs its
    own permission (``server.check`` / ``template.apply`` /
    ``deployment.create`` / ``deployment.rollback``), and ``params`` is a
    *reference* to work, never the work itself. A template is named by
    ``template_name``/``template_version`` and its body is rebuilt from the
    published catalog row; a deploy carries the same fields as
    ``POST /applications/{id}/deploy`` and goes through the same service.
    A caller-supplied ``spec``/``deploy`` body is refused outright.

    Send an ``Idempotency-Key`` header to make retries of the same request
    safe: the original task comes back with status **200** instead of a second
    task being queued. Reusing a key with a *different* body is a 409.
    """
    _require_kind_permission(service, user, payload.kind)
    server_ids = [t.server_id for t in payload.targets]
    _require_active_targets(service, server_ids)
    params = dict(payload.params or {})

    if payload.kind in {"app.deploy", "app.rollback"}:
        task, created = _submit_deployment(
            service, payload, params, server_ids, user, idempotency_key or ""
        )
        if not created:
            response.status_code = 200
        return TaskOut(**service.to_out(task))

    if payload.kind in {"server.check", "ops.discover"}:
        # Both are fixed read-only collections: the caller names targets,
        # never commands. Params are rebuilt server-side, as everywhere.
        _reject_unknown_params(payload.kind, params, set())
        inventory = InventoryService(service.session)
        for server_id in dict.fromkeys(server_ids):
            inventory.require_checkable(server_id)
        rebuilt: dict[str, Any] = {"server_ids": sorted(dict.fromkeys(server_ids))}
    else:  # template.apply
        rebuilt = _rebuild_template_params(service, user, params)

    body = {
        "kind": payload.kind,
        "title": payload.title,
        "params": rebuilt,
        "targets": server_ids,
    }
    request_hash = ""
    if idempotency_key:
        scrubbed = redact(body)
        canonical = json.dumps(
            scrubbed, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        request_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    task, created = service.create(
        kind=payload.kind,
        title=payload.title,
        params=rebuilt,
        server_ids=server_ids,
        actor_id=user.id,
        actor_name=user.username,
        idempotency_key=idempotency_key or "",
        request_hash=request_hash,
    )
    if not created:
        # Replay: the client already has this task. 200, not 201.
        response.status_code = 200
    return TaskOut(**service.to_out(task))


def _rebuild_template_params(
    service: TaskService, user: User, params: dict[str, Any]
) -> dict[str, Any]:
    """Name a published template; the body comes from the catalog, not the wire."""
    _reject_unknown_params(
        "template.apply",
        params,
        {"template_name", "template_version", "inputs", "config_ref"},
    )
    name = params.get("template_name")
    version = params.get("template_version")
    inputs = params.get("inputs") or {}
    config_ref = params.get("config_ref") or ""
    if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
        raise ValidationError(
            "template.apply params must name template_name and template_version; "
            "the published body is loaded server-side"
        )
    if not isinstance(inputs, dict) or not isinstance(config_ref, str):
        raise ValidationError("template.apply inputs must be an object, config_ref a string")

    CredentialService(service.session).require_config_ref(
        config_ref, actor_id=user.id,
        actor_permissions=AuthService(service.session).permissions_for(user),
    )
    catalog = CatalogService(service.session)
    template = catalog.get_by_name(name)
    if template is None:
        raise NotFound(f"no template {name!r}")
    if template.category in _MIDDLEWARE_CATEGORIES and not AuthService(
        service.session
    ).has_permission(user, "middleware.install"):
        raise Forbidden(
            f"template {name!r} is in category {template.category!r}; "
            "applying it needs 'middleware.install' as well as 'template.apply'"
        )
    try:
        return catalog.build_apply_params(
            name, version, inputs=inputs, config_ref=config_ref
        )
    except (TemplateConflict, InvalidTransition) as exc:
        raise Conflict(str(exc)) from exc


def _submit_deployment(
    service: TaskService,
    payload: TaskCreate,
    params: dict[str, Any],
    server_ids: list[int],
    user: User,
    idempotency_key: str,
) -> tuple[Any, bool]:
    """Route app.deploy / app.rollback through DeploymentService, verbatim.

    The params are the dedicated endpoints' fields, so application/environment
    constraints, plan validation, the busy-environment mutex and the
    deployment record all apply exactly as they do there. ``deployment_id``
    and ``config_ref`` are outputs of that path, never caller inputs.
    """
    deployments = DeploymentService(service.session)
    targets = [{"server_id": sid} for sid in server_ids]
    if payload.kind == "app.deploy":
        _reject_unknown_params(
            payload.kind,
            params,
            {
                "application_id",
                "environment",
                "release_version",
                "artifact_url",
                "artifact_checksum",
                "module_name",
                "app_port",
                "python_version",
                "requirements",
                "config",
            },
        )
        application_id = params.get("application_id")
        if not isinstance(application_id, int) or isinstance(application_id, bool):
            raise ValidationError("app.deploy params must carry an integer application_id")
        deploy_payload = DeployCreate.model_validate(
            {**{k: v for k, v in params.items() if k != "application_id"}, "targets": targets}
        )
        record, created = deployments.create(
            application_id,
            deploy_payload,
            actor_id=user.id,
            actor_name=user.username,
            actor_permissions=AuthService(service.session).permissions_for(user),
            idempotency_key=idempotency_key,
        )
    else:
        _reject_unknown_params(payload.kind, params, {"deployment_id", "confirm", "reason"})
        deployment_id = params.get("deployment_id")
        if not isinstance(deployment_id, int) or isinstance(deployment_id, bool):
            raise ValidationError("app.rollback params must carry an integer deployment_id")
        rollback_payload = RollbackCreate.model_validate(
            {
                "targets": targets,
                "confirm": params.get("confirm", False),
                "reason": params.get("reason", ""),
            }
        )
        record, created = deployments.rollback(
            deployment_id,
            rollback_payload,
            actor_id=user.id,
            actor_name=user.username,
            actor_permissions=AuthService(service.session).permissions_for(user),
            idempotency_key=idempotency_key,
        )
    if record.task_id is None:  # pragma: no cover - service always links a task
        raise Conflict("deployment was recorded without a task")
    return service.get(record.task_id), created


@router.get("", response_model=list[TaskOut])
def list_tasks(
    _user: CanRead,
    service: ServiceDep,
    status: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[TaskOut]:
    return [
        TaskOut(**service.to_out(t))
        for t in service.list_all(status=status, limit=limit, offset=offset)
    ]


@router.get("/{task_id}", response_model=TaskDetailOut)
def get_task(task_id: int, _user: CanRead, service: ServiceDep) -> TaskDetailOut:
    return _task_detail(service, task_id)


@router.get("/{task_id}/runs", response_model=list[TaskRunOut])
def list_runs(task_id: int, _user: CanRead, service: ServiceDep) -> list[TaskRunOut]:
    service.get(task_id)
    return [TaskRunOut(**service.run_to_out(r)) for r in service.runs_for(task_id)]


@router.post("/{task_id}/cancel", response_model=TaskOut)
def cancel_task(
    task_id: int,
    payload: TaskCancelRequest,
    user: CanCancel,
    service: ServiceDep,
) -> TaskOut:
    """Request cancellation.

    Cancelling stops further work; it does **not** undo completed steps.
    Rolling back is a separate, explicitly-requested task. ``confirm`` must be
    true — this is enforced here, not in the browser.
    """
    task = service.cancel(
        task_id,
        actor_id=user.id,
        actor_name=user.username,
        reason=payload.reason,
        confirm=payload.confirm,
    )
    return TaskOut(**service.to_out(task))


@router.post("/{task_id}/retry", response_model=TaskOut)
def retry_task(
    task_id: int,
    payload: TaskRetryRequest,
    user: CanRetry,
    service: ServiceDep,
) -> TaskOut:
    """Re-open finished runs as a new attempt.

    Runs in ``UNKNOWN`` are refused: they need a per-run human verdict first.
    Replaying needs the kind's dedicated permission on top of
    ``task.retry`` (see :func:`_require_replay_permission`).
    """
    _require_replay_permission(service, user, service.get(task_id))
    task = service.retry(
        task_id,
        actor_id=user.id,
        actor_name=user.username,
        reason=payload.reason,
        run_ids=payload.run_ids,
    )
    return TaskOut(**service.to_out(task))


# --------------------------------------------------------------------------
# Runs
# --------------------------------------------------------------------------
run_router = AppRouter(prefix="/task-runs", tags=["tasks"])


@run_router.get("/{run_id}/logs", response_model=TaskLogPage)
def list_logs(
    run_id: int,
    _user: CanRead,
    service: ServiceDep,
    since_seq: int = Query(default=0, ge=0),
    limit: int = Query(default=200, ge=1, le=1000),
) -> TaskLogPage:
    """Paginated execution history.

    ``since_seq`` is a cursor, not a page number: pass the ``next_seq`` from
    the previous page. Logs are append-only and ordered by ``seq``, so this
    is stable even while the run is still writing.
    """
    rows, total = service.logs_for(run_id, since_seq=since_seq, limit=limit)
    items = [
        TaskLogOut(
            id=r.id,
            run_id=r.run_id,
            step_id=r.step_id,
            seq=r.seq,
            ts=r.ts,
            level=r.level,
            stream=r.stream,
            # Scrub again on the way out. The worker redacts before insert;
            # doing it here too means a row written before that rule existed
            # still cannot leak through the API.
            message=redact_text(r.message),
        )
        for r in rows
    ]
    next_seq = items[-1].seq if items else since_seq
    return TaskLogPage(items=items, next_seq=next_seq, total=total)


@run_router.post("/{run_id}/resolve", response_model=RunResolveOut)
def resolve_run(
    run_id: int,
    payload: RunResolveRequest,
    user: CanResolve,
    service: ServiceDep,
) -> RunResolveOut:
    """Rule on a run the lease recovery pass left ``UNKNOWN``.

    This is the **only** endpoint that can move a run out of ``UNKNOWN``, and
    it always takes a human verdict plus a reason. There is no bulk form.
    Ruling on (and especially re-running) the work needs the kind's
    dedicated permission on top of ``task.resolve``.
    """
    existing = service.require_run(run_id)
    _require_replay_permission(service, user, service.get(existing.task_id))
    run = service.resolve_run(
        run_id,
        actor_id=user.id,
        actor_name=user.username,
        verdict=payload.verdict,
        reason=payload.reason,
    )
    return RunResolveOut(
        id=run.id,
        task_id=run.task_id,
        server_id=run.server_id,
        status=run.status,
        attempt=run.attempt,
        recovery_note=run.recovery_note,
    )


# --------------------------------------------------------------------------
# SSE
# --------------------------------------------------------------------------
def _sse_format(payload: dict[str, Any], *, event: str = "message", event_id: str = "") -> str:
    lines = []
    if event_id:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    body = json.dumps(payload, ensure_ascii=False, default=str)
    # SSE frames are `data: <line>` per line of the payload.
    for line in body.splitlines() or [""]:
        lines.append(f"data: {line}")
    lines.append("")
    return "\n".join(lines) + "\n"


#: Spent ticket ids (jti -> expiry). A ticket is single-use: one connect
#: consumes it, so a copy lifted from a log line cannot be replayed. The
#: registry is process-local and entries die with the ticket itself (60s);
#: an API restart forgets spent ids, but the ticket still expires on time.
_spent_ticket_jtis: dict[str, dt.datetime] = {}


def _consume_ticket(jti: str, expires_at: dt.datetime) -> bool:
    now = dt.datetime.now(dt.UTC)
    for spent, expiry in list(_spent_ticket_jtis.items()):
        if expiry <= now:
            del _spent_ticket_jtis[spent]
    if not jti or jti in _spent_ticket_jtis:
        return False
    _spent_ticket_jtis[jti] = expires_at
    return True


@router.post("/{task_id}/events/ticket")
def task_events_ticket(task_id: int, user: CanRead, service: ServiceDep) -> dict[str, Any]:
    """Mint a 60-second single-use ticket for this task's event stream."""
    service.get(task_id)  # 404 before minting anything
    return {
        "ticket": create_sse_ticket(user.id, user.username, task_id),
        "expires_in": SSE_TICKET_TTL_SECONDS,
    }


@router.get("/{task_id}/events")
async def task_events(
    task_id: int,
    request: Request,
    service: ServiceDep,
    ticket: str | None = Query(default=None),
) -> StreamingResponse:
    """Server-sent progress stream.

    **Auth is the ``?ticket=`` query parameter**: a 60-second, single-task,
    single-use ticket from ``POST /{task_id}/events/ticket``. The access
    token itself is refused here — it must never reach a URL that proxies
    log. User status and ``task.read`` are re-checked at connect time, so
    disabling an account or revoking the role stops new streams at once.

    Emits ``hello`` once, then ``log`` frames as rows appear, then ``state``
    when a run or the task changes status. Ends with ``done`` when the task
    is in a terminal state.
    """
    if not ticket:
        raise Unauthenticated("missing stream ticket")
    ticket_payload = decode_sse_ticket(ticket, task_id=task_id)
    if not _consume_ticket(ticket_payload.jti, ticket_payload.expires_at):
        raise Unauthenticated("stream ticket has already been used")

    auth = AuthService(service.session)
    user = auth.get_user_by_id(ticket_payload.user_id)
    if user is None:
        raise Unauthenticated("account no longer exists")
    if user.status != USER_ACTIVE:
        raise Unauthenticated("account is not active")
    if not auth.has_permission(user, "task.read"):
        raise Forbidden("ticket lacks task.read")

    async def stream() -> AsyncIterator[str]:
        last_log_id = 0
        last_status = ""
        yield _sse_format({"type": "hello", "task_id": task_id}, event="hello")

        while True:
            if await request.is_disconnected():
                break

            task = service.get(task_id)
            runs = service.runs_for(task_id)

            # New log rows since the last poll.
            rows = list(
                service.session.execute(
                    select(TaskLog)
                    .where(TaskLog.run_id.in_([r.id for r in runs] or [0]))
                    .where(TaskLog.id > last_log_id)
                    .order_by(TaskLog.id)
                    .limit(200)
                ).scalars()
            )
            for row in rows:
                last_log_id = max(last_log_id, row.id)
                yield _sse_format(
                    {
                        "type": "log",
                        "task_id": task_id,
                        "run_id": row.run_id,
                        "seq": row.seq,
                        "level": row.level,
                        "stream": row.stream,
                        "message": redact_text(row.message),
                        "ts": row.ts.isoformat(),
                    },
                    event="log",
                    event_id=str(row.id),
                )

            status_blob = {
                "task": task.status,
                "runs": {str(r.id): r.status for r in runs},
            }
            encoded = json.dumps(status_blob, sort_keys=True)
            if encoded != last_status:
                last_status = encoded
                yield _sse_format(
                    {"type": "state", "task_id": task_id, **status_blob},
                    event="state",
                )

            if is_task_terminal(task.status) or (
                bool(runs) and all(is_run_terminal(r.status) for r in runs)
            ):
                # The task status can lag a beat behind its runs; report what
                # is actually known rather than waiting on a recompute that
                # may already have happened in another process.
                yield _sse_format(
                    {"type": "done", "task_id": task_id, "status": task.status},
                    event="done",
                )
                break

            await asyncio.sleep(1.0)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )
