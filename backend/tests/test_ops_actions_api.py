"""Ops operate/logs API + worker: permissions, refusals, verified results.

Same SQLite harness rationale as ``test_ops_management_api``: HTTP and
permission logic plus the worker's plain-SQL result/audit inserts, no
MySQL-specific behaviour asserted. The invariants pinned here:

* viewer gets 403 on operate, logs *and* result reads — and each refusal
  lands in the audit trail as ``denied``;
* the frontend names a target only by opaque ``ops_task_id``; a forged
  id, a smuggled ``unit`` field, a critical service, a cron entry and
  Supervisor 关闭 are all refused before anything queues;
* the generic ``POST /tasks`` cannot enqueue ``ops.action``/``ops.logs``;
* a remote failure ends as a failed result (假成功 regression), and log
  text never enters task steps/logs where ``task.read`` would leak it.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from shared.crypto import encrypt_secret
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.audit.models import AuditLog
from backend.app.auth.permissions import DEFAULT_ROLES, PERMISSION_CATALOG
from backend.app.auth.service import (
    AuthService,
    attach_role_permissions,
    bootstrap_permissions,
    bootstrap_roles,
)
from backend.app.core.security import create_access_token, hash_password
from backend.app.credentials.models import Credential
from backend.app.db import models as _models  # noqa: F401  — register every table
from backend.app.db import session as db_session
from backend.app.db.base import Base
from backend.app.inventory.models import Server
from backend.app.opsmgmt.models import OpsActionResult, OpsTaskSnapshot

pytestmark = pytest.mark.filterwarnings("ignore:The default datetime adapter.*:DeprecationWarning")

_PASSWORD_HASH = hash_password("ops-test-password-1234")
LOG_SECRET_LINE = "2026-12-31T10:00:00+08:00 host nginx[1234]: upstream token=should-not-leak"

SNAPSHOT_ITEMS: list[dict[str, Any]] = [
    {
        "source": "systemd",
        "raw_name": "nginx.service",
        "default_name": "nginx",
        "status": "running",
        "pid": 1234,
        "uptime_seconds": 7200,
        "next_run_at": None,
        "detail": {"description": "web server", "unit_file_state": "enabled"},
    },
    {
        "source": "systemd",
        "raw_name": "ssh.service",
        "default_name": "ssh",
        "status": "running",
        "pid": 900,
        "uptime_seconds": 9999,
        "next_run_at": None,
        "detail": {"description": "OpenSSH", "unit_file_state": "enabled"},
    },
    {
        "source": "supervisor",
        "raw_name": "webapp",
        "default_name": "webapp",
        "status": "running",
        "pid": 2222,
        "uptime_seconds": 3600,
        "next_run_at": None,
        "detail": {"state_raw": "RUNNING"},
    },
    {
        "source": "cron",
        "raw_name": "[user] */5 * * * * sync.py#0123456789ab",
        "default_name": "sync.py",
        "status": "scheduled",
        "pid": None,
        "uptime_seconds": None,
        "next_run_at": None,
        "detail": {"schedule": "*/5 * * * *", "origin": "user"},
    },
    {
        "source": "python",
        "raw_name": "/opt/myapp/main.py",
        "default_name": "main.py",
        "status": "running",
        "pid": 4321,
        "uptime_seconds": 1800,
        "next_run_at": None,
        "detail": {"script": "/opt/myapp/main.py"},
    },
]


@pytest.fixture()
def ops_db(settings: Any) -> Iterator[Session]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "before_cursor_execute", retval=True)
    def _bigint_as_integer(
        conn: Any, cursor: Any, statement: str, parameters: Any, context: Any, executemany: Any
    ) -> tuple[str, Any]:
        if statement.lstrip().upper().startswith("CREATE TABLE"):
            statement = statement.replace("BIGINT", "INTEGER")
        return statement, parameters

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    db_session._engine = engine
    db_session._session_factory = factory
    session = factory()
    try:
        bootstrap_permissions(session, PERMISSION_CATALOG)
        bootstrap_roles(session, {n: str(s["description"]) for n, s in DEFAULT_ROLES.items()})
        for name, spec in DEFAULT_ROLES.items():
            attach_role_permissions(session, name, spec["permissions"])
        from backend.app.auth.models import User

        auth = AuthService(session)
        for username, role in (
            ("admin", "admin"),
            ("operator", "operator"),
            ("viewer", "viewer"),
        ):
            user = User(
                username=username,
                display_name=username,
                email="",
                password_hash=_PASSWORD_HASH,
                status="active",
                failed_login_count=0,
            )
            session.add(user)
            session.flush()
            auth.grant_role(user, role)
        session.commit()
        yield session
    finally:
        session.close()
        db_session.dispose_engine()
        engine.dispose()


@pytest.fixture()
def ops_client(ops_db: Session) -> Iterator[TestClient]:
    from backend.app.main import create_app

    with TestClient(create_app(), base_url="http://testserver") as client:
        yield client


def _headers(db: Session, username: str) -> dict[str, str]:
    from backend.app.auth.models import User

    user = db.scalar(select(User).where(User.username == username))
    assert user is not None
    return {"Authorization": f"Bearer {create_access_token(user.id, user.username)}"}


def _seed(db: Session) -> Server:
    cred = Credential(
        name="ops-key",
        kind="ssh_key",
        status="active",
        secret_ref="cred:ops",
        payload_encrypted=encrypt_secret("-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n"),
    )
    db.add(cred)
    db.flush()
    server = Server(
        name="ops-host",
        hostname="10.0.0.44",
        port=22,
        ssh_user="opstest",
        credential_id=cred.id,
        status="active",
        host_key_state="verified",
        host_key_fingerprint="SHA256:" + "B" * 43,
    )
    db.add(server)
    db.flush()
    db.add(
        OpsTaskSnapshot(
            server_id=server.id,
            collected_at=dt.datetime(2026, 12, 31, 4, 0, tzinfo=dt.UTC),
            status="ok",
            payload_json={"items": SNAPSHOT_ITEMS, "errors": {}},
            error_detail="",
        )
    )
    db.commit()
    return server


def _ops_task_id(client: TestClient, db: Session, server_id: int, raw_name: str) -> str:
    resp = client.get(
        f"/api/v1/ops/tasks?server_id={server_id}", headers=_headers(db, "operator")
    )
    assert resp.status_code == 200, resp.text
    for item in resp.json()["items"]:
        if item["raw_name"] == raw_name:
            return str(item["ops_task_id"])
    raise AssertionError(f"{raw_name} not in list")


def _audit_rows(db: Session, action: str) -> list[AuditLog]:
    db.expire_all()
    return list(
        db.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))
    )


# --------------------------------------------------------------------------
# Catalogue / roles / list capabilities
# --------------------------------------------------------------------------
def test_ops_operate_logs_permissions() -> None:
    for code in ("ops.operate", "ops.logs"):
        assert code in PERMISSION_CATALOG
        assert code in DEFAULT_ROLES["operator"]["permissions"]
        assert code in DEFAULT_ROLES["admin"]["permissions"]
        assert code not in DEFAULT_ROLES["viewer"]["permissions"]


def test_list_carries_opaque_id_and_capabilities(
    ops_client: TestClient, ops_db: Session
) -> None:
    server = _seed(ops_db)
    resp = ops_client.get(
        f"/api/v1/ops/tasks?server_id={server.id}", headers=_headers(ops_db, "viewer")
    )
    assert resp.status_code == 200, resp.text
    by_name = {item["raw_name"]: item for item in resp.json()["items"]}
    nginx = by_name["nginx.service"]
    assert nginx["ops_task_id"] and "nginx" not in nginx["ops_task_id"]
    assert nginx["operate_actions"] == ["restart", "stop", "disable", "enable"]
    assert nginx["logs_available"] is True
    ssh = by_name["ssh.service"]
    assert ssh["operate_actions"] == []
    assert "关键服务保护名单" in ssh["operate_blocked_reason"]
    assert by_name["webapp"]["operate_actions"] == ["restart", "stop"]
    cron = by_name["[user] */5 * * * * sync.py#0123456789ab"]
    assert cron["operate_actions"] == [] and cron["logs_available"] is False
    python = by_name["/opt/myapp/main.py"]
    assert python["operate_actions"] == [] and python["logs_available"] is False


# --------------------------------------------------------------------------
# Permission matrix + denied audit
# --------------------------------------------------------------------------
def test_viewer_cannot_operate_or_read_logs_and_denials_are_audited(
    ops_client: TestClient, ops_db: Session
) -> None:
    server = _seed(ops_db)
    task_id = _ops_task_id(ops_client, ops_db, server.id, "nginx.service")

    resp = ops_client.post(
        "/api/v1/ops/actions",
        headers=_headers(ops_db, "viewer"),
        json={
            "server_id": server.id,
            "ops_task_id": task_id,
            "action": "restart",
            "confirm": True,
        },
    )
    assert resp.status_code == 403, resp.text
    resp = ops_client.post(
        "/api/v1/ops/logs",
        headers=_headers(ops_db, "viewer"),
        json={"server_id": server.id, "ops_task_id": task_id, "lines": 100},
    )
    assert resp.status_code == 403, resp.text

    operate_audits = _audit_rows(ops_db, "ops.operate")
    logs_audits = _audit_rows(ops_db, "ops.logs")
    assert [row.result for row in operate_audits] == ["denied"]
    assert operate_audits[0].actor_name == "viewer"
    assert [row.result for row in logs_audits] == ["denied"]


def test_operator_enqueue_resolves_target_from_snapshot(
    ops_client: TestClient, ops_db: Session
) -> None:
    from shared.task_protocol import Task

    server = _seed(ops_db)
    task_id = _ops_task_id(ops_client, ops_db, server.id, "nginx.service")
    resp = ops_client.post(
        "/api/v1/ops/actions",
        headers=_headers(ops_db, "operator"),
        json={
            "server_id": server.id,
            "ops_task_id": task_id,
            "action": "restart",
            "confirm": True,
        },
    )
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["kind"] == "ops.action"
    assert body["status"] == "queued"  # queued is not done, and says so
    assert body["raw_name"] == "nginx.service"

    task = ops_db.get(Task, body["task_id"])
    assert task is not None and task.kind == "ops.action"
    assert task.params_json["effective_name"] == "nginx.service"
    assert task.params_json["actor_name"] == "operator"

    # Result before the worker runs: queued, no invented outcome.
    resp = ops_client.get(
        f"/api/v1/ops/results/{body['task_id']}", headers=_headers(ops_db, "operator")
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "queued"
    # Viewer cannot read the result even though task.read shows the task.
    resp = ops_client.get(
        f"/api/v1/ops/results/{body['task_id']}", headers=_headers(ops_db, "viewer")
    )
    assert resp.status_code == 403, resp.text


@pytest.mark.parametrize(
    "raw_name,action,status_code,needle",
    [
        ("ssh.service", "stop", 403, "关键服务保护名单"),
        ("ssh.service", "restart", 403, "关键服务保护名单"),
        ("webapp", "disable", 422, "autostart"),
        ("webapp", "enable", 422, "autostart"),
        ("[user] */5 * * * * sync.py#0123456789ab", "restart", 422, "Cron"),
        ("/opt/myapp/main.py", "stop", 422, "systemd"),
    ],
)
def test_refused_operations_queue_nothing_and_are_audited(
    ops_client: TestClient,
    ops_db: Session,
    raw_name: str,
    action: str,
    status_code: int,
    needle: str,
) -> None:
    from shared.task_protocol import Task

    server = _seed(ops_db)
    task_id = _ops_task_id(ops_client, ops_db, server.id, raw_name)
    resp = ops_client.post(
        "/api/v1/ops/actions",
        headers=_headers(ops_db, "operator"),
        json={
            "server_id": server.id,
            "ops_task_id": task_id,
            "action": action,
            "confirm": True,
        },
    )
    assert resp.status_code == status_code, resp.text
    assert needle in resp.json()["message"]
    assert ops_db.scalar(select(Task).where(Task.kind == "ops.action")) is None
    audits = _audit_rows(ops_db, "ops.operate")
    assert audits and audits[-1].result == "denied"
    assert audits[-1].actor_name == "operator"


def test_forged_id_smuggled_unit_and_missing_confirm_refused(
    ops_client: TestClient, ops_db: Session
) -> None:
    server = _seed(ops_db)
    headers = _headers(ops_db, "operator")
    resp = ops_client.post(
        "/api/v1/ops/actions",
        headers=headers,
        json={
            "server_id": server.id,
            "ops_task_id": "0" * 32,
            "action": "restart",
            "confirm": True,
        },
    )
    assert resp.status_code == 404, resp.text

    task_id = _ops_task_id(ops_client, ops_db, server.id, "nginx.service")
    # A unit name on the wire is refused outright, not ignored.
    resp = ops_client.post(
        "/api/v1/ops/actions",
        headers=headers,
        json={
            "server_id": server.id,
            "ops_task_id": task_id,
            "action": "restart",
            "confirm": True,
            "unit": "ssh.service",
        },
    )
    assert resp.status_code == 422, resp.text
    # No second confirmation, no operation.
    resp = ops_client.post(
        "/api/v1/ops/actions",
        headers=headers,
        json={"server_id": server.id, "ops_task_id": task_id, "action": "restart"},
    )
    assert resp.status_code == 422, resp.text
    resp = ops_client.post(
        "/api/v1/ops/actions",
        headers=headers,
        json={
            "server_id": server.id,
            "ops_task_id": task_id,
            "action": "restart",
            "confirm": False,
        },
    )
    assert resp.status_code == 422, resp.text


def test_generic_task_endpoint_cannot_enqueue_ops_jobs(
    ops_client: TestClient, ops_db: Session
) -> None:
    server = _seed(ops_db)
    for kind in ("ops.action", "ops.logs"):
        resp = ops_client.post(
            "/api/v1/tasks",
            headers=_headers(ops_db, "operator"),
            json={
                "kind": kind,
                "title": "x",
                "params": {"effective_name": "ssh.service", "action": "stop"},
                "targets": [{"server_id": server.id}],
            },
        )
        assert resp.status_code == 422, (kind, resp.text)


def test_logs_request_bounds(ops_client: TestClient, ops_db: Session) -> None:
    server = _seed(ops_db)
    task_id = _ops_task_id(ops_client, ops_db, server.id, "nginx.service")
    headers = _headers(ops_db, "operator")
    for payload in (
        {"server_id": server.id, "ops_task_id": task_id, "lines": 100000},
        {"server_id": server.id, "ops_task_id": task_id, "offset": 999999},
        {"server_id": server.id, "ops_task_id": task_id, "stream": "all"},
    ):
        resp = ops_client.post("/api/v1/ops/logs", headers=headers, json=payload)
        assert resp.status_code == 422, resp.text
    resp = ops_client.post(
        "/api/v1/ops/logs",
        headers=headers,
        json={"server_id": server.id, "ops_task_id": task_id, "lines": 100, "offset": 100},
    )
    assert resp.status_code == 202, resp.text
    assert resp.json()["kind"] == "ops.logs"


# --------------------------------------------------------------------------
# Worker execution (fake transport, real output shapes)
# --------------------------------------------------------------------------
class _OpsPort:
    """Canned systemctl/journalctl/supervisorctl output keyed by argv."""

    def __init__(self, *, fail_restart: bool = False) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.fail_restart = fail_restart

    def run(self, ctx: Any, argv: Any, *, stdin: Any = None) -> Any:
        from shared.executor.port import ExecResult

        argv_tuple = tuple(str(a) for a in argv)
        self.calls.append(argv_tuple)
        if argv_tuple[:2] == ("systemctl", "show"):
            unit = argv_tuple[-1]
            return ExecResult(
                0,
                f"Id={unit}\nLoadState=loaded\nActiveState=active\n"
                "SubState=running\nUnitFileState=enabled\n",
                "",
                argv_tuple,
            )
        if argv_tuple[0] == "journalctl":
            return ExecResult(0, LOG_SECRET_LINE + "\nsecond line\n", "", argv_tuple)
        if argv_tuple[:3] == ("sudo", "-n", "/usr/bin/systemctl"):
            if self.fail_restart:
                return ExecResult(
                    1,
                    "",
                    "Job for nginx.service failed because the control process exited.",
                    argv_tuple,
                )
            return ExecResult(0, "", "", argv_tuple)
        return ExecResult(0, "", "", argv_tuple)


def _run_ops_job(db: Session, server_id: int, kind: str, params: dict[str, Any], port: Any) -> Any:
    from shared.config import Settings
    from shared.task_protocol import Task, TaskRun
    from shared.task_protocol.claim import ClaimedRun
    from worker.runner import Runner

    task = Task(
        kind=kind,
        title="运维管理操作",
        status="QUEUED",
        params_json=params,
        target_snapshot_json={"server_ids": [server_id]},
        requested_by_name="operator",
    )
    db.add(task)
    db.flush()
    run = TaskRun(
        task_id=task.id,
        server_id=server_id,
        server_snapshot_json={"server_id": server_id},
        status="PRECHECK",
        attempt=1,
        lease_owner="test-worker",
    )
    db.add(run)
    db.commit()

    runner = Runner(db, Settings(), worker_id="test-worker", port_factory=lambda: port)
    claimed = ClaimedRun(
        run_id=run.id,
        task_id=task.id,
        server_id=server_id,
        attempt=1,
        kind=kind,
        params=params,
        server_snapshot={"server_id": server_id},
        lease_expires_at=None,
    )
    outcome = runner.execute(claimed)
    return task.id, outcome


def _action_params(server_id: int, **overrides: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
        "server_id": server_id,
        "source": "systemd",
        "raw_name": "nginx.service",
        "effective_source": "systemd",
        "effective_name": "nginx.service",
        "action": "restart",
        "actor_id": 2,
        "actor_name": "operator",
    }
    params.update(overrides)
    return params


def test_worker_action_success_stores_result_and_audit(
    ops_client: TestClient, ops_db: Session
) -> None:
    server = _seed(ops_db)
    port = _OpsPort()
    task_id, outcome = _run_ops_job(
        ops_db, server.id, "ops.action", _action_params(server.id), port
    )
    assert outcome.status == "SUCCESS", outcome.detail
    assert ("sudo", "-n", "/usr/bin/systemctl", "restart", "--", "nginx.service") in port.calls

    result = ops_db.scalar(select(OpsActionResult).where(OpsActionResult.task_id == task_id))
    assert result is not None
    assert result.status == "success"
    assert result.actor_name == "operator"
    audits = [row for row in _audit_rows(ops_db, "ops.operate") if row.task_id == task_id]
    assert audits and audits[-1].result == "success"

    resp = ops_client.get(
        f"/api/v1/ops/results/{task_id}", headers=_headers(ops_db, "operator")
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "success"


def test_worker_remote_failure_is_failed_result_not_success(
    ops_client: TestClient, ops_db: Session
) -> None:
    """假成功 regression at the worker seam."""
    server = _seed(ops_db)
    task_id, outcome = _run_ops_job(
        ops_db,
        server.id,
        "ops.action",
        _action_params(server.id),
        _OpsPort(fail_restart=True),
    )
    assert outcome.status == "FAILED"
    result = ops_db.scalar(select(OpsActionResult).where(OpsActionResult.task_id == task_id))
    assert result is not None
    assert result.status == "failure"
    assert "Job for nginx.service failed" in result.detail
    audits = [row for row in _audit_rows(ops_db, "ops.operate") if row.task_id == task_id]
    assert audits and audits[-1].result == "failure"

    resp = ops_client.get(
        f"/api/v1/ops/results/{task_id}", headers=_headers(ops_db, "operator")
    )
    assert resp.json()["status"] == "failure"
    assert "Job for nginx.service failed" in resp.json()["detail"]


def test_worker_rechecks_critical_list_even_if_params_claim_otherwise(
    ops_db: Session,
) -> None:
    server = _seed(ops_db)
    port = _OpsPort()
    task_id, outcome = _run_ops_job(
        ops_db,
        server.id,
        "ops.action",
        _action_params(
            server.id,
            raw_name="ssh.service",
            effective_name="ssh.service",
            action="stop",
        ),
        port,
    )
    assert outcome.status == "FAILED"
    assert port.calls == []  # refused before any command
    result = ops_db.scalar(select(OpsActionResult).where(OpsActionResult.task_id == task_id))
    assert result is not None and result.status == "denied"
    audits = [row for row in _audit_rows(ops_db, "ops.operate") if row.task_id == task_id]
    assert audits and audits[-1].result == "denied"


def test_worker_logs_gated_and_never_in_task_steps(
    ops_client: TestClient, ops_db: Session
) -> None:
    from shared.task_protocol import TaskLog, TaskStep

    server = _seed(ops_db)
    params = _action_params(server.id, action="logs", lines=200, offset=0, stream="stdout")
    task_id, outcome = _run_ops_job(ops_db, server.id, "ops.logs", params, _OpsPort())
    assert outcome.status == "SUCCESS", outcome.detail

    # Operator reads the log through the gated result endpoint...
    resp = ops_client.get(
        f"/api/v1/ops/results/{task_id}", headers=_headers(ops_db, "operator")
    )
    assert resp.status_code == 200, resp.text
    assert "second line" in resp.json()["output"]
    # ...viewer does not, even with task.read.
    resp = ops_client.get(
        f"/api/v1/ops/results/{task_id}", headers=_headers(ops_db, "viewer")
    )
    assert resp.status_code == 403, resp.text

    # Log text is absent from everything task.read can reach.
    step = ops_db.scalar(select(TaskStep))
    assert step is not None
    assert "should-not-leak" not in str(step.result_json)
    assert "should-not-leak" not in str(step.params_json)
    for log_row in ops_db.scalars(select(TaskLog)):
        assert "should-not-leak" not in log_row.message
