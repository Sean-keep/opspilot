"""Ops-management (运维管理) API: permissions, rename, command masking.

These tests run the real FastAPI app against an in-memory SQLite database
so the HTTP/permission logic is exercised even where no MySQL is
available. That is a deliberate, scoped exception to the conftest rule
("SQLite is not a substitute"): nothing here asserts MySQL-specific
behaviour — schema conventions and migration repeatability stay with
``test_migrations.py`` on real MySQL, and the worker's raw-SQL snapshot
insert is plain standard SQL. What is pinned here is who may do what,
what a viewer may not see, and that rename/restore round-trips.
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

from backend.app.auth.permissions import DEFAULT_ROLES, PERMISSION_CATALOG
from backend.app.auth.schemas import UserCreate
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
from backend.app.opsmgmt.models import OpsTaskName, OpsTaskSnapshot

# The worker's raw-SQL snapshot insert binds naive datetimes, which the
# sqlite3 driver deprecates; PyMySQL (production) does not. Scoped to this
# module's SQLite harness only.
pytestmark = pytest.mark.filterwarnings("ignore:The default datetime adapter.*:DeprecationWarning")

_PASSWORD_HASH = hash_password("ops-test-password-1234")
CRON_COMMAND = "/usr/bin/python3 /opt/jobs/sync.py --api-key=should-not-leak-to-viewer"
SNAPSHOT_ITEMS: list[dict[str, Any]] = [
    {
        "source": "systemd",
        "raw_name": "nginx.service",
        "default_name": "nginx",
        "status": "running",
        "pid": 1234,
        "uptime_seconds": 7200,
        "next_run_at": None,
        "detail": {"description": "web server", "command": "/usr/sbin/nginx -g daemon on;"},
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
        "next_run_at": "2026-12-28T04:05:00+00:00",
        "detail": {
            "schedule": "*/5 * * * *",
            "command": CRON_COMMAND,
            "origin": "user",
            "last_run_at": None,
        },
    },
    {
        "source": "python",
        "raw_name": "/opt/myapp/main.py",
        "default_name": "main.py",
        "status": "running",
        "pid": 4321,
        "uptime_seconds": 1800,
        "next_run_at": None,
        "detail": {
            "command": "/usr/bin/python3 /opt/myapp/main.py",
            "script": "/opt/myapp/main.py",
        },
    },
]


@pytest.fixture()
def ops_db(settings: Any) -> Iterator[Session]:
    """In-memory DB wired into the app's session factory, seeded per test."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    # BIGINT UNSIGNED primary keys autoincrement on MySQL but not on
    # SQLite (only INTEGER PRIMARY KEY aliases the rowid). Rewrite the
    # DDL type for this harness only; production DDL is untouched.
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
        # Tokens are minted directly (login is covered elsewhere), so the
        # password hash is a shared precomputed value — argon2 per user
        # per test would dominate this module's runtime.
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


def _seed_server(db: Session, *, checkable: bool = True) -> Server:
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
        host_key_state="verified" if checkable else "unverified",
        host_key_fingerprint="SHA256:" + "B" * 43 if checkable else "",
    )
    db.add(server)
    db.commit()
    return server


def _seed_snapshot(
    db: Session,
    server_id: int,
    *,
    status: str = "ok",
    collected_at: dt.datetime | None = None,
    error_detail: str = "",
) -> OpsTaskSnapshot:
    row = OpsTaskSnapshot(
        server_id=server_id,
        collected_at=collected_at or dt.datetime(2026, 12, 28, 4, 0, tzinfo=dt.UTC),
        status=status,
        payload_json=(
            {"items": SNAPSHOT_ITEMS, "errors": {"supervisor": "未检测到 Supervisor"}}
            if status != "failed"
            else None
        ),
        error_detail=error_detail,
    )
    db.add(row)
    db.commit()
    return row


# --------------------------------------------------------------------------
# Permission catalogue / default roles
# --------------------------------------------------------------------------
def test_ops_permissions_in_catalogue_and_roles() -> None:
    for code in ("ops.read", "ops.refresh", "ops.rename", "ops.operate", "ops.logs"):
        assert code in PERMISSION_CATALOG
    assert "ops.read" in DEFAULT_ROLES["viewer"]["permissions"]
    assert "ops.refresh" not in DEFAULT_ROLES["viewer"]["permissions"]
    assert "ops.rename" not in DEFAULT_ROLES["viewer"]["permissions"]
    # Operate/logs are never viewer's: host state and log output.
    assert "ops.operate" not in DEFAULT_ROLES["viewer"]["permissions"]
    assert "ops.logs" not in DEFAULT_ROLES["viewer"]["permissions"]
    for code in ("ops.read", "ops.refresh", "ops.rename", "ops.operate", "ops.logs"):
        assert code in DEFAULT_ROLES["operator"]["permissions"]
        assert code in DEFAULT_ROLES["admin"]["permissions"]


# --------------------------------------------------------------------------
# Listing + masking
# --------------------------------------------------------------------------
def test_viewer_sees_tasks_but_not_command_lines(ops_client: TestClient, ops_db: Session) -> None:
    server = _seed_server(ops_db)
    _seed_snapshot(ops_db, server.id, status="partial")

    resp = ops_client.get(
        f"/api/v1/ops/tasks?server_id={server.id}", headers=_headers(ops_db, "viewer")
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["snapshot_status"] == "partial"
    assert body["source_errors"] == {"supervisor": "未检测到 Supervisor"}
    assert body["counts"]["total"] == 4
    assert body["counts"]["by_source"] == {
        "systemd": 1,
        "supervisor": 1,
        "cron": 1,
        "python": 1,
    }
    cron = next(i for i in body["items"] if i["source"] == "cron")
    assert cron["name"] == "sync.py"
    assert cron["detail"]["schedule"] == "*/5 * * * *"
    assert cron["detail"]["command"] == ""
    assert cron["detail"]["command_masked"] is True
    assert "should-not-leak-to-viewer" not in resp.text
    systemd = next(i for i in body["items"] if i["source"] == "systemd")
    assert systemd["detail"]["command"] == ""


def test_operator_sees_command_lines(ops_client: TestClient, ops_db: Session) -> None:
    server = _seed_server(ops_db)
    _seed_snapshot(ops_db, server.id)

    resp = ops_client.get(
        f"/api/v1/ops/tasks?server_id={server.id}", headers=_headers(ops_db, "operator")
    )
    assert resp.status_code == 200, resp.text
    cron = next(i for i in resp.json()["items"] if i["source"] == "cron")
    assert cron["detail"]["command"] == CRON_COMMAND
    assert "command_masked" not in cron["detail"]


def test_list_filters_and_counts_stay_global(ops_client: TestClient, ops_db: Session) -> None:
    server = _seed_server(ops_db)
    _seed_snapshot(ops_db, server.id)
    headers = _headers(ops_db, "operator")

    resp = ops_client.get(f"/api/v1/ops/tasks?server_id={server.id}&source=cron", headers=headers)
    assert [i["source"] for i in resp.json()["items"]] == ["cron"]
    assert resp.json()["counts"]["total"] == 4  # counts ignore filters

    resp = ops_client.get(
        f"/api/v1/ops/tasks?server_id={server.id}&status=scheduled", headers=headers
    )
    assert [i["default_name"] for i in resp.json()["items"]] == ["sync.py"]

    resp = ops_client.get(f"/api/v1/ops/tasks?server_id={server.id}&q=NGINX", headers=headers)
    assert [i["raw_name"] for i in resp.json()["items"]] == ["nginx.service"]


def test_never_collected_and_failed_attempt_keeps_stale_list(
    ops_client: TestClient, ops_db: Session
) -> None:
    server = _seed_server(ops_db)
    headers = _headers(ops_db, "viewer")

    resp = ops_client.get(f"/api/v1/ops/tasks?server_id={server.id}", headers=headers)
    body = resp.json()
    assert body["collected_at"] is None
    assert body["items"] == []
    assert body["counts"]["total"] == 0

    _seed_snapshot(ops_db, server.id)
    _seed_snapshot(
        ops_db,
        server.id,
        status="failed",
        collected_at=dt.datetime(2026, 12, 28, 5, 0, tzinfo=dt.UTC),
        error_detail="connection refused",
    )
    resp = ops_client.get(f"/api/v1/ops/tasks?server_id={server.id}", headers=headers)
    body = resp.json()
    assert len(body["items"]) == 4  # stale list still served…
    assert body["last_attempt_status"] == "failed"  # …but labelled stale
    assert body["last_attempt_error"] == "connection refused"
    assert body["collected_at"].startswith("2026-12-28T04:00")


def test_list_requires_auth_and_existing_server(ops_client: TestClient, ops_db: Session) -> None:
    server = _seed_server(ops_db)
    assert ops_client.get(f"/api/v1/ops/tasks?server_id={server.id}").status_code == 401
    resp = ops_client.get("/api/v1/ops/tasks?server_id=99999", headers=_headers(ops_db, "viewer"))
    assert resp.status_code == 404


# --------------------------------------------------------------------------
# Rename
# --------------------------------------------------------------------------
def test_rename_round_trip_and_restore_default(ops_client: TestClient, ops_db: Session) -> None:
    server = _seed_server(ops_db)
    _seed_snapshot(ops_db, server.id)
    headers = _headers(ops_db, "operator")
    payload = {
        "server_id": server.id,
        "source": "cron",
        "raw_name": "[user] */5 * * * * sync.py#0123456789ab",
        "custom_name": "数据同步",
    }
    resp = ops_client.put("/api/v1/ops/tasks/name", headers=headers, json=payload)
    assert resp.status_code == 200, resp.text
    assert resp.json()["name"] == "数据同步"

    listed = ops_client.get(
        f"/api/v1/ops/tasks?server_id={server.id}&source=cron", headers=headers
    ).json()
    assert listed["items"][0]["name"] == "数据同步"
    assert listed["items"][0]["custom_name"] == "数据同步"
    assert listed["items"][0]["default_name"] == "sync.py"

    resp = ops_client.put(
        "/api/v1/ops/tasks/name", headers=headers, json={**payload, "custom_name": ""}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["name"] == "sync.py"  # default restored
    assert ops_db.scalar(select(OpsTaskName)) is None  # row deleted, no tombstone


def test_viewer_cannot_rename_or_refresh(ops_client: TestClient, ops_db: Session) -> None:
    server = _seed_server(ops_db)
    headers = _headers(ops_db, "viewer")

    resp = ops_client.put(
        "/api/v1/ops/tasks/name",
        headers=headers,
        json={
            "server_id": server.id,
            "source": "systemd",
            "raw_name": "nginx.service",
            "custom_name": "x",
        },
    )
    assert resp.status_code == 403
    assert "ops.rename" in resp.json()["message"]

    resp = ops_client.post(f"/api/v1/ops/servers/{server.id}/refresh", headers=headers)
    assert resp.status_code == 403
    assert "ops.refresh" in resp.json()["message"]


def test_rename_validation(ops_client: TestClient, ops_db: Session) -> None:
    server = _seed_server(ops_db)
    headers = _headers(ops_db, "operator")
    resp = ops_client.put(
        "/api/v1/ops/tasks/name",
        headers=headers,
        json={
            "server_id": server.id,
            "source": "docker",
            "raw_name": "x",
            "custom_name": "y",
        },
    )
    assert resp.status_code == 422
    resp = ops_client.put(
        "/api/v1/ops/tasks/name",
        headers=headers,
        json={
            "server_id": 99999,
            "source": "systemd",
            "raw_name": "nginx.service",
            "custom_name": "y",
        },
    )
    assert resp.status_code == 404


# --------------------------------------------------------------------------
# Refresh + generic task submission gate
# --------------------------------------------------------------------------
def test_operator_refresh_enqueues_discovery_task(ops_client: TestClient, ops_db: Session) -> None:
    server = _seed_server(ops_db)
    resp = ops_client.post(
        f"/api/v1/ops/servers/{server.id}/refresh", headers=_headers(ops_db, "operator")
    )
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["kind"] == "ops.discover"
    assert body["status"] == "QUEUED"


def test_refresh_refuses_unverified_host(ops_client: TestClient, ops_db: Session) -> None:
    server = _seed_server(ops_db, checkable=False)
    resp = ops_client.post(
        f"/api/v1/ops/servers/{server.id}/refresh", headers=_headers(ops_db, "operator")
    )
    assert resp.status_code in {409, 422}
    assert resp.json()["code"] != "forbidden"


def test_generic_task_endpoint_gates_ops_discover(ops_client: TestClient, ops_db: Session) -> None:
    """POST /tasks must not be a side door around ops.refresh."""
    server = _seed_server(ops_db)

    # Viewer lacks task.create entirely.
    resp = ops_client.post(
        "/api/v1/tasks",
        headers=_headers(ops_db, "viewer"),
        json={
            "kind": "ops.discover",
            "title": "x",
            "params": {},
            "targets": [{"server_id": server.id}],
        },
    )
    assert resp.status_code == 403

    # Operator may submit, but params are references, never commands.
    resp = ops_client.post(
        "/api/v1/tasks",
        headers=_headers(ops_db, "operator"),
        json={
            "kind": "ops.discover",
            "title": "x",
            "params": {"command": "systemctl restart nginx"},
            "targets": [{"server_id": server.id}],
        },
    )
    assert resp.status_code == 422, resp.text

    resp = ops_client.post(
        "/api/v1/tasks",
        headers=_headers(ops_db, "operator"),
        json={
            "kind": "ops.discover",
            "title": "采集",
            "params": {},
            "targets": [{"server_id": server.id}],
        },
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["kind"] == "ops.discover"


def test_task_create_without_ops_refresh_cannot_discover(
    ops_client: TestClient, ops_db: Session
) -> None:
    """A custom role with task.create + ops.read still cannot collect."""
    bootstrap_roles(ops_db, {"collector-wannabe": "task.create but no ops.refresh"})
    attach_role_permissions(ops_db, "collector-wannabe", ["task.create", "task.read", "ops.read"])
    auth = AuthService(ops_db)
    user = auth.create_user(
        UserCreate(username="wannabe", password="wannabe-password-1234", display_name="Wannabe")
    )
    auth.grant_role(user, "collector-wannabe")
    ops_db.commit()
    server = _seed_server(ops_db)

    resp = ops_client.post(
        "/api/v1/tasks",
        headers=_headers(ops_db, "wannabe"),
        json={
            "kind": "ops.discover",
            "title": "x",
            "params": {},
            "targets": [{"server_id": server.id}],
        },
    )
    assert resp.status_code == 403
    assert "ops.refresh" in resp.json()["message"]


# --------------------------------------------------------------------------
# Worker: ops.discover lands a snapshot (fake transport, no socket)
# --------------------------------------------------------------------------
class _DiscoveryPort:
    """Canned discovery output keyed by argv head."""

    def __init__(self, *, fail: Exception | None = None) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.fail = fail

    def run(self, ctx: Any, argv: Any, *, stdin: Any = None) -> Any:
        from shared.executor.port import ExecResult

        argv_tuple = tuple(str(a) for a in argv)
        self.calls.append(argv_tuple)
        if self.fail is not None:
            raise self.fail
        outputs = {
            "date": "1767000000:+0800\n",
            "systemctl": (
                "nginx.service loaded active running Web\n"
                if argv_tuple[1] == "list-units"
                else "Id=nginx.service\nDescription=Web\nLoadState=loaded\n"
                "ActiveState=active\nSubState=running\nMainPID=1234\n"
                "ExecMainStartTimestamp=\nUnitFileState=enabled\n"
                "ExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx ; "
                "ignore_errors=no }\n"
            ),
            "supervisorctl": "webapp RUNNING pid 2222, uptime 0:10:00\n",
            "crontab": "*/5 * * * * /usr/bin/python3 /opt/jobs/sync.py\n",
            "cat": "",
            "ps": " 4321 1800 /usr/bin/python3 /opt/myapp/main.py\n",
        }
        return ExecResult(0, outputs.get(argv_tuple[0], ""), "", argv_tuple)


def _run_discovery(db: Session, server_id: int, port: _DiscoveryPort) -> Any:
    from shared.config import Settings
    from shared.task_protocol import Task, TaskRun
    from shared.task_protocol.claim import ClaimedRun
    from worker.runner import Runner

    task = Task(
        kind="ops.discover",
        title="运维管理采集",
        status="QUEUED",
        params_json={"server_id": server_id},
        target_snapshot_json={"server_ids": [server_id]},
        requested_by_name="operator",
    )
    db.add(task)
    db.flush()
    run = TaskRun(
        task_id=task.id,
        server_id=server_id,
        server_snapshot_json={"server_id": server_id},
        # A claimed run sits in PRECHECK; WAITING is still in the queue.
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
        kind="ops.discover",
        params={"server_id": server_id},
        server_snapshot={"server_id": server_id},
        lease_expires_at=None,
    )
    return runner.execute(claimed)


def test_worker_discovery_stores_snapshot(ops_db: Session) -> None:
    from shared.task_protocol import TaskStep

    server = _seed_server(ops_db)
    port = _DiscoveryPort()
    outcome = _run_discovery(ops_db, server.id, port)
    assert outcome.status == "SUCCESS", outcome.detail

    snapshot = ops_db.scalar(select(OpsTaskSnapshot))
    assert snapshot is not None
    assert snapshot.status == "ok"
    assert snapshot.server_id == server.id
    sources = {item["source"] for item in snapshot.payload_json["items"]}
    assert sources == {"systemd", "supervisor", "cron", "python"}

    # Step result carries counts only — never command lines (task.read
    # holders, viewers included, can read step results).
    step = ops_db.scalar(select(TaskStep))
    assert step is not None
    assert step.result_json["counts"] == {
        "systemd": 1,
        "supervisor": 1,
        "cron": 1,
        "python": 1,
    }
    assert "sync.py" not in str(step.result_json)


def test_worker_discovery_failure_stores_failed_snapshot(ops_db: Session) -> None:
    from shared.executor.port import TransportError

    server = _seed_server(ops_db)
    outcome = _run_discovery(
        ops_db, server.id, _DiscoveryPort(fail=TransportError("connection refused"))
    )
    assert outcome.status == "FAILED"

    snapshot = ops_db.scalar(select(OpsTaskSnapshot))
    assert snapshot is not None
    assert snapshot.status == "failed"
    assert "connection refused" in snapshot.error_detail
    # Discovery failure must not flap the server.check columns.
    ops_db.refresh(server)
    assert server.last_check_status == "unknown"
