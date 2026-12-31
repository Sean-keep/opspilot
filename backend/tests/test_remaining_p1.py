"""Remaining-P1 regressions (SQLite harness, like test_ops_actions_api).

Covers: config_ref ownership/grants, mislabelled-bundle reclassify,
ops result upsert + >64KB output, snapshot staleness (API + worker),
and the template import -> validate -> mark-tested -> publish chain.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from shared.config import Settings
from shared.crypto import encrypt_secret
from shared.dbtypes import utcnow
from shared.task_protocol import Task, TaskRun
from shared.task_protocol.claim import ClaimedRun
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.auth.models import User
from backend.app.auth.permissions import DEFAULT_ROLES, PERMISSION_CATALOG
from backend.app.auth.service import (
    AuthService,
    attach_role_permissions,
    bootstrap_permissions,
    bootstrap_roles,
)
from backend.app.core.errors import ValidationError
from backend.app.core.security import create_access_token, hash_password
from backend.app.credentials.models import Credential
from backend.app.credentials.service import CredentialService
from backend.app.db import models as _models  # noqa: F401
from backend.app.db import session as db_session
from backend.app.db.base import Base
from backend.app.inventory.models import Server
from backend.app.opsmgmt.models import OpsActionResult, OpsTaskSnapshot

pytestmark = pytest.mark.filterwarnings("ignore:The default datetime adapter.*:DeprecationWarning")

_HASH = hash_password("remaining-p1-password-1")
REPO = Path(__file__).resolve().parents[2]


@pytest.fixture()
def p1_db(settings: Any) -> Iterator[Session]:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False},
        poolclass=StaticPool, future=True,
    )

    @event.listens_for(engine, "before_cursor_execute", retval=True)
    def _bigint(conn: Any, cursor: Any, statement: str, parameters: Any,
                context: Any, executemany: Any) -> tuple[str, Any]:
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
        auth = AuthService(session)
        for username, role in (("admin", "admin"), ("operator", "operator"),
                               ("operator2", "operator")):
            user = User(username=username, display_name=username, email="",
                        password_hash=_HASH, status="active", failed_login_count=0)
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
def p1_client(p1_db: Session) -> Iterator[TestClient]:
    from backend.app.main import create_app

    with TestClient(create_app(), base_url="http://testserver") as client:
        yield client


def _user(db: Session, username: str) -> User:
    user = db.scalar(select(User).where(User.username == username))
    assert user is not None
    return user


def _headers(db: Session, username: str) -> dict[str, str]:
    user = _user(db, username)
    return {"Authorization": f"Bearer {create_access_token(user.id, user.username)}"}


def _perms(db: Session, username: str) -> frozenset[str]:
    return AuthService(db).permissions_for(_user(db, username))


# ---------------------------------------------------------------------------
# 1. config_ref ownership + grants + reclassify
# ---------------------------------------------------------------------------
def test_config_ref_requires_ownership_or_grant(p1_client: TestClient, p1_db: Session) -> None:
    resp = p1_client.post(
        "/api/v1/credentials", headers=_headers(p1_db, "admin"),
        json={"name": "prod-bundle", "kind": "env_file", "secret": '{"DB_PASS": "x"}'},
    )
    assert resp.status_code == 201, resp.text
    bundle = resp.json()
    assert bundle["owner_user_id"] == _user(p1_db, "admin").id
    ref = bundle["secret_ref"]
    svc = CredentialService(p1_db)
    operator = _user(p1_db, "operator")
    # Enumerating cred:<id> no longer borrows someone else's bundle.
    with pytest.raises(ValidationError):
        svc.require_config_ref(ref, actor_id=operator.id,
                               actor_permissions=_perms(p1_db, "operator"))
    # Owner and privileged admin pass.
    assert svc.require_config_ref(ref, actor_id=_user(p1_db, "admin").id) is not None
    # Grant -> operator may borrow; revoke -> may not.
    grant = p1_client.post(
        f"/api/v1/credentials/{bundle['id']}/config-ref-grants",
        headers=_headers(p1_db, "admin"), json={"user_id": operator.id},
    )
    assert grant.status_code == 200, grant.text
    assert svc.require_config_ref(ref, actor_id=operator.id,
                                  actor_permissions=_perms(p1_db, "operator")) is not None
    # A second operator was not granted.
    with pytest.raises(ValidationError):
        svc.require_config_ref(ref, actor_id=_user(p1_db, "operator2").id,
                               actor_permissions=_perms(p1_db, "operator2"))
    revoke = p1_client.post(
        f"/api/v1/credentials/{bundle['id']}/config-ref-grants/revoke",
        headers=_headers(p1_db, "admin"), json={"user_id": operator.id},
    )
    assert revoke.status_code == 200, revoke.text
    with pytest.raises(ValidationError):
        svc.require_config_ref(ref, actor_id=operator.id,
                               actor_permissions=_perms(p1_db, "operator"))
    # Non-owner operator cannot rotate the bundle either.
    rot = p1_client.post(
        f"/api/v1/credentials/{bundle['id']}/rotate",
        headers=_headers(p1_db, "operator"), json={"secret": '{"DB_PASS": "y"}'},
    )
    assert rot.status_code == 403, rot.text


def test_reclassify_mislabelled_bundle(p1_client: TestClient, p1_db: Session) -> None:
    legacy = Credential(
        name="legacy-bundle", kind="ssh_password", status="active", secret_ref="",
        payload_encrypted=encrypt_secret('{"API_KEY": "v"}'),
    )
    bad = Credential(
        name="not-a-bundle", kind="ssh_password", status="active", secret_ref="",
        payload_encrypted=encrypt_secret("plain-password"),
    )
    p1_db.add_all([legacy, bad])
    p1_db.flush()
    legacy.secret_ref = f"cred:{legacy.id}"
    bad.secret_ref = f"cred:{bad.id}"
    p1_db.commit()

    # Operator cannot claim a legacy ownerless bundle.
    denied = p1_client.post(
        f"/api/v1/credentials/{legacy.id}/reclassify",
        headers=_headers(p1_db, "operator"), json={"kind": "env_file"},
    )
    assert denied.status_code == 403, denied.text
    # Non-JSON payload cannot become env_file.
    invalid = p1_client.post(
        f"/api/v1/credentials/{bad.id}/reclassify",
        headers=_headers(p1_db, "admin"), json={"kind": "env_file"},
    )
    assert invalid.status_code == 422, invalid.text
    # Admin reclassifies; bundle becomes usable and owned by the claimer.
    ok = p1_client.post(
        f"/api/v1/credentials/{legacy.id}/reclassify",
        headers=_headers(p1_db, "admin"), json={"kind": "env_file"},
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["kind"] == "env_file"
    assert ok.json()["owner_user_id"] == _user(p1_db, "admin").id
    p1_db.expire_all()
    svc = CredentialService(p1_db)
    assert svc.require_config_ref(
        legacy.secret_ref, actor_id=_user(p1_db, "admin").id,
        actor_permissions=_perms(p1_db, "admin"),
    ) is not None


# ---------------------------------------------------------------------------
# 2/4. ops result upsert, big output, snapshot staleness
# ---------------------------------------------------------------------------
def _seed_server(db: Session, *, collected_at: dt.datetime) -> Server:
    cred = Credential(name="k", kind="ssh_key", status="active", secret_ref="cred:k",
                      payload_encrypted=encrypt_secret("fake"))
    db.add(cred)
    db.flush()
    server = Server(name="h", hostname="10.0.0.9", port=22, ssh_user="ops",
                    credential_id=cred.id, status="active", host_key_state="verified",
                    host_key_fingerprint="SHA256:" + "C" * 43)
    db.add(server)
    db.flush()
    db.add(OpsTaskSnapshot(
        server_id=server.id, collected_at=collected_at, status="ok",
        payload_json={"items": [{
            "source": "systemd", "raw_name": "nginx.service",
            "default_name": "nginx", "status": "running", "detail": {},
        }], "errors": {}},
        error_detail="",
    ))
    db.commit()
    return server


def test_ops_result_upsert_and_big_output(p1_db: Session) -> None:
    from worker.runner import Runner

    server = _seed_server(p1_db, collected_at=utcnow())
    task = Task(kind="ops.logs", title="logs", status="QUEUED", idempotency_key=None,
                params_json={}, target_snapshot_json={}, requested_by=1,
                requested_by_name="op", queued_at=utcnow())
    p1_db.add(task)
    p1_db.flush()
    run = TaskRun(task_id=task.id, server_id=server.id, server_snapshot_json={},
                  status="EXECUTING", attempt=2, lease_owner="w")
    p1_db.add(run)
    p1_db.commit()
    runner = Runner(p1_db, Settings(), worker_id="w")
    big = "x" * (200 * 1024)  # > TEXT 64KB, < 256KB cap
    for status, output in (("failure", "old"), ("success", big)):
        runner._store_ops_result(
            run, kind="logs", source="systemd", raw_name="nginx.service",
            action="logs", status=status, detail=status, output=output,
            truncated=False, lines_returned=1, actor_name="op",
        )
    rows = list(p1_db.scalars(select(OpsActionResult).where(
        OpsActionResult.task_id == task.id)))
    assert len(rows) == 1  # retry replaced, not collided/duplicated
    assert rows[0].status == "success"
    assert len(rows[0].output) == 200 * 1024


def test_stale_snapshot_refuses_operate(p1_client: TestClient, p1_db: Session) -> None:
    server = _seed_server(p1_db, collected_at=utcnow() - dt.timedelta(days=30))
    listed = p1_client.get(f"/api/v1/ops/tasks?server_id={server.id}",
                           headers=_headers(p1_db, "operator"))
    assert listed.status_code == 200, listed.text
    assert listed.json()["snapshot_stale"] is True
    ops_task_id = listed.json()["items"][0]["ops_task_id"]
    resp = p1_client.post(
        "/api/v1/ops/actions", headers=_headers(p1_db, "operator"),
        json={"server_id": server.id, "ops_task_id": ops_task_id,
              "action": "restart", "confirm": True},
    )
    assert resp.status_code == 409, resp.text


def test_worker_denies_target_gone_from_latest_snapshot(p1_db: Session) -> None:
    from worker.runner import Runner

    server = _seed_server(p1_db, collected_at=utcnow())
    # Newer snapshot without nginx: queued params must not execute.
    p1_db.add(OpsTaskSnapshot(
        server_id=server.id, collected_at=utcnow() + dt.timedelta(seconds=5),
        status="ok", payload_json={"items": [], "errors": {}}, error_detail="",
    ))
    task = Task(kind="ops.action", title="restart", status="QUEUED",
                idempotency_key=None, params_json={}, target_snapshot_json={},
                requested_by=1, requested_by_name="op", queued_at=utcnow())
    p1_db.add(task)
    p1_db.flush()
    run = TaskRun(task_id=task.id, server_id=server.id, server_snapshot_json={},
                  status="PRECHECK", attempt=1, lease_owner="w")
    p1_db.add(run)
    p1_db.commit()
    calls: list[Any] = []

    class Port:
        def run(self, ctx: Any, argv: Any, stdin: Any = None) -> Any:
            calls.append(argv)
            raise AssertionError("must not contact host")

    runner = Runner(p1_db, Settings(), worker_id="w", port_factory=lambda: Port())
    outcome = runner.execute(ClaimedRun(
        run_id=run.id, task_id=task.id, server_id=server.id, attempt=1,
        kind="ops.action",
        params={"server_id": server.id, "source": "systemd",
                "raw_name": "nginx.service", "effective_source": "systemd",
                "effective_name": "nginx.service", "action": "restart",
                "actor_id": 2, "actor_name": "operator"},
        server_snapshot={}, lease_expires_at=None,
    ))
    assert outcome.status == "FAILED"
    assert calls == []
    result = p1_db.scalar(select(OpsActionResult).where(
        OpsActionResult.task_id == task.id))
    assert result is not None and result.status == "denied"
    assert "no longer in the latest" in result.detail


# ---------------------------------------------------------------------------
# 6. template chain
# ---------------------------------------------------------------------------
def test_template_chain_import_validate_test_publish(
    p1_client: TestClient, p1_db: Session
) -> None:
    from backend.app.catalog.service import CatalogService

    summary = CatalogService(p1_db).import_all(REPO / "templates")
    p1_db.commit()
    assert isinstance(summary["imported"], int) and summary["imported"] >= 6, summary
    assert summary["errors"] == [], summary
    listed = p1_client.get("/api/v1/templates", headers=_headers(p1_db, "admin"))
    assert listed.status_code == 200, listed.text
    template = listed.json()[0]
    version = template["versions"][0]["version"]
    base = f"/api/v1/templates/{template['id']}/versions/{version}"
    headers = _headers(p1_db, "admin")
    # Publish straight from DRAFT still refuses.
    assert p1_client.post(f"{base}/publish", headers=headers).status_code == 409
    validated = p1_client.post(f"{base}/validate", headers=headers)
    assert validated.status_code == 200, validated.text
    assert validated.json()["status"] == "VALIDATED"
    tested = p1_client.post(f"{base}/mark-tested", headers=headers)
    assert tested.status_code == 200, tested.text
    assert tested.json()["status"] == "TESTED"
    published = p1_client.post(f"{base}/publish", headers=headers)
    assert published.status_code == 200, published.text
    assert published.json()["status"] == "PUBLISHED"
