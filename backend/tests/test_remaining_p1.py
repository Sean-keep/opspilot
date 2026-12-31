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


def _must(row: Any) -> Any:
    assert row is not None
    return row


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


# ---------------------------------------------------------------------------
# Round 2 P1-1: config_ref ownership on deploy/rollback + grant != manage
# ---------------------------------------------------------------------------
def _seed_bundle(db: Session, *, owner: str | None, name: str = "bundle") -> Credential:
    row = Credential(
        name=name, kind="env_file", status="active", secret_ref="",
        payload_encrypted=encrypt_secret('{"DB_PASS": "x"}'),
        owner_user_id=_user(db, owner).id if owner else None,
        config_ref_user_ids=[],
    )
    db.add(row)
    db.flush()
    row.secret_ref = f"cred:{row.id}"
    db.commit()
    return row


def _seed_app_env(
    db: Session, *, config_ref: str = "", app_name: str = "billing-api",
    env_name: str = "production",
) -> Any:
    from backend.app.applications.models import AppEnvironment, Application

    app = Application(name=app_name, run_user="billing")
    db.add(app)
    db.flush()
    env = AppEnvironment(
        application_id=app.id, name=env_name, config_ref=config_ref,
        service_name="opspilot-billing",
        unit_path="/etc/systemd/system/opspilot-billing.service",
        health_url="http://127.0.0.1:8000/healthz", health_timeout_s=5,
    )
    db.add(env)
    db.commit()
    return app, env


def _seed_active_server(db: Session, name: str = "h1") -> Server:
    cred = Credential(name=f"key-{name}", kind="ssh_key", status="active",
                      secret_ref=f"cred:key-{name}",
                      payload_encrypted=encrypt_secret("fake"))
    db.add(cred)
    db.flush()
    server = Server(name=name, hostname="10.0.0.9", port=22, ssh_user="ops",
                    credential_id=cred.id, status="active",
                    host_key_state="verified",
                    host_key_fingerprint="SHA256:" + "C" * 43)
    db.add(server)
    db.commit()
    return server


def _deploy_body(server_id: int, **overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "environment": "production",
        "release_version": "1.4.2",
        "artifact_url": "https://artifacts.example.com/billing-1.4.2.tar.gz",
        "artifact_checksum": "a" * 64,
        "targets": [{"server_id": server_id}],
        "module_name": "billing.main",
        "app_port": 8000,
    }
    body.update(overrides)
    return body


def _deployment_count(db: Session) -> int:
    from backend.app.deployments.models import Deployment

    db.expire_all()
    return len(list(db.scalars(select(Deployment))))


def _mark_deployment(db: Session, deployment_id: int, status: str) -> None:
    from backend.app.deployments.models import Deployment

    row = db.get(Deployment, deployment_id)
    assert row is not None
    row.status = status
    db.commit()


def test_deploy_and_rollback_require_config_ref_ownership(
    p1_client: TestClient, p1_db: Session
) -> None:
    bundle = _seed_bundle(p1_db, owner="admin")
    app, _env = _seed_app_env(p1_db, config_ref=bundle.secret_ref)
    server = _seed_active_server(p1_db)
    op = _headers(p1_db, "operator")
    admin = _headers(p1_db, "admin")
    deploy_url = f"/api/v1/applications/{app.id}/deploy"

    # Dedicated entry: operator borrowing admin's bundle -> 422, no rows.
    resp = p1_client.post(deploy_url, headers=op, json=_deploy_body(server.id))
    assert resp.status_code == 422, resp.text
    assert _deployment_count(p1_db) == 0
    assert list(p1_db.scalars(select(Task))) == []

    # Generic entry: same refusal through POST /tasks app.deploy.
    resp = p1_client.post("/api/v1/tasks", headers=op, json={
        "kind": "app.deploy", "title": "deploy",
        "targets": [{"server_id": server.id}],
        "params": {"application_id": app.id, **{
            k: v for k, v in _deploy_body(server.id).items() if k != "targets"}},
    })
    assert resp.status_code == 422, resp.text
    assert _deployment_count(p1_db) == 0

    # Grant -> operator may deploy; revoke -> refused again.
    operator = _user(p1_db, "operator")
    grant = p1_client.post(
        f"/api/v1/credentials/{bundle.id}/config-ref-grants",
        headers=admin, json={"user_id": operator.id})
    assert grant.status_code == 200, grant.text
    resp = p1_client.post(deploy_url, headers=op, json=_deploy_body(server.id))
    assert resp.status_code == 202, resp.text
    first_id = resp.json()["id"]
    _mark_deployment(p1_db, first_id, "SUCCEEDED")
    # Give the record a previous release so rollback is meaningful.
    from backend.app.deployments.models import Deployment

    row = p1_db.get(Deployment, first_id)
    assert row is not None
    row.previous_release_id = "1.4.1"
    p1_db.commit()

    revoke = p1_client.post(
        f"/api/v1/credentials/{bundle.id}/config-ref-grants/revoke",
        headers=admin, json={"user_id": operator.id})
    assert revoke.status_code == 200, revoke.text
    resp = p1_client.post(deploy_url, headers=op,
                          json=_deploy_body(server.id, release_version="1.4.3"))
    assert resp.status_code == 422, resp.text

    # Rollback dedicated + generic entries refuse without the grant.
    rollback_body = {"targets": [{"server_id": server.id}], "confirm": True}
    resp = p1_client.post(f"/api/v1/deployments/{first_id}/rollback",
                          headers=op, json=rollback_body)
    assert resp.status_code == 422, resp.text
    resp = p1_client.post("/api/v1/tasks", headers=op, json={
        "kind": "app.rollback", "title": "rollback",
        "targets": [{"server_id": server.id}],
        "params": {"deployment_id": first_id, "confirm": True},
    })
    assert resp.status_code == 422, resp.text
    assert _deployment_count(p1_db) == 1

    # Grant again -> rollback lands.
    p1_client.post(f"/api/v1/credentials/{bundle.id}/config-ref-grants",
                   headers=admin, json={"user_id": operator.id})
    resp = p1_client.post(f"/api/v1/deployments/{first_id}/rollback",
                          headers=op, json=rollback_body)
    assert resp.status_code == 202, resp.text
    _mark_deployment(p1_db, resp.json()["id"], "SUCCEEDED")

    # Privileged admin deploys even when the bundle belongs to operator.
    bundle_row = p1_db.get(Credential, bundle.id)
    assert bundle_row is not None
    bundle_row.owner_user_id = operator.id
    bundle_row.config_ref_user_ids = []
    p1_db.commit()
    resp = p1_client.post(deploy_url, headers=admin,
                          json=_deploy_body(server.id, release_version="1.4.4"))
    assert resp.status_code == 202, resp.text


def test_deploy_empty_and_ownerless_bundle(
    p1_client: TestClient, p1_db: Session
) -> None:
    server = _seed_active_server(p1_db)
    op = _headers(p1_db, "operator")
    admin = _headers(p1_db, "admin")

    # No bundle bound: operator unaffected.
    app, _ = _seed_app_env(p1_db, config_ref="", app_name="plain-api")
    resp = p1_client.post(f"/api/v1/applications/{app.id}/deploy",
                          headers=op, json=_deploy_body(server.id))
    assert resp.status_code == 202, resp.text

    # Ownerless legacy bundle: only privileged admin.
    bundle = _seed_bundle(p1_db, owner=None, name="legacy")
    app2, _ = _seed_app_env(p1_db, config_ref=bundle.secret_ref,
                            app_name="legacy-api")
    resp = p1_client.post(f"/api/v1/applications/{app2.id}/deploy",
                          headers=op, json=_deploy_body(server.id))
    assert resp.status_code == 422, resp.text
    resp = p1_client.post(f"/api/v1/applications/{app2.id}/deploy",
                          headers=admin, json=_deploy_body(server.id))
    assert resp.status_code == 202, resp.text


def test_grant_is_use_not_manage(p1_client: TestClient, p1_db: Session) -> None:
    bundle = _seed_bundle(p1_db, owner="admin")
    operator = _user(p1_db, "operator")
    operator2 = _user(p1_db, "operator2")
    admin = _headers(p1_db, "admin")
    op = _headers(p1_db, "operator")
    p1_client.post(f"/api/v1/credentials/{bundle.id}/config-ref-grants",
                   headers=admin, json={"user_id": operator.id})

    # Granted operator may use, but not manage: no re-grant, no revoke
    # (even of self), no rotate, no reclassify.
    for url, body in (
        (f"/api/v1/credentials/{bundle.id}/config-ref-grants",
         {"user_id": operator2.id}),
        (f"/api/v1/credentials/{bundle.id}/config-ref-grants/revoke",
         {"user_id": operator.id}),
        (f"/api/v1/credentials/{bundle.id}/rotate",
         {"secret": '{"DB_PASS": "y"}'}),
        (f"/api/v1/credentials/{bundle.id}/reclassify",
         {"kind": "ssh_password"}),
    ):
        resp = p1_client.post(url, headers=op, json=body)
        assert resp.status_code == 403, (url, resp.text)

    # Owner still manages.
    resp = p1_client.post(
        f"/api/v1/credentials/{bundle.id}/config-ref-grants",
        headers=admin, json={"user_id": operator2.id})
    assert resp.status_code == 200, resp.text


# ---------------------------------------------------------------------------
# Round 2 P1-2: status fold locking + sweep self-heal; probe honesty
# ---------------------------------------------------------------------------
def _seed_task(db: Session, *, status: str, run_statuses: list[str]) -> Task:
    task = Task(kind="server.check", title="t", status=status,
                idempotency_key=None, params_json={}, target_snapshot_json={},
                requested_by=1, requested_by_name="op", queued_at=utcnow())
    db.add(task)
    db.flush()
    for i, run_status in enumerate(run_statuses):
        db.add(TaskRun(task_id=task.id, server_id=100 + i,
                       server_snapshot_json={}, status=run_status, attempt=1,
                       lease_owner=""))
    db.commit()
    return task


def test_recompute_stale_session_does_not_write_back(p1_db: Session) -> None:
    from shared.task_protocol.claim import recompute_task_status

    task = _seed_task(p1_db, status="RUNNING", run_statuses=["SUCCESS", "SUCCESS"])
    # Load into identity map as RUNNING, then another writer settles it.
    assert _must(p1_db.get(Task, task.id)).status == "RUNNING"
    factory = sessionmaker(bind=p1_db.get_bind(), expire_on_commit=False)
    other = factory()
    try:
        row = _must(other.get(Task, task.id))
        row.status = "SUCCESS"
        other.commit()
    finally:
        other.close()
    # Stale session folds from fresh locked reads: stays SUCCESS.
    assert recompute_task_status(p1_db, task_id=task.id) == "SUCCESS"
    p1_db.expire_all()
    assert _must(p1_db.get(Task, task.id)).status == "SUCCESS"


def test_recompute_heals_stuck_and_early_return_releases(
    p1_db: Session, tmp_path: Path
) -> None:
    from shared.task_protocol.claim import recompute_task_status

    # File DB so two sessions are two connections (lock behaviour real
    # enough on SQLite: an open write txn would block the other writer).
    engine = create_engine(f"sqlite:///{tmp_path}/fold.db", future=True)

    @event.listens_for(engine, "before_cursor_execute", retval=True)
    def _bigint(conn: Any, cursor: Any, statement: str, parameters: Any,
                context: Any, executemany: Any) -> tuple[str, Any]:
        if statement.lstrip().upper().startswith("CREATE TABLE"):
            statement = statement.replace("BIGINT", "INTEGER")
        return statement, parameters

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    s1, s2 = factory(), factory()
    try:
        task = _seed_task(s1, status="RUNNING", run_statuses=["SUCCESS"])
        assert recompute_task_status(s1, task_id=task.id) == "SUCCESS"
        # Early return (already folded) must release locks/txn: s2 writes.
        assert recompute_task_status(s1, task_id=task.id) == "SUCCESS"
        row = _must(s2.get(Task, task.id))
        row.title = "written-by-s2"
        s2.commit()
        # Missing task: None, no dangling transaction.
        assert recompute_task_status(s1, task_id=999999) is None
        row = _must(s2.get(Task, task.id))
        row.title = "again"
        s2.commit()
    finally:
        s1.close()
        s2.close()
        engine.dispose()


def test_scheduler_sweep_heals_stuck_tasks_bounded(p1_db: Session) -> None:
    from worker.scheduler import Scheduler

    stuck = [
        _seed_task(p1_db, status="RUNNING", run_statuses=["SUCCESS"]).id
        for _ in range(55)
    ]
    open_task = _seed_task(p1_db, status="RUNNING", run_statuses=["WAITING"])
    factory = sessionmaker(bind=p1_db.get_bind(), expire_on_commit=False)
    scheduler = Scheduler(worker_id="w", settings=Settings())
    assert scheduler._sweep_stuck_tasks(factory) is True
    p1_db.expire_all()
    statuses = [_must(p1_db.get(Task, tid)).status for tid in stuck]
    assert statuses.count("SUCCESS") == 50  # bounded per tick
    assert scheduler._sweep_stuck_tasks(factory) is True
    p1_db.expire_all()
    assert all(_must(p1_db.get(Task, tid)).status == "SUCCESS" for tid in stuck)
    assert _must(p1_db.get(Task, open_task.id)).status == "RUNNING"


def test_probe_never_claims_finished_for_non_safe(
    p1_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    import contextlib

    import worker.scheduler as scheduler_mod
    from shared.task_protocol import PROBE_FINISHED, PROBE_UNREACHABLE
    from worker.scheduler import Scheduler

    server = _seed_active_server(p1_db)
    task = _seed_task(p1_db, status="RUNNING", run_statuses=["EXECUTING"])
    run = p1_db.scalar(select(TaskRun).where(TaskRun.task_id == task.id))
    assert run is not None
    run.server_id = server.id
    p1_db.commit()

    class FakePort:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def run(self, ctx: Any, argv: Any) -> Any:
            return type("R", (), {"exit_code": 0})()

    monkeypatch.setattr(scheduler_mod, "SshExecPort", FakePort)
    monkeypatch.setattr(scheduler_mod, "decrypt_secret", lambda v: "key")
    monkeypatch.setattr(
        scheduler_mod, "staged_private_key",
        lambda secret: contextlib.nullcontext("/tmp/key"),
    )
    scheduler = Scheduler(worker_id="w", settings=Settings())
    probe, evidence = scheduler._probe_remote(
        p1_db, run, idempotency_class="DESTRUCTIVE")
    assert probe == PROBE_UNREACHABLE
    assert evidence["reachable"] is True
    probe, evidence = scheduler._probe_remote(
        p1_db, run, idempotency_class="SAFE")
    assert probe == PROBE_FINISHED
    assert "SAFE" in evidence["note"]


# ---------------------------------------------------------------------------
# Round 2 P1-3: environment mutex constraint + entry points
# ---------------------------------------------------------------------------
def test_active_environment_unique_constraint(p1_db: Session) -> None:
    from sqlalchemy.exc import IntegrityError

    from backend.app.deployments.models import Deployment

    _app, env = _seed_app_env(p1_db)
    app_id = env.application_id

    def record(status: str) -> Deployment:
        return Deployment(application_id=app_id, environment_id=env.id,
                          kind="DEPLOY", status=status, release_version="1",
                          release_id="1")

    p1_db.add(record("PENDING"))
    p1_db.commit()
    # Second live deployment on the same environment: constraint refuses.
    p1_db.add(record("RUNNING"))
    with pytest.raises(IntegrityError):
        p1_db.commit()
    p1_db.rollback()
    # Terminal history is unlimited (generated column is NULL).
    p1_db.add_all([record("SUCCEEDED"), record("FAILED"), record("CANCELLED")])
    p1_db.commit()
    rows = list(p1_db.scalars(select(Deployment)))
    assert [r.active_environment_id for r in rows].count(env.id) == 1
    assert [r.active_environment_id for r in rows].count(None) == 3


def test_concurrent_create_and_rollback_hit_constraint_409(
    p1_client: TestClient, p1_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from backend.app.deployments.models import Deployment
    from backend.app.deployments.service import DeploymentService

    app, env = _seed_app_env(p1_db)
    server = _seed_active_server(p1_db)
    admin = _headers(p1_db, "admin")
    url = f"/api/v1/applications/{app.id}/deploy"
    resp = p1_client.post(url, headers=admin, json=_deploy_body(server.id))
    assert resp.status_code == 202, resp.text
    first_id = resp.json()["id"]

    # Simulate the race: advisory busy check passes (stale read), the
    # constraint is what stops the second insert -> 409, not 500/202.
    monkeypatch.setattr(
        DeploymentService, "_refuse_if_busy", lambda self, env_id: None)
    resp = p1_client.post(url, headers=admin,
                          json=_deploy_body(server.id, release_version="1.4.3"))
    assert resp.status_code == 409, resp.text
    assert _deployment_count(p1_db) == 1

    # Rollback racing a live deployment: same 409 via constraint.
    row = p1_db.get(Deployment, first_id)
    assert row is not None
    row.previous_release_id = "1.4.1"
    p1_db.commit()
    # A terminal record to roll back, while first is still PENDING.
    old = Deployment(application_id=app.id, environment_id=env.id,
                     kind="DEPLOY", status="SUCCEEDED", release_version="1.4.1",
                     release_id="1.4.1", previous_release_id="1.4.0")
    p1_db.add(old)
    p1_db.commit()
    resp = p1_client.post(
        f"/api/v1/deployments/{old.id}/rollback", headers=admin,
        json={"targets": [{"server_id": server.id}], "confirm": True})
    assert resp.status_code == 409, resp.text
    assert _deployment_count(p1_db) == 2


def test_retry_and_resolve_reopen_hit_mutex_409(p1_db: Session) -> None:
    from backend.app.core.errors import Conflict
    from backend.app.deployments.models import Deployment
    from backend.app.orchestrator.service import TaskService

    app, env = _seed_app_env(p1_db)
    # Another deployment is live on the environment.
    p1_db.add(Deployment(application_id=app.id, environment_id=env.id,
                         kind="DEPLOY", status="RUNNING",
                         release_version="2", release_id="2"))
    p1_db.commit()

    # Retry of a failed deploy task would re-open its record -> 409.
    task = _seed_task(p1_db, status="FAILED", run_statuses=["FAILED"])
    task.kind = "app.deploy"
    p1_db.add(Deployment(application_id=app.id, environment_id=env.id,
                         kind="DEPLOY", status="FAILED", release_version="1",
                         release_id="1", task_id=task.id))
    p1_db.commit()
    with pytest.raises(Conflict):
        TaskService(p1_db).retry(task.id, actor_id=1, actor_name="admin",
                                 reason="again")
    p1_db.expire_all()
    assert _must(p1_db.get(Task, task.id)).status == "FAILED"

    # Resolve-as-retry of an UNKNOWN deploy run: same mutex 409.
    task2 = _seed_task(p1_db, status="FAILED", run_statuses=["UNKNOWN"])
    task2.kind = "app.deploy"
    p1_db.add(Deployment(application_id=app.id, environment_id=env.id,
                         kind="DEPLOY", status="FAILED", release_version="1",
                         release_id="1", task_id=task2.id))
    p1_db.commit()
    run2 = p1_db.scalar(select(TaskRun).where(TaskRun.task_id == task2.id))
    assert run2 is not None
    with pytest.raises(Conflict):
        TaskService(p1_db).resolve_run(run2.id, actor_id=1,
                                       actor_name="admin", verdict="retry",
                                       reason="again")
    p1_db.expire_all()
    assert _must(p1_db.get(TaskRun, run2.id)).status == "UNKNOWN"


def test_worker_deployment_started_mutex_blocked(p1_db: Session) -> None:
    from worker.runner import RunBlocked, Runner

    from backend.app.deployments.models import Deployment

    app, env = _seed_app_env(p1_db)
    server = _seed_active_server(p1_db)
    live = Deployment(application_id=app.id, environment_id=env.id,
                      kind="DEPLOY", status="RUNNING", release_version="2",
                      release_id="2")
    stale = Deployment(application_id=app.id, environment_id=env.id,
                       kind="DEPLOY", status="FAILED", release_version="1",
                       release_id="1")
    p1_db.add_all([live, stale])
    task = _seed_task(p1_db, status="RUNNING", run_statuses=["EXECUTING"])
    run = p1_db.scalar(select(TaskRun).where(TaskRun.task_id == task.id))
    assert run is not None
    run.server_id = server.id
    run.lease_owner = "w"
    stale.task_id = task.id
    p1_db.commit()

    runner = Runner(p1_db, Settings(), worker_id="w")
    runner._attempt = run.attempt
    with pytest.raises(RunBlocked):
        runner._deployment_started(stale.id, task.id, run=run)
    p1_db.expire_all()
    assert _must(p1_db.get(Deployment, stale.id)).status == "FAILED"


def test_migration_0010_precheck_and_chain(tmp_path: Path) -> None:
    import importlib.util

    from sqlalchemy import text as sa_text

    spec = importlib.util.spec_from_file_location(
        "mig0010", REPO / "migrations/versions/0010_active_deployment_mutex.py")
    assert spec is not None and spec.loader is not None
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    assert mig.revision == "0010_active_deployment_mutex"
    assert mig.down_revision == "0009_remaining_p1"

    engine = create_engine(f"sqlite:///{tmp_path}/mig.db", future=True)
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE ops_deployments "
            "(id INTEGER PRIMARY KEY, environment_id INTEGER, status TEXT)"))
        conn.execute(sa_text(
            "INSERT INTO ops_deployments VALUES "
            "(1, 7, 'PENDING'), (2, 7, 'RUNNING'), (3, 8, 'SUCCEEDED')"))
    with engine.connect() as conn, pytest.raises(
        RuntimeError, match="environment 7"
    ):
        mig._assert_no_duplicate_active(conn)
    with engine.begin() as conn:
        conn.execute(sa_text(
            "UPDATE ops_deployments SET status='FAILED' WHERE id=2"))
    with engine.connect() as conn:
        mig._assert_no_duplicate_active(conn)  # clean: no raise
    engine.dispose()

    # Alembic sees a single head and it is 0010.
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    script = ScriptDirectory.from_config(Config(str(REPO / "alembic.ini")))
    assert script.get_heads() == ["0010_active_deployment_mutex"]


# ---------------------------------------------------------------------------
# Round 2 P1-4: fencing guards side effects (zombie execution)
# ---------------------------------------------------------------------------
def _seed_zombie_run(db: Session) -> tuple[Server, Task, TaskRun, Any]:
    """Run re-claimed as attempt 2 by the same worker_id; zombie is attempt 1."""
    from shared.task_protocol import TaskStep

    server = _seed_server(db, collected_at=utcnow())
    task = _seed_task(db, status="RUNNING", run_statuses=["EXECUTING"])
    task.kind = "ops.action"
    run = db.scalar(select(TaskRun).where(TaskRun.task_id == task.id))
    assert run is not None
    run.server_id = server.id
    run.attempt = 2
    run.lease_owner = "w"
    step = TaskStep(run_id=run.id, step_key="ops_action", attempt=2,
                    action="ops.action", status="RUNNING",
                    idempotency_class="DESTRUCTIVE", params_json={},
                    started_at=utcnow())
    db.add(step)
    db.commit()
    return server, task, run, step


def test_zombie_side_effects_write_nothing(p1_db: Session) -> None:
    from types import SimpleNamespace

    from shared.task_protocol import TaskLog, TaskStep
    from shared.task_protocol.claim import renew_leases
    from sqlalchemy import text as sa_text
    from worker.runner import RunBlocked, Runner

    server, _task, run, step = _seed_zombie_run(p1_db)
    zombie = Runner(p1_db, Settings(), worker_id="w")
    zombie._attempt = 1  # dead attempt; live row is attempt 2, same owner

    assert zombie._store_ops_result(
        run, kind="action", source="systemd", raw_name="nginx.service",
        action="restart", status="success", detail="zombie", output="",
        truncated=False, lines_returned=0, actor_name="op") is False
    assert zombie._store_ops_audit(
        run, audit_action="ops.operate", actor_id=2, actor_name="op",
        result="success", detail="zombie", snapshot={}) is False
    snapshots_before = len(list(p1_db.scalars(select(OpsTaskSnapshot))))
    assert zombie._store_ops_snapshot(
        run, status="ok", payload={"items": []}) is False
    assert zombie._note_check(run, "failed", "zombie") is False
    facts = SimpleNamespace(
        os_name="Ubuntu", os_version="24.04", kernel="6", arch="x86_64",
        cpu_count=2, cpu_model="x", memory_total_mb=1, memory_available_mb=1,
        disk_total_gb=1.0, disk_available_gb=1.0, collected_at=None, raw={})
    assert zombie._persist_facts_snapshot(run, facts, raw={}) is False
    assert zombie.log(run.id, "zombie log") is False
    with pytest.raises(RunBlocked):
        zombie._start_step(run, step_key="x", action="ops.action",
                           idempotency_class="SAFE", params={})
    assert zombie._record_cancel_evidence(
        step, requested_at=None, signal_sent=True, remote_exit=0,
        run=run) is False
    assert zombie._close_step(step, "SUCCESS", run=run) is False
    assert zombie._transition_run(run, "SUCCESS") is False
    assert renew_leases(p1_db, owner="w", run_ids=[run.id],
                        lease_seconds=30, attempts={run.id: 1}) == 0

    p1_db.expire_all()
    assert list(p1_db.scalars(select(OpsActionResult))) == []
    assert p1_db.execute(sa_text(
        "SELECT COUNT(*) FROM ops_audit_logs")).scalar_one() == 0
    assert len(list(p1_db.scalars(select(OpsTaskSnapshot)))) == snapshots_before
    assert list(p1_db.scalars(select(TaskLog))) == []
    live_step = p1_db.get(TaskStep, step.id)
    assert live_step is not None and live_step.status == "RUNNING"
    assert not (live_step.result_json or {}).get("cancel")
    live_run = p1_db.get(TaskRun, run.id)
    assert live_run is not None
    assert (live_run.status, live_run.attempt, live_run.lease_owner) == (
        "EXECUTING", 2, "w")
    server_row = p1_db.get(Server, server.id)
    assert server_row is not None and server_row.last_check_status != "failed"

    # The live attempt renews fine.
    assert renew_leases(p1_db, owner="w", run_ids=[run.id],
                        lease_seconds=30, attempts={run.id: 2}) == 1


def test_zombie_deployment_start_and_settle_refused(p1_db: Session) -> None:
    from worker.runner import RunBlocked, Runner

    from backend.app.deployments.models import Deployment

    _server, task, run, _step = _seed_zombie_run(p1_db)
    app, env = _seed_app_env(p1_db)
    record = Deployment(application_id=app.id, environment_id=env.id,
                        kind="DEPLOY", status="RUNNING", release_version="1",
                        release_id="1", task_id=task.id)
    p1_db.add(record)
    p1_db.commit()

    zombie = Runner(p1_db, Settings(), worker_id="w")
    zombie._attempt = 1
    assert zombie._deployment_finished(
        record.id, "SUCCEEDED", run_id=run.id, run=run) is False
    with pytest.raises(RunBlocked):
        zombie._deployment_started(record.id, task.id, run=run)
    p1_db.expire_all()
    assert _must(p1_db.get(Deployment, record.id)).status == "RUNNING"

    # Live attempt settles; after terminal, same-attempt settle still
    # works (lease released) but the zombie attempt does not.
    live = Runner(p1_db, Settings(), worker_id="w")
    live._attempt = 2
    assert live._deployment_finished(
        record.id, "SUCCEEDED", run_id=run.id, run=run) is True
    p1_db.expire_all()
    assert _must(p1_db.get(Deployment, record.id)).status == "SUCCEEDED"

    record2 = Deployment(application_id=app.id, environment_id=env.id,
                         kind="DEPLOY", status="RUNNING", release_version="2",
                         release_id="2", task_id=task.id)
    p1_db.add(record2)
    run_row = p1_db.get(TaskRun, run.id)
    assert run_row is not None
    run_row.status = "SUCCESS"
    run_row.lease_owner = ""
    p1_db.commit()
    assert zombie._deployment_finished(
        record2.id, "SUCCEEDED", run_id=run.id, run=run) is False
    assert live._deployment_finished(
        record2.id, "SUCCEEDED", run_id=run.id, run=run) is True


def test_unknown_run_cannot_settle_deployment(p1_db: Session) -> None:
    """Recovery parks a run UNKNOWN (lease released, attempt unchanged).

    The zombie worker that was running that very attempt must not settle
    the deployment record — that would bypass the human verdict and
    release the environment mutex. Only SUCCESS/FAILED/CANCELLED settle.
    """
    from worker.runner import Runner, RunOutcome

    from backend.app.deployments.models import Deployment

    server, task, run, _step = _seed_zombie_run(p1_db)  # attempt 2, owner "w"
    app, env = _seed_app_env(p1_db)
    record = Deployment(application_id=app.id, environment_id=env.id,
                        kind="DEPLOY", status="RUNNING", release_version="1",
                        release_id="1", task_id=task.id)
    p1_db.add(record)
    # Lease recovery: UNKNOWN, lease_owner cleared, attempt left at 2.
    run.status = "UNKNOWN"
    run.lease_owner = ""
    p1_db.commit()

    zombie = Runner(p1_db, Settings(), worker_id="w")
    zombie._attempt = 2  # same attempt recovery left behind
    for status in ("SUCCEEDED", "FAILED", "CANCELLED", "ROLLED_BACK"):
        assert zombie._deployment_finished(
            record.id, status, run_id=run.id, run=run) is False
    # Even without the fence, the reporting run's own UNKNOWN must block:
    # it is excluded from the other-runs fold, not silently replaced by
    # the verdict the zombie claims.
    assert zombie._deployment_finished(
        record.id, "SUCCEEDED", run_id=run.id) is False
    # The execute() safety net must not settle it either.
    zombie._settle_deployment(
        ClaimedRun(run_id=run.id, task_id=task.id, server_id=server.id,
                   attempt=2, kind="app.deploy",
                   params={"deployment_id": record.id},
                   server_snapshot={}, lease_expires_at=None),
        run, RunOutcome("SUCCESS", "zombie"))
    p1_db.expire_all()
    settled = _must(p1_db.get(Deployment, record.id))
    assert settled.status == "RUNNING" and settled.finished_at is None
    run_row = _must(p1_db.get(TaskRun, run.id))
    assert (run_row.status, run_row.attempt, run_row.lease_owner) == (
        "UNKNOWN", 2, "")

    # After a human verdict the same attempt settles normally, for each
    # settleable terminal state.
    for run_status, dep_status in (("SUCCESS", "SUCCEEDED"),
                                   ("FAILED", "FAILED"),
                                   ("CANCELLED", "CANCELLED")):
        run_row = _must(p1_db.get(TaskRun, run.id))
        run_row.status = run_status
        run_row.lease_owner = ""
        if dep_status != "SUCCEEDED":
            record = Deployment(application_id=app.id, environment_id=env.id,
                                kind="DEPLOY", status="RUNNING",
                                release_version=dep_status,
                                release_id=dep_status, task_id=task.id)
            p1_db.add(record)
        p1_db.commit()
        assert zombie._deployment_finished(
            record.id, dep_status, run_id=run.id, run=run) is True
        p1_db.expire_all()
        assert _must(p1_db.get(Deployment, record.id)).status == dep_status


def test_execute_entry_rejects_stale_claim(p1_db: Session) -> None:
    from shared.task_protocol import TaskLog, TaskStep
    from worker.runner import Runner

    server = _seed_active_server(p1_db)
    task = _seed_task(p1_db, status="QUEUED", run_statuses=["PRECHECK"])
    run = p1_db.scalar(select(TaskRun).where(TaskRun.task_id == task.id))
    assert run is not None
    run.server_id = server.id
    run.attempt = 2
    run.lease_owner = "w"
    p1_db.commit()

    runner = Runner(p1_db, Settings(), worker_id="w")
    outcome = runner.execute(ClaimedRun(
        run_id=run.id, task_id=task.id, server_id=server.id, attempt=1,
        kind="server.check", params={}, server_snapshot={},
        lease_expires_at=None))
    assert outcome.status == "FAILED"
    assert "lease lost" in outcome.detail
    p1_db.expire_all()
    assert list(p1_db.scalars(select(TaskLog))) == []
    assert list(p1_db.scalars(select(TaskStep))) == []
    assert _must(p1_db.get(TaskRun, run.id)).status == "PRECHECK"


def _ops_params(server_id: int) -> dict[str, Any]:
    return {"server_id": server_id, "source": "systemd",
            "raw_name": "nginx.service", "effective_source": "systemd",
            "effective_name": "nginx.service", "action": "restart",
            "actor_id": 2, "actor_name": "operator"}


def test_ops_job_lease_lost_before_remote_action(
    p1_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from worker.runner import Runner

    server = _seed_server(p1_db, collected_at=utcnow())
    task = _seed_task(p1_db, status="QUEUED", run_statuses=["PRECHECK"])
    task.kind = "ops.action"
    run = p1_db.scalar(select(TaskRun).where(TaskRun.task_id == task.id))
    assert run is not None
    run.server_id = server.id
    run.lease_owner = "w"
    p1_db.commit()

    calls: list[Any] = []

    class Port:
        def run(self, ctx: Any, argv: Any, stdin: Any = None) -> Any:
            calls.append(argv)
            raise AssertionError("must not contact host")

    monkeypatch.setattr(Runner, "_heartbeat", lambda self, run: False)
    runner = Runner(p1_db, Settings(), worker_id="w",
                    port_factory=lambda: Port())
    outcome = runner.execute(ClaimedRun(
        run_id=run.id, task_id=task.id, server_id=server.id, attempt=1,
        kind="ops.action", params=_ops_params(server.id),
        server_snapshot={}, lease_expires_at=None))
    assert outcome.status == "FAILED"
    assert "lease lost" in outcome.detail
    assert calls == []
    assert list(p1_db.scalars(select(OpsActionResult))) == []


def test_ops_finish_writes_nothing_when_lease_lost_mid_action(
    p1_db: Session,
) -> None:
    from shared.executor.port import ExecResult
    from shared.task_protocol import TaskStep
    from sqlalchemy import text as sa_text
    from worker.runner import Runner

    server = _seed_server(p1_db, collected_at=utcnow())
    task = _seed_task(p1_db, status="QUEUED", run_statuses=["PRECHECK"])
    task.kind = "ops.action"
    run = p1_db.scalar(select(TaskRun).where(TaskRun.task_id == task.id))
    assert run is not None
    run.server_id = server.id
    run.lease_owner = "w"
    p1_db.commit()
    run_id = run.id

    class Port:
        def run(self, ctx: Any, argv: Any, stdin: Any = None) -> Any:
            argv_tuple = tuple(str(a) for a in argv)
            if argv_tuple[:2] == ("systemctl", "show"):
                return ExecResult(
                    0,
                    "Id=nginx.service\nLoadState=loaded\n"
                    "ActiveState=active\nSubState=running\n"
                    "UnitFileState=enabled\n",
                    "", argv_tuple)
            if argv_tuple[:3] == ("sudo", "-n", "/usr/bin/systemctl"):
                # Human retry + re-claim lands while the action runs:
                # attempt bumps under the zombie execution.
                row = p1_db.get(TaskRun, run_id)
                assert row is not None
                row.attempt = 2
                p1_db.commit()
            return ExecResult(0, "", "", argv_tuple)

    runner = Runner(p1_db, Settings(), worker_id="w",
                    port_factory=lambda: Port())
    outcome = runner.execute(ClaimedRun(
        run_id=run_id, task_id=task.id, server_id=server.id, attempt=1,
        kind="ops.action", params=_ops_params(server.id),
        server_snapshot={}, lease_expires_at=None))
    assert outcome.status == "FAILED"
    assert "lease lost" in outcome.detail
    p1_db.expire_all()
    # finish's three writes (result/audit/step) all refused atomically.
    assert list(p1_db.scalars(select(OpsActionResult))) == []
    assert p1_db.execute(sa_text(
        "SELECT COUNT(*) FROM ops_audit_logs")).scalar_one() == 0
    steps = list(p1_db.scalars(select(TaskStep)))
    assert len(steps) == 1 and steps[0].status == "RUNNING"
    live = p1_db.get(TaskRun, run_id)
    assert live is not None
    assert (live.status, live.attempt) == ("EXECUTING", 2)


def test_idempotency_collision_rereads_winner(p1_db: Session) -> None:
    from backend.app.orchestrator.service import TaskService

    server = _seed_active_server(p1_db)
    svc = TaskService(p1_db)
    task, created = svc.create(
        kind="server.check", title="check", params={},
        server_ids=[server.id], actor_id=1, actor_name="admin",
        idempotency_key="key-1", request_hash="hash-1")
    assert created is True
    # Same key + same hash: replay. Different hash: 409 reuse.
    again, created = svc.create(
        kind="server.check", title="check", params={},
        server_ids=[server.id], actor_id=1, actor_name="admin",
        idempotency_key="key-1", request_hash="hash-1")
    assert created is False and again.id == task.id
    from backend.app.core.errors import Conflict

    with pytest.raises(Conflict):
        svc.create(
            kind="server.check", title="other", params={},
            server_ids=[server.id], actor_id=1, actor_name="admin",
            idempotency_key="key-1", request_hash="hash-2")


# ---------------------------------------------------------------------------
# Round 3 P1-2: SSH credential ownership (bind / grant / rotate)
# ---------------------------------------------------------------------------
def _seed_credential(
    db: Session, *, owner: str | None, name: str, kind: str = "ssh_key",
    status: str = "active",
) -> Credential:
    row = Credential(
        name=name, kind=kind, status=status, secret_ref="",
        payload_encrypted=encrypt_secret("fake-key-material"),
        owner_user_id=_user(db, owner).id if owner else None,
        config_ref_user_ids=[],
    )
    db.add(row)
    db.flush()
    row.secret_ref = f"cred:{row.id}"
    db.commit()
    return row


def _server_body(name: str, credential_id: int) -> dict[str, Any]:
    return {"name": name, "hostname": "10.0.0.9", "ssh_user": "root",
            "credential_id": credential_id}


def _server_names(db: Session) -> list[str]:
    db.expire_all()
    return sorted(s.name for s in db.scalars(select(Server)))


def test_operator_cannot_bind_others_ssh_key_on_create(
    p1_client: TestClient, p1_db: Session
) -> None:
    admin_key = _seed_credential(p1_db, owner="admin", name="prod-root")
    own_key = _seed_credential(p1_db, owner="operator", name="op-key")
    own_password = _seed_credential(
        p1_db, owner="operator", name="op-pass", kind="ssh_password")
    bundle = _seed_bundle(p1_db, owner="operator", name="op-bundle")
    retired = _seed_credential(
        p1_db, owner="operator", name="op-old", status="retired")
    op = _headers(p1_db, "operator")
    admin = _headers(p1_db, "admin")

    # Borrowing admin's root key onto a self-made server entry: refused,
    # and indistinguishably from missing / wrong-kind / retired ids, so
    # the endpoint is not an existence/kind/ownership oracle.
    messages = set()
    for cred_id in (admin_key.id, 999999, own_password.id, bundle.id, retired.id):
        resp = p1_client.post("/api/v1/servers", headers=op,
                              json=_server_body(f"s-{cred_id}", cred_id))
        assert resp.status_code == 422, (cred_id, resp.text)
        messages.add(resp.json()["message"])
    assert len(messages) == 1, messages
    assert _server_names(p1_db) == []

    # Own key binds; privileged admin may bind anyone's.
    resp = p1_client.post("/api/v1/servers", headers=op,
                          json=_server_body("mine", own_key.id))
    assert resp.status_code == 201, resp.text
    resp = p1_client.post("/api/v1/servers", headers=admin,
                          json=_server_body("prod", admin_key.id))
    assert resp.status_code == 201, resp.text
    resp = p1_client.post("/api/v1/servers", headers=admin,
                          json=_server_body("prod2", own_key.id))
    assert resp.status_code == 201, resp.text


def test_grant_lets_operator_bind_ssh_key_revoke_stops_new_bindings(
    p1_client: TestClient, p1_db: Session
) -> None:
    admin_key = _seed_credential(p1_db, owner="admin", name="shared-root")
    operator = _user(p1_db, "operator")
    op = _headers(p1_db, "operator")
    op2 = _headers(p1_db, "operator2")
    admin = _headers(p1_db, "admin")

    grant = p1_client.post(
        f"/api/v1/credentials/{admin_key.id}/config-ref-grants",
        headers=admin, json={"user_id": operator.id})
    assert grant.status_code == 200, grant.text
    assert operator.id in grant.json()["config_ref_user_ids"]

    resp = p1_client.post("/api/v1/servers", headers=op,
                          json=_server_body("granted-host", admin_key.id))
    assert resp.status_code == 201, resp.text
    server_id = resp.json()["id"]
    # The grant is per-user: operator2 still cannot borrow.
    resp = p1_client.post("/api/v1/servers", headers=op2,
                          json=_server_body("sneaky", admin_key.id))
    assert resp.status_code == 422, resp.text

    revoke = p1_client.post(
        f"/api/v1/credentials/{admin_key.id}/config-ref-grants/revoke",
        headers=admin, json={"user_id": operator.id})
    assert revoke.status_code == 200, revoke.text
    # Revoke stops *new* bindings...
    resp = p1_client.post("/api/v1/servers", headers=op,
                          json=_server_body("after-revoke", admin_key.id))
    assert resp.status_code == 422, resp.text
    # ...but does not unbind or freeze the existing server: editing other
    # fields, even re-sending the same credential_id, still works.
    resp = p1_client.patch(
        f"/api/v1/servers/{server_id}", headers=op,
        json={"description": "still mine to edit",
              "credential_id": admin_key.id})
    assert resp.status_code == 200, resp.text
    assert resp.json()["credential_id"] == admin_key.id


def test_update_changing_credential_requires_ownership(
    p1_client: TestClient, p1_db: Session
) -> None:
    # A production server bound (pre-ownership style) to admin's key.
    server = _seed_active_server(p1_db)
    other_admin_key = _seed_credential(p1_db, owner="admin", name="other-root")
    own_key = _seed_credential(p1_db, owner="operator", name="op-key")
    op = _headers(p1_db, "operator")

    # Unchanged binding: no re-validation, other edits go through.
    resp = p1_client.patch(f"/api/v1/servers/{server.id}", headers=op,
                           json={"description": "note"})
    assert resp.status_code == 200, resp.text
    resp = p1_client.patch(
        f"/api/v1/servers/{server.id}", headers=op,
        json={"credential_id": server.credential_id})
    assert resp.status_code == 200, resp.text

    # Repointing at someone else's key is new borrowing: refused, and
    # the stored binding is untouched.
    resp = p1_client.patch(f"/api/v1/servers/{server.id}", headers=op,
                           json={"credential_id": other_admin_key.id})
    assert resp.status_code == 422, resp.text
    p1_db.expire_all()
    assert _must(p1_db.get(Server, server.id)).credential_id == server.credential_id

    # Repointing at one's own key is fine.
    resp = p1_client.patch(f"/api/v1/servers/{server.id}", headers=op,
                           json={"credential_id": own_key.id})
    assert resp.status_code == 200, resp.text
    assert resp.json()["credential_id"] == own_key.id


def test_ownerless_ssh_key_is_privileged_only(
    p1_client: TestClient, p1_db: Session
) -> None:
    legacy = _seed_credential(p1_db, owner=None, name="legacy-root")
    operator = _user(p1_db, "operator")
    op = _headers(p1_db, "operator")
    admin = _headers(p1_db, "admin")

    # Legacy ownerless key: operator can neither bind nor rotate it.
    resp = p1_client.post("/api/v1/servers", headers=op,
                          json=_server_body("legacy-host", legacy.id))
    assert resp.status_code == 422, resp.text
    resp = p1_client.post(f"/api/v1/credentials/{legacy.id}/rotate",
                          headers=op, json={"secret": "attacker-key"})
    assert resp.status_code == 403, resp.text

    # Privileged admin binds and rotates it, and can grant it out —
    # the migration path for stock keys nobody owns.
    resp = p1_client.post("/api/v1/servers", headers=admin,
                          json=_server_body("legacy-host", legacy.id))
    assert resp.status_code == 201, resp.text
    resp = p1_client.post(
        f"/api/v1/credentials/{legacy.id}/config-ref-grants",
        headers=admin, json={"user_id": operator.id})
    assert resp.status_code == 200, resp.text
    resp = p1_client.post("/api/v1/servers", headers=op,
                          json=_server_body("legacy-host-2", legacy.id))
    assert resp.status_code == 201, resp.text
    resp = p1_client.post(f"/api/v1/credentials/{legacy.id}/rotate",
                          headers=admin, json={"secret": "rotated-by-admin"})
    assert resp.status_code == 200, resp.text


def test_rotate_others_credential_forbidden_every_kind(
    p1_client: TestClient, p1_db: Session
) -> None:
    op = _headers(p1_db, "operator")
    admin = _headers(p1_db, "admin")
    operator = _user(p1_db, "operator")

    for kind in ("ssh_key", "ssh_password", "sudo_password"):
        cred = _seed_credential(p1_db, owner="admin", name=f"admin-{kind}",
                                kind=kind)
        resp = p1_client.post(f"/api/v1/credentials/{cred.id}/rotate",
                              headers=op, json={"secret": "attacker-chosen"})
        assert resp.status_code == 403, (kind, resp.text)

    # A grant is use, not manage: borrowing the key does not allow
    # rotating (rekeying) it either.
    admin_key = _seed_credential(p1_db, owner="admin", name="granted-root")
    p1_client.post(f"/api/v1/credentials/{admin_key.id}/config-ref-grants",
                   headers=admin, json={"user_id": operator.id})
    resp = p1_client.post(f"/api/v1/credentials/{admin_key.id}/rotate",
                          headers=op, json={"secret": "attacker-chosen"})
    assert resp.status_code == 403, resp.text
    # Nor re-granting it onward.
    resp = p1_client.post(
        f"/api/v1/credentials/{admin_key.id}/config-ref-grants",
        headers=op, json={"user_id": _user(p1_db, "operator2").id})
    assert resp.status_code == 403, resp.text

    # Owner rotates own; privileged admin rotates anyone's.
    own_key = _seed_credential(p1_db, owner="operator", name="op-key")
    resp = p1_client.post(f"/api/v1/credentials/{own_key.id}/rotate",
                          headers=op, json={"secret": "my-new-key"})
    assert resp.status_code == 200, resp.text
    resp = p1_client.post(f"/api/v1/credentials/{own_key.id}/rotate",
                          headers=admin, json={"secret": "admin-rotated"})
    assert resp.status_code == 200, resp.text


def test_grant_refuses_non_borrowable_kinds(
    p1_client: TestClient, p1_db: Session
) -> None:
    admin = _headers(p1_db, "admin")
    operator = _user(p1_db, "operator")
    # ssh_password/sudo_password have no borrowing path (the Worker only
    # loads ssh_key for a server), so a grant on them is refused rather
    # than recorded as dead config.
    for kind in ("ssh_password", "sudo_password"):
        cred = _seed_credential(p1_db, owner="admin", name=f"admin-{kind}",
                                kind=kind)
        resp = p1_client.post(
            f"/api/v1/credentials/{cred.id}/config-ref-grants",
            headers=admin, json={"user_id": operator.id})
        assert resp.status_code == 422, (kind, resp.text)
