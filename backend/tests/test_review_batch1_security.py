"""Review batch 1 regressions: replay bypass and ``config_ref`` borrowing.

* ``task.retry`` / ``task.resolve`` alone used to replay *any* kind — a
  middleware template, a deployment, an ops operate job — without the
  permission that kind needed to submit in the first place.
* ``template.apply``'s ``config_ref`` accepted any ``cred:<id>`` string, so
  a caller could enumerate ids and borrow another environment's secret
  bundle (or point it at an SSH key) with no existence/kind check.
* An explicitly listed SUCCESS run could be re-run via retry.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from shared.actions.base import register_all
from shared.dbtypes import utcnow
from shared.task_protocol import (
    RUN_FAILED,
    RUN_SUCCESS,
    RUN_UNKNOWN,
    TASK_FAILED,
    TASK_PARTIAL_SUCCESS,
    Task,
    TaskRun,
)
from shared.templates import LoadedTemplate, TemplateSpec, compute_checksum
from sqlalchemy.orm import Session

from backend.app.auth.schemas import UserCreate
from backend.app.auth.service import (
    AuthService,
    attach_role_permissions,
    bootstrap_roles,
)
from backend.app.catalog.service import CatalogService
from backend.app.core.security import create_access_token


@pytest.fixture(autouse=True)
def _registry() -> None:
    register_all()


def _retry_only_headers(db: Session) -> dict[str, str]:
    """A custom role holding retry/resolve and nothing kind-specific."""
    bootstrap_roles(db, {"retry-only": "can retry, nothing more"})
    attach_role_permissions(db, "retry-only", ["task.read", "task.retry", "task.resolve"])
    auth = AuthService(db)
    user = auth.create_user(
        UserCreate(username="retryonly", password="retry-only-password-1")
    )
    auth.grant_role(user, "retry-only")
    db.commit()
    token = create_access_token(user.id, user.username)
    return {"Authorization": f"Bearer {token}"}


def _seed_task(
    db: Session,
    *,
    kind: str,
    run_status: str = RUN_FAILED,
    task_status: str = TASK_FAILED,
    params: dict[str, Any] | None = None,
    requested_by: int = 999,
) -> tuple[Task, TaskRun]:
    task = Task(
        kind=kind,
        title=f"seeded {kind}",
        status=task_status,
        idempotency_key="",
        params_json=params or {},
        target_snapshot_json={"server_ids": [1]},
        requested_by=requested_by,
        requested_by_name="someone-else",
        queued_at=utcnow(),
    )
    db.add(task)
    db.flush()
    run = TaskRun(
        task_id=task.id,
        server_id=1,
        server_snapshot_json={},
        status=run_status,
        attempt=1,
    )
    db.add(run)
    db.commit()
    return task, run


def _publish_demo(db: Session, *, category: str = "runtime") -> None:
    spec = TemplateSpec.model_validate(
        {
            "api_version": "v1",
            "name": "demo",
            "version": "1.0.0",
            "description": "batch1 fixture",
            "steps": [
                {
                    "key": "check",
                    "action": "system.check_os",
                    "params": {"expect": ["ubuntu-24.04"]},
                }
            ],
        }
    )
    schema: dict[str, Any] = {"type": "object", "additionalProperties": False, "properties": {}}
    files = {"template.yaml": spec.model_dump_json(), "schemas/inputs.schema.json": "{}"}
    loaded = LoadedTemplate(
        spec=spec,
        root=Path("/nonexistent/demo"),
        inputs_schema=schema,
        checksum=compute_checksum(files),
        files=files,
    )
    service = CatalogService(db)
    service.upsert_loaded(loaded, category=category)
    db.commit()
    service.validate_version("demo", "1.0.0")
    service.transition("demo", "1.0.0", "TESTED")
    service.publish("demo", "1.0.0")
    db.commit()


def _seed_credential(db: Session, *, name: str, kind: str, status: str = "active") -> str:
    from backend.app.credentials.models import Credential

    row = Credential(
        name=name,
        kind=kind,
        description="",
        status=status,
        secret_ref="",
        payload_encrypted="Z0FBQUFBQm4",
        fingerprint="",
    )
    db.add(row)
    db.flush()
    row.secret_ref = f"cred:{row.id}"
    db.commit()
    return row.secret_ref


def _seed_server(db: Session) -> int:
    from backend.app.credentials.models import Credential
    from backend.app.inventory.models import HOSTKEY_VERIFIED, SERVER_ACTIVE, Server

    cred = Credential(
        name="batch1-ssh",
        kind="ssh_key",
        description="",
        status="active",
        secret_ref="cred:batch1",
        payload_encrypted="Z0FBQUFBQm4",
        fingerprint="SHA256:x",
    )
    db.add(cred)
    db.flush()
    server = Server(
        name="batch1-host",
        hostname="127.0.0.1",
        port=22,
        ssh_user="opstest",
        credential_id=cred.id,
        description="",
        status=SERVER_ACTIVE,
        host_key_state=HOSTKEY_VERIFIED,
        host_key_fingerprint="SHA256:" + "A" * 43,
        host_key_algorithm="ssh-ed25519",
        last_check_detail="",
    )
    db.add(server)
    db.commit()
    return int(server.id)


# --------------------------------------------------------------------------
# retry / resolve replay
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "kind,permission",
    [
        ("template.apply", "template.apply"),
        ("app.deploy", "deployment.create"),
        ("app.rollback", "deployment.rollback"),
        ("ops.action", "ops.operate"),
        ("ops.logs", "ops.logs"),
        ("ops.discover", "ops.refresh"),
        ("server.check", "server.check"),
    ],
)
def test_retry_alone_cannot_replay_any_kind(
    client: TestClient, db: Session, kind: str, permission: str
) -> None:
    params: dict[str, Any] = {}
    if kind == "template.apply":
        _publish_demo(db)
        params = {"template": {"name": "demo", "version": "1.0.0"}, "config_ref": ""}
    task, run = _seed_task(db, kind=kind, params=params)
    headers = _retry_only_headers(db)
    resp = client.post(
        f"/api/v1/tasks/{task.id}/retry", headers=headers, json={"reason": "again"}
    )
    assert resp.status_code == 403, resp.text
    assert permission in resp.json()["message"]
    db.refresh(run)
    assert run.status == RUN_FAILED
    assert run.attempt == 1


def test_operator_cannot_retry_a_middleware_template(
    client: TestClient, db: Session, operator_headers: dict[str, str]
) -> None:
    """Operator holds template.apply + task.retry, not middleware.install."""
    _publish_demo(db, category="middleware")
    task, run = _seed_task(
        db,
        kind="template.apply",
        params={"template": {"name": "demo", "version": "1.0.0"}, "config_ref": ""},
    )
    resp = client.post(
        f"/api/v1/tasks/{task.id}/retry",
        headers=operator_headers,
        json={"reason": "again"},
    )
    assert resp.status_code == 403, resp.text
    assert "middleware.install" in resp.json()["message"]
    db.refresh(run)
    assert run.attempt == 1


def test_operator_can_still_retry_own_kind_work(
    client: TestClient, db: Session, operator_headers: dict[str, str]
) -> None:
    """The dedicated-permission holder is not blocked: shift handover works."""
    task, run = _seed_task(db, kind="ops.action")
    resp = client.post(
        f"/api/v1/tasks/{task.id}/retry",
        headers=operator_headers,
        json={"reason": "again"},
    )
    assert resp.status_code == 200, resp.text
    db.refresh(run)
    assert run.attempt == 2


def test_resolve_retry_cannot_replay_a_deployment(
    client: TestClient, db: Session
) -> None:
    _task, run = _seed_task(db, kind="app.deploy", run_status=RUN_UNKNOWN)
    headers = _retry_only_headers(db)
    resp = client.post(
        f"/api/v1/task-runs/{run.id}/resolve",
        headers=headers,
        json={"verdict": "retry", "reason": "nothing landed"},
    )
    assert resp.status_code == 403, resp.text
    assert "deployment.create" in resp.json()["message"]
    db.refresh(run)
    assert run.status == RUN_UNKNOWN
    assert run.attempt == 1


def test_explicit_success_run_is_not_retried(
    client: TestClient, db: Session, admin_headers: dict[str, str]
) -> None:
    task, success_run = _seed_task(
        db, kind="server.check", run_status=RUN_SUCCESS, task_status=TASK_PARTIAL_SUCCESS
    )
    failed_run = TaskRun(
        task_id=task.id, server_id=2, server_snapshot_json={}, status=RUN_FAILED, attempt=1
    )
    db.add(failed_run)
    db.commit()

    resp = client.post(
        f"/api/v1/tasks/{task.id}/retry",
        headers=admin_headers,
        json={"reason": "run it again", "run_ids": [success_run.id]},
    )
    assert resp.status_code == 409, resp.text
    db.refresh(success_run)
    assert success_run.status == RUN_SUCCESS
    assert success_run.attempt == 1

    # The default (unlisted) retry still re-opens only the failed run.
    resp = client.post(
        f"/api/v1/tasks/{task.id}/retry",
        headers=admin_headers,
        json={"reason": "retry the failure"},
    )
    assert resp.status_code == 200, resp.text
    db.refresh(success_run)
    db.refresh(failed_run)
    assert success_run.attempt == 1
    assert failed_run.attempt == 2


# --------------------------------------------------------------------------
# config_ref binding
# --------------------------------------------------------------------------
def _apply_via_tasks(
    client: TestClient, headers: dict[str, str], server_id: int, config_ref: str
) -> Any:
    return client.post(
        "/api/v1/tasks",
        headers=headers,
        json={
            "kind": "template.apply",
            "params": {
                "template_name": "demo",
                "template_version": "1.0.0",
                "inputs": {},
                "config_ref": config_ref,
            },
            "targets": [{"server_id": server_id}],
        },
    )


def test_config_ref_must_be_an_active_env_file_bundle(
    client: TestClient, db: Session, operator_headers: dict[str, str]
) -> None:
    sid = _seed_server(db)
    _publish_demo(db)
    ssh_ref = _seed_credential(db, name="borrowed-ssh", kind="ssh_key")
    retired_ref = _seed_credential(
        db, name="retired-bundle", kind="env_file", status="retired"
    )
    bundle_ref = _seed_credential(db, name="real-bundle", kind="env_file")

    for ref in (ssh_ref, retired_ref, "cred:999999", "cred:cfg-1", "secret:1"):
        resp = _apply_via_tasks(client, operator_headers, sid, ref)
        assert resp.status_code == 422, f"{ref} -> {resp.status_code} {resp.text}"

    resp = _apply_via_tasks(client, operator_headers, sid, bundle_ref)
    assert resp.status_code == 201, resp.text


def test_environment_config_ref_must_be_an_env_file_bundle(
    client: TestClient, db: Session, admin_headers: dict[str, str]
) -> None:
    ssh_ref = _seed_credential(db, name="env-ssh", kind="ssh_key")
    bundle_ref = _seed_credential(db, name="env-bundle", kind="env_file")
    app = client.post(
        "/api/v1/applications",
        headers=admin_headers,
        json={"name": "billing-api", "runtime_type": "python", "run_user": "billing"},
    )
    assert app.status_code == 201, app.text
    app_id = app.json()["id"]
    env_body = {
        "name": "production",
        "service_name": "opspilot-billing",
        "unit_path": "/etc/systemd/system/opspilot-billing.service",
        "health_url": "http://127.0.0.1:8000/healthz",
    }
    resp = client.post(
        f"/api/v1/applications/{app_id}/environments",
        headers=admin_headers,
        json={**env_body, "config_ref": ssh_ref},
    )
    assert resp.status_code == 422, resp.text

    resp = client.post(
        f"/api/v1/applications/{app_id}/environments",
        headers=admin_headers,
        json={**env_body, "config_ref": bundle_ref},
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["config_ref"] == bundle_ref


def test_env_file_bundle_can_be_created_and_must_be_json(
    client: TestClient, db: Session, admin_headers: dict[str, str]
) -> None:
    resp = client.post(
        "/api/v1/credentials",
        headers=admin_headers,
        json={"name": "prod-bundle", "kind": "env_file", "secret": '{"DB_PASS": "x"}'},
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["kind"] == "env_file"

    resp = client.post(
        "/api/v1/credentials",
        headers=admin_headers,
        json={"name": "bad-bundle", "kind": "env_file", "secret": "not-json"},
    )
    assert resp.status_code == 422, resp.text
