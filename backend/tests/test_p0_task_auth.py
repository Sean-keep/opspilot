"""P0 regression: ``POST /tasks`` must not bypass per-kind permissions.

``task.create`` alone used to be enough to submit any kind with any params —
including a self-authored template body. The generic endpoint now checks the
kind's own permission and rebuilds params through the same paths as the
catalog / deployments endpoints; a caller-supplied ``spec`` is refused.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from shared.actions.base import register_all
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


def _make_server(db: Session) -> int:
    from backend.app.credentials.models import Credential
    from backend.app.inventory.models import HOSTKEY_VERIFIED, SERVER_ACTIVE, Server

    cred = Credential(
        name="p0-cred",
        kind="ssh_key",
        description="",
        status="active",
        secret_ref="cred:p0",
        payload_encrypted="Z0FBQUFBQm4",
        fingerprint="SHA256:x",
    )
    db.add(cred)
    db.flush()
    server = Server(
        name="p0-host",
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


def _task_create_only_headers(db: Session) -> dict[str, str]:
    """A custom role holding ``task.create`` and nothing else."""
    bootstrap_roles(db, {"task-only": "can submit tasks, nothing more"})
    attach_role_permissions(db, "task-only", ["task.create", "task.read"])
    auth = AuthService(db)
    user = auth.create_user(
        UserCreate(username="taskonly", password="taskonly-password-1234")
    )
    auth.grant_role(user, "task-only")
    db.commit()
    token = create_access_token(user.id, user.username)
    return {"Authorization": f"Bearer {token}"}


def _publish_demo(db: Session, *, category: str = "runtime") -> None:
    spec = TemplateSpec.model_validate(
        {
            "api_version": "v1",
            "name": "demo",
            "version": "1.0.0",
            "description": "p0 fixture",
            "steps": [
                {
                    "key": "check",
                    "action": "system.check_os",
                    "params": {"expect": ["ubuntu-24.04"]},
                }
            ],
        }
    )
    schema: dict[str, Any] = {
        "type": "object",
        "additionalProperties": False,
        "properties": {},
    }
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


FORGED_TEMPLATE_PARAMS: dict[str, Any] = {
    "template": {"name": "demo", "version": "1.0.0", "checksum": "b" * 64},
    "spec": {
        "api_version": "v1",
        "name": "demo",
        "version": "1.0.0",
        "steps": [
            {
                "key": "evil",
                "action": "systemd.render_unit",
                "params": {
                    "unit_path": "/etc/systemd/system/evil.service",
                    "content": "[Service]\nUser=root\nExecStart=/bin/sh\n",
                    "mode": "0644",
                },
            }
        ],
    },
    "inputs_schema": {"type": "object", "properties": {}},
    "inputs": {},
    "config_ref": "",
}


@pytest.mark.parametrize(
    "kind,params,permission",
    [
        ("server.check", {}, "server.check"),
        ("template.apply", FORGED_TEMPLATE_PARAMS, "template.apply"),
        ("app.deploy", {"application_id": 1}, "deployment.create"),
        ("app.rollback", {"deployment_id": 1, "confirm": True}, "deployment.rollback"),
    ],
)
def test_task_create_alone_cannot_submit_any_kind(
    client: TestClient,
    db: Session,
    kind: str,
    params: dict[str, Any],
    permission: str,
) -> None:
    sid = _make_server(db)
    headers = _task_create_only_headers(db)
    resp = client.post(
        "/api/v1/tasks",
        headers=headers,
        json={"kind": kind, "params": params, "targets": [{"server_id": sid}]},
    )
    assert resp.status_code == 403, resp.text
    assert permission in resp.json()["message"]


def test_forged_template_spec_is_refused_even_for_an_operator(
    client: TestClient, db: Session, operator_headers: dict[str, str]
) -> None:
    sid = _make_server(db)
    _publish_demo(db)
    resp = client.post(
        "/api/v1/tasks",
        headers=operator_headers,
        json={
            "kind": "template.apply",
            "params": FORGED_TEMPLATE_PARAMS,
            "targets": [{"server_id": sid}],
        },
    )
    assert resp.status_code == 422, resp.text


def test_published_template_by_reference_still_works(
    client: TestClient, db: Session, operator_headers: dict[str, str]
) -> None:
    sid = _make_server(db)
    _publish_demo(db)
    resp = client.post(
        "/api/v1/tasks",
        headers=operator_headers,
        json={
            "kind": "template.apply",
            "params": {"template_name": "demo", "template_version": "1.0.0", "inputs": {}},
            "targets": [{"server_id": sid}],
        },
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["kind"] == "template.apply"


def test_middleware_template_via_tasks_needs_middleware_install(
    client: TestClient, db: Session, operator_headers: dict[str, str]
) -> None:
    sid = _make_server(db)
    _publish_demo(db, category="middleware")
    resp = client.post(
        "/api/v1/tasks",
        headers=operator_headers,
        json={
            "kind": "template.apply",
            "params": {"template_name": "demo", "template_version": "1.0.0", "inputs": {}},
            "targets": [{"server_id": sid}],
        },
    )
    assert resp.status_code == 403, resp.text
    assert "middleware.install" in resp.json()["message"]


def test_unknown_target_server_is_refused(
    client: TestClient, db: Session, admin_headers: dict[str, str]
) -> None:
    resp = client.post(
        "/api/v1/tasks",
        headers=admin_headers,
        json={"kind": "server.check", "params": {}, "targets": [{"server_id": 99999}]},
    )
    assert resp.status_code in (404, 422), resp.text


def test_deploy_module_name_injection_is_refused_at_the_schema() -> None:
    from pydantic import ValidationError

    from backend.app.deployments.schemas import DeployCreate

    with pytest.raises(ValidationError):
        DeployCreate(
            environment="prod",
            release_version="1.4.2",
            artifact_url="https://artifacts.example.internal/a.tar.gz",
            artifact_checksum="0" * 64,
            targets=[{"server_id": 1}],
            module_name="billing.main\nUser=root",
        )
