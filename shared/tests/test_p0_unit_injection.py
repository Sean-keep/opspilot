"""P0 regression: config-file injection through deploy/template inputs.

A newline in ``module_name`` used to land verbatim in the systemd unit, so an
operator could append ``User=root`` and a second ``ExecStart=``. The same
shape of hole existed for template inputs, whose JSON Schema ``pattern`` /
``type`` / ``enum`` / bounds were never actually executed.
"""

from __future__ import annotations

import pytest

from shared.actions.render import RenderError, render
from shared.deploy_plan import (
    KIND_DEPLOY,
    DeployInputs,
    build_deploy_plan,
    render_env_file,
    render_unit_file,
)
from shared.templates import (
    TemplateError,
    plan_template_apply,
    validate_apply_inputs,
)

ROOT = "/opt/opspilot/apps/billing"


def _inputs(**overrides: object) -> DeployInputs:
    base: dict[str, object] = {
        "app_root": ROOT,
        "release_id": "1.4.2",
        "kind": KIND_DEPLOY,
        "release_version": "1.4.2",
        "artifact_url": "https://artifacts.example.internal/billing-1.4.2.tar.gz",
        "artifact_checksum": "0" * 64,
        "previous_release_id": "1.4.1",
        "run_user": "billing",
        "service_name": "opspilot-billing",
        "unit_path": "/etc/systemd/system/opspilot-billing.service",
        "python_version": "3.12",
        "health_url": "http://127.0.0.1:8080/healthz",
        "health_timeout_s": 5,
        "module_name": "billing.main",
        "app_port": 8080,
    }
    base.update(overrides)
    return DeployInputs(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "module_name",
    [
        "billing.main\nUser=root",
        "billing.main\r\nExecStart=/bin/sh",
        "billing.main --evil",
        "billing.main;id",
        "../billing",
        "billing..main",
        "9billing.main",
        "billing.main\n",
    ],
)
def test_module_name_injection_is_refused(module_name: str) -> None:
    with pytest.raises(ValueError, match="module_name"):
        build_deploy_plan(_inputs(module_name=module_name))
    with pytest.raises(ValueError, match="module_name"):
        render_unit_file(_inputs(module_name=module_name))


@pytest.mark.parametrize(
    "field,value",
    [
        ("run_user", "billing\nUser=root"),
        ("run_user", "root user"),
        ("app_root", "/opt/opspilot/apps/billing\nExecStart=/bin/sh"),
        ("app_root", "/opt/opspilot/apps/billing current"),
        ("service_name", "opspilot-billing\nUser=root"),
        ("unit_path", "/etc/systemd/system/x.service\nUser=root"),
        ("python_version", "3.12\nUser=root"),
        ("requirements", "requirements.lock\nUser=root"),
        ("health_url", "http://127.0.0.1:8080/healthz\nUser=root"),
        ("artifact_url", "https://example.internal/a.tar.gz\nUser=root"),
    ],
)
def test_unit_and_env_fields_reject_newlines_and_spaces(field: str, value: str) -> None:
    with pytest.raises(ValueError):
        build_deploy_plan(_inputs(**{field: value}))


def test_env_file_reserved_values_reject_newlines() -> None:
    with pytest.raises(ValueError):
        render_env_file(_inputs(run_user="billing\nINJECTED=1"))


def test_a_normal_module_name_still_renders() -> None:
    unit = render_unit_file(_inputs())
    assert "ExecStart=/opt/opspilot/apps/billing/current/venv/bin/python -m billing.main" in unit


# --------------------------------------------------------------------------
# Template inputs: the JSON Schema is executed, not just described
# --------------------------------------------------------------------------
SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["module_name", "app_port", "mode"],
    "properties": {
        "module_name": {
            "type": "string",
            "pattern": r"^[a-z_][a-z0-9_]{0,63}(\.[a-z_][a-z0-9_]{0,63}){0,3}$",
        },
        "app_port": {"type": "integer", "minimum": 1, "maximum": 65535},
        "mode": {"type": "string", "enum": ["safe", "fast"]},
        "ratio": {"type": "number", "minimum": 0, "maximum": 1},
        "label": {"type": "string", "minLength": 2, "maxLength": 8},
    },
}


@pytest.mark.parametrize(
    "inputs",
    [
        {"module_name": "app.main\nUser=root", "app_port": 8000, "mode": "safe"},
        {"module_name": "app.main", "app_port": "8000", "mode": "safe"},
        {"module_name": "app.main", "app_port": True, "mode": "safe"},
        {"module_name": "app.main", "app_port": 0, "mode": "safe"},
        {"module_name": "app.main", "app_port": 70000, "mode": "safe"},
        {"module_name": "app.main", "app_port": 8000, "mode": "evil"},
        {"module_name": "app.main", "app_port": 8000, "mode": "safe", "ratio": 2},
        {"module_name": "app.main", "app_port": 8000, "mode": "safe", "label": "x"},
        {"module_name": 42, "app_port": 8000, "mode": "safe"},
    ],
)
def test_inputs_schema_is_enforced(inputs: dict[str, object]) -> None:
    assert validate_apply_inputs(SCHEMA, inputs), inputs


def test_valid_inputs_pass_the_schema() -> None:
    ok = {"module_name": "app.main", "app_port": 8000, "mode": "safe", "ratio": 0.5}
    assert validate_apply_inputs(SCHEMA, ok) == []


def _apply_body(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "template": {"name": "demo", "version": "1.0.0", "checksum": "b" * 64},
        "spec": {
            "api_version": "v1",
            "name": "demo",
            "version": "1.0.0",
            "description": "fixture",
            "inputs_schema": "schemas/inputs.schema.json",
            "steps": [
                {
                    "key": "render_unit",
                    "action": "file.render",
                    "params": {
                        "path": "/etc/systemd/system/demo.service",
                        "content": "ExecStart=/usr/bin/python -m {{ inputs.module_name }}\n",
                        "mode": "0644",
                    },
                }
            ],
        },
        "inputs_schema": SCHEMA,
        "inputs": {"module_name": "app.main", "app_port": 8000, "mode": "safe"},
        "config_ref": "",
    }
    body.update(overrides)
    return body


def test_plan_refuses_a_spec_that_does_not_match_the_ref() -> None:
    body = _apply_body()
    spec = dict(body["spec"])  # type: ignore[arg-type]
    spec["name"] = "other"
    body["spec"] = spec
    with pytest.raises(TemplateError, match="does not match"):
        plan_template_apply(body)


def test_plan_refuses_inputs_that_violate_the_schema() -> None:
    body = _apply_body(
        inputs={"module_name": "app.main\nUser=root", "app_port": 8000, "mode": "safe"}
    )
    with pytest.raises(TemplateError):
        plan_template_apply(body)


def test_render_refuses_newline_in_a_substituted_value() -> None:
    with pytest.raises(RenderError):
        render("User={{ inputs.app_user }}\n", {"app_user": "billing\nUser=root"})
    with pytest.raises(RenderError):
        render("-m {{ inputs.module_name }}\n", {"module_name": "app.main --evil"})
