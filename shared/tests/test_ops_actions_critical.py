"""Critical-service list must not be bypassable by naming variants.

Instance units (``postgresql@14-main.service``), systemd-escaped names
(``opspilot\\x2dapi.service``), the bare ``opspilot.service`` and Supervisor
``group:all`` whole-group operations all slipped past the original exact
name match.
"""

from __future__ import annotations

import pytest

from shared.ops_actions import OpsActionRefused, is_critical, plan_action, validate_target


@pytest.mark.parametrize(
    "name",
    [
        "postgresql@14-main.service",
        "mysql@8.service",
        "redis@cache.service",
        "docker@x.service",
        "opspilot.service",
        "opspilot-api.service",
        "opspilot\\x2dapi.service",
        "opspilot\\x2dworker.service",
        "systemd\\x2djournald.service",
        "ssh@.service",
        "supervisor.service",
    ],
)
def test_critical_name_variants_are_critical(name: str) -> None:
    assert is_critical(name)


@pytest.mark.parametrize(
    "name",
    ["nginx.service", "billing-api.service", "worker@1.service", "my-postgresql-exporter.service"],
)
def test_ordinary_services_are_not_critical(name: str) -> None:
    assert not is_critical(name)


def test_exact_instance_allowlist_unlocks_only_that_instance() -> None:
    allow = frozenset({"postgresql@14-main.service"})
    assert not is_critical("postgresql@14-main.service", allow_critical=allow)
    assert is_critical("postgresql@15-main.service", allow_critical=allow)


@pytest.mark.parametrize("name", ["all", "group:all", "group:*", "*", "group:"])
def test_supervisor_whole_group_targets_are_refused(name: str) -> None:
    with pytest.raises(OpsActionRefused):
        validate_target("supervisor", name)
    with pytest.raises(OpsActionRefused):
        plan_action("supervisor", name, "restart")


def test_supervisor_single_program_still_works() -> None:
    assert validate_target("supervisor", "group:worker-1") == "group:worker-1"
    assert plan_action("supervisor", "group:worker-1", "restart") == [
        ["supervisorctl", "restart", "group:worker-1"]
    ]
