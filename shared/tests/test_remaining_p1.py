"""Remaining-P1 shared regressions: DNS rebinding + action parameter tightening."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from shared.actions.base import register_all, resolve
from shared.actions.builtin import check_resolved_addresses
from shared.actions.params import Packages
from shared.config import clear_settings_cache
from shared.executor.port import ExecContext, ExecResult

CTX = ExecContext(host="h", port=22, user="ops",
                  host_key_fingerprint="SHA256:" + "A" * 43)


class Port:
    def __init__(self, getent_stdout: str) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.getent_stdout = getent_stdout

    def run(self, ctx: Any, argv: Sequence[str], stdin: Any = None) -> ExecResult:
        tokens = tuple(argv)
        self.calls.append(tokens)
        if tokens[0] == "getent":
            return ExecResult(0, self.getent_stdout, "", tokens)
        return ExecResult(0, "200", "", tokens)


def test_resolved_metadata_and_private_refused() -> None:
    for addr in ("169.254.169.254", "10.0.0.5", "127.0.0.1", "::1"):
        with pytest.raises(ValueError):
            check_resolved_addresses(
                "https://artifacts.example.com/a.tgz", [addr], purpose="artifact",
                allowed_hosts=frozenset({"*.example.com"}),
            )
    # Mixed answers are the rebinding shape: refuse even with a public one.
    with pytest.raises(ValueError):
        check_resolved_addresses(
            "https://artifacts.example.com/a.tgz",
            ["93.184.216.34", "10.0.0.5"], purpose="artifact",
            allowed_hosts=frozenset({"*.example.com"}),
        )
    # Exact allowlisted internal mirror may resolve private.
    assert check_resolved_addresses(
        "https://mirror.internal/a.tgz", ["10.0.0.5"], purpose="artifact",
        allowed_hosts=frozenset({"mirror.internal"}),
    ) == "10.0.0.5"
    # Health: loopback in default CIDRs, LAN not.
    assert check_resolved_addresses(
        "http://app.internal:8080/healthz", ["127.0.0.1"], purpose="health",
    ) == "127.0.0.1"
    with pytest.raises(ValueError):
        check_resolved_addresses(
            "http://app.internal:8080/healthz", ["10.0.0.5"], purpose="health",
        )
    with pytest.raises(ValueError):
        check_resolved_addresses(
            "https://x.example.com/a", [], purpose="artifact",
        )


def test_fetch_pins_validated_ip_and_refuses_rebinding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPSPILOT_ARTIFACT_ALLOWED_HOSTS", "artifacts.example.com")
    clear_settings_cache()
    register_all()
    try:
        evil = Port("169.254.169.254 STREAM artifacts.example.com\n")
        result = resolve("app.fetch_release", evil).run(CTX, {
            "app_root": "/opt/opspilot/apps/demo", "release_id": "1",
            "source": "https://artifacts.example.com/app.tgz",
        })
        assert result.ok is False
        assert not any(c[0] == "curl" for c in evil.calls)

        good = Port("93.184.216.34 STREAM artifacts.example.com\n")
        result = resolve("app.fetch_release", good).run(CTX, {
            "app_root": "/opt/opspilot/apps/demo", "release_id": "1",
            "source": "https://artifacts.example.com/app.tgz",
        })
        assert result.ok, result.summary
        curl = next(c for c in good.calls if c[0] == "curl")
        assert "--resolve" in curl
        assert "artifacts.example.com:443:93.184.216.34" in curl
    finally:
        clear_settings_cache()


def test_shell_allowlist_and_python_package() -> None:
    register_all()
    port = Port("")
    with pytest.raises(ValueError):
        resolve("system.ensure_user", port).run(
            CTX, {"username": "app", "shell": "/opt/app/evil.sh"})
    with pytest.raises(ValueError):
        resolve("system.ensure_user", port).run(
            CTX, {"username": "app", "shell": "/bin/bash\n"})
    for package in ("curl", "python3.12-venv;id", "python3.12-venv\n", "-y"):
        with pytest.raises(ValueError):
            resolve("python.ensure_runtime", port).run(
                CTX, {"version": "3.12", "package": package})


def test_package_names_fullmatch_not_prefix() -> None:
    adapter = TypeAdapter(Packages)
    assert adapter.validate_python(["python3.12-venv"]) == ["python3.12-venv"]
    for bad in (["nginx\n"], ["nginx;id"], ["nginx "], ["NGINX"]):
        with pytest.raises(ValidationError):
            adapter.validate_python(bad)


def test_mapped_and_nat64_metadata_refused() -> None:
    from shared.actions.builtin import check_url

    for addr in (
        "::ffff:169.254.169.254",   # IPv4-mapped metadata
        "64:ff9b::a9fe:a9fe",       # NAT64 well-known prefix -> 169.254.169.254
        "64:ff9b:1::a9fe:a9fe",     # local-use NAT64: whole prefix refused
        "::ffff:10.0.0.5",          # mapped private
        "64:ff9b::a00:5",           # NAT64 -> 10.0.0.5
        "2002:a9fe:a9fe::1",        # 6to4 relay = metadata address
    ):
        with pytest.raises(ValueError):
            check_resolved_addresses(
                "https://artifacts.example.com/a.tgz", [addr],
                purpose="artifact",
                allowed_hosts=frozenset({"*.example.com"}),
            )
        with pytest.raises(ValueError):
            check_url(f"http://[{addr}]/latest/meta-data/", purpose="artifact")
    # Mapped public address is still public.
    assert check_resolved_addresses(
        "https://artifacts.example.com/a.tgz", ["::ffff:93.184.216.34"],
        purpose="artifact", allowed_hosts=frozenset({"*.example.com"}),
    ) == "::ffff:93.184.216.34"


def test_health_dual_stack_loopback() -> None:
    from shared.actions.builtin import check_url

    # Literal [::1] health URL and dual-stack answers are loopback.
    assert check_url("http://[::1]:8080/healthz", purpose="health")
    assert check_url("http://[::ffff:127.0.0.1]:8080/healthz", purpose="health")
    # Even with only the v4 CIDR configured (existing deployments).
    assert check_url(
        "http://[::1]:8080/healthz", purpose="health",
        allowed_cidrs=("127.0.0.0/8",),
    )
    pin = check_resolved_addresses(
        "http://app.internal:8080/healthz", ["::1", "127.0.0.1"],
        purpose="health", allowed_cidrs=("127.0.0.0/8",),
    )
    assert pin == "127.0.0.1"  # prefer the v4 loopback pin
    # Non-loopback v6 health targets still refuse.
    with pytest.raises(ValueError):
        check_url("http://[fd00::1]:8080/healthz", purpose="health")
    with pytest.raises(ValueError):
        check_resolved_addresses(
            "http://app.internal:8080/healthz", ["::ffff:10.0.0.5"],
            purpose="health",
        )
