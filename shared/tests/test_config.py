"""Settings that are themselves a security boundary must be hard to mis-set.

``OPSPILOT_ALLOWED_WRITE_PREFIXES`` decides where a template may write on a
remote host. A silent misconfiguration there is not a typo — it is a widened
boundary — so every entry is normalised and the shapes that would widen past
what the operator wrote are refused at load time, not at the first write.
"""

from __future__ import annotations

import pytest

from shared.config import Settings, _normalise_write_prefix


# ==========================================================================
# Normalising a single prefix
# ==========================================================================
def test_a_prefix_is_normalised_to_a_directory_form() -> None:
    assert _normalise_write_prefix("/opt/20kpay") == "/opt/20kpay/"
    assert _normalise_write_prefix("  /opt/20kpay/  ") == "/opt/20kpay/"
    assert _normalise_write_prefix("/opt/20kpay//api///") == "/opt/20kpay/api/"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "/",
        "//",
        "relative/path",
        "opt/opspilot/apps",
        "/opt/../etc",
        "/opt/../../etc/passwd",
        "/opt/app\x00",
        "/opt/app\n",
    ],
)
def test_a_prefix_that_would_widen_past_what_was_written_is_refused(raw: str) -> None:
    with pytest.raises(ValueError):
        _normalise_write_prefix(raw)


# ==========================================================================
# The setting itself
# ==========================================================================
def test_an_empty_setting_means_the_product_defaults() -> None:
    assert Settings(allowed_write_prefixes="").write_prefixes() == ()
    assert Settings().write_prefixes() == ()


def test_entries_are_split_trimmed_and_normalised() -> None:
    settings = Settings(allowed_write_prefixes=" /opt/20kpay , /www/python/ , , ")
    assert settings.write_prefixes() == ("/opt/20kpay/", "/www/python/")


def test_one_bad_entry_refuses_the_whole_setting() -> None:
    """Never "the good ones apply and the bad one is quietly dropped"."""
    with pytest.raises(ValueError):
        Settings(allowed_write_prefixes="/opt/20kpay/, /")


# ==========================================================================
# Ops critical-service allowlist (运维管理)
# ==========================================================================
def test_ops_critical_allowlist_exact_names() -> None:
    assert Settings().ops_critical_allowlist() == frozenset()
    settings = Settings(ops_operate_critical_allowlist=" redis-server , nginx.service ,, ")
    assert settings.ops_critical_allowlist() == frozenset({"redis-server", "nginx.service"})


@pytest.mark.parametrize("raw", ["*", "redis-*", "ssh;id", "my service", "$(id)"])
def test_ops_critical_allowlist_refuses_wildcards_and_shell(raw: str) -> None:
    with pytest.raises(ValueError):
        Settings(ops_operate_critical_allowlist=raw)
    """Never "the good ones apply and the bad one is quietly dropped"."""
    with pytest.raises(ValueError):
        Settings(allowed_write_prefixes="/opt/20kpay/, /")


# ==========================================================================
# Production fail-fast
# ==========================================================================
def test_production_without_secrets_refuses_to_start() -> None:
    with pytest.raises(ValueError, match="production configuration incomplete"):
        Settings(env="production", secret_key="", db_password="", master_key="")


def test_production_with_short_secret_key_refuses_to_start() -> None:
    with pytest.raises(ValueError, match="OPSPILOT_SECRET_KEY"):
        Settings(
            env="production",
            secret_key="short",
            db_password="db-pass",
            master_key="x" * 44,
        )


def test_production_with_complete_secrets_starts() -> None:
    settings = Settings(
        env="production",
        secret_key="s" * 48,
        db_password="db-pass",
        master_key="x" * 44,
    )
    assert settings.env == "production"


def test_dev_without_secrets_still_starts() -> None:
    assert Settings(env="dev", secret_key="", db_password="", master_key="").env == "dev"
