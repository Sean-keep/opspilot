"""Batch-3 review regressions: SSRF, tar escape, file.render, deploy surface.

Each test pins one finding from the code-level review (P1-10/11/12/13/15):
artifact fetches honour the configured allowlist and re-check every redirect,
tar members are pre-screened before unpacking, ``file.render`` never exposes
contents at a loose mode and never reports success after a failed chmod, and
the compose quickstart / deploy script keep their loopback + backup-first
promises.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from shared.actions.base import register_all, resolve
from shared.actions.builtin import check_url, validate_tar_listing
from shared.config import clear_settings_cache
from shared.executor.port import ExecContext, ExecResult

CTX = ExecContext(
    host="testhost",
    port=22,
    user="opstest",
    host_key_fingerprint="SHA256:" + "A" * 43,
)
REPO = Path(__file__).resolve().parents[2]


class QueuePort:
    """Answers by argv[0], consuming a queue per program when scripted."""

    def __init__(self, responses: dict[str, list[ExecResult]] | None = None) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.responses = {k: list(v) for k, v in (responses or {}).items()}
        self.default = ExecResult(exit_code=0, stdout="", stderr="", argv=())

    def run(self, ctx, argv: Sequence[str], *, stdin=None) -> ExecResult:  # type: ignore[no-untyped-def]
        tokens = tuple(argv)
        self.calls.append(tokens)
        if tokens[0] == "getent" and "getent" not in self.responses:
            host = tokens[-1]
            ip = "127.0.0.1" if "internal" in host else "93.184.216.34"
            return ExecResult(0, f"{ip} STREAM {host}\n", "", tokens)
        queue = self.responses.get(tokens[0])
        canned = queue.pop(0) if queue else self.default
        return ExecResult(canned.exit_code, canned.stdout, canned.stderr, tokens)

    def joined(self) -> list[str]:
        return [" ".join(c) for c in self.calls]


def _ok(stdout: str = "") -> ExecResult:
    return ExecResult(exit_code=0, stdout=stdout, stderr="", argv=())


def _fail(stderr: str = "boom") -> ExecResult:
    return ExecResult(exit_code=1, stdout="", stderr=stderr, argv=())


@pytest.fixture(autouse=True)
def _clean_settings(monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    for key in ("OPSPILOT_ENV", "OPSPILOT_ARTIFACT_ALLOWED_HOSTS",
                "OPSPILOT_HEALTHCHECK_ALLOWED_CIDRS"):
        monkeypatch.delenv(key, raising=False)
    clear_settings_cache()
    yield
    clear_settings_cache()


# ==========================================================================
# SSRF: artifact allowlist
# ==========================================================================
def test_check_url_refuses_private_ip_literal_for_artifacts() -> None:
    for url in ("https://10.0.0.5/app.tgz", "https://192.168.1.9/app.tgz",
                "https://172.16.0.1/app.tgz", "https://127.0.0.1:8443/app.tgz",
                "https://[::1]/app.tgz"):
        with pytest.raises(ValueError):
            check_url(url, label="source", purpose="artifact")


def test_check_url_artifact_allowlist_is_enforced() -> None:
    allowed = frozenset({"artifacts.example.com", "*.cdn.example.com"})
    assert check_url("https://artifacts.example.com/a.tgz", purpose="artifact",
                     allowed_hosts=allowed)
    assert check_url("https://eu.cdn.example.com/a.tgz", purpose="artifact",
                     allowed_hosts=allowed)
    for url in ("https://evil.example.com/a.tgz", "https://cdn.example.com/a.tgz",
                "https://artifacts.example.com.evil.com/a.tgz"):
        with pytest.raises(ValueError):
            check_url(url, purpose="artifact", allowed_hosts=allowed)


def test_check_url_explicitly_allowlisted_private_mirror_is_allowed() -> None:
    # An operator who runs an internal artifact mirror names it explicitly;
    # that exact host is then exempt from the private-range refusal.
    assert check_url("https://10.0.0.5:8443/a.tgz", purpose="artifact",
                     allowed_hosts=frozenset({"10.0.0.5"}))


def test_fetch_release_in_production_without_allowlist_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPSPILOT_ENV", "production")
    monkeypatch.setenv("OPSPILOT_SECRET_KEY", "x" * 40)
    monkeypatch.setenv("OPSPILOT_DB_PASSWORD", "pw")
    monkeypatch.setenv("OPSPILOT_MASTER_KEY", "k")
    clear_settings_cache()
    register_all()
    port = QueuePort()
    with pytest.raises(ValueError, match="ARTIFACT_ALLOWED_HOSTS"):
        resolve("app.fetch_release", port).run(
            CTX,
            {"app_root": "/opt/opspilot/apps/demo", "release_id": "1",
             "source": "https://example.com/app.tgz"},
        )
    assert port.calls == []


def test_fetch_release_rechecks_redirect_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPSPILOT_ARTIFACT_ALLOWED_HOSTS", "artifacts.example.com")
    clear_settings_cache()
    register_all()
    port = QueuePort({"curl": [_ok("302 https://169.254.169.254/latest/meta-data/")]})
    result = resolve("app.fetch_release", port).run(
        CTX,
        {"app_root": "/opt/opspilot/apps/demo", "release_id": "1",
         "source": "https://artifacts.example.com/app.tgz"},
    )
    assert result.ok is False
    curls = [c for c in port.joined() if c.startswith("curl ")]
    assert len(curls) == 1, "the redirect to the metadata address must not be followed"
    assert "-L" not in curls[0].split()


def test_fetch_release_follows_allowlisted_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "OPSPILOT_ARTIFACT_ALLOWED_HOSTS", "artifacts.example.com,cdn.example.com"
    )
    clear_settings_cache()
    register_all()
    port = QueuePort(
        {"curl": [_ok("302 https://cdn.example.com/app.tgz"), _ok("200")]}
    )
    result = resolve("app.fetch_release", port).run(
        CTX,
        {"app_root": "/opt/opspilot/apps/demo", "release_id": "1",
         "source": "https://artifacts.example.com/app.tgz"},
    )
    assert result.ok
    curls = [c for c in port.joined() if c.startswith("curl ")]
    assert len(curls) == 2
    assert curls[1].endswith("https://cdn.example.com/app.tgz")


def test_http_check_private_target_must_be_in_healthcheck_cidrs() -> None:
    # Default healthcheck CIDRs are loopback only: a LAN address is refused
    # until the operator widens OPSPILOT_HEALTHCHECK_ALLOWED_CIDRS.
    with pytest.raises(ValueError):
        check_url("http://10.0.0.5:8080/healthz", purpose="health")
    assert check_url("http://127.0.0.1:8080/healthz", purpose="health")
    assert check_url(
        "http://10.0.0.5:8080/healthz", purpose="health",
        allowed_cidrs=("10.0.0.0/8",),
    )


# ==========================================================================
# tar unpack pre-screen
# ==========================================================================
def _listing(*lines: str) -> str:
    return "\n".join(lines) + "\n"


def test_tar_listing_accepts_a_normal_release() -> None:
    listing = _listing(
        "drwxr-xr-x app/app 0 2026-01-01 00:00 app-1.0/",
        "-rw-r--r-- app/app 12 2026-01-01 00:00 app-1.0/main.py",
        "lrwxrwxrwx app/app 0 2026-01-01 00:00 app-1.0/current -> releases/1",
    )
    assert validate_tar_listing(listing) == []


@pytest.mark.parametrize(
    "line",
    [
        "-rw-r--r-- app/app 12 2026-01-01 00:00 /etc/cron.d/evil",
        "-rw-r--r-- app/app 12 2026-01-01 00:00 app-1.0/../../etc/evil",
        "-rw-r--r-- app/app 12 2026-01-01 00:00 ../evil",
        "lrwxrwxrwx app/app 0 2026-01-01 00:00 app-1.0/link -> /etc",
        "lrwxrwxrwx app/app 0 2026-01-01 00:00 app-1.0/link -> ../../etc",
        "hrwxr-xr-x app/app 0 2026-01-01 00:00 app-1.0/hard link to /etc/shadow",
        "crw-r--r-- app/app 0 2026-01-01 00:00 app-1.0/dev0",
        "prw-r--r-- app/app 0 2026-01-01 00:00 app-1.0/fifo",
    ],
)
def test_tar_listing_refuses_escaping_members(line: str) -> None:
    assert validate_tar_listing(_listing(line)) != []


def test_tar_listing_refuses_writes_through_a_symlinked_dir() -> None:
    listing = _listing(
        "lrwxrwxrwx app/app 0 2026-01-01 00:00 app-1.0/data -> shared/data",
        "-rw-r--r-- app/app 12 2026-01-01 00:00 app-1.0/data/pwned",
    )
    assert validate_tar_listing(listing) != []


def test_install_release_screens_members_before_unpacking() -> None:
    register_all()
    evil = _listing("-rw-r--r-- app/app 12 2026-01-01 00:00 app-1.0/../../etc/evil")
    port = QueuePort(
        {
            "test": [_fail()],  # release dir missing
            "tar": [_ok(evil)],
        }
    )
    result = resolve("app.install_release", port).run(
        CTX, {"app_root": "/opt/opspilot/apps/demo", "release_id": "1.0"}
    )
    assert result.ok is False
    tar_calls = [c for c in port.joined() if c.startswith("tar ")]
    assert len(tar_calls) == 1 and "-tvzf" in tar_calls[0], "must list, never unpack"
    assert any(c.startswith("rm -rf --") for c in port.joined())


# ==========================================================================
# file.render
# ==========================================================================
@pytest.mark.parametrize("mode", ["4755", "2755", "1755", "0644x", "644\n", "888", "06444"])
def test_file_render_mode_must_fully_match(mode: str) -> None:
    register_all()
    port = QueuePort()
    with pytest.raises(ValueError):
        resolve("file.render", port).run(
            CTX,
            {"path": "/opt/opspilot/apps/demo/app.env", "content": "x", "mode": mode},
        )
    assert port.calls == []


def test_file_render_creates_tmp_at_0600_before_writing_content() -> None:
    register_all()
    port = QueuePort()
    result = resolve("file.render", port).run(
        CTX,
        {"path": "/opt/opspilot/apps/demo/app.env", "content": "SECRET=1",
         "mode": "0644", "backup": False},
    )
    assert result.ok
    joined = port.joined()
    created = next(i for i, c in enumerate(joined) if c.startswith("install -m 0600"))
    wrote = next(i for i, c in enumerate(joined) if c.startswith("dd "))
    assert created < wrote, "contents must never sit in a default-mode file"
    # A pre-planted symlink at the tmp path must be removed, not followed.
    removed = next(i for i, c in enumerate(joined) if c.startswith("rm -f --"))
    assert removed < created


def test_file_render_failed_chmod_is_a_failure_not_a_success() -> None:
    register_all()
    port = QueuePort({"chmod": [_fail("operation not permitted")]})
    result = resolve("file.render", port).run(
        CTX,
        {"path": "/opt/opspilot/apps/demo/app.env", "content": "x",
         "mode": "0600", "backup": False},
    )
    assert result.ok is False
    assert not any(c.startswith("mv ") for c in port.joined())


def test_file_render_directory_failed_chmod_is_a_failure() -> None:
    register_all()
    port = QueuePort({"chmod": [_fail()]})
    result = resolve("file.render", port).run(
        CTX,
        {"path": "/opt/opspilot/apps/demo/conf", "kind": "directory", "mode": "0750"},
    )
    assert result.ok is False


# ==========================================================================
# Compose + deploy script surface
# ==========================================================================
def test_compose_quickstart_binds_loopback_only() -> None:
    compose = (REPO / "docker-compose.yml").read_text(encoding="utf-8")
    assert '"127.0.0.1:${OPSPILOT_QUICKSTART_PORT:-8088}:80"' in compose
    assert '"${OPSPILOT_QUICKSTART_PORT:-8088}:80"' not in compose
    assert "WARNING" in compose and "dev" in compose


def test_deploy_script_backs_up_before_sync_and_refuses_lost_master_key() -> None:
    script = (REPO / "scripts/deploy-ubuntu.sh").read_text(encoding="utf-8")
    assert script.index("backup_database") < script.index("syncing code")
    assert "ALLOW_GENERATE_MASTER_KEY" in script
    assert "deploy-state.env" in script
    # nginx / uvicorn access logs must not record the query string (SSE ticket).
    assert "$request_uri" not in script
    assert "--no-access-log" in script


def test_nginx_quickstart_log_format_drops_query_string() -> None:
    conf = (REPO / "deploy/quickstart-nginx.conf").read_text(encoding="utf-8")
    assert "log_format" in conf and "$uri" in conf
    assert "$request_uri" not in conf and '"$request ' not in conf
