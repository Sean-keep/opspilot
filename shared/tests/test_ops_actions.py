"""Ops operate/logs: argv whitelist, critical list, verified outcomes.

The fake port speaks in real command output shapes (``systemctl show``
blocks, ``supervisorctl status`` lines, journal lines) so the parsing
contract is pinned, not just the happy path. The regression that matters
most is 假成功: a remote command that fails — or exits 0 while the unit
stays down — must come back as failure with the remote stderr attached.
"""

from __future__ import annotations

from typing import Any

import pytest

from shared.executor.port import ExecContext, ExecResult
from shared.executor.ssh import _read_capped, _TailBuffer
from shared.ops_actions import (
    LOG_BYTE_CAP,
    OpsActionRefused,
    capabilities_for,
    execute_action,
    fetch_logs,
    is_critical,
    make_ops_task_id,
    plan_action,
    resolve_effective,
)

CTX = ExecContext(host="10.0.0.44", port=22, user="opstest", host_key_fingerprint="SHA256:x")


def _show(unit: str, *, active: str = "active", sub: str = "running", ufs: str = "enabled") -> str:
    return (
        f"Id={unit}\nLoadState=loaded\nActiveState={active}\n"
        f"SubState={sub}\nUnitFileState={ufs}\n"
    )


class FakePort:
    """Scripted transport: exact argv -> ExecResult, in call order."""

    def __init__(self, script: dict[tuple[str, ...], ExecResult] | None = None) -> None:
        self.script = script or {}
        self.calls: list[tuple[str, ...]] = []
        self.contexts: list[ExecContext] = []

    def run(self, ctx: ExecContext, argv: Any, *, stdin: Any = None) -> ExecResult:
        argv_tuple = tuple(str(a) for a in argv)
        self.calls.append(argv_tuple)
        self.contexts.append(ctx)
        if argv_tuple in self.script:
            return self.script[argv_tuple]
        return ExecResult(0, "", "", argv_tuple)


def _systemd_port(
    unit: str,
    *,
    before: str,
    after: str,
    mutating: dict[tuple[str, ...], ExecResult] | None = None,
) -> FakePort:
    show = (
        "systemctl",
        "show",
        "--property=Id,LoadState,ActiveState,SubState,UnitFileState",
        "--",
        unit,
    )
    port = FakePort(mutating)
    original_run = port.run
    shows = iter([before, after])

    def run(ctx: ExecContext, argv: Any, *, stdin: Any = None) -> ExecResult:
        if tuple(str(a) for a in argv) == show:
            port.calls.append(show)
            port.contexts.append(ctx)
            return ExecResult(0, next(shows), "", show)
        return original_run(ctx, argv, stdin=stdin)

    port.run = run  # type: ignore[method-assign]
    return port


# --------------------------------------------------------------------------
# argv whitelist / semantics
# --------------------------------------------------------------------------
def test_systemd_plan_is_fixed_argv() -> None:
    assert plan_action("systemd", "nginx.service", "restart") == [
        ["sudo", "-n", "/usr/bin/systemctl", "restart", "--", "nginx.service"]
    ]
    assert plan_action("systemd", "nginx.service", "stop") == [
        ["sudo", "-n", "/usr/bin/systemctl", "stop", "--", "nginx.service"]
    ]
    # 关闭 = disable + stop; 启用 = enable + start (two argv, partial-safe).
    assert [a[3] for a in plan_action("systemd", "nginx.service", "disable")] == [
        "disable",
        "stop",
    ]
    assert [a[3] for a in plan_action("systemd", "nginx.service", "enable")] == [
        "enable",
        "start",
    ]


def test_supervisor_plan_and_autostart_refusal() -> None:
    assert plan_action("supervisor", "webapp", "restart") == [
        ["supervisorctl", "restart", "webapp"]
    ]
    assert plan_action("supervisor", "group:webapp", "stop") == [
        ["supervisorctl", "stop", "group:webapp"]
    ]
    for action in ("disable", "enable"):
        with pytest.raises(OpsActionRefused) as excinfo:
            plan_action("supervisor", "webapp", action)
        assert "autostart" in str(excinfo.value)
        assert "未执行任何命令" in str(excinfo.value)


@pytest.mark.parametrize(
    "source,name",
    [
        ("systemd", "nginx.service; rm -rf /"),
        ("systemd", "--all.service"),
        ("systemd", "nginx"),
        ("systemd", "*.service"),
        ("systemd", "nginx.service\nUser=root"),
        ("supervisor", "all"),
        ("supervisor", "group:*"),
        ("supervisor", "-f"),
        ("supervisor", "web app"),
        ("supervisor", "webapp;id"),
        ("cron", "anything"),
    ],
)
def test_invalid_targets_refused(source: str, name: str) -> None:
    with pytest.raises(OpsActionRefused):
        plan_action(source, name, "restart")


def test_cron_and_unmanaged_python_are_read_only() -> None:
    with pytest.raises(OpsActionRefused, match="Cron 任务只读"):
        resolve_effective("cron", "[user] */5 * * * * sync.py#abc", {})
    with pytest.raises(OpsActionRefused, match="没有所属的 systemd"):
        resolve_effective("python", "/opt/myapp/main.py", {"script": "/opt/myapp/main.py"})
    effective = resolve_effective(
        "python", "/opt/myapp/main.py", {"systemd_unit": "myapp.service"}
    )
    assert (effective.source, effective.name) == ("systemd", "myapp.service")


def test_ops_task_id_is_opaque_and_server_scoped() -> None:
    task_id = make_ops_task_id(7, "systemd", "nginx.service")
    assert "nginx" not in task_id
    assert task_id == make_ops_task_id(7, "systemd", "nginx.service")
    assert task_id != make_ops_task_id(8, "systemd", "nginx.service")


# --------------------------------------------------------------------------
# Critical services
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "name",
    [
        "ssh.service",
        "sshd.service",
        "docker.service",
        "mysql.service",
        "mariadb.service",
        "postgresql.service",
        "redis-server.service",
        "opspilot-api.service",
        "opspilot-worker.service",
        "systemd-journald.service",
        "cron.service",
        "supervisor.service",
        "mysql",  # supervisor program with a critical name
        "group:redis",
    ],
)
def test_critical_services(name: str) -> None:
    assert is_critical(name)


def test_critical_allowlist_is_exact_only() -> None:
    allow = frozenset({"redis-server"})
    assert not is_critical("redis-server.service", allow_critical=allow)
    assert is_critical("redis.service", allow_critical=allow)
    assert is_critical("mysql.service", allow_critical=allow)
    # A wildcard in the allowlist must not unlock anything (config also
    # rejects it at startup; this is the second line of defence).
    assert is_critical("ssh.service", allow_critical=frozenset({"*"}))


def test_capabilities_match_enforcement() -> None:
    caps = capabilities_for("systemd", "ssh.service", {})
    assert caps["operate_actions"] == []
    assert "关键服务保护名单" in caps["operate_blocked_reason"]
    assert caps["logs_available"] is True  # diagnosing ssh needs its logs

    caps = capabilities_for("supervisor", "webapp", {})
    assert caps["operate_actions"] == ["restart", "stop"]
    assert "autostart" in caps["operate_blocked_reason"]

    caps = capabilities_for("cron", "[user] * * * * * x.py#1", {})
    assert caps["operate_actions"] == []
    assert caps["logs_available"] is False


# --------------------------------------------------------------------------
# Execution: verified success, explicit failure
# --------------------------------------------------------------------------
def test_systemd_restart_success_is_verified() -> None:
    unit = "nginx.service"
    port = _systemd_port(unit, before=_show(unit), after=_show(unit))
    outcome = execute_action(port, CTX, source="systemd", name=unit, action="restart")
    assert outcome.ok, outcome.detail
    assert outcome.final_state == "running"
    assert ("sudo", "-n", "/usr/bin/systemctl", "restart", "--", unit) in port.calls


def test_remote_failure_is_reported_not_faked() -> None:
    unit = "nginx.service"
    restart = ("sudo", "-n", "/usr/bin/systemctl", "restart", "--", unit)
    port = _systemd_port(
        unit,
        before=_show(unit),
        after=_show(unit),
        mutating={
            restart: ExecResult(
                1,
                "",
                "Job for nginx.service failed because the control process exited.",
                restart,
            )
        },
    )
    outcome = execute_action(port, CTX, source="systemd", name=unit, action="restart")
    assert not outcome.ok
    assert "Job for nginx.service failed" in outcome.detail
    assert outcome.exit_code == 1


def test_exit_zero_but_still_down_is_failure() -> None:
    """假成功回归: systemctl exits 0, unit is inactive — must not pass."""
    unit = "myapp.service"
    port = _systemd_port(
        unit,
        before=_show(unit),
        after=_show(unit, active="inactive", sub="dead"),
    )
    outcome = execute_action(port, CTX, source="systemd", name=unit, action="restart")
    assert not outcome.ok
    assert "回读状态异常" in outcome.detail


def test_disable_partial_failure_says_what_landed() -> None:
    unit = "myapp.service"
    stop = ("sudo", "-n", "/usr/bin/systemctl", "stop", "--", unit)
    port = _systemd_port(
        unit,
        before=_show(unit),
        after=_show(unit, ufs="disabled"),
        mutating={stop: ExecResult(1, "", "Failed to stop myapp.service", stop)},
    )
    outcome = execute_action(port, CTX, source="systemd", name=unit, action="disable")
    assert not outcome.ok
    assert "部分完成" in outcome.detail
    assert "disable" in outcome.detail


def test_missing_target_runs_nothing() -> None:
    unit = "gone.service"
    port = _systemd_port(
        unit,
        before="Id=gone.service\nLoadState=not-found\nActiveState=inactive\n",
        after="",
    )
    outcome = execute_action(port, CTX, source="systemd", name=unit, action="restart")
    assert not outcome.ok
    assert "已不存在" in outcome.detail
    assert all(call[0] != "sudo" for call in port.calls)


def test_critical_refused_before_any_command() -> None:
    port = FakePort()
    with pytest.raises(OpsActionRefused) as excinfo:
        execute_action(port, CTX, source="systemd", name="ssh.service", action="stop")
    assert excinfo.value.code == "critical"
    assert port.calls == []


def test_supervisor_restart_and_stop_noop() -> None:
    status = ("supervisorctl", "status", "webapp")
    restart = ("supervisorctl", "restart", "webapp")
    port = FakePort(
        {
            status: ExecResult(0, "webapp RUNNING pid 2222, uptime 0:10:00\n", "", status),
            restart: ExecResult(0, "webapp: stopped\nwebapp: started\n", "", restart),
        }
    )
    outcome = execute_action(port, CTX, source="supervisor", name="webapp", action="restart")
    assert outcome.ok, outcome.detail
    assert restart in port.calls

    stopped = FakePort(
        {status: ExecResult(3, "webapp STOPPED Jul 01 10:00 AM\n", "", status)}
    )
    outcome = execute_action(stopped, CTX, source="supervisor", name="webapp", action="stop")
    assert outcome.ok
    assert "已处于停止状态" in outcome.detail
    assert ("supervisorctl", "stop", "webapp") not in stopped.calls


def test_supervisor_remote_failure() -> None:
    status = ("supervisorctl", "status", "webapp")
    restart = ("supervisorctl", "restart", "webapp")
    port = FakePort(
        {
            status: ExecResult(0, "webapp RUNNING pid 1, uptime 0:01:00\n", "", status),
            restart: ExecResult(1, "webapp: ERROR (abnormal termination)\n", "", restart),
        }
    )
    outcome = execute_action(port, CTX, source="supervisor", name="webapp", action="restart")
    assert not outcome.ok
    assert "abnormal termination" in outcome.detail


# --------------------------------------------------------------------------
# Logs
# --------------------------------------------------------------------------
def _journal_port(unit: str, journal_stdout: str, *, journal_code: int = 0) -> FakePort:
    show = (
        "systemctl",
        "show",
        "--property=Id,LoadState,ActiveState,SubState,UnitFileState",
        "--",
        unit,
    )
    journal = ("journalctl", "--no-pager", "--output=short-iso", "-u", unit, "-n", "200")
    return FakePort(
        {
            show: ExecResult(0, _show(unit), "", show),
            journal: ExecResult(journal_code, journal_stdout, "", journal),
        }
    )


def test_journal_logs_argv_and_cap_context() -> None:
    unit = "nginx.service"
    body = "\n".join(f"2026-12-31T10:00:{i:02d}+08:00 host nginx[{i}]: line {i}" for i in range(50))
    port = _journal_port(unit, body + "\n")
    outcome = fetch_logs(port, CTX, source="systemd", name=unit, lines=200)
    assert outcome.ok, outcome.detail
    assert outcome.lines_returned == 50
    assert "line 49" in outcome.text
    # The transport was told to bound its memory.
    assert port.contexts[-1].max_output_bytes == LOG_BYTE_CAP


def test_journal_logs_paging_offset() -> None:
    unit = "nginx.service"
    show = (
        "systemctl",
        "show",
        "--property=Id,LoadState,ActiveState,SubState,UnitFileState",
        "--",
        unit,
    )
    journal = ("journalctl", "--no-pager", "--output=short-iso", "-u", unit, "-n", "200")
    body = "\n".join(f"line {i}" for i in range(300)) + "\n"
    port = FakePort(
        {
            show: ExecResult(0, _show(unit), "", show),
            journal: ExecResult(0, body, "", journal),
        }
    )
    outcome = fetch_logs(port, CTX, source="systemd", name=unit, lines=100, offset=100)
    assert outcome.ok
    assert outcome.lines_returned == 100
    assert outcome.text.splitlines()[0] == "line 100"
    assert outcome.text.splitlines()[-1] == "line 199"


def test_journal_permission_hint_retries_with_sudo() -> None:
    unit = "nginx.service"
    show = (
        "systemctl",
        "show",
        "--property=Id,LoadState,ActiveState,SubState,UnitFileState",
        "--",
        unit,
    )
    journal = ("journalctl", "--no-pager", "--output=short-iso", "-u", unit, "-n", "200")
    sudo_journal = ("sudo", "-n", "/usr/bin/journalctl", *journal[1:])
    port = FakePort(
        {
            show: ExecResult(0, _show(unit), "", show),
            journal: ExecResult(
                0,
                "-- No entries --\n",
                "Hint: You are currently not seeing messages from other users "
                "and the system.\nUsers in groups 'adm', 'systemd-journal' can see all messages.",
                journal,
            ),
            sudo_journal: ExecResult(0, "real log line\n", "", sudo_journal),
        }
    )
    outcome = fetch_logs(port, CTX, source="systemd", name=unit)
    assert outcome.ok, outcome.detail
    assert outcome.text == "real log line"
    assert sudo_journal in port.calls


def test_journal_failure_is_explicit() -> None:
    unit = "nginx.service"
    port = _journal_port(unit, "", journal_code=1)
    sudo_journal = (
        "sudo", "-n", "/usr/bin/journalctl", "--no-pager",
        "--output=short-iso", "-u", unit, "-n", "200",
    )
    port.script[sudo_journal] = ExecResult(
        1, "", "sudo: a password is required", sudo_journal
    )
    outcome = fetch_logs(port, CTX, source="systemd", name=unit)
    assert not outcome.ok
    assert "日志失败" in outcome.detail


def test_supervisor_logs_tail_bytes_and_stream() -> None:
    status = ("supervisorctl", "status", "webapp")
    tail = ("supervisorctl", "tail", "-102400", "webapp", "stderr")
    port = FakePort(
        {
            status: ExecResult(0, "webapp RUNNING pid 1, uptime 0:01:00\n", "", status),
            tail: ExecResult(0, "Traceback (most recent call last):\nValueError: boom\n", "", tail),
        }
    )
    outcome = fetch_logs(
        port, CTX, source="supervisor", name="webapp", lines=200, stream="stderr"
    )
    assert outcome.ok, outcome.detail
    assert "ValueError: boom" in outcome.text
    assert tail in port.calls


def test_logs_byte_cap_keeps_newest_and_marks_truncated() -> None:
    unit = "noisy.service"
    show = (
        "systemctl",
        "show",
        "--property=Id,LoadState,ActiveState,SubState,UnitFileState",
        "--",
        unit,
    )
    journal = ("journalctl", "--no-pager", "--output=short-iso", "-u", unit, "-n", "1000")
    body = "\n".join(f"line-{i:05d}-" + "x" * 400 for i in range(1000)) + "\n"
    assert len(body.encode()) > LOG_BYTE_CAP
    port = FakePort(
        {
            show: ExecResult(0, _show(unit), "", show),
            journal: ExecResult(0, body, "", journal),
        }
    )
    outcome = fetch_logs(port, CTX, source="systemd", name=unit, lines=1000)
    assert outcome.ok
    assert outcome.truncated is True
    assert len(outcome.text.encode()) <= LOG_BYTE_CAP
    assert "line-00999" in outcome.text  # newest survives
    assert "line-00000" not in outcome.text


# --------------------------------------------------------------------------
# SSH capped read (rolling tail)
# --------------------------------------------------------------------------
def test_tail_buffer_keeps_last_bytes() -> None:
    buf = _TailBuffer(10)
    buf.feed(b"0123456789")
    assert buf.bytes() == b"0123456789"
    assert buf.truncated is False
    buf.feed(b"ABCDE")
    assert buf.bytes() == b"56789ABCDE"
    assert buf.truncated is True


class _FakeChannel:
    def __init__(self, out_chunks: list[bytes], err_chunks: list[bytes]) -> None:
        self._out = list(out_chunks)
        self._err = list(err_chunks)

    def recv_ready(self) -> bool:
        return bool(self._out)

    def recv_stderr_ready(self) -> bool:
        return bool(self._err)

    def recv(self, _size: int) -> bytes:
        return self._out.pop(0)

    def recv_stderr(self, _size: int) -> bytes:
        return self._err.pop(0)

    def exit_status_ready(self) -> bool:
        return not self._out and not self._err

    def recv_exit_status(self) -> int:
        return 0


def test_read_capped_bounds_memory_and_keeps_tail() -> None:
    channel = _FakeChannel([b"a" * 5000, b"b" * 5000, b"TAIL"], [b"err"])
    out, err, code, truncated = _read_capped(channel, max_stdout=100, timeout=5)
    assert code == 0
    assert err == b"err"
    assert len(out) == 100
    assert out.endswith(b"TAIL")
    assert truncated is True
