"""Operate on, and read logs from, tasks discovered by 运维管理.

This is the write-side counterpart of :mod:`shared.ops_discovery`. The
discovery module only reads; this module is the *only* place that turns a
discovered task into a state-changing argv, and it is deliberately narrow:

* The caller names a discovered task by an opaque ``ops_task_id`` (see
  :func:`make_ops_task_id`); the API resolves it against the latest
  discovery snapshot for that server, so a unit/program name never comes
  from the wire. This module re-validates the resolved name anyway —
  snapshot data is host-supplied and therefore untrusted.
* Every command is a fixed argv list from the whitelist below. The single
  substitution is the validated unit/program name, as its own argv
  element. There is no shell and no string interpolation.
* Critical services (ssh, docker, databases, OpsPilot itself, …) are
  refused by default. The only way through is an exact-name entry in the
  operator-configured allowlist (``OPSPILOT_OPS_OPERATE_CRITICAL_ALLOWLIST``);
  wildcards are not accepted there, so ``*`` cannot quietly unlock the list.
* Cron entries are read-only (no run-now, no edit), a Python process is
  only operable through the systemd unit that owns it, and Supervisor
  ``autostart`` is never faked: ``supervisorctl`` has no online toggle for
  it, so 关闭/启用 for a Supervisor program is refused with an explanation
  instead of silently doing something weaker (like ``remove``) and calling
  it 关闭.

Action semantics (the four buttons):

===========  ============================  ==============================
action       systemd                       Supervisor
===========  ============================  ==============================
restart 重启 ``systemctl restart``         ``supervisorctl restart``
stop 停止    ``systemctl stop``            ``supervisorctl stop``
             (autostart unchanged)         (autostart unchanged)
disable 关闭 ``systemctl disable`` then    refused — edit ``autostart``
             ``systemctl stop``            in the config, then update
enable 启用  ``systemctl enable`` then     refused — same as above
             ``systemctl start``
===========  ============================  ==============================

Success is verified, not assumed: after the mutating argv the target state
is read back (``systemctl show`` / ``supervisorctl status``) and an exit
code of 0 with the wrong state is reported as failure. That is the
LightOps 假成功 lesson applied here — the UI must never show 已重启 for a
unit that is sitting inactive.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, replace
from typing import Any

import structlog

from shared.executor.port import ExecContext, ExecPort, ExecResult
from shared.ops_discovery import parse_supervisor_status, parse_systemctl_show
from shared.redaction import redact_text

log = structlog.get_logger(__name__)

__all__ = [
    "CRITICAL_SERVICE_NAMES",
    "LOG_BYTE_CAP",
    "LOG_LINES_DEFAULT",
    "LOG_LINES_MAX",
    "LOG_OFFSET_MAX",
    "OPS_ACTIONS",
    "OpsActionOutcome",
    "OpsActionRefused",
    "OpsLogsOutcome",
    "capabilities_for",
    "execute_action",
    "fetch_logs",
    "is_critical",
    "make_ops_task_id",
    "plan_action",
    "resolve_effective",
    "validate_target",
]

OPS_ACTIONS = ("restart", "stop", "disable", "enable")

ACTION_LABELS = {
    "restart": "重启",
    "stop": "停止",
    "disable": "关闭",
    "enable": "启用",
}

#: Log paging bounds. ``lines`` is one page, ``offset`` pages backwards
#: from the tail; the worker fetches ``lines + offset`` and slices, so the
#: total fetch is bounded too. The byte cap is enforced twice: the SSH
#: executor keeps only a rolling tail of this size, and this module
#: truncates again so a fake/other transport cannot hand back more.
LOG_LINES_DEFAULT = 200
LOG_LINES_MAX = 1000
LOG_OFFSET_MAX = 4000
LOG_BYTE_CAP = 256 * 1024

_SYSTEMCTL = "/usr/bin/systemctl"
_JOURNALCTL = "/usr/bin/journalctl"
_SUPERVISORCTL = "supervisorctl"

# Unit ids as discovery produces them: ``nginx.service``, template
# instances ``worker@1.service``, escaped names with ``\x2d``. Anything
# with a space, a shell metacharacter, a leading dash (option injection)
# or a glob is refused before it can reach argv.
_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.@\\-]*\.service$")
# Supervisor program names, optionally ``group:name``. ``all``, ``*`` and
# ``group:*`` are supervisorctl wildcards that would widen one click to
# many programs — the regex has no ``*`` and ``all`` is refused explicitly.
_PROGRAM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")

#: Services that must never be operated from this page by default.
#: Stopping any of these locks the operator out, takes the data layer
#: down, or kills OpsPilot/the supervisor that manages everything else.
#: Matched on the normalised name (lowercase, ``.service`` stripped).
CRITICAL_SERVICE_NAMES = frozenset(
    {
        # access / network — stopping these strands the host
        "ssh",
        "sshd",
        "networking",
        "networkmanager",
        "systemd-networkd",
        "systemd-resolved",
        "dbus",
        "ufw",
        "firewalld",
        # container runtime — every container on the host goes with it
        "docker",
        "containerd",
        # databases / data services
        "mysql",
        "mysqld",
        "mariadb",
        "postgresql",
        "postgres",
        "redis",
        "redis-server",
        "mongodb",
        "mongod",
        "elasticsearch",
        "clickhouse-server",
        # schedulers / process managers — everything under them stops
        "cron",
        "crond",
        "supervisor",
        "supervisord",
    }
)

#: Prefixes that are critical as a family: OpsPilot's own units and
#: systemd's own units (``systemd-journald`` etc.).
_CRITICAL_PREFIXES = ("opspilot-", "opspilot_", "systemd-")


class OpsActionRefused(Exception):
    """The action was refused before any command ran (policy, not failure).

    ``code`` distinguishes a critical-service refusal (HTTP 403 at the
    API) from an unsupported combination such as Supervisor 关闭
    (HTTP 422). Both are audited as ``denied``.
    """

    def __init__(self, message: str, *, code: str = "unsupported") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class OpsActionOutcome:
    ok: bool
    detail: str
    exit_code: int | None = None
    #: (argv, exit_code) for every mutating command actually run, in order.
    steps: tuple[tuple[tuple[str, ...], int], ...] = ()
    final_state: str = ""


@dataclass(frozen=True, slots=True)
class OpsLogsOutcome:
    ok: bool
    detail: str
    text: str = ""
    truncated: bool = False
    lines_returned: int = 0
    exit_code: int | None = None


@dataclass(frozen=True, slots=True)
class _Effective:
    source: str  # systemd | supervisor
    name: str
    via: str = ""  # e.g. the python script that resolved to this unit


# --------------------------------------------------------------------------
# Identity / validation
# --------------------------------------------------------------------------
def make_ops_task_id(server_id: int, source: str, raw_name: str) -> str:
    """Opaque id the frontend passes back instead of a unit/program name.

    Deterministic over ``(server_id, source, raw_name)`` so the API can
    resolve it by scanning the server's latest snapshot; it carries no
    name itself, and a forged id simply matches nothing in the snapshot.
    """
    digest = hashlib.sha256(f"{server_id}\0{source}\0{raw_name}".encode()).hexdigest()
    return digest[:32]


def _normalise(name: str) -> str:
    lowered = name.strip().lower()
    if lowered.endswith(".service"):
        lowered = lowered[: -len(".service")]
    return lowered


_SYSTEMD_ESCAPE_RE = re.compile(r"\\x([0-9a-f]{2})")


def _unescape_systemd(name: str) -> str:
    """Undo systemd unit-name escaping (``opspilot\\x2dapi`` → ``opspilot-api``).

    Discovery can surface the escaped form of a unit; judging the escaped
    spelling against the critical list would let ``opspilot\\x2dapi``
    walk past the ``opspilot-`` prefix rule.
    """
    return _SYSTEMD_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), name)


def _critical_candidates(name: str) -> set[str]:
    """Every spelling of *name* the critical list must be judged against.

    The plain name, its systemd-unescaped form, the template base of an
    instance unit (``postgresql@14-main`` → ``postgresql``), and — for
    Supervisor ``group:program`` — the program part. Without the instance
    base, ``postgresql@14-main.service`` was operable while
    ``postgresql.service`` was protected.
    """
    normalised = _normalise(name)
    seeds = {normalised, _unescape_systemd(normalised)}
    candidates: set[str] = set()
    for seed in seeds:
        candidates.add(seed)
        candidates.add(seed.rsplit(":", 1)[-1])  # supervisor group:program
        for part in (seed, seed.rsplit(":", 1)[-1]):
            if "@" in part:
                candidates.add(part.split("@", 1)[0])
    return candidates


def is_critical(name: str, *, allow_critical: frozenset[str] = frozenset()) -> bool:
    """True when *name* is on the never-operate list and not allowlisted.

    The allowlist is exact normalised names only — an operator who wants
    to restart one PostgreSQL instance writes
    ``postgresql@14-main.service`` and that unlocks exactly that instance,
    not its siblings. Judging, by contrast, expands instance/escaped
    spellings (see :func:`_critical_candidates`) so a critical service
    cannot be reached under a variant name.
    """
    normalised = _normalise(name)
    if normalised in {_normalise(entry) for entry in allow_critical}:
        return False
    candidates = _critical_candidates(name)
    if candidates & CRITICAL_SERVICE_NAMES:
        return True
    if "opspilot" in candidates:
        return True
    return any(
        candidate.startswith(prefix)
        for candidate in candidates
        for prefix in _CRITICAL_PREFIXES
    )


def validate_target(source: str, name: str) -> str:
    """Validate a resolved unit/program name; return it unchanged.

    Raises :class:`OpsActionRefused` for anything that is not exactly the
    shape discovery produces. This runs in the API (before queueing) and
    again in the worker (before executing), because task params are data,
    not proof.
    """
    if source == "systemd":
        if not _UNIT_RE.fullmatch(name):
            raise OpsActionRefused(f"systemd 单元名不合法, 拒绝操作: {name!r}", code="invalid")
        return name
    if source == "supervisor":
        # ``group:all`` / ``group:*`` operate on the whole group in one
        # click — the same widening as bare ``all``, so refuse them too.
        program = name.rsplit(":", 1)[-1].lower()
        if (
            not _PROGRAM_RE.fullmatch(name)
            or _normalise(name) in {"all", "*"}
            or program in {"all", "*"}
            or name.endswith(":")
        ):
            raise OpsActionRefused(
                f"Supervisor 程序名不合法, 拒绝操作: {name!r}", code="invalid"
            )
        return name
    raise OpsActionRefused(f"来源 {source!r} 不支持启停操作", code="unsupported")


def resolve_effective(source: str, raw_name: str, detail: dict[str, Any] | None) -> _Effective:
    """Map a discovered task to the thing that can actually be operated.

    systemd/Supervisor tasks operate as themselves. A Python process
    operates through its owning systemd unit when discovery found one —
    killing a bare PID from a stale snapshot is not a safe path (the PID
    may have been reused), so without a unit it is read-only. Cron is
    always read-only here: no run-now, no edit, no delete.
    """
    detail = detail or {}
    if source in ("systemd", "supervisor"):
        return _Effective(source=source, name=validate_target(source, raw_name))
    if source == "python":
        unit = str(detail.get("systemd_unit") or "")
        if unit:
            return _Effective(
                source="systemd",
                name=validate_target("systemd", unit),
                via=raw_name,
            )
        raise OpsActionRefused(
            "该 Python 进程没有所属的 systemd 服务, 无法安全启停 "
            "(按 PID 杀进程可能误杀复用该 PID 的进程); "
            "请通过它所属的服务管理, 或先把它纳入 systemd/Supervisor",
            code="unsupported",
        )
    if source == "cron":
        raise OpsActionRefused(
            "Cron 任务只读: 本页不立即执行, 不编辑, 不删除计划任务",
            code="unsupported",
        )
    raise OpsActionRefused(f"来源 {source!r} 不支持启停操作", code="unsupported")


def capabilities_for(
    source: str,
    raw_name: str,
    detail: dict[str, Any] | None,
    *,
    allow_critical: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """What the UI may offer for one discovered task, and why not.

    Computed server-side from the same rules the worker enforces, so a
    disabled button and a refused request always agree.
    """
    try:
        effective = resolve_effective(source, raw_name, detail)
    except OpsActionRefused as exc:
        return {
            "operate_actions": [],
            "operate_blocked_reason": str(exc),
            "logs_available": False,
            "logs_blocked_reason": str(exc)
            if source != "cron"
            else "Cron 没有按条目的日志来源, 本页不提供 Cron 日志",
            "effective_source": "",
            "effective_name": "",
        }
    if is_critical(effective.name, allow_critical=allow_critical):
        return {
            "operate_actions": [],
            "operate_blocked_reason": (
                f"「{effective.name}」在关键服务保护名单内, 默认禁止启停; "
                "确需操作时由管理员在 OPSPILOT_OPS_OPERATE_CRITICAL_ALLOWLIST 中按全名放行"
            ),
            # Logs stay available: reading ssh/docker logs is exactly
            # what an operator needs while diagnosing, and ops.logs is
            # already operator-only.
            "logs_available": True,
            "logs_blocked_reason": "",
            "effective_source": effective.source,
            "effective_name": effective.name,
        }
    actions = ["restart", "stop"]
    blocked_reason = ""
    if effective.source == "systemd":
        actions += ["disable", "enable"]
    else:
        blocked_reason = (
            "Supervisor 的关闭/启用需要改配置 autostart 后执行 supervisorctl update, "
            "本页不在线改配置; 停止不影响自启"
        )
    return {
        "operate_actions": actions,
        "operate_blocked_reason": blocked_reason,
        "logs_available": True,
        "logs_blocked_reason": "",
        "effective_source": effective.source,
        "effective_name": effective.name,
    }


# --------------------------------------------------------------------------
# argv planning — the whitelist
# --------------------------------------------------------------------------
def plan_action(source: str, name: str, action: str) -> list[list[str]]:
    """Fixed argv sequence for one action. No shell, one substitution.

    systemd mutations go through ``sudo -n`` like the existing
    ``systemd.restart`` action; Supervisor goes through its socket as the
    SSH user, exactly like discovery's ``supervisorctl status`` — if the
    socket refuses, that failure is reported, not papered over.
    """
    validate_target(source, name)
    if action not in OPS_ACTIONS:
        raise OpsActionRefused(f"未知操作 {action!r}", code="invalid")
    if source == "systemd":
        verbs = {
            "restart": ["restart"],
            "stop": ["stop"],
            # 关闭 = 禁用自启 + 立即停止; 启用 = 恢复自启 + 立即启动.
            # Two argv so a partial outcome can be reported as partial.
            "disable": ["disable", "stop"],
            "enable": ["enable", "start"],
        }[action]
        return [["sudo", "-n", _SYSTEMCTL, verb, "--", name] for verb in verbs]
    # supervisor
    if action in ("disable", "enable"):
        raise OpsActionRefused(
            "Supervisor 无法在线修改 autostart: 关闭/启用需要改 supervisord 配置中该程序的 "
            "autostart 后执行 supervisorctl update. 本次未执行任何命令; 停止/重启不受影响, "
            "且停止不会改变自启设置",
            code="unsupported",
        )
    # No ``--``: supervisorctl does not treat it as an end-of-options
    # marker and would try to operate on a program literally named
    # ``--``. The name regex (no leading dash) is the injection guard.
    return [[_SUPERVISORCTL, action, name]]


def _verify_argv(source: str, name: str) -> list[str]:
    if source == "systemd":
        return [
            "systemctl",
            "show",
            "--property=Id,LoadState,ActiveState,SubState,UnitFileState",
            "--",
            name,
        ]
    return [_SUPERVISORCTL, "status", name]


# --------------------------------------------------------------------------
# State read-back (contract parsing of real command output)
# --------------------------------------------------------------------------
@dataclass(slots=True)
class _State:
    exists: bool
    state: str  # normalised: running/stopped/failed/starting/... or raw
    unit_file_state: str = ""
    raw: dict[str, str] = field(default_factory=dict)


def _read_state(port: ExecPort, ctx: ExecContext, source: str, name: str) -> _State:
    result = port.run(ctx, _verify_argv(source, name))
    if source == "systemd":
        props = parse_systemctl_show(result.stdout).get(name, {})
        load = props.get("LoadState", "")
        if not props or load in ("not-found", ""):
            return _State(exists=False, state="not-found", raw=props)
        active = props.get("ActiveState", "")
        sub = props.get("SubState", "")
        state = {
            "active": "running",
            "inactive": "stopped",
            "failed": "failed",
            "activating": "starting",
            "deactivating": "stopping",
        }.get(active, sub or active or "unknown")
        return _State(
            exists=True,
            state=state,
            unit_file_state=props.get("UnitFileState", ""),
            raw=props,
        )
    # supervisorctl status <name>: exit code is non-zero whenever the
    # program is not RUNNING, so stdout is the contract, not the code.
    for item in parse_supervisor_status(result.stdout):
        if item.raw_name == name:
            raw = {"state_raw": str(item.detail.get("state_raw", ""))}
            return _State(exists=True, state=item.status, raw=raw)
    return _State(exists=False, state="not-found")


def _stderr_tail(result: ExecResult, limit: int = 500) -> str:
    text = redact_text((result.stderr or result.stdout or "").strip())
    return text[-limit:] if text else f"退出码 {result.exit_code}"


# --------------------------------------------------------------------------
# Execute one action
# --------------------------------------------------------------------------
def execute_action(
    port: ExecPort,
    ctx: ExecContext,
    *,
    source: str,
    name: str,
    action: str,
    allow_critical: frozenset[str] = frozenset(),
) -> OpsActionOutcome:
    """Run one whitelisted action and verify the resulting state.

    Raises :class:`OpsActionRefused` for policy refusals (critical
    service, unsupported combination, invalid name) — no command has run.
    Remote failures return ``ok=False`` with the remote stderr in the
    detail; they are never upgraded to success.
    """
    validate_target(source, name)
    if is_critical(name, allow_critical=allow_critical):
        raise OpsActionRefused(
            f"「{name}」在关键服务保护名单内, 拒绝{ACTION_LABELS.get(action, action)}; "
            "确需操作时由管理员在 OPSPILOT_OPS_OPERATE_CRITICAL_ALLOWLIST 中按全名放行后重试",
            code="critical",
        )
    plan = plan_action(source, name, action)  # may refuse (Supervisor 关闭/启用)

    before = _read_state(port, ctx, source, name)
    if not before.exists:
        return OpsActionOutcome(
            ok=False,
            detail=f"目标 {name} 在目标机上已不存在 (可能刚被移除), "
            "未执行任何操作; 请刷新采集后重试",
            final_state="not-found",
        )

    # Idempotent no-op: stopping an already-stopped Supervisor program
    # exits non-zero ("ERROR (not running)") even though the desired
    # state already holds. Report the truth without running it.
    if source == "supervisor" and action == "stop" and before.state in ("stopped", "exited"):
        return OpsActionOutcome(
            ok=True,
            detail=f"{name} 已处于停止状态, 未重复执行停止 (自启设置未改变)",
            exit_code=0,
            final_state=before.state,
        )

    steps: list[tuple[tuple[str, ...], int]] = []
    for argv in plan:
        result = port.run(ctx, argv)
        steps.append((tuple(argv), result.exit_code))
        if not result.ok:
            done = "; ".join(
                f"{' '.join(argv[3:] if argv[:2] == ('sudo', '-n') else argv)} 已成功"
                for argv, _code in steps[:-1]
            )
            prefix = f"部分完成: {done}, 但" if done else ""
            return OpsActionOutcome(
                ok=False,
                detail=(
                    f"{prefix}{ACTION_LABELS[action]} {name} 失败: {_stderr_tail(result)}"
                ),
                exit_code=result.exit_code,
                steps=tuple(steps),
            )

    after = _read_state(port, ctx, source, name)
    problem = _verify_outcome(action, after)
    if problem:
        return OpsActionOutcome(
            ok=False,
            detail=f"{ACTION_LABELS[action]} {name} 命令退出码为 0, 但回读状态异常: {problem}",
            exit_code=0,
            steps=tuple(steps),
            final_state=after.state,
        )
    return OpsActionOutcome(
        ok=True,
        detail=_success_detail(source, name, action, after),
        exit_code=0,
        steps=tuple(steps),
        final_state=after.state,
    )


def _verify_outcome(action: str, after: _State) -> str:
    """Empty string when the read-back state matches the action's intent."""
    if not after.exists:
        return "目标在操作后消失"
    if action in ("restart", "enable"):
        if after.state in ("running", "starting", "backoff"):
            return ""
        return f"当前状态为 {after.state}, 并未运行起来"
    if action == "stop":
        if after.state in ("stopped", "exited", "failed", "stopping"):
            return ""
        return f"当前状态仍为 {after.state}, 并未停下"
    # disable: stopped now, and no longer enabled at boot. ``static`` /
    # ``generated`` units have no enablement to remove; systemctl disable
    # already failed loudly for those above, so reaching here with one
    # means the disable argv succeeded — accept and report the state.
    if after.state in ("running", "starting"):
        return f"当前状态仍为 {after.state}, 并未停下"
    if after.unit_file_state in ("enabled", "enabled-runtime"):
        return f"开机启用状态仍为 {after.unit_file_state}, 禁用未生效"
    return ""


def _success_detail(source: str, name: str, action: str, after: _State) -> str:
    label = ACTION_LABELS[action]
    if source == "systemd" and action == "disable":
        state = after.unit_file_state or "disabled"
        return f"已关闭 {name}: 已禁用开机自启 ({state}) 并停止, 当前状态 {after.state}"
    if source == "systemd" and action == "enable":
        state = after.unit_file_state or "enabled"
        return f"已启用 {name}: 已恢复开机自启 ({state}) 并启动, 当前状态 {after.state}"
    if source == "supervisor" and action == "stop":
        return (
            f"已停止 {name} (Supervisor 自启设置未改变, "
            "supervisord 重启后仍会按 autostart 拉起)"
        )
    return f"已{label} {name}, 当前状态 {after.state}"


# --------------------------------------------------------------------------
# Logs
# --------------------------------------------------------------------------
def _journal_argv(name: str, total_lines: int, *, sudo: bool) -> list[str]:
    argv = [
        "journalctl",
        "--no-pager",
        "--output=short-iso",
        "-u",
        name,
        "-n",
        str(total_lines),
    ]
    if sudo:
        return ["sudo", "-n", _JOURNALCTL, *argv[1:]]
    return argv


def _supervisor_tail_argv(name: str, byte_count: int, stream: str) -> list[str]:
    # supervisorctl tail takes a byte count, not lines: ``tail -10000
    # <name> stdout``. Ask for a generous byte window, then page by
    # lines locally — bounded by LOG_BYTE_CAP either way.
    return [_SUPERVISORCTL, "tail", f"-{byte_count}", name, stream]


def fetch_logs(
    port: ExecPort,
    ctx: ExecContext,
    *,
    source: str,
    name: str,
    lines: int = LOG_LINES_DEFAULT,
    offset: int = 0,
    stream: str = "stdout",
) -> OpsLogsOutcome:
    """Tail one task's logs, paged backwards from the end, byte-capped.

    ``offset=0`` is the newest page; ``offset=lines`` is the page before
    it, and so on. Live logs move between pages, so paging is approximate
    by nature — the bounds (lines, offset, bytes) are not.
    """
    validate_target(source, name)
    if stream not in ("stdout", "stderr"):
        raise OpsActionRefused(f"日志流 {stream!r} 不合法", code="invalid")
    lines = max(1, min(lines, LOG_LINES_MAX))
    offset = max(0, min(offset, LOG_OFFSET_MAX))
    total = lines + offset

    state = _read_state(port, ctx, source, name)
    if not state.exists:
        return OpsLogsOutcome(
            ok=False,
            detail=f"目标 {name} 在目标机上已不存在, 无法读取日志; 请刷新采集后重试",
        )

    capped_ctx = replace(ctx, max_output_bytes=LOG_BYTE_CAP)
    if source == "systemd":
        result = port.run(capped_ctx, _journal_argv(name, total, sudo=False))
        combined = f"{result.stdout}\n{result.stderr}".lower()
        needs_sudo = not result.ok or "systemd-journal" in combined or (
            "no journal files" in combined and not result.stdout.strip()
        )
        if needs_sudo:
            # The SSH user often cannot read the journal (not in
            # systemd-journal/adm) — journalctl then exits 0 with a hint
            # and "-- No entries --", which must not be shown as an empty
            # log. Retry once through the same fixed argv under sudo; if
            # that also fails, report that failure.
            sudo_result = port.run(capped_ctx, _journal_argv(name, total, sudo=True))
            if sudo_result.ok or not result.ok:
                result = sudo_result
            else:
                return OpsLogsOutcome(
                    ok=False,
                    detail=(
                        f"读取 {name} 日志失败: SSH 用户无 journal 读取权限, "
                        f"sudo journalctl 也失败: {_stderr_tail(sudo_result)}"
                    ),
                    exit_code=sudo_result.exit_code,
                )
        if not result.ok:
            return OpsLogsOutcome(
                ok=False,
                detail=f"读取 {name} 日志失败: {_stderr_tail(result)}",
                exit_code=result.exit_code,
            )
    else:
        # ~512 bytes/line of headroom, hard-capped; long lines truncate
        # by bytes and say so.
        byte_count = min(LOG_BYTE_CAP, max(16384, total * 512))
        result = port.run(capped_ctx, _supervisor_tail_argv(name, byte_count, stream))
        if not result.ok:
            return OpsLogsOutcome(
                ok=False,
                detail=f"读取 {name} 日志失败: {_stderr_tail(result)}",
                exit_code=result.exit_code,
            )

    text, truncated = _page_text(result.stdout, lines=lines, offset=offset)
    if result.truncated:
        truncated = True
    return OpsLogsOutcome(
        ok=True,
        detail=f"已读取 {name} 日志",
        text=text,
        truncated=truncated,
        lines_returned=len(text.splitlines()) if text else 0,
        exit_code=0,
    )


def _page_text(stdout: str, *, lines: int, offset: int) -> tuple[str, bool]:
    """Slice one page out of a tail fetch and enforce the byte cap."""
    all_lines = stdout.splitlines()
    end = len(all_lines) - offset if offset else len(all_lines)
    if end <= 0:
        return "", False
    page = all_lines[max(0, end - lines) : end]
    text = "\n".join(page)
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= LOG_BYTE_CAP:
        return text, False
    # Keep the newest bytes; drop the partial first line they cut into.
    clipped = encoded[-LOG_BYTE_CAP :].decode("utf-8", errors="replace")
    newline = clipped.find("\n")
    if newline >= 0:
        clipped = clipped[newline + 1 :]
    return clipped, True
