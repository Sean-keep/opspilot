"""Read-only discovery of the tasks already running on a managed host.

This is the data source behind the 「运维管理」 page: systemd services,
Supervisor programs, cron entries and running Python processes, collected
in one pass and normalised into a single item shape. It only ever *reads*:
every remote command is a fixed argv list from the whitelist below, with the
single exception of ``systemctl show`` whose unit names come from the
``list-units`` output of the same host and are passed as separate argv
elements after ``--``. There is no shell, no start/stop, no log tailing and
no config editing anywhere in this module — those are later, separately
permissioned stages.

Failure policy is per-source. A host without Supervisor, without a user
crontab, or without systemd still yields the other three sources plus an
entry in ``errors`` explaining what was missing; one malformed unit never
sinks the whole round. Only a transport failure (the SSH session itself is
dead) propagates, because then *nothing* was collected and pretending
otherwise would store an empty snapshot over good data.

Python tasks come from ``ps`` rather than being derived from the other
sources: Supervisor's status output carries no command line, so derivation
would silently miss every Python program it manages, and ad-hoc ``nohup``
scripts would be invisible too. ``ps`` is one extra fixed argv, the command
line is redacted before it is stored, and a process that is also a systemd
``MainPID`` is annotated with its unit instead of being double-counted as
unmanaged.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

import structlog

from shared.executor.port import ExecContext, ExecPort, ExecResult
from shared.redaction import redact_text

log = structlog.get_logger(__name__)

__all__ = [
    "OPS_SOURCES",
    "OpsDiscoveryResult",
    "OpsTaskItem",
    "collect_ops_tasks",
    "cron_next_run",
    "parse_crontab",
    "parse_ps_python",
    "parse_supervisor_status",
    "parse_systemctl_list_units",
    "parse_systemctl_show",
]

OPS_SOURCES = ("systemd", "supervisor", "cron", "python")

# --------------------------------------------------------------------------
# argv whitelist: exactly what runs. No substitutions except unit names in
# ``systemctl show`` (validated against the list-units output, after ``--``).
# --------------------------------------------------------------------------
_DATE_ARGV = ("date", "+%s:%z")
_LIST_UNITS_ARGV = (
    "systemctl",
    "list-units",
    "--type=service",
    "--all",
    "--no-legend",
    "--plain",
)
_SHOW_PROPERTIES = (
    "Id,Description,LoadState,ActiveState,SubState,MainPID,"
    "ExecMainStartTimestamp,UnitFileState,ExecStart"
)
_SUPERVISOR_ARGV = ("supervisorctl", "status")
_CRONTAB_ARGV = ("crontab", "-l")
_ETC_CRONTAB_ARGV = ("cat", "/etc/crontab")
_PS_ARGV = ("ps", "-eo", "pid=,etimes=,args=")

#: Every command this module may run, for audit/tests. ``systemctl show``
#: is represented by its fixed prefix; unit names are appended after ``--``.
SAFE_READ_ONLY = (
    _DATE_ARGV,
    _LIST_UNITS_ARGV,
    ("systemctl", "show", f"--property={_SHOW_PROPERTIES}", "--"),
    _SUPERVISOR_ARGV,
    _CRONTAB_ARGV,
    _ETC_CRONTAB_ARGV,
    _PS_ARGV,
)

_SHOW_CHUNK = 64
_MAX_PYTHON_ITEMS = 200
_MAX_COMMAND_LEN = 1000
_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9:_.@\\-]+\.service$")


@dataclass(frozen=True, slots=True)
class OpsTaskItem:
    """One discovered task, normalised across the four sources.

    ``raw_name`` is the stable identity on the host (unit id, supervisor
    program name, cron schedule+script+command-hash, python script path) and is what
    the rename registry keys on. ``default_name`` is what the UI shows
    until an operator renames it. ``detail["command"]`` may hold a full
    command line: it is stored server-side only, and the API decides by
    permission whether it leaves the building.
    """

    source: str
    raw_name: str
    default_name: str
    status: str
    pid: int | None = None
    uptime_seconds: int | None = None
    next_run_at: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "raw_name": self.raw_name,
            "default_name": self.default_name,
            "status": self.status,
            "pid": self.pid,
            "uptime_seconds": self.uptime_seconds,
            "next_run_at": self.next_run_at,
            "detail": dict(self.detail),
        }


@dataclass(frozen=True, slots=True)
class OpsDiscoveryResult:
    """One collection round: items plus per-source degradation notes."""

    items: tuple[OpsTaskItem, ...]
    errors: dict[str, str]
    collected_at: dt.datetime

    @property
    def status(self) -> str:
        return "partial" if self.errors else "ok"

    def payload(self) -> dict[str, Any]:
        return {
            "items": [item.to_dict() for item in self.items],
            "errors": dict(self.errors),
        }


# --------------------------------------------------------------------------
# Small shared helpers
# --------------------------------------------------------------------------
def _to_int(value: str | None) -> int | None:
    """``MainPID`` and friends arrive as strings; never trust them."""
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _basename(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1] if path else ""


def _clip_command(command: str) -> str:
    return redact_text(command.strip())[:_MAX_COMMAND_LEN]


# --------------------------------------------------------------------------
# systemd
# --------------------------------------------------------------------------
def parse_systemctl_list_units(text: str) -> list[dict[str, str]]:
    """Parse ``systemctl list-units --type=service --all --no-legend --plain``.

    Columns are UNIT LOAD ACTIVE SUB DESCRIPTION...; a leading ``●`` marks
    failed units on some versions and is stripped. Lines that do not look
    like a service row are skipped, not fatal.
    """
    rows: list[dict[str, str]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("●"):
            stripped = stripped[1:].strip()
        if not stripped:
            continue
        parts = stripped.split(None, 4)
        if len(parts) < 4 or not parts[0].endswith(".service"):
            continue
        rows.append(
            {
                "unit": parts[0],
                "load": parts[1],
                "active": parts[2],
                "sub": parts[3],
                "description": parts[4] if len(parts) > 4 else "",
            }
        )
    return rows


def parse_systemctl_show(text: str) -> dict[str, dict[str, str]]:
    """Parse ``systemctl show`` blocks into ``{unit_id: {property: value}}``.

    Blocks are separated by blank lines and each line is ``Key=Value``;
    values may themselves contain ``=`` (``ExecStart`` always does), so the
    split is on the first one only.
    """
    blocks: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}

    def flush() -> None:
        unit = current.get("Id", "")
        if unit:
            blocks[unit] = dict(current)
        current.clear()

    for line in text.splitlines():
        if not line.strip():
            flush()
            continue
        key, sep, value = line.partition("=")
        if sep:
            current[key.strip()] = value.strip()
    flush()
    return blocks


def _systemd_status(active: str, sub: str) -> str:
    if active == "active":
        return "exited" if sub == "exited" else "running"
    if active == "failed":
        return "failed"
    if active == "inactive":
        return "stopped"
    if active == "activating":
        return "starting"
    if active == "deactivating":
        return "stopping"
    return sub or active or "unknown"


def _exec_start_command(value: str) -> str:
    """``{ path=/usr/bin/x ; argv[]=/usr/bin/x -y ; ignore_errors=no }`` → argv."""
    if not value:
        return ""
    match = re.search(r"argv\[\]=(.*?) ; (?:ignore_errors|start_time|stop_time)=", value)
    if match:
        return match.group(1).strip()
    match = re.search(r"path=([^ ;]+)", value)
    return match.group(1).strip() if match else ""


def _parse_systemd_timestamp(value: str) -> dt.datetime | None:
    """``Mon 2026-12-28 10:00:00 CST`` → naive host-local datetime.

    The trailing zone abbreviation is dropped: the caller interprets the
    naive value with the host offset read from ``date +%z``, which is the
    only offset we actually know. Unparseable values return ``None`` —
    uptime is then simply not shown.
    """
    cleaned = value.strip()
    if not cleaned or cleaned in {"n/a", "0"}:
        return None
    parts = cleaned.split()
    # Drop a trailing alphabetic zone abbreviation ("CST", "UTC", ...).
    if parts and parts[-1].isalpha() and len(parts) >= 4:
        parts = parts[:-1]
    for fmt in ("%a %Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return dt.datetime.strptime(" ".join(parts), fmt)
        except ValueError:
            continue
    return None


def _collect_systemd(
    port: ExecPort,
    ctx: ExecContext,
    *,
    host_now: dt.datetime,
    errors: dict[str, str],
) -> list[OpsTaskItem]:
    result = port.run(ctx, list(_LIST_UNITS_ARGV))
    if not result.ok and not result.stdout.strip():
        errors["systemd"] = f"systemd 不可用 (systemctl list-units 失败, 退出码 {result.exit_code})"
        return []

    rows = parse_systemctl_list_units(result.stdout)
    units = [row["unit"] for row in rows if _UNIT_NAME_RE.match(row["unit"])]

    shown: dict[str, dict[str, str]] = {}
    show_failed = False
    for start in range(0, len(units), _SHOW_CHUNK):
        chunk = units[start : start + _SHOW_CHUNK]
        argv = ["systemctl", "show", f"--property={_SHOW_PROPERTIES}", "--", *chunk]
        shown_result = port.run(ctx, argv)
        if shown_result.stdout.strip():
            # A chunk may exit non-zero because one unit vanished between
            # the two calls; whatever blocks came back are still usable,
            # and units without a block fall back to the list row below.
            shown.update(parse_systemctl_show(shown_result.stdout))
        elif not shown_result.ok:
            show_failed = True
    if show_failed and not shown and units:
        errors["systemd"] = "systemctl show 失败, PID/运行时长不可用, 仅显示服务列表"

    items: list[OpsTaskItem] = []
    for row in rows:
        try:
            items.append(_systemd_item(row, shown.get(row["unit"], {}), host_now=host_now))
        except Exception:  # one bad unit must not sink the round
            log.warning("ops_discovery.systemd_unit_skipped", unit=row.get("unit"))
            continue
    return items


def _systemd_item(
    row: dict[str, str], props: dict[str, str], *, host_now: dt.datetime
) -> OpsTaskItem:
    unit = props.get("Id") or row["unit"]
    active = props.get("ActiveState") or row["active"]
    sub = props.get("SubState") or row["sub"]
    pid = _to_int(props.get("MainPID"))
    if pid is not None and pid <= 0:
        pid = None

    started = _parse_systemd_timestamp(props.get("ExecMainStartTimestamp", ""))
    uptime: int | None = None
    started_iso: str | None = None
    if started is not None and pid is not None:
        delta = int((host_now - started).total_seconds())
        uptime = delta if delta >= 0 else None
        started_iso = started.isoformat()

    command = _exec_start_command(props.get("ExecStart", ""))
    detail: dict[str, Any] = {
        "description": props.get("Description") or row["description"],
        "load_state": props.get("LoadState") or row["load"],
        "active_state": active,
        "sub_state": sub,
        "unit_file_state": props.get("UnitFileState", ""),
        "started_at": started_iso,
    }
    if command:
        detail["command"] = _clip_command(command)
    return OpsTaskItem(
        source="systemd",
        raw_name=unit,
        default_name=unit[: -len(".service")] if unit.endswith(".service") else unit,
        status=_systemd_status(active, sub),
        pid=pid,
        uptime_seconds=uptime,
        detail=detail,
    )


# --------------------------------------------------------------------------
# Supervisor
# --------------------------------------------------------------------------
_SUPERVISOR_STATES = {
    "RUNNING": "running",
    "STOPPED": "stopped",
    "EXITED": "exited",
    "FATAL": "failed",
    "STARTING": "starting",
    "STOPPING": "stopping",
    "BACKOFF": "backoff",
    "UNKNOWN": "unknown",
}
_SUPERVISOR_LINE_RE = re.compile(r"^(\S+)\s+([A-Z]+)\s*(.*)$")
_SUPERVISOR_PID_RE = re.compile(r"pid\s+(\d+)")
_SUPERVISOR_UPTIME_RE = re.compile(r"uptime\s+(?:(\d+)\s+days?,\s*)?(\d+):(\d{2}):(\d{2})")


def parse_supervisor_status(text: str) -> list[OpsTaskItem]:
    """Parse ``supervisorctl status`` output.

    ``name STATE pid 1234, uptime 2 days, 3:04:05`` for running programs;
    stopped/exited/fatal rows carry a human note instead, which is kept as
    the description. ``supervisorctl`` exits non-zero when any program is
    not running — the caller tolerates that and parses stdout anyway.
    """
    items: list[OpsTaskItem] = []
    for line in text.splitlines():
        match = _SUPERVISOR_LINE_RE.match(line.strip())
        if match is None:
            continue
        name, state, rest = match.group(1), match.group(2), match.group(3).strip()
        if state not in _SUPERVISOR_STATES:
            continue
        pid_match = _SUPERVISOR_PID_RE.search(rest)
        pid = _to_int(pid_match.group(1)) if pid_match else None
        uptime: int | None = None
        uptime_match = _SUPERVISOR_UPTIME_RE.search(rest)
        if uptime_match:
            days = int(uptime_match.group(1) or 0)
            uptime = (
                days * 86400
                + int(uptime_match.group(2)) * 3600
                + int(uptime_match.group(3)) * 60
                + int(uptime_match.group(4))
            )
        detail: dict[str, Any] = {"state_raw": state}
        if rest and pid is None:
            detail["description"] = rest[:200]
        items.append(
            OpsTaskItem(
                source="supervisor",
                raw_name=name,
                default_name=name,
                status=_SUPERVISOR_STATES[state],
                pid=pid,
                uptime_seconds=uptime,
                detail=detail,
            )
        )
    return items


def _collect_supervisor(
    port: ExecPort, ctx: ExecContext, *, errors: dict[str, str]
) -> list[OpsTaskItem]:
    result = port.run(ctx, list(_SUPERVISOR_ARGV))
    items = parse_supervisor_status(result.stdout)
    if items:
        return items
    if result.ok:
        return []  # Supervisor is up and simply manages nothing.
    errors["supervisor"] = "未检测到 Supervisor (supervisorctl 不可用或未运行)"
    return []


# --------------------------------------------------------------------------
# Cron
# --------------------------------------------------------------------------
_CRON_MACROS = {
    "@reboot": None,
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}
_MONTH_NAMES = {
    name: i + 1
    for i, name in enumerate(
        ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
    )
}
_DOW_NAMES = {name: i for i, name in enumerate(["sun", "mon", "tue", "wed", "thu", "fri", "sat"])}
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")


def _parse_cron_field(
    field: str, low: int, high: int, names: dict[str, int] | None = None
) -> set[int] | None:
    """One cron field → the set of values it matches, or ``None`` if invalid."""
    values: set[int] = set()
    for part in field.split(","):
        part = part.strip().lower()
        if not part:
            return None
        step = 1
        if "/" in part:
            base, _, step_text = part.partition("/")
            if not step_text.isdigit() or int(step_text) <= 0:
                return None
            step = int(step_text)
        else:
            base = part

        def resolve(token: str) -> int | None:
            if names and token in names:
                return names[token]
            return int(token) if token.isdigit() else None

        if base == "*":
            start, end = low, high
        elif "-" in base:
            lo_text, _, hi_text = base.partition("-")
            lo, hi = resolve(lo_text), resolve(hi_text)
            if lo is None or hi is None:
                return None
            start, end = lo, hi
        else:
            single = resolve(base)
            if single is None:
                return None
            start = end = single
            if step != 1:
                end = high  # "2/5" means 2,7,12,... in Vixie cron
        if start < low or end > high or start > end:
            return None
        values.update(range(start, end + 1, step))
    return values or None


def cron_next_run(schedule: str, *, after: dt.datetime) -> dt.datetime | None:
    """Next time a 5-field cron *schedule* fires strictly after *after*.

    Both datetimes are naive host-local time; the caller converts. Standard
    Vixie semantics: when day-of-month and day-of-week are both restricted,
    a day matches if *either* matches. Returns ``None`` for an invalid
    schedule or when nothing fires within ~4 years (e.g. Feb 29 schedules
    just past a leap day) — the UI then shows the schedule without a
    computed next run rather than a wrong one.
    """
    fields = schedule.split()
    if len(fields) != 5:
        return None
    minutes = _parse_cron_field(fields[0], 0, 59)
    hours = _parse_cron_field(fields[1], 0, 23)
    dom = _parse_cron_field(fields[2], 1, 31)
    months = _parse_cron_field(fields[3], 1, 12, _MONTH_NAMES)
    dow = _parse_cron_field(fields[4], 0, 7, _DOW_NAMES)
    if minutes is None or hours is None or dom is None or months is None or dow is None:
        return None
    dow = {0 if day == 7 else day for day in dow}
    dom_restricted = fields[2] != "*"
    dow_restricted = fields[4] != "*"
    times = sorted((h, m) for h in hours for m in minutes)

    day = after.date()
    for _ in range(366 * 4 + 2):
        cron_dow = (day.weekday() + 1) % 7  # Monday=0 → Sunday=0
        dom_match = day.day in dom
        dow_match = cron_dow in dow
        if dom_restricted and dow_restricted:
            day_match = dom_match or dow_match
        elif dom_restricted:
            day_match = dom_match
        elif dow_restricted:
            day_match = dow_match
        else:
            day_match = True
        if day.month in months and day_match:
            for hour, minute in times:
                candidate = dt.datetime(day.year, day.month, day.day, hour, minute)
                if candidate > after:
                    return candidate
        day += dt.timedelta(days=1)
    return None


def _cron_default_name(command: str) -> str:
    """Default display name for a cron entry: the script it runs.

    ``/usr/bin/python3 /opt/jobs/sync.py >> log`` → ``sync.py``;
    ``cd / && run-parts --report /etc/cron.daily`` → ``cron.daily``.
    """
    tokens = command.replace("&&", " ").replace("||", " ").replace(";", " ").split()
    # Drop redirections and everything after them.
    cleaned: list[str] = []
    for part in tokens:
        if part.startswith(">") or part.startswith("2>") or part == "&":
            break
        cleaned.append(part)
    for token in cleaned:
        if re.search(r"\.(py|sh|pl|rb|php)$", token):
            return _basename(token)
    if "run-parts" in cleaned:
        tail = [t for t in cleaned[cleaned.index("run-parts") + 1 :] if not t.startswith("-")]
        if tail:
            return _basename(tail[0])
    for token in cleaned:
        if _ENV_ASSIGN_RE.match(token) or token in {"cd", "test", "-x", "exec", "nice"}:
            continue
        if part.startswith("-"):
            continue
        return _basename(token) or token
    return "cron 任务"


def parse_crontab(
    text: str,
    *,
    origin: str,
    host_now: dt.datetime,
    utc_offset: dt.timedelta,
) -> list[OpsTaskItem]:
    """Parse a crontab body. *origin* is ``user`` or ``system``.

    The system crontab (``/etc/crontab``) carries a user column the user
    crontab does not; that is the only grammar difference. Environment
    assignments and comments are skipped. There is no last-run record in
    cron itself, so ``detail["last_run_at"]`` is explicitly ``None`` — the
    UI shows 未记录 instead of inventing one.
    """
    items: list[OpsTaskItem] = []
    seen: dict[str, int] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or _ENV_ASSIGN_RE.match(line):
            continue

        schedule = ""
        command = ""
        user = ""
        if line.startswith("@"):
            parts = line.split(None, 2 if origin == "system" else 1)
            macro = parts[0].lower()
            if macro not in _CRON_MACROS:
                continue
            schedule = macro
            if origin == "system":
                if len(parts) < 3:
                    continue
                user, command = parts[1], parts[2]
            else:
                if len(parts) < 2:
                    continue
                command = parts[1]
            expanded = _CRON_MACROS[macro]
        else:
            parts = line.split(None, 6 if origin == "system" else 5)
            if len(parts) < (7 if origin == "system" else 6):
                continue
            schedule = " ".join(parts[:5])
            if origin == "system":
                user, command = parts[5], parts[6]
            else:
                command = parts[5]
            expanded = schedule

        command = command.strip()
        if not command:
            continue
        # Validate the schedule once; a line cron itself would reject is
        # not a task we should present as scheduled.
        if expanded is not None and cron_next_run(expanded, after=host_now) is None:
            # Feb-29 style schedules can legitimately exceed the search
            # window; only drop the line when it does not even parse.
            fields = expanded.split()
            parsed = [
                _parse_cron_field(fields[0], 0, 59),
                _parse_cron_field(fields[1], 0, 23),
                _parse_cron_field(fields[2], 1, 31),
                _parse_cron_field(fields[3], 1, 12, _MONTH_NAMES),
                _parse_cron_field(fields[4], 0, 7, _DOW_NAMES),
            ]
            if any(value is None for value in parsed):
                continue

        next_run_iso: str | None = None
        if expanded is not None:
            nxt = cron_next_run(expanded, after=host_now)
            if nxt is not None:
                next_run_iso = (nxt - utc_offset).replace(tzinfo=dt.UTC).isoformat()

        # Identity must be stable across collections but must not embed
        # the command: raw_name is returned to every ops.read holder,
        # including viewers who may not see command lines. Schedule +
        # script name + a short command hash distinguishes entries
        # without leaking arguments.
        digest = hashlib.sha256(command.encode("utf-8")).hexdigest()[:12]
        raw_name = f"[{origin}] {schedule} {_cron_default_name(command)}#{digest}"
        count = seen.get(raw_name, 0) + 1
        seen[raw_name] = count
        if count > 1:
            raw_name = f"{raw_name}#{count}"

        detail: dict[str, Any] = {
            "schedule": schedule,
            "command": _clip_command(command),
            "origin": origin,
            "last_run_at": None,
        }
        if user:
            detail["user"] = user
        items.append(
            OpsTaskItem(
                source="cron",
                raw_name=raw_name,
                default_name=_cron_default_name(command),
                status="scheduled",
                next_run_at=next_run_iso,
                detail=detail,
            )
        )
    return items


def _collect_cron(
    port: ExecPort,
    ctx: ExecContext,
    *,
    host_now: dt.datetime,
    utc_offset: dt.timedelta,
    errors: dict[str, str],
) -> list[OpsTaskItem]:
    items: list[OpsTaskItem] = []
    user_result = port.run(ctx, list(_CRONTAB_ARGV))
    if user_result.stdout.strip():
        items.extend(
            parse_crontab(
                user_result.stdout, origin="user", host_now=host_now, utc_offset=utc_offset
            )
        )
    elif not user_result.ok and "no crontab" not in user_result.stderr.lower():
        errors["cron"] = f"读取用户 crontab 失败 (crontab -l 退出码 {user_result.exit_code})"

    etc_result = port.run(ctx, list(_ETC_CRONTAB_ARGV))
    if etc_result.stdout.strip():
        items.extend(
            parse_crontab(
                etc_result.stdout, origin="system", host_now=host_now, utc_offset=utc_offset
            )
        )
    # A missing /etc/crontab is normal on some images; not an error.
    return items


# --------------------------------------------------------------------------
# Python processes (ps)
# --------------------------------------------------------------------------
_PYTHON_BIN_RE = re.compile(r"^python(\d+(\.\d+)?)?$")
_PS_LINE_RE = re.compile(r"^\s*(\d+)\s+(\d+)\s+(.*\S)\s*$")
_VALUE_FLAGS = {"-W", "-X", "--check-hash-based-pycs"}


def _python_script(args: str) -> tuple[str, str] | None:
    """``(raw_name, default_name)`` for a python command line, or ``None``.

    ``-c`` one-liners and bare interpreters are skipped: they are not tasks
    an operator manages, and ``-c`` bodies are exactly where inline secrets
    like to hide.
    """
    tokens = args.split()
    if not tokens or not _PYTHON_BIN_RE.match(_basename(tokens[0])):
        return None
    index = 1
    while index < len(tokens):
        part = tokens[index]
        if part == "-m" and index + 1 < len(tokens):
            module = tokens[index + 1]
            return f"module:{module}", module
        if part == "-c":
            return None
        if part in _VALUE_FLAGS:
            index += 2
            continue
        if part.startswith("-"):
            index += 1
            continue
        return part, _basename(part) or part
    return None


def parse_ps_python(text: str, *, systemd_pids: dict[int, str] | None = None) -> list[OpsTaskItem]:
    """Parse ``ps -eo pid=,etimes=,args=`` keeping only Python tasks."""
    managed = systemd_pids or {}
    found: list[OpsTaskItem] = []
    for line in text.splitlines():
        match = _PS_LINE_RE.match(line)
        if match is None:
            continue
        pid = _to_int(match.group(1))
        etimes = _to_int(match.group(2))
        args = match.group(3).strip()
        if pid is None or args.startswith("["):
            continue
        script = _python_script(args)
        if script is None:
            continue
        raw_name, default_name = script
        detail: dict[str, Any] = {
            "command": _clip_command(args),
            "script": raw_name,
        }
        if pid in managed:
            detail["systemd_unit"] = managed[pid]
        found.append(
            OpsTaskItem(
                source="python",
                raw_name=raw_name,
                default_name=default_name,
                status="running",
                pid=pid,
                uptime_seconds=etimes,
                detail=detail,
            )
        )
        if len(found) >= _MAX_PYTHON_ITEMS:
            break

    # The same script may run several times. Only then does the pid join
    # the identity; the common single-instance case keeps a rename-stable
    # raw_name across restarts.
    counts: dict[str, int] = {}
    for item in found:
        counts[item.raw_name] = counts.get(item.raw_name, 0) + 1
    items: list[OpsTaskItem] = []
    for item in found:
        if counts[item.raw_name] > 1:
            item = OpsTaskItem(
                source=item.source,
                raw_name=f"{item.raw_name}#{item.pid}",
                default_name=item.default_name,
                status=item.status,
                pid=item.pid,
                uptime_seconds=item.uptime_seconds,
                next_run_at=item.next_run_at,
                detail=item.detail,
            )
        items.append(item)
    return items


def _collect_python(
    port: ExecPort,
    ctx: ExecContext,
    *,
    systemd_items: list[OpsTaskItem],
    errors: dict[str, str],
) -> list[OpsTaskItem]:
    result = port.run(ctx, list(_PS_ARGV))
    if not result.ok and not result.stdout.strip():
        errors["python"] = f"读取进程列表失败 (ps 退出码 {result.exit_code})"
        return []
    systemd_pids = {item.pid: item.raw_name for item in systemd_items if item.pid is not None}
    return parse_ps_python(result.stdout, systemd_pids=systemd_pids)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
def _host_clock(port: ExecPort, ctx: ExecContext) -> tuple[dt.datetime, dt.timedelta]:
    """Host-local naive now plus its UTC offset, from ``date +%s:%z``.

    systemd timestamps and cron schedules are host-local; without the
    offset, uptime and next-run would silently be computed in the wrong
    zone. If ``date`` misbehaves we fall back to UTC rather than failing
    the whole collection over a display value.
    """
    result: ExecResult = port.run(ctx, list(_DATE_ARGV))
    match = re.match(r"^\s*(\d+):([+-])(\d{2})(\d{2})\s*$", result.stdout)
    if result.ok and match:
        epoch = int(match.group(1))
        sign = 1 if match.group(2) == "+" else -1
        offset = sign * dt.timedelta(hours=int(match.group(3)), minutes=int(match.group(4)))
        host_now = dt.datetime.fromtimestamp(epoch, tz=dt.UTC).replace(tzinfo=None) + offset
        return host_now, offset
    log.warning("ops_discovery.host_clock_fallback_utc", host=ctx.host)
    return dt.datetime.now(dt.UTC).replace(tzinfo=None), dt.timedelta(0)


def collect_ops_tasks(
    port: ExecPort, ctx: ExecContext, *, now: dt.datetime | None = None
) -> OpsDiscoveryResult:
    """Collect all four sources from one host. Read-only; see module docstring.

    ``now`` overrides the collection timestamp (tests); host-local time for
    uptime/next-run always comes from the host itself.
    """
    collected_at = now or dt.datetime.now(dt.UTC)
    host_now, utc_offset = _host_clock(port, ctx)
    errors: dict[str, str] = {}

    systemd_items = _collect_systemd(port, ctx, host_now=host_now, errors=errors)
    supervisor_items = _collect_supervisor(port, ctx, errors=errors)
    cron_items = _collect_cron(port, ctx, host_now=host_now, utc_offset=utc_offset, errors=errors)
    python_items = _collect_python(port, ctx, systemd_items=systemd_items, errors=errors)

    items = tuple(systemd_items + supervisor_items + cron_items + python_items)
    log.info(
        "ops_discovery.collected",
        host=ctx.host,
        systemd=len(systemd_items),
        supervisor=len(supervisor_items),
        cron=len(cron_items),
        python=len(python_items),
        errors=sorted(errors),
    )
    return OpsDiscoveryResult(items=items, errors=errors, collected_at=collected_at)
