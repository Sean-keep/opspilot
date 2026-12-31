"""Contract tests for read-only ops discovery (运维管理).

The fixtures are real-shaped output captured from Ubuntu 24.04 /
Supervisor 4.x / Vixie cron, including the awkward rows: failed units with
a leading bullet, ``MainPID=0``, a non-numeric pid, supervisor exiting
non-zero because a program is stopped, ``no crontab for user``, and cron
lines with redirections and ``run-parts``. If a parser change breaks one
of these shapes, it breaks on a real host — that is the point of pinning
them here.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

import pytest

from shared.executor.port import ExecContext, ExecResult, TransportError
from shared.ops_discovery import (
    SAFE_READ_ONLY,
    collect_ops_tasks,
    cron_next_run,
    parse_crontab,
    parse_ps_python,
    parse_supervisor_status,
    parse_systemctl_list_units,
    parse_systemctl_show,
)

CTX = ExecContext(host="10.0.0.44", port=22, user="opstest", host_key_fingerprint="SHA256:x")
# Host clock fixture: 2026-12-28 12:00:00 at UTC+8.
HOST_NOW = dt.datetime(2026, 12, 28, 12, 0, 0)
UTC_OFFSET = dt.timedelta(hours=8)
HOST_EPOCH = int((HOST_NOW - UTC_OFFSET).replace(tzinfo=dt.UTC).timestamp())

LIST_UNITS = """\
nginx.service loaded active running A high performance web server and a reverse proxy server
cron.service loaded active running Regular background program processing daemon
myapp.service loaded active running My App
oldsvc.service loaded inactive dead Old Service
● brokensvc.service loaded failed failed Broken Service
oneshot.service loaded active exited One-shot setup
notfound.service not-found inactive dead notfound.service
"""


def _exec_start(path: str, argv: str, pid: str, status: str) -> str:
    """One real-shaped ExecStart value (too long to inline as a literal)."""
    return (
        f"{{ path={path} ; argv[]={argv} ; ignore_errors=no ; "
        f"start_time=[n/a] ; stop_time=[n/a] ; pid={pid} ; "
        f"code=(null) ; status={status} }}"
    )


SHOW = """\
Id=nginx.service
Description=A high performance web server and a reverse proxy server
LoadState=loaded
ActiveState=active
SubState=running
MainPID=1234
ExecMainStartTimestamp=Mon 2026-12-28 10:00:00 CST
UnitFileState=enabled
ExecStart=@EXEC0@

Id=cron.service
Description=Regular background program processing daemon
LoadState=loaded
ActiveState=active
SubState=running
MainPID=987
ExecMainStartTimestamp=Mon 2026-12-28 09:00:00 CST
UnitFileState=enabled
ExecStart=@EXEC1@

Id=myapp.service
Description=My App
LoadState=loaded
ActiveState=active
SubState=running
MainPID=4321
ExecMainStartTimestamp=Mon 2026-12-28 11:30:00 CST
UnitFileState=enabled
ExecStart=@EXEC2@

Id=oldsvc.service
Description=Old Service
LoadState=loaded
ActiveState=inactive
SubState=dead
MainPID=0
ExecMainStartTimestamp=
UnitFileState=disabled
ExecStart=@EXEC3@

Id=brokensvc.service
Description=Broken Service
LoadState=loaded
ActiveState=failed
SubState=failed
MainPID=not-a-number
ExecMainStartTimestamp=Mon 2026-12-28 08:00:00 CST
UnitFileState=enabled
ExecStart=@EXEC4@

Id=oneshot.service
Description=One-shot setup
LoadState=loaded
ActiveState=active
SubState=exited
MainPID=0
ExecMainStartTimestamp=Mon 2026-12-28 09:05:00 CST
UnitFileState=enabled
ExecStart=@EXEC5@
"""
SHOW = SHOW.replace(
    "@EXEC0@",
    _exec_start(
        "/usr/sbin/nginx", "/usr/sbin/nginx -g daemon on; master_process on;", "1234", "0/0"
    ),
)
SHOW = SHOW.replace("@EXEC1@", _exec_start("/usr/sbin/cron", "/usr/sbin/cron -f", "987", "0/0"))
SHOW = SHOW.replace(
    "@EXEC2@",
    _exec_start(
        "/usr/bin/python3", "/usr/bin/python3 /opt/myapp/main.py --port 8000", "4321", "0/0"
    ),
)
SHOW = SHOW.replace("@EXEC3@", _exec_start("/opt/old/run.sh", "/opt/old/run.sh", "0", "0/0"))
SHOW = SHOW.replace(
    "@EXEC4@", _exec_start("/opt/broken/run.sh", "/opt/broken/run.sh", "0", "1/FAILURE")
)
SHOW = SHOW.replace("@EXEC5@", _exec_start("/opt/setup.sh", "/opt/setup.sh", "0", "0/0"))

SUPERVISOR_STATUS = """\
webapp                           RUNNING   pid 2222, uptime 2 days, 3:04:05
worker:worker_00                 RUNNING   pid 2223, uptime 0:03:12
oldjob                           STOPPED   Not started
crashed                          EXITED    Dec 28 10:00 AM
badcfg                           FATAL     Exited too quickly (process log may have details)
starting1                        STARTING
"""

USER_CRONTAB = """\
# m h  dom mon dow   command
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

*/5 * * * * /usr/bin/python3 /opt/jobs/sync.py >> /var/log/sync.log 2>&1
0 2 * * 1-5 /opt/scripts/backup.sh
@daily /usr/bin/python3 /opt/jobs/cleanup.py
@reboot /opt/scripts/boot.sh
not a cron line at all
99 99 * * * /opt/scripts/never.sh
"""

ETC_CRONTAB = """\
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

17 * * * * root cd / && run-parts --report /etc/cron.hourly
25 6 * * * root test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }
"""

PS_OUTPUT = """\
    1 900000 /sbin/init
 1234 7200 nginx: master process /usr/sbin/nginx -g daemon on; master_process on;
 4321 1800 /usr/bin/python3 /opt/myapp/main.py --port 8000
 5555 3600 python3 /opt/jobs/worker.py --token=supersecretvalue
 5556 60 /usr/bin/python3 -m http.server 8001
 5557 10 python3 -c import time; time.sleep(100)
 5558 30 /usr/bin/python3.11 /opt/jobs/worker.py
 6000 100 /usr/bin/sshd -D
"""


class FakePort:
    """Answers the whitelisted argv from fixtures; records every call."""

    def __init__(self, *, overrides: dict[str, ExecResult] | None = None) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.overrides = overrides or {}

    def run(self, ctx: ExecContext, argv: Any, *, stdin: Any = None) -> ExecResult:
        argv_tuple = tuple(str(a) for a in argv)
        self.calls.append(argv_tuple)
        key = " ".join(argv_tuple[:2])
        if key in self.overrides:
            return self.overrides[key]
        if argv_tuple[0] == "date":
            return ExecResult(0, f"{HOST_EPOCH}:+0800\n", "", argv_tuple)
        if argv_tuple[:2] == ("systemctl", "list-units"):
            return ExecResult(0, LIST_UNITS, "", argv_tuple)
        if argv_tuple[:2] == ("systemctl", "show"):
            return ExecResult(0, SHOW, "", argv_tuple)
        if argv_tuple[0] == "supervisorctl":
            # Non-zero because some programs are not RUNNING; stdout is valid.
            return ExecResult(3, SUPERVISOR_STATUS, "", argv_tuple)
        if argv_tuple[0] == "crontab":
            return ExecResult(0, USER_CRONTAB, "", argv_tuple)
        if argv_tuple == ("cat", "/etc/crontab"):
            return ExecResult(0, ETC_CRONTAB, "", argv_tuple)
        if argv_tuple[0] == "ps":
            return ExecResult(0, PS_OUTPUT, "", argv_tuple)
        raise AssertionError(f"unexpected argv {argv_tuple!r}")


# --------------------------------------------------------------------------
# systemd
# --------------------------------------------------------------------------
def test_list_units_parses_bullet_and_not_found_rows() -> None:
    rows = parse_systemctl_list_units(LIST_UNITS)
    assert [r["unit"] for r in rows] == [
        "nginx.service",
        "cron.service",
        "myapp.service",
        "oldsvc.service",
        "brokensvc.service",
        "oneshot.service",
        "notfound.service",
    ]
    broken = rows[4]
    assert (broken["active"], broken["sub"]) == ("failed", "failed")


def test_show_blocks_split_on_first_equals_only() -> None:
    blocks = parse_systemctl_show(SHOW)
    assert blocks["nginx.service"]["MainPID"] == "1234"
    assert "argv[]=/usr/sbin/nginx" in blocks["nginx.service"]["ExecStart"]


def test_collect_systemd_statuses_pid_and_uptime() -> None:
    result = collect_ops_tasks(FakePort(), CTX)
    systemd = {i.raw_name: i for i in result.items if i.source == "systemd"}

    nginx = systemd["nginx.service"]
    assert nginx.default_name == "nginx"
    assert nginx.status == "running"
    assert nginx.pid == 1234
    assert nginx.uptime_seconds == 2 * 3600  # 10:00 → 12:00 host-local
    assert nginx.detail["command"].startswith("/usr/sbin/nginx -g daemon on")

    assert systemd["oldsvc.service"].status == "stopped"
    assert systemd["oldsvc.service"].pid is None  # MainPID=0 means none
    assert systemd["oldsvc.service"].uptime_seconds is None

    # A non-numeric MainPID must not sink the round (LightOps lesson).
    assert systemd["brokensvc.service"].status == "failed"
    assert systemd["brokensvc.service"].pid is None

    assert systemd["oneshot.service"].status == "exited"
    # not-found unit has no show block; list-row fallback still lists it.
    assert systemd["notfound.service"].status == "stopped"


# --------------------------------------------------------------------------
# Supervisor
# --------------------------------------------------------------------------
def test_supervisor_parses_all_states() -> None:
    items = {i.raw_name: i for i in parse_supervisor_status(SUPERVISOR_STATUS)}
    assert items["webapp"].status == "running"
    assert items["webapp"].pid == 2222
    assert items["webapp"].uptime_seconds == 2 * 86400 + 3 * 3600 + 4 * 60 + 5
    assert items["worker:worker_00"].uptime_seconds == 3 * 60 + 12
    assert items["oldjob"].status == "stopped"
    assert items["oldjob"].pid is None
    assert items["crashed"].status == "exited"
    assert items["badcfg"].status == "failed"
    assert items["starting1"].status == "starting"


def test_supervisor_nonzero_exit_with_output_is_tolerated() -> None:
    result = collect_ops_tasks(FakePort(), CTX)
    assert "supervisor" not in result.errors
    assert len([i for i in result.items if i.source == "supervisor"]) == 6


def test_supervisor_missing_degrades_to_error_note() -> None:
    port = FakePort(
        overrides={
            "supervisorctl status": ExecResult(
                127, "", "supervisorctl: command not found", ("supervisorctl", "status")
            )
        }
    )
    result = collect_ops_tasks(port, CTX)
    assert result.status == "partial"
    assert "supervisor" in result.errors
    assert [i for i in result.items if i.source == "supervisor"] == []
    # The other sources still landed.
    assert [i for i in result.items if i.source == "systemd"]


# --------------------------------------------------------------------------
# Cron
# --------------------------------------------------------------------------
def test_user_crontab_parsing_names_and_next_run() -> None:
    items = parse_crontab(USER_CRONTAB, origin="user", host_now=HOST_NOW, utc_offset=UTC_OFFSET)
    by_name = {i.default_name: i for i in items}
    assert set(by_name) == {"sync.py", "backup.sh", "cleanup.py", "boot.sh"}

    sync = by_name["sync.py"]
    # raw_name reaches every ops.read holder, viewers included: it must
    # identify the entry without embedding the command line.
    assert sync.raw_name.startswith("[user] */5 * * * * sync.py#")
    assert "/opt/jobs" not in sync.raw_name
    assert sync.status == "scheduled"
    assert sync.detail["schedule"] == "*/5 * * * *"
    assert sync.detail["command"].startswith("/usr/bin/python3 /opt/jobs/sync.py")
    assert sync.detail["last_run_at"] is None  # 未记录, never invented
    # 12:00 host-local → next */5 is 12:05 +08:00 = 04:05 UTC.
    assert sync.next_run_at == "2026-12-28T04:05:00+00:00"

    # Weekday backup: 2026-12-28 is a Monday, 02:00 already passed → Tue.
    assert by_name["backup.sh"].next_run_at == "2026-12-28T18:00:00+00:00"
    # @daily → next midnight host-local.
    assert by_name["cleanup.py"].next_run_at == "2026-12-28T16:00:00+00:00"
    # @reboot has no next run.
    assert by_name["boot.sh"].next_run_at is None


def test_etc_crontab_user_column_and_run_parts_name() -> None:
    items = parse_crontab(ETC_CRONTAB, origin="system", host_now=HOST_NOW, utc_offset=UTC_OFFSET)
    assert [i.default_name for i in items] == ["cron.hourly", "cron.daily"]
    assert all(i.detail["user"] == "root" for i in items)
    assert all(i.detail["origin"] == "system" for i in items)


def test_no_crontab_is_empty_not_an_error() -> None:
    port = FakePort(
        overrides={"crontab -l": ExecResult(1, "", "no crontab for opstest", ("crontab", "-l"))}
    )
    result = collect_ops_tasks(port, CTX)
    assert "cron" not in result.errors
    # /etc/crontab entries are still collected.
    assert len([i for i in result.items if i.source == "cron"]) == 2


@pytest.mark.parametrize(
    ("schedule", "after", "expected"),
    [
        ("*/15 * * * *", dt.datetime(2026, 12, 28, 12, 7), dt.datetime(2026, 12, 28, 12, 15)),
        ("0 0 29 2 *", dt.datetime(2027, 3, 1), dt.datetime(2028, 2, 29)),
        # dom/dow both restricted → OR semantics: the 1st OR any Monday.
        ("0 9 1 * 1", dt.datetime(2026, 12, 28, 10, 0), dt.datetime(2027, 1, 1, 9, 0)),
        ("0 9 * jan mon", dt.datetime(2026, 12, 28, 10, 0), dt.datetime(2027, 1, 4, 9, 0)),
        ("30 3 * * 0", dt.datetime(2026, 12, 28, 12, 0), dt.datetime(2027, 1, 3, 3, 30)),
        ("0 0 * * 7", dt.datetime(2026, 12, 28, 12, 0), dt.datetime(2027, 1, 3)),
    ],
)
def test_cron_next_run(schedule: str, after: dt.datetime, expected: dt.datetime) -> None:
    assert cron_next_run(schedule, after=after) == expected


@pytest.mark.parametrize("schedule", ["99 * * * *", "* * * *", "a b c d e", "*/0 * * * *"])
def test_cron_next_run_rejects_invalid(schedule: str) -> None:
    assert cron_next_run(schedule, after=HOST_NOW) is None


# --------------------------------------------------------------------------
# Python (ps)
# --------------------------------------------------------------------------
def test_ps_python_filtering_and_managed_annotation() -> None:
    items = parse_ps_python(PS_OUTPUT, systemd_pids={4321: "myapp.service"})
    by_pid = {i.pid: i for i in items}
    assert set(by_pid) == {4321, 5555, 5556, 5558}  # -c and non-python skipped

    app = by_pid[4321]
    assert app.raw_name == "/opt/myapp/main.py"
    assert app.default_name == "main.py"
    assert app.uptime_seconds == 1800
    assert app.detail["systemd_unit"] == "myapp.service"

    assert by_pid[5556].raw_name == "module:http.server"
    # Same script twice → pid joins the identity only for the duplicates.
    assert by_pid[5555].raw_name == "/opt/jobs/worker.py#5555"
    assert by_pid[5558].raw_name == "/opt/jobs/worker.py#5558"
    # Command lines are redacted before storage.
    assert "supersecretvalue" not in by_pid[5555].detail["command"]


# --------------------------------------------------------------------------
# Whole round
# --------------------------------------------------------------------------
def test_collect_only_runs_whitelisted_argv() -> None:
    port = FakePort()
    result = collect_ops_tasks(port, CTX)
    assert result.status == "ok"
    assert result.errors == {}
    for argv in port.calls:
        assert not any(";" in part or "|" in part or "$(" in part for part in argv), argv
        if argv[:2] == ("systemctl", "show"):
            assert argv[:4] == SAFE_READ_ONLY[2]
            assert all(unit.endswith(".service") for unit in argv[4:])
        else:
            assert argv in SAFE_READ_ONLY, argv


def test_transport_failure_propagates() -> None:
    class DeadPort:
        def run(self, ctx: ExecContext, argv: Any, *, stdin: Any = None) -> ExecResult:
            raise TransportError("connection refused")

    with pytest.raises(TransportError):
        collect_ops_tasks(DeadPort(), CTX)
