"""Request/response shapes for the ops-management (运维管理) API.

``detail`` is a pass-through of the discovery payload with one exception
enforced in the service: ``detail.command`` (a full cron / python /
systemd command line) is blanked for callers without an operator-level
ops permission. The schema keeps it a plain dict so a new detail field
from the collector does not need a schema change to reach the UI.

Operate/logs requests carry only the opaque ``ops_task_id`` from the
list response — never a unit/program name. ``extra="forbid"`` makes a
smuggled ``unit``/``command`` field a 422 instead of a silently ignored
hint, and the server resolves the real target from its own snapshot.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from shared.ops_actions import LOG_LINES_DEFAULT, LOG_LINES_MAX, LOG_OFFSET_MAX

from backend.app.opsmgmt.models import OPS_SOURCES


class OpsTaskOut(BaseModel):
    # Opaque id to pass back for operate/logs; carries no host name.
    ops_task_id: str = ""
    source: str
    raw_name: str
    # Effective display name: custom_name when set, else default_name.
    name: str
    default_name: str
    custom_name: str = ""
    status: str
    pid: int | None = None
    uptime_seconds: int | None = None
    next_run_at: dt.datetime | None = None
    detail: dict[str, Any] = Field(default_factory=dict)
    # Server-computed capabilities (same rules the worker enforces), so
    # the UI disables exactly what the API would refuse, with the reason.
    operate_actions: list[str] = Field(default_factory=list)
    operate_blocked_reason: str = ""
    logs_available: bool = False
    logs_blocked_reason: str = ""
    # What an operation would actually act on (python -> systemd unit).
    effective_source: str = ""
    effective_name: str = ""


class OpsTaskListOut(BaseModel):
    server_id: int
    # When the returned items were collected; None = never collected.
    collected_at: dt.datetime | None = None
    # ok / partial for the snapshot the items came from; None = none yet.
    snapshot_status: str | None = None
    # Per-source degradation notes from that snapshot, e.g. no Supervisor.
    source_errors: dict[str, str] = Field(default_factory=dict)
    # The most recent collection attempt, which may be a failure newer
    # than the snapshot above. The UI warns instead of pretending the
    # stale list is fresh.
    last_attempt_at: dt.datetime | None = None
    last_attempt_status: str | None = None
    last_attempt_error: str = ""
    # Counts over the whole snapshot, before source/status/q filters, so
    # the overview and the type tabs stay stable while filtering.
    counts: dict[str, Any] = Field(default_factory=dict)
    items: list[OpsTaskOut] = Field(default_factory=list)
    snapshot_id: int | None = None
    # True when the snapshot is older than the operate/logs age limit:
    # list stays readable, operate/logs refuse until recollection.
    snapshot_stale: bool = False


class OpsRenameRequest(BaseModel):
    server_id: int = Field(gt=0)
    source: str = Field(min_length=1, max_length=32)
    raw_name: str = Field(min_length=1, max_length=512)
    # Empty restores the default name (the registry row is deleted).
    custom_name: str = Field(default="", max_length=128)

    @field_validator("source")
    @classmethod
    def _source_is_known(cls, v: str) -> str:
        cleaned = v.strip()
        if cleaned not in OPS_SOURCES:
            raise ValueError(f"source must be one of {list(OPS_SOURCES)}")
        return cleaned

    @field_validator("raw_name", "custom_name", mode="before")
    @classmethod
    def _strip(cls, v: object) -> object:
        return v.strip() if isinstance(v, str) else v


class OpsRenameOut(BaseModel):
    server_id: int
    source: str
    raw_name: str
    custom_name: str
    # Effective display name after the change.
    name: str


class OpsActionRequest(BaseModel):
    """Queue one restart/stop/disable/enable. ``confirm`` is the second
    confirmation, enforced server-side as well as in the dialog."""

    model_config = ConfigDict(extra="forbid")

    server_id: int = Field(gt=0)
    ops_task_id: str = Field(min_length=16, max_length=64)
    action: Literal["restart", "stop", "disable", "enable"]
    confirm: Literal[True]


class OpsLogsRequest(BaseModel):
    """Queue one log tail page. Bounds mirror shared.ops_actions."""

    model_config = ConfigDict(extra="forbid")

    server_id: int = Field(gt=0)
    ops_task_id: str = Field(min_length=16, max_length=64)
    lines: int = Field(default=LOG_LINES_DEFAULT, ge=1, le=LOG_LINES_MAX)
    offset: int = Field(default=0, ge=0, le=LOG_OFFSET_MAX)
    # Supervisor only; systemd journal merges both streams already.
    stream: Literal["stdout", "stderr"] = "stdout"


class OpsJobAccepted(BaseModel):
    """A queued operate/logs job. ``status`` is ``queued`` — the outcome
    is only known from ``GET /ops/results/{task_id}`` once the worker
    has run it; this response must never be shown as success."""

    task_id: int
    kind: str  # ops.action | ops.logs
    status: str = "queued"
    server_id: int
    source: str
    raw_name: str
    action: str


class OpsResultOut(BaseModel):
    """One job's outcome. ``status``: queued/running while the worker
    has not finished, then success/failure/denied/cancelled."""

    task_id: int
    kind: str
    status: str
    server_id: int | None = None
    source: str = ""
    raw_name: str = ""
    action: str = ""
    detail: str = ""
    # Log text (kind=ops.logs, success only). Empty otherwise.
    output: str = ""
    truncated: bool = False
    lines_returned: int = 0
