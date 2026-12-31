"""Request/response shapes for the ops-management (运维管理) API.

``detail`` is a pass-through of the discovery payload with one exception
enforced in the service: ``detail.command`` (a full cron / python /
systemd command line) is blanked for callers without an operator-level
ops permission. The schema keeps it a plain dict so a new detail field
from the collector does not need a schema change to reach the UI.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from pydantic import BaseModel, Field, field_validator

from backend.app.opsmgmt.models import OPS_SOURCES


class OpsTaskOut(BaseModel):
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
