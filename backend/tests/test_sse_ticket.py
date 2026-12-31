"""SSE tickets: the access token must never travel in a URL again.

Pure unit tests (no DB): mint/verify, type separation both ways, task
binding, and expiry.
"""

from __future__ import annotations

import datetime as dt

import pytest
from shared.config import Settings

from backend.app.core.errors import Unauthenticated
from backend.app.core.security import (
    create_access_token,
    create_sse_ticket,
    decode_access_token,
    decode_sse_ticket,
)

SETTINGS = Settings(secret_key="x" * 40)


def test_ticket_round_trips_for_its_task() -> None:
    ticket = create_sse_ticket(7, "alice", 42, settings=SETTINGS)
    payload = decode_sse_ticket(ticket, task_id=42, settings=SETTINGS)
    assert payload.user_id == 7
    assert payload.jti


def test_ticket_is_bound_to_one_task() -> None:
    ticket = create_sse_ticket(7, "alice", 42, settings=SETTINGS)
    with pytest.raises(Unauthenticated):
        decode_sse_ticket(ticket, task_id=43, settings=SETTINGS)


def test_access_token_is_not_a_ticket_and_vice_versa() -> None:
    access = create_access_token(7, "alice", settings=SETTINGS)
    with pytest.raises(Unauthenticated):
        decode_sse_ticket(access, task_id=42, settings=SETTINGS)
    ticket = create_sse_ticket(7, "alice", 42, settings=SETTINGS)
    with pytest.raises(Unauthenticated):
        decode_access_token(ticket, settings=SETTINGS)


def test_ticket_expires_in_a_minute() -> None:
    past = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=120)
    ticket = create_sse_ticket(7, "alice", 42, settings=SETTINGS, now=past)
    with pytest.raises(Unauthenticated):
        decode_sse_ticket(ticket, task_id=42, settings=SETTINGS)
